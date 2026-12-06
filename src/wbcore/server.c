/* server.c - wbserver: the part of the NT object manager shared by every
 * WinBridge process of one prefix (named events, mutants, semaphores and
 * sections).
 *
 * Started on demand as "winbridge --server" by the first client (see
 * server_client.c), it listens on an abstract Unix socket, serves one
 * request at a time from a poll loop (no locks: a single thread owns all
 * state) and exits a few seconds after its last client disconnects.
 *
 * A client that disconnects (exits, crashes, is killed) loses its
 * references; mutants owned by its threads become abandoned, so the next
 * waiter gets STATUS_ABANDONED_WAIT_0 like on Windows.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "server.h"
#include "wbcore.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_CLIENTS   1024
#define IDLE_EXIT_MS  3000
#define LAZY_FLUSH_MS 2000            /* registry changes reach the disk this long after the first one */

#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035)
#define STATUS_INSTANCE_NOT_AVAILABLE ((NTSTATUS)0xC00000AB)
#define STATUS_PIPE_NOT_AVAILABLE     ((NTSTATUS)0xC00000AC)
#define WBS_PIPE 100               /* object type of a named pipe instance (own namespace) */

typedef struct {
    int      type;
    int      refs;
    uint32_t name_len;
    WCHAR    name[WBS_NAME_MAX];
    /* event */
    int      manual, signaled;
    /* mutant: owner = client serial (0 = free) + Linux tid of the thread */
    uint32_t owner, owner_tid, recursion;
    int      abandoned;
    /* semaphore */
    int64_t  count, max;
    /* section; named pipe instance: fd = free end, signaled = client connected */
    int      fd;
    int64_t  size, prot;
    uint32_t pipe_flags, max_inst;
} sobj;

typedef struct {
    int      fd;
    uint32_t serial;
    int32_t *ids;          /* one entry per reference (handle) held */
    size_t   n, cap;
    HANDLE  *keys;         /* registry keys opened in the server for this client */
    size_t   nkeys, capkeys;
    uint32_t slot;         /* HWND slot, 0 = none yet */
    int      notify_fd;    /* eventfd: other processes drew into one of our windows */
} client;

/* a top-level window whose pixels other processes may draw into */
typedef struct {
    uint64_t hwnd;
    uint32_t serial;       /* owner */
    int      fd;
} swin;
static swin *swins;
static size_t nswins, capswins;

/* a message-only window with a name, and who owns it */
typedef struct {
    uint64_t hwnd;
    uint32_t serial, pid, tid;
    uint32_t len;
    WCHAR    key[WBS_NAME_MAX];
} snamed;
static snamed *snames;
static size_t nsnames, capsnames;

static sobj *objs[WBS_MAX_OBJECTS];
static uint32_t *gens;
static int gens_fd = -1;
static client clients[MAX_CLIENTS];
static size_t nclients;
static uint32_t next_serial = 1;

static void bump(int id)
{
    __atomic_add_fetch(&gens[id], 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &gens[id], FUTEX_WAKE, INT_MAX, NULL, NULL, 0);   /* shared futex: no PRIVATE */
}

static sobj *get(int32_t id)
{
    return id > 0 && id < WBS_MAX_OBJECTS ? objs[id] : NULL;
}

static int32_t find_name(const WCHAR *name, uint32_t len)
{
    for (int32_t i = 1; i < WBS_MAX_OBJECTS; i++) {
        sobj *o = objs[i];
        if (o && o->type != WBS_PIPE && o->name_len == len && !memcmp(o->name, name, len * sizeof(WCHAR))) return i;
    }
    return 0;
}

static int32_t alloc_id(void)
{
    static int32_t hint = 1;
    for (int32_t k = 0; k < WBS_MAX_OBJECTS - 1; k++) {
        int32_t i = 1 + (hint - 1 + k) % (WBS_MAX_OBJECTS - 1);
        if (!objs[i]) { hint = i + 1 >= WBS_MAX_OBJECTS ? 1 : i + 1; return i; }
    }
    return 0;
}

static int add_ref(client *c, int32_t id)
{
    if (c->n == c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 16;
        int32_t *n = realloc(c->ids, ncap * sizeof *n);
        if (!n) return -1;
        c->ids = n;
        c->cap = ncap;
    }
    c->ids[c->n++] = id;
    objs[id]->refs++;
    return 0;
}

static void obj_unref(int32_t id)
{
    sobj *o = objs[id];
    if (--o->refs > 0) return;
    if (o->fd >= 0) close(o->fd);
    free(o);
    objs[id] = NULL;
    bump(id);
}

static int drop_ref(client *c, int32_t id)
{
    for (size_t i = 0; i < c->n; i++) {
        if (c->ids[i] != id) continue;
        c->ids[i] = c->ids[--c->n];
        obj_unref(id);
        return 0;
    }
    return -1;
}

/* ---- wait semantics ---- */

static int signaled(sobj *o, const client *c, uint32_t tid)
{
    switch (o->type) {
    case WBS_EVENT:     return o->signaled;
    case WBS_MUTANT:    return !o->owner || (o->owner == c->serial && o->owner_tid == tid);
    case WBS_SEMAPHORE: return o->count > 0;
    default:            return 0;
    }
}

/* returns 1 if the mutant had been abandoned */
static int satisfy(sobj *o, const client *c, uint32_t tid)
{
    int ab = 0;
    switch (o->type) {
    case WBS_EVENT:
        if (!o->manual) o->signaled = 0;
        break;
    case WBS_MUTANT:
        ab = o->abandoned;
        o->abandoned = 0;
        o->owner = c->serial;
        o->owner_tid = tid;
        o->recursion++;
        break;
    case WBS_SEMAPHORE:
        o->count--;
        break;
    }
    return ab;
}

static void try_wait(client *c, const wbs_req *rq, wbs_rsp *rs)
{
    rs->index = -1;
    if (rq->n == 0 || rq->n > WBS_MAX_WAIT) { rs->status = STATUS_INVALID_PARAMETER; return; }
    sobj *o[WBS_MAX_WAIT];
    for (uint32_t i = 0; i < rq->n; i++) {
        o[i] = get(rq->ids[i]);
        if (!o[i] || o[i]->type == WBS_SECTION) { rs->status = STATUS_INVALID_HANDLE; return; }
    }
    rs->status = STATUS_SUCCESS;
    if (rq->flags & WBS_F_WAIT_ALL) {
        for (uint32_t i = 0; i < rq->n; i++)
            if (!signaled(o[i], c, rq->tid)) return;
        for (uint32_t i = 0; i < rq->n; i++)
            rs->abandoned |= satisfy(o[i], c, rq->tid);
        rs->index = 0;
    } else {
        for (uint32_t i = 0; i < rq->n; i++) {
            if (!signaled(o[i], c, rq->tid)) continue;
            rs->abandoned = satisfy(o[i], c, rq->tid);
            rs->index = (int32_t)i;
            return;
        }
    }
}

/* ---- requests ---- */

static void reply_object(sobj *o, int32_t id, wbs_rsp *rs, int *fd_out)
{
    rs->id = id;
    if (o->type == WBS_SECTION) {
        rs->value = o->size;
        rs->value2 = o->prot;
        *fd_out = o->fd;
    }
}

static void do_create(client *c, const wbs_req *rq, int fd_in, wbs_rsp *rs, int *fd_out)
{
    int anon = (rq->flags & WBS_F_ANON) != 0;
    if ((!anon && rq->name_len == 0) || rq->name_len > WBS_NAME_MAX) { rs->status = STATUS_OBJECT_NAME_INVALID; return; }
    int32_t id = anon ? 0 : find_name(rq->name, rq->name_len);
    if (id) {
        sobj *o = objs[id];
        if (o->type != (int)rq->type)        { rs->status = STATUS_OBJECT_TYPE_MISMATCH; return; }
        if (!(rq->flags & WBS_F_OPEN_IF))     { rs->status = STATUS_OBJECT_NAME_COLLISION; return; }
        if (add_ref(c, id) < 0)               { rs->status = STATUS_NO_MEMORY; return; }
        reply_object(o, id, rs, fd_out);
        rs->status = STATUS_OBJECT_NAME_EXISTS;
        return;
    }
    if (rq->type == WBS_SECTION && fd_in < 0) { rs->status = STATUS_INVALID_PARAMETER; return; }
    id = alloc_id();
    sobj *o = id ? calloc(1, sizeof *o) : NULL;
    if (!o) { rs->status = STATUS_NO_MEMORY; return; }
    o->type = (int)rq->type;
    o->fd = -1;
    o->name_len = anon ? 0 : rq->name_len;
    memcpy(o->name, rq->name, o->name_len * sizeof(WCHAR));
    switch (rq->type) {
    case WBS_EVENT:
        o->manual = rq->a != 0;
        o->signaled = rq->b != 0;
        break;
    case WBS_MUTANT:
        if (rq->a) { o->owner = c->serial; o->owner_tid = rq->tid; o->recursion = 1; }
        break;
    case WBS_SEMAPHORE:
        o->count = rq->a;
        o->max = rq->b;
        break;
    case WBS_SECTION:
        o->fd = fcntl(fd_in, F_DUPFD_CLOEXEC, 3);
        o->size = rq->a;
        o->prot = rq->b;
        if (o->fd < 0) { free(o); rs->status = STATUS_NO_MEMORY; return; }
        break;
    default:
        free(o);
        rs->status = STATUS_INVALID_PARAMETER;
        return;
    }
    objs[id] = o;
    if (add_ref(c, id) < 0) { obj_unref(id); rs->status = STATUS_NO_MEMORY; return; }
    reply_object(o, id, rs, fd_out);
    rs->status = STATUS_SUCCESS;
}

static void do_open(client *c, const wbs_req *rq, wbs_rsp *rs, int *fd_out)
{
    if (rq->name_len == 0 || rq->name_len > WBS_NAME_MAX) { rs->status = STATUS_OBJECT_NAME_INVALID; return; }
    int32_t id = find_name(rq->name, rq->name_len);
    if (!id)                                { rs->status = STATUS_OBJECT_NAME_NOT_FOUND; return; }
    if (objs[id]->type != (int)rq->type)    { rs->status = STATUS_OBJECT_TYPE_MISMATCH; return; }
    if (add_ref(c, id) < 0)                 { rs->status = STATUS_NO_MEMORY; return; }
    reply_object(objs[id], id, rs, fd_out);
    rs->status = STATUS_SUCCESS;
}

static int has_ref(const client *c, int32_t id)
{
    for (size_t i = 0; i < c->n; i++) if (c->ids[i] == id) return 1;
    return 0;
}

/* ---- inheritance: a reference handed from one process to another ----
 * The creator takes a reference with WBS_GIVE and writes the token in the
 * child's startup data; the child claims it with WBS_TAKE. Tokens of
 * children that never claim them are dropped oldest first. */

#define ESCROW_MAX 4096
static struct { uint64_t token; int32_t id; } escrow[ESCROW_MAX];
static size_t nescrow;

static void do_give(client *c, const wbs_req *rq, wbs_rsp *rs)
{
    int32_t id = rq->ids[0];
    if (!get(id) || !has_ref(c, id)) { rs->status = STATUS_INVALID_HANDLE; return; }
    if (nescrow == ESCROW_MAX) {
        obj_unref(escrow[0].id);
        memmove(escrow, escrow + 1, (ESCROW_MAX - 1) * sizeof escrow[0]);
        nescrow--;
    }
    uint64_t t;
    if (getrandom(&t, sizeof t, 0) != sizeof t) { rs->status = STATUS_UNSUCCESSFUL; return; }
    t |= 1;
    objs[id]->refs++;
    escrow[nescrow].token = t;
    escrow[nescrow].id = id;
    nescrow++;
    rs->value = (int64_t)t;
}

static void do_take(client *c, const wbs_req *rq, wbs_rsp *rs, int *fd_out)
{
    for (size_t i = 0; i < nescrow; i++) {
        if (escrow[i].token != (uint64_t)rq->a) continue;
        int32_t id = escrow[i].id;
        if (add_ref(c, id) < 0) { rs->status = STATUS_NO_MEMORY; return; }
        objs[id]->refs--;                          /* the escrow reference became the client's */
        memmove(escrow + i, escrow + i + 1, (nescrow - i - 1) * sizeof escrow[0]);
        nescrow--;
        sobj *o = objs[id];
        rs->id = id;
        rs->index = o->type;
        if (o->type == WBS_SECTION) reply_object(o, id, rs, fd_out);
        else if (o->type == WBS_PIPE) rs->value = o->pipe_flags;
        return;
    }
    rs->status = STATUS_INVALID_HANDLE;
}

/* ---- registry: the hives live here; registry.c runs in this process ---- */

static int has_key(const client *c, HANDLE h)
{
    for (size_t i = 0; i < c->nkeys; i++) if (c->keys[i] == h) return 1;
    return 0;
}

static int add_key(client *c, HANDLE h)
{
    if (c->nkeys == c->capkeys) {
        size_t ncap = c->capkeys ? c->capkeys * 2 : 16;
        HANDLE *n = realloc(c->keys, ncap * sizeof *n);
        if (!n) return -1;
        c->keys = n;
        c->capkeys = ncap;
    }
    c->keys[c->nkeys++] = h;
    return 0;
}

static int drop_key(client *c, HANDLE h)
{
    for (size_t i = 0; i < c->nkeys; i++) {
        if (c->keys[i] != h) continue;
        c->keys[i] = c->keys[--c->nkeys];
        wb_NtClose(h);
        return 0;
    }
    return -1;
}

/* payload: up to 2 blobs, each u32 length + bytes padded to 4 */
static int next_blob(const uint8_t **p, uint32_t *left, UNICODE_STRING *us, const void **data, uint32_t *len)
{
    if (*left < 4) return -1;
    uint32_t n;
    memcpy(&n, *p, 4);
    uint32_t padded = (n + 3) & ~3u;
    if (padded < n || *left - 4 < padded) return -1;
    const void *b = *p + 4;
    *p += 4 + padded;
    *left -= 4 + padded;
    if (us) { us->Length = us->MaximumLength = (USHORT)(n > 0xFFFE ? 0xFFFE : n); us->Buffer = (WCHAR *)b; }
    if (data) *data = b;
    if (len) *len = n;
    return 0;
}

static void do_reg(client *c, const wbs_req *rq, const void *payload, uint32_t plen, wbs_rsp *rs,
                   void **out, uint32_t *out_len)
{
    const uint8_t *p = payload;
    uint32_t left = payload ? plen : 0;
    UNICODE_STRING s0 = { 0, 0, NULL }, s1 = { 0, 0, NULL };
    const void *d1 = NULL;
    uint32_t l0 = 0, l1 = 0;
    if (left) {
        if (next_blob(&p, &left, &s0, NULL, &l0) < 0 || next_blob(&p, &left, &s1, &d1, &l1) < 0) {
            rs->status = STATUS_INVALID_PARAMETER;
            return;
        }
    }
    HANDLE key = (HANDLE)(intptr_t)rq->a;
    const uint32_t *arg = (const uint32_t *)rq->ids;

    /* a key handle must be one this client opened (the root may be 0 for create/open) */
    int needs_key = rq->type != WBR_CREATE && rq->type != WBR_OPEN;
    if ((needs_key || key) && !has_key(c, key)) { rs->status = STATUS_INVALID_HANDLE; return; }

    ULONG outcap = 0;
    switch (rq->type) {
    case WBR_QUERY_VALUE: case WBR_QUERY_KEY: outcap = rq->type == WBR_QUERY_KEY ? arg[1] : arg[1]; break;
    case WBR_ENUM_KEY: case WBR_ENUM_VALUE: outcap = arg[2]; break;
    }
    if (outcap > WBS_PAYLOAD_MAX) outcap = WBS_PAYLOAD_MAX;
    void *buf = NULL;
    if (outcap && !(buf = malloc(outcap))) { rs->status = STATUS_NO_MEMORY; return; }

    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.RootDirectory = key;
    oa.ObjectName = &s0;
    oa.Attributes = arg[0];

    HANDLE h = NULL;
    ULONG res = 0, disp = 0;
    NTSTATUS st;
    switch (rq->type) {
    case WBR_CREATE:
        st = wbr_NtCreateKey(&h, 0, &oa, arg[2], l1 ? &s1 : NULL, arg[1], &disp);
        break;
    case WBR_OPEN:
        st = wbr_NtOpenKeyEx(&h, 0, &oa, arg[1]);
        break;
    case WBR_DELETE:       st = wbr_NtDeleteKey(key); break;
    case WBR_SET_VALUE:    st = wbr_NtSetValueKey(key, &s0, arg[0], arg[1], (PVOID)d1, l1); break;
    case WBR_QUERY_VALUE:  st = wbr_NtQueryValueKey(key, &s0, arg[0], buf, outcap, &res); break;
    case WBR_DELETE_VALUE: st = wbr_NtDeleteValueKey(key, &s0); break;
    case WBR_ENUM_KEY:     st = wbr_NtEnumerateKey(key, arg[0], arg[1], buf, outcap, &res); break;
    case WBR_ENUM_VALUE:   st = wbr_NtEnumerateValueKey(key, arg[0], arg[1], buf, outcap, &res); break;
    case WBR_QUERY_KEY:    st = wbr_NtQueryKey(key, arg[0], buf, outcap, &res); break;
    case WBR_FLUSH:        st = wbr_NtFlushKey(key); break;
    default:               st = STATUS_INVALID_PARAMETER; break;
    }
    if (NT_SUCCESS(st) && h) {
        if (add_key(c, h) < 0) { wb_NtClose(h); st = STATUS_NO_MEMORY; }
        else { rs->id = (int32_t)(intptr_t)h; rs->value2 = disp; }
    }
    rs->status = st;
    rs->value = res;
    if (buf && (NT_SUCCESS(st) || st == STATUS_BUFFER_OVERFLOW)) {
        *out = buf;
        *out_len = res < outcap ? res : outcap;
    } else {
        free(buf);
    }
}

/* ---- named pipes ----
 * An instance is a socketpair: the pipe server keeps one end, we keep the
 * other until a client opens the name and gets it. Data then flows
 * directly between the two processes. */

static NTSTATUS new_pair(uint32_t flags, int *ours, int *theirs)
{
    int sv[2];
    int type = (flags & WBS_PIPE_MESSAGE) ? SOCK_SEQPACKET : SOCK_STREAM;
    if (socketpair(AF_UNIX, type | SOCK_CLOEXEC, 0, sv) < 0) return STATUS_INSUFFICIENT_RESOURCES;
    *ours = sv[0];
    *theirs = sv[1];
    return STATUS_SUCCESS;
}

static void pipe_create(client *c, const wbs_req *rq, wbs_rsp *rs, int *fd_out, int *close_out)
{
    if (rq->name_len == 0 || rq->name_len > WBS_NAME_MAX) { rs->status = STATUS_OBJECT_NAME_INVALID; return; }
    uint32_t count = 0, max = (uint32_t)rq->b;
    for (int32_t i = 1; i < WBS_MAX_OBJECTS; i++) {
        sobj *o = objs[i];
        if (!o || o->type != WBS_PIPE || o->name_len != rq->name_len ||
            memcmp(o->name, rq->name, rq->name_len * sizeof(WCHAR))) continue;
        if (!count) max = o->max_inst;           /* the first instance fixes the limit */
        count++;
    }
    if (count && (rq->a & WBS_PIPE_FIRST)) { rs->status = STATUS_ACCESS_DENIED; return; }
    if (max && count >= max) { rs->status = STATUS_INSTANCE_NOT_AVAILABLE; return; }

    int32_t id = alloc_id();
    sobj *o = id ? calloc(1, sizeof *o) : NULL;
    if (!o) { rs->status = STATUS_NO_MEMORY; return; }
    int mine, theirs;
    if (!NT_SUCCESS(rs->status = new_pair((uint32_t)rq->a, &mine, &theirs))) { free(o); return; }
    o->type = WBS_PIPE;
    o->fd = theirs;
    o->pipe_flags = (uint32_t)rq->a;
    o->max_inst = max;
    o->name_len = rq->name_len;
    memcpy(o->name, rq->name, rq->name_len * sizeof(WCHAR));
    objs[id] = o;
    if (add_ref(c, id) < 0) { obj_unref(id); close(mine); rs->status = STATUS_NO_MEMORY; return; }
    rs->id = id;
    *fd_out = mine;
    *close_out = 1;
}

/* WBS_PIPE_OPEN (connect a client) or WBS_PIPE_PEEK (is one free?) */
static void pipe_open(const wbs_req *rq, wbs_rsp *rs, int *fd_out, int *close_out)
{
    int exists = 0;
    for (int32_t i = 1; i < WBS_MAX_OBJECTS; i++) {
        sobj *o = objs[i];
        if (!o || o->type != WBS_PIPE || o->name_len != rq->name_len ||
            memcmp(o->name, rq->name, rq->name_len * sizeof(WCHAR))) continue;
        exists = 1;
        if (o->fd < 0) continue;                 /* instance in use */
        rs->status = STATUS_SUCCESS;
        rs->index = 1;
        rs->value = o->pipe_flags;
        if (rq->op == WBS_PIPE_PEEK) return;
        *fd_out = o->fd;
        *close_out = 1;
        o->fd = -1;
        o->signaled = 1;                         /* ConnectNamedPipe returns */
        bump(i);
        return;
    }
    rs->index = 0;
    rs->status = exists ? (rq->op == WBS_PIPE_PEEK ? STATUS_SUCCESS : STATUS_PIPE_NOT_AVAILABLE)
                        : STATUS_OBJECT_NAME_NOT_FOUND;
}

static void do_win(client *c, const wbs_req *rq, int fd_in, wbs_rsp *rs, int *fd_out);

static void handle(client *c, const wbs_req *rq, int fd_in, const void *payload, uint32_t plen,
                   wbs_rsp *rs, int *fd_out, int *close_out, void **out, uint32_t *out_len)
{
    sobj *o = rq->op >= WBS_CLOSE && rq->op <= WBS_SEM_RELEASE ? get(rq->ids[0]) : NULL;
    rs->status = STATUS_SUCCESS;

    switch (rq->op) {
    case WBS_HELLO:
        if (rq->a != WBS_VERSION) { rs->status = STATUS_NOT_SUPPORTED; break; }
        *fd_out = gens_fd;
        break;
    case WBS_CREATE:
        do_create(c, rq, fd_in, rs, fd_out);
        break;
    case WBS_OPEN:
        do_open(c, rq, rs, fd_out);
        break;
    case WBS_CLOSE:
        if (!o || drop_ref(c, rq->ids[0]) < 0) rs->status = STATUS_INVALID_HANDLE;
        break;
    case WBS_EVENT_SET:
    case WBS_EVENT_RESET:
    case WBS_EVENT_PULSE:
        if (!o || o->type != WBS_EVENT) { rs->status = STATUS_OBJECT_TYPE_MISMATCH; break; }
        rs->value = o->signaled;
        /* PulseEvent: a waiter that is asleep wakes, re-checks and sees it
         * reset again. Windows documents PulseEvent as unreliable; this is
         * the "missed pulse" case of that documentation. */
        o->signaled = rq->op == WBS_EVENT_SET;
        bump(rq->ids[0]);
        break;
    case WBS_MUTANT_RELEASE:
        if (!o || o->type != WBS_MUTANT) { rs->status = STATUS_OBJECT_TYPE_MISMATCH; break; }
        if (o->owner != c->serial || o->owner_tid != rq->tid) { rs->status = STATUS_MUTANT_NOT_OWNED; break; }
        rs->value = 1 - (int64_t)o->recursion;
        if (--o->recursion == 0) { o->owner = 0; o->owner_tid = 0; bump(rq->ids[0]); }
        break;
    case WBS_SEM_RELEASE:
        if (!o || o->type != WBS_SEMAPHORE) { rs->status = STATUS_OBJECT_TYPE_MISMATCH; break; }
        if (rq->a <= 0) { rs->status = STATUS_INVALID_PARAMETER; break; }
        if (o->count + rq->a > o->max) { rs->status = STATUS_SEMAPHORE_LIMIT_EXCEEDED; break; }
        rs->value = o->count;
        o->count += rq->a;
        bump(rq->ids[0]);
        break;
    case WBS_TRY_WAIT:
        try_wait(c, rq, rs);
        break;
    case WBS_REG:
        do_reg(c, rq, payload, plen, rs, out, out_len);
        break;
    case WBS_REG_CLOSE:
        if (drop_key(c, (HANDLE)(intptr_t)rq->a) < 0) rs->status = STATUS_INVALID_HANDLE;
        break;
    case WBS_PIPE_CREATE:
        pipe_create(c, rq, rs, fd_out, close_out);
        break;
    case WBS_PIPE_OPEN:
    case WBS_PIPE_PEEK:
        pipe_open(rq, rs, fd_out, close_out);
        break;
    case WBS_GIVE:
        do_give(c, rq, rs);
        break;
    case WBS_TAKE:
        do_take(c, rq, rs, fd_out);
        break;
    case WBS_WIN_SLOT: case WBS_WIN_PUBLISH: case WBS_WIN_REMOVE: case WBS_WIN_QUERY: case WBS_WIN_NOTIFY:
    case WBS_WIN_NAME: case WBS_WIN_FIND: case WBS_WIN_OWNER:
        do_win(c, rq, fd_in, rs, fd_out);
        break;
    case WBS_PIPE_LISTEN:
    case WBS_PIPE_DISCONNECT: {
        sobj *p = get(rq->ids[0]);
        if (!p || p->type != WBS_PIPE || !has_ref(c, rq->ids[0])) { rs->status = STATUS_INVALID_HANDLE; break; }
        if (rq->op == WBS_PIPE_LISTEN) { rs->index = p->signaled; break; }
        int mine, theirs;
        if (!NT_SUCCESS(rs->status = new_pair(p->pipe_flags, &mine, &theirs))) break;
        if (p->fd >= 0) close(p->fd);
        p->fd = theirs;
        p->signaled = 0;
        bump(rq->ids[0]);
        *fd_out = mine;
        *close_out = 1;
        break;
    }
    default:
        rs->status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static swin *find_win(uint64_t hwnd)
{
    for (size_t i = 0; i < nswins; i++) if (swins[i].hwnd == hwnd) return &swins[i];
    return NULL;
}

static void drop_win(size_t i)
{
    close(swins[i].fd);
    swins[i] = swins[--nswins];
}

static void do_named(client *c, const wbs_req *rq, wbs_rsp *rs)
{
    uint32_t len = rq->name_len < WBS_NAME_MAX ? rq->name_len : WBS_NAME_MAX;
    switch (rq->op) {
    case WBS_WIN_NAME:
        for (size_t i = 0; i < nsnames; i++)
            if (snames[i].hwnd == (uint64_t)rq->a) {
                if (snames[i].serial != c->serial) { rs->status = STATUS_ACCESS_DENIED; return; }
                snames[i] = snames[--nsnames];
                break;
            }
        if (!len) return;
        if (nsnames == capsnames) {
            size_t nc = capsnames ? capsnames * 2 : 16;
            snamed *n = realloc(snames, nc * sizeof *n);
            if (!n) { rs->status = STATUS_NO_MEMORY; return; }
            snames = n;
            capsnames = nc;
        }
        snames[nsnames] = (snamed){ (uint64_t)rq->a, c->serial, (uint32_t)rq->b, rq->tid, len, { 0 } };
        memcpy(snames[nsnames].key, rq->name, len * sizeof(WCHAR));
        nsnames++;
        return;
    case WBS_WIN_FIND:
    case WBS_WIN_OWNER:
        for (size_t i = 0; i < nsnames; i++) {
            snamed *n = &snames[i];
            if (rq->op == WBS_WIN_FIND ? n->len == len && !memcmp(n->key, rq->name, len * sizeof(WCHAR))
                                       : n->hwnd == (uint64_t)rq->a) {
                rs->value = (int64_t)n->hwnd;
                rs->value2 = n->pid;
                rs->index = (int32_t)n->tid;
                return;
            }
        }
        rs->status = rq->op == WBS_WIN_FIND ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_INVALID_HANDLE;
        return;
    }
}

static void do_win(client *c, const wbs_req *rq, int fd_in, wbs_rsp *rs, int *fd_out)
{
    if (rq->op == WBS_WIN_NAME || rq->op == WBS_WIN_FIND || rq->op == WBS_WIN_OWNER) { do_named(c, rq, rs); return; }
    swin *w = rq->op == WBS_WIN_SLOT ? NULL : find_win((uint64_t)rq->a);
    switch (rq->op) {
    case WBS_WIN_SLOT:
        if (!c->slot) {
            for (uint32_t s = 1; s < WBS_WIN_SLOTS && !c->slot; s++) {
                size_t k = 0;
                while (k < nclients && clients[k].slot != s) k++;
                if (k == nclients) c->slot = s;
            }
        }
        if (!c->slot) rs->status = STATUS_NO_MEMORY;
        rs->value = c->slot;
        break;
    case WBS_WIN_PUBLISH:
        if (fd_in < 0) { rs->status = STATUS_INVALID_PARAMETER; break; }
        if (w && w->serial != c->serial) { rs->status = STATUS_ACCESS_DENIED; break; }
        if (!w) {
            if (nswins == capswins) {
                size_t nc = capswins ? capswins * 2 : 16;
                swin *n = realloc(swins, nc * sizeof *n);
                if (!n) { rs->status = STATUS_NO_MEMORY; break; }
                swins = n;
                capswins = nc;
            }
            w = &swins[nswins++];
            w->hwnd = (uint64_t)rq->a;
            w->serial = c->serial;
        } else {
            close(w->fd);
        }
        w->fd = dup(fd_in);
        if (w->fd < 0) { swins[w - swins] = swins[--nswins]; rs->status = STATUS_NO_MEMORY; }
        break;
    case WBS_WIN_REMOVE:
        if (w && w->serial == c->serial) drop_win((size_t)(w - swins));
        break;
    case WBS_WIN_QUERY:
        if (!w) { rs->status = STATUS_INVALID_HANDLE; break; }
        *fd_out = w->fd;
        break;
    case WBS_WIN_NOTIFY:
        if (fd_in >= 0) {
            if (c->notify_fd >= 0) close(c->notify_fd);
            c->notify_fd = dup(fd_in);
            break;
        }
        rs->status = STATUS_INVALID_HANDLE;
        if (!w) break;
        for (size_t k = 0; k < nclients; k++)
            if (clients[k].serial == w->serial && clients[k].notify_fd >= 0) {
                *fd_out = clients[k].notify_fd;
                rs->status = STATUS_SUCCESS;
            }
        break;
    }
}

static void client_gone(size_t idx)
{
    client *c = &clients[idx];
    for (size_t i = nswins; i-- > 0;) if (swins[i].serial == c->serial) drop_win(i);
    for (size_t i = nsnames; i-- > 0;) if (snames[i].serial == c->serial) snames[i] = snames[--nsnames];
    if (c->notify_fd >= 0) close(c->notify_fd);
    for (int32_t i = 1; i < WBS_MAX_OBJECTS; i++) {
        sobj *o = objs[i];
        if (o && o->type == WBS_MUTANT && o->owner == c->serial) {
            o->owner = 0;
            o->owner_tid = 0;
            o->recursion = 0;
            o->abandoned = 1;
            bump(i);
        }
    }
    while (c->n) obj_unref(c->ids[--c->n]);
    while (c->nkeys) wb_NtClose(c->keys[--c->nkeys]);
    free(c->ids);
    free(c->keys);
    close(c->fd);
    clients[idx] = clients[--nclients];
    wb_registry_save();                /* whatever it changed reaches the disk now */
}

/* one request from a client; -1 = disconnect */
static int serve(client *c)
{
    wbs_req rq;
    void *payload;
    int fd_in;
    if (wbs_msg_recv(c->fd, &rq, sizeof rq, &rq.flags, &rq.payload_len, &payload, &fd_in) < 0) return -1;

    wbs_rsp rs;
    memset(&rs, 0, sizeof rs);
    int fd_out = -1, close_out = 0;
    void *out = NULL;
    uint32_t out_len = 0;
    handle(c, &rq, fd_in, payload, payload ? rq.payload_len : 0, &rs, &fd_out, &close_out, &out, &out_len);
    if (fd_in >= 0) close(fd_in);
    free(payload);

    int r = wbs_msg_send(c->fd, &rs, sizeof rs, &rs.flags, &rs.payload_len, out, out_len, fd_out);
    free(out);
    if (close_out && fd_out >= 0) close(fd_out);
    return r;
}

static void accept_clients(int lfd)
{
    for (;;) {
        int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) return;                        /* EAGAIN: listen socket is non-blocking */
        if (nclients == MAX_CLIENTS) { close(fd); continue; }
        clients[nclients++] = (client){ .fd = fd, .serial = next_serial++, .notify_fd = -1 };
    }
}

int wb_server_main(void)
{
    sigset_t all;
    sigemptyset(&all);
    sigprocmask(SIG_SETMASK, &all, NULL);
    signal(SIGPIPE, SIG_IGN);

    gens_fd = memfd_create("wbserver-gens", MFD_CLOEXEC);
    size_t gsize = WBS_MAX_OBJECTS * sizeof(uint32_t);
    if (gens_fd < 0 || ftruncate(gens_fd, (off_t)gsize) < 0) return 1;
    gens = mmap(NULL, gsize, PROT_READ | PROT_WRITE, MAP_SHARED, gens_fd, 0);
    if (gens == MAP_FAILED) return 1;

    struct sockaddr_un addr;
    unsigned alen;
    wbs_address(&addr, &alen);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) return 1;
    if (bind(lfd, (struct sockaddr *)&addr, alen) < 0)
        return errno == EADDRINUSE ? 0 : 1;        /* another server won the race: fine */
    if (listen(lfd, 64) < 0) return 1;

    static struct pollfd pfd[MAX_CLIENTS + 1];
    long long flush_at = 0;
    for (;;) {
        pfd[0] = (struct pollfd){ lfd, POLLIN, 0 };
        for (size_t i = 0; i < nclients; i++) pfd[i + 1] = (struct pollfd){ clients[i].fd, POLLIN, 0 };
        size_t polled = nclients;
        /* like Windows' lazy flush: changes reach the disk a moment after the
           writes stop, so a killed session keeps them (rotated login tokens) */
        int timeout = nclients ? -1 : IDLE_EXIT_MS;
        if (nclients && wb_registry_dirty()) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            long long now = ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
            if (!flush_at) flush_at = now + LAZY_FLUSH_MS;
            if (now >= flush_at) { wb_registry_save(); flush_at = 0; continue; }
            timeout = (int)(flush_at - now);
        } else flush_at = 0;
        int r = poll(pfd, polled + 1, timeout);
        if (r < 0) { if (errno == EINTR) continue; return 1; }
        if (r == 0 && nclients) continue;              /* the flush deadline */
        if (r == 0) {
            /* idle: take one last look for a client that raced the timeout */
            accept_clients(lfd);
            if (nclients) continue;
            close(lfd);
            wb_registry_save();
            return 0;
        }
        /* walk backwards: client_gone moves the last client into the hole */
        for (size_t i = polled; i-- > 0;) {
            if (!pfd[i + 1].revents) continue;
            if ((pfd[i + 1].revents & POLLIN) ? serve(&clients[i]) < 0 : 1) client_gone(i);
        }
        if (pfd[0].revents & POLLIN) accept_clients(lfd);
    }
}
