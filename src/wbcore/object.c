/* object.c - object lifetime and the per-process handle table.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wbcore.h"
#include "server.h"
#include "wb/fileinfo.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HANDLE_MAX (1u << 20)

static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
static wb_object **table;
static uint8_t *hflags;              /* WB_HANDLE_INHERIT, WB_HANDLE_PROTECT per entry */
static uint32_t table_cap;
static uint32_t free_hint;

wb_object *wb_obj_new(wb_obj_type type)
{
    wb_object *o = calloc(1, sizeof *o);
    if (!o) return NULL;
    o->type = type;
    atomic_init(&o->refs, 1);
    return o;
}

void wb_obj_ref(wb_object *o)
{
    atomic_fetch_add(&o->refs, 1);
}

void wb_obj_release(wb_object *o)
{
    if (!o || atomic_fetch_sub(&o->refs, 1) != 1) return;
    if (o->sid > 0) {                       /* object kept by the wbserver */
        if (o->type == WB_OBJ_KEY) wbs_reg_close(o->sid);
        else wbs_close(o->sid);
    }
    switch (o->type) {
    case WB_OBJ_FILE:
        wb_file_destroy(o);
        break;
    case WB_OBJ_THREAD:
        /* a running thread holds its own reference, so we only get here
         * after it exited; the pthread was created detached */
        if (o->u.thread.remote) wb_obj_release(o->u.thread.remote);
        free(o->u.thread.susp_ctx);
        break;
    case WB_OBJ_PROCESS:
        if (o->u.process.resume_fd >= 0) close(o->u.process.resume_fd);   /* never resumed: dies with EOF */
        if (o->u.process.ctl_fd >= 0) close(o->u.process.ctl_fd);
        break;
    case WB_OBJ_SECTION:
        if (o->u.section.file) wb_obj_release(o->u.section.file);
        if (o->u.section.fd >= 0) close(o->u.section.fd);
        break;
    case WB_OBJ_KEY:
        wb_key_release(o);
        break;
    case WB_OBJ_IOCP:
        wb_iocp_destroy(o);
        break;
    case WB_OBJ_TIMER:
        wb_timer_destroy(o);
        break;
    case WB_OBJ_JOB:
        wb_job_destroy(o);
        break;
    case WB_OBJ_PCON:
        wb_pcon_destroy(o);
        break;
    case WB_OBJ_MUTANT:
        wb_mutant_destroy(o);
        break;
    default:
        break;
    }
    free(o);
}

static uint32_t handle_to_index(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v == 0 || (v & 3) || v / 4 > HANDLE_MAX) return UINT32_MAX;
    return (uint32_t)(v / 4 - 1);
}

/* grow the table to hold index i (table_lock held) */
static int grow(uint32_t i)
{
    if (i < table_cap) return 0;
    uint32_t ncap = table_cap ? table_cap : 64;
    while (ncap <= i) ncap *= 2;
    if (ncap > HANDLE_MAX) return -1;
    wb_object **n = realloc(table, ncap * sizeof *n);
    if (!n) return -1;
    table = n;
    uint8_t *f = realloc(hflags, ncap);
    if (!f) return -1;                      /* the table stays valid, only bigger */
    hflags = f;
    memset(table + table_cap, 0, (ncap - table_cap) * sizeof *table);
    memset(hflags + table_cap, 0, ncap - table_cap);
    table_cap = ncap;
    return 0;
}

NTSTATUS wb_handle_alloc(wb_object *o, HANDLE *out)
{
    pthread_mutex_lock(&table_lock);
    uint32_t i;
    for (i = free_hint; i < table_cap && table[i]; i++) {}
    if (grow(i) < 0) { pthread_mutex_unlock(&table_lock); return STATUS_NO_MEMORY; }
    wb_obj_ref(o);
    table[i] = o;
    hflags[i] = 0;
    free_hint = i + 1;
    pthread_mutex_unlock(&table_lock);
    *out = (HANDLE)(uintptr_t)((i + 1) * 4);
    return STATUS_SUCCESS;
}

/* an inherited handle keeps its value in the child */
NTSTATUS wb_handle_alloc_at(wb_object *o, HANDLE h, ULONG flags)
{
    uint32_t i = handle_to_index(h);
    if (i == UINT32_MAX) return STATUS_INVALID_HANDLE;
    pthread_mutex_lock(&table_lock);
    if (grow(i) < 0) { pthread_mutex_unlock(&table_lock); return STATUS_NO_MEMORY; }
    if (table[i]) { pthread_mutex_unlock(&table_lock); return STATUS_OBJECT_NAME_COLLISION; }
    wb_obj_ref(o);
    table[i] = o;
    hflags[i] = (uint8_t)flags;
    pthread_mutex_unlock(&table_lock);
    return STATUS_SUCCESS;
}

NTSTATUS wb_handle_get_flags(HANDLE h, ULONG *flags)
{
    uint32_t i = handle_to_index(h);
    NTSTATUS st = STATUS_INVALID_HANDLE;
    pthread_mutex_lock(&table_lock);
    if (i < table_cap && table[i]) { *flags = hflags[i]; st = STATUS_SUCCESS; }
    pthread_mutex_unlock(&table_lock);
    return st;
}

NTSTATUS wb_handle_set_flags(HANDLE h, ULONG mask, ULONG flags)
{
    uint32_t i = handle_to_index(h);
    NTSTATUS st = STATUS_INVALID_HANDLE;
    pthread_mutex_lock(&table_lock);
    if (i < table_cap && table[i]) {
        mask &= WB_HANDLE_INHERIT | WB_HANDLE_PROTECT | WB_HANDLE_NOWRITE;
        hflags[i] = (uint8_t)((hflags[i] & ~mask) | (flags & mask));
        st = STATUS_SUCCESS;
    }
    pthread_mutex_unlock(&table_lock);
    return st;
}

/* OBJ_INHERIT of a create/open call: mark the new handle */
NTSTATUS wb_handle_apply_oa(NTSTATUS st, const HANDLE *h, const OBJECT_ATTRIBUTES *oa)
{
    if (NT_SUCCESS(st) && h && oa && (oa->Attributes & OBJ_INHERIT))
        wb_handle_set_flags(*h, WB_HANDLE_INHERIT, WB_HANDLE_INHERIT);
    return st;
}

/* the handles a child gets: every inheritable one, or the inheritable
 * ones among list[] (PROC_THREAD_ATTRIBUTE_HANDLE_LIST). Each returned
 * object carries a reference; the caller frees both arrays. */
size_t wb_handle_inheritable(const HANDLE *list, size_t nlist, HANDLE **hs, wb_object ***os, uint8_t **fl)
{
    *hs = NULL;
    *os = NULL;
    *fl = NULL;
    pthread_mutex_lock(&table_lock);
    size_t n = 0, cap = list ? nlist : table_cap;
    HANDLE *h = cap ? malloc(cap * sizeof *h) : NULL;
    wb_object **o = cap ? malloc(cap * sizeof *o) : NULL;
    uint8_t *f = cap ? malloc(cap) : NULL;
    if (cap && (!h || !o || !f)) { pthread_mutex_unlock(&table_lock); free(h); free(o); free(f); return 0; }
    for (size_t k = 0; k < cap; k++) {
        uint32_t i = list ? handle_to_index(list[k]) : (uint32_t)k;
        if (i >= table_cap || !table[i] || !(hflags[i] & WB_HANDLE_INHERIT)) continue;
        HANDLE v = (HANDLE)(uintptr_t)((i + 1) * 4);
        size_t d;
        for (d = 0; d < n && h[d] != v; d++) {}
        if (d < n) continue;                       /* listed twice */
        h[n] = v;
        o[n] = table[i];
        f[n] = hflags[i];
        wb_obj_ref(table[i]);
        n++;
    }
    pthread_mutex_unlock(&table_lock);
    *hs = h;
    *os = o;
    *fl = f;
    return n;
}

wb_object *wb_handle_ref(HANDLE h, wb_obj_type want, NTSTATUS *st)
{
    wb_object *o = NULL;

    if (h == NtCurrentThread()) {
        o = wb_cur_thread;
        if (o) wb_obj_ref(o);
    } else {
        uint32_t i = handle_to_index(h);
        pthread_mutex_lock(&table_lock);
        if (i < table_cap && table[i]) {
            o = table[i];
            wb_obj_ref(o);
        }
        pthread_mutex_unlock(&table_lock);
    }

    if (!o) { *st = STATUS_INVALID_HANDLE; return NULL; }
    if (want && o->type != want) {
        wb_obj_release(o);
        *st = STATUS_OBJECT_TYPE_MISMATCH;
        return NULL;
    }
    *st = STATUS_SUCCESS;
    return o;
}

NTSTATUS wb_NtClose(HANDLE Handle)
{
    if (Handle == NtCurrentProcess() || Handle == NtCurrentThread())
        return STATUS_SUCCESS; /* pseudo handles: closing is a no-op on Windows too */

    uint32_t i = handle_to_index(Handle);
    pthread_mutex_lock(&table_lock);
    if (i >= table_cap || !table[i]) {
        pthread_mutex_unlock(&table_lock);
        return STATUS_INVALID_HANDLE;
    }
    if (hflags[i] & WB_HANDLE_PROTECT) {
        pthread_mutex_unlock(&table_lock);
        return STATUS_HANDLE_NOT_CLOSABLE;
    }
    wb_object *o = table[i];
    table[i] = NULL;
    if (i < free_hint) free_hint = i;
    pthread_mutex_unlock(&table_lock);

    /* the last handle of a pipe goes: its pending I/O is cancelled (each
     * operation holds a reference, which would keep the pipe open) */
    if (o->type == WB_OBJ_FILE && o->u.file.npipe) {
        int pending = wb_pipe_pending(o);
        if (pending && atomic_load(&o->refs) <= 1 + pending) wb_pipe_cancel(o, NULL);
    }
    wb_obj_release(o);
    return STATUS_SUCCESS;
}

/* ---------------- NtQueryObject / NtSetInformationObject ---------------- */

#define ObjectBasicInformation      0
#define ObjectHandleFlagInformation 4

/* GrantedAccess as far as the object shows it: a file opened for reading
 * only has no write rights (Chromium checks the font files it hands to a
 * renderer), a section handle without SECTION_MAP_WRITE neither */
static ULONG granted_access(HANDLE h, ULONG flags)
{
    if (h == NtCurrentProcess()) return 0x1FFFFF;            /* PROCESS_ALL_ACCESS */
    if (h == NtCurrentThread()) return 0x1FFFFF;             /* THREAD_ALL_ACCESS */
    NTSTATUS st;
    wb_object *o = wb_handle_ref(h, 0, &st);
    if (!o) return 0;
    ULONG a;
    switch (o->type) {
    case WB_OBJ_FILE: {
        int fl = o->u.file.fd >= 0 ? fcntl(o->u.file.fd, F_GETFL) : -1;
        int acc = fl < 0 ? O_RDWR : (fl & O_ACCMODE);
        a = acc == O_RDONLY ? 0x1200A9                       /* FILE_GENERIC_READ | FILE_GENERIC_EXECUTE */
          : acc == O_WRONLY ? 0x120116                       /* FILE_GENERIC_WRITE */
          : 0x1F01FF;                                        /* FILE_ALL_ACCESS */
#ifdef O_PATH
        if (fl >= 0 && (fl & O_PATH)) a = 0x100080;          /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */
#endif
        break;
    }
    case WB_OBJ_SECTION:
        a = (flags & WB_HANDLE_NOWRITE) ? 0x000D : 0xF001F;   /* QUERY|MAP_READ|MAP_EXECUTE : SECTION_ALL_ACCESS */
        break;
    case WB_OBJ_EVENT: case WB_OBJ_MUTANT: case WB_OBJ_SEMAPHORE: case WB_OBJ_TIMER:
        a = 0x1F0003;
        break;
    case WB_OBJ_KEY:
        a = 0xF003F;                                         /* KEY_ALL_ACCESS */
        break;
    default:
        a = 0x1FFFFF;
        break;
    }
    wb_obj_release(o);
    return a;
}

NTSTATUS wb_NtQueryObject(HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation,
                          ULONG ObjectInformationLength, PULONG ReturnLength)
{
    ULONG flags = 0;
    NTSTATUS st = STATUS_SUCCESS;
    if (Handle != NtCurrentProcess() && Handle != NtCurrentThread()) st = wb_handle_get_flags(Handle, &flags);
    if (!NT_SUCCESS(st)) return st;
    ULONG need;
    switch (ObjectInformationClass) {
    case ObjectBasicInformation: {                   /* OBJECT_BASIC_INFORMATION */
        need = 56;
        if (ReturnLength) *ReturnLength = need;
        if (ObjectInformationLength < need) return STATUS_INFO_LENGTH_MISMATCH;
        memset(ObjectInformation, 0, need);
        ULONG *b = ObjectInformation;
        b[0] = ((flags & WB_HANDLE_INHERIT) ? OBJ_INHERIT : 0) | ((flags & WB_HANDLE_PROTECT) ? 1 : 0);
        b[1] = granted_access(Handle, flags);
        b[2] = 1;                                    /* HandleCount */
        b[3] = 1;                                    /* PointerCount */
        return STATUS_SUCCESS;
    }
    case ObjectHandleFlagInformation:                /* { BOOLEAN Inherit, ProtectFromClose } */
        need = 2;
        if (ReturnLength) *ReturnLength = need;
        if (ObjectInformationLength < need) return STATUS_INFO_LENGTH_MISMATCH;
        ((BOOLEAN *)ObjectInformation)[0] = (flags & WB_HANDLE_INHERIT) != 0;
        ((BOOLEAN *)ObjectInformation)[1] = (flags & WB_HANDLE_PROTECT) != 0;
        return STATUS_SUCCESS;
    case 2: {                                        /* ObjectTypeInformation: the type name */
        static const char *const names[] = {
            [WB_OBJ_FILE] = "File", [WB_OBJ_EVENT] = "Event", [WB_OBJ_MUTANT] = "Mutant",
            [WB_OBJ_SEMAPHORE] = "Semaphore", [WB_OBJ_THREAD] = "Thread", [WB_OBJ_SECTION] = "Section",
            [WB_OBJ_KEY] = "Key", [WB_OBJ_PROCESS] = "Process", [WB_OBJ_IOCP] = "IoCompletion",
            [WB_OBJ_TIMER] = "Timer", [WB_OBJ_JOB] = "Job", [WB_OBJ_PCON] = "PseudoConsole",
        };
        int type;
        if (Handle == NtCurrentProcess()) type = WB_OBJ_PROCESS;
        else if (Handle == NtCurrentThread()) type = WB_OBJ_THREAD;
        else {
            wb_object *o = wb_handle_ref(Handle, 0, &st);
            if (!o) return st;
            type = o->type;
            wb_obj_release(o);
        }
        const char *n = type > 0 && type < (int)(sizeof names / sizeof *names) && names[type] ? names[type] : "Unknown";
        size_t len = strlen(n);
        need = 0x68 + (ULONG)(len + 1) * 2;          /* OBJECT_TYPE_INFORMATION, then the name */
        if (ReturnLength) *ReturnLength = need;
        if (ObjectInformationLength < need) return STATUS_INFO_LENGTH_MISMATCH;
        uint8_t *p = ObjectInformation;
        memset(p, 0, need);
        WCHAR *w = (WCHAR *)(p + 0x68);
        for (size_t i = 0; i <= len; i++) w[i] = (WCHAR)(unsigned char)n[i];
        UNICODE_STRING *us = (UNICODE_STRING *)p;
        us->Length = (USHORT)(len * 2);
        us->MaximumLength = (USHORT)((len + 1) * 2);
        us->Buffer = w;
        *(ULONG *)(p + 0x10) = 1;                    /* TotalNumberOfObjects */
        *(ULONG *)(p + 0x14) = 1;                    /* TotalNumberOfHandles */
        *(ULONG *)(p + 0x54) = 0x1F0FFF;             /* ValidAccessMask */
        p[0x5A] = (uint8_t)(type + 2);               /* TypeIndex */
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

NTSTATUS wb_NtSetInformationObject(HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation,
                                   ULONG ObjectInformationLength)
{
    if (ObjectInformationClass != ObjectHandleFlagInformation) return STATUS_INVALID_INFO_CLASS;
    if (ObjectInformationLength < 2) return STATUS_INFO_LENGTH_MISMATCH;
    if (Handle == NtCurrentProcess() || Handle == NtCurrentThread()) return STATUS_SUCCESS;
    const BOOLEAN *b = ObjectInformation;
    return wb_handle_set_flags(Handle, WB_HANDLE_INHERIT | WB_HANDLE_PROTECT,
                               (b[0] ? WB_HANDLE_INHERIT : 0) | (b[1] ? WB_HANDLE_PROTECT : 0));
}
