/* win_remote.c - top-level pixels shared with other processes
 *
 * Chromium draws a window's frames in its GPU process: it gets the browser's
 * HWND over IPC and paints it through GetDC/BitBlt/ReleaseDC. On Windows that
 * works because win32k is one for the whole session; here each process owns
 * its windows, so the owner publishes its top-levels to the wbserver:
 *
 *  - HWND slot: every process with a display asks the wbserver for a slot,
 *    and its HWNDs carry it (WB_HWND_DESKTOP + 4 * (slot * MAX_WINDOWS + i)).
 *    An HWND that is not ours and has a slot belongs to another process.
 *  - Pixels: a top-level's bits sit in a memfd after a header page
 *    (struct wb_shared_hdr) and the memfd is published under the HWND. A
 *    resize publishes a new one and marks the old header stale.
 *  - Drawing: the other process maps the memfd and gets a wb_surface of its
 *    own over it, so gdi32 draws as into one of its windows. ReleaseDC
 *    (NtUserFlushSurface) adds the dirty rectangle to the header and writes
 *    the owner's eventfd; a thread of the owner presents.
 *
 * Only the software path is shared: GetWindowLong (style, ex-style), window
 * DCs and flushes. Rectangles and GPU swap chains on a window of another
 * process are not; of messages, only those to named message-only windows
 * (the single-instance lock of Chromium, at the end of this file).
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "win_private.h"
#include "server.h"

#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

uint32_t win_slot;
static int notify_fd = -1;

static void *notifier(void *arg)
{
    (void)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    for (;;) {
        uint64_t v;
        if (read(notify_fd, &v, sizeof v) != sizeof v) {
            if (errno == EINTR || errno == EAGAIN) continue;
            return NULL;
        }
        share_present_pending();
    }
}

static void share_init(void)
{
    if (getenv("WB_NO_DISPLAY") || getenv("WB_NO_WIN_SHARE")) return;   /* tests: HWNDs stay stable */
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_SLOT;
    if (!NT_SUCCESS(wbs_call(&rq, -1, &rs, NULL)) || rs.value <= 0) return;
    uint32_t slot = (uint32_t)rs.value;
    int efd = eventfd(0, EFD_CLOEXEC);
    if (efd < 0) return;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_NOTIFY;
    if (!NT_SUCCESS(wbs_call(&rq, efd, &rs, NULL))) { close(efd); return; }
    notify_fd = efd;
    pthread_t t;
    if (pthread_create(&t, NULL, notifier, NULL)) { close(efd); notify_fd = -1; return; }
    pthread_detach(t);
    win_slot = slot;
}

/* without a display (tests) a message-only window still needs a slot to be found by
 * other processes: only the slot, nothing to draw */
static void name_slot_init(void)
{
    if (win_slot || getenv("WB_NO_WIN_SHARE")) return;
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_SLOT;
    if (NT_SUCCESS(wbs_call(&rq, -1, &rs, NULL)) && rs.value > 0) win_slot = (uint32_t)rs.value;
}

void win_name_slot_init(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, name_slot_init);
}

void win_share_init(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, share_init);
}

void win_publish(wwin *w, int fd)
{
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_PUBLISH;
    rq.a = (int64_t)w->hwnd;
    wbs_call(&rq, fd, &rs, NULL);
}

void win_unpublish(wwin *w)
{
    if (!w->shared) return;
    w->shared->stale = 1;
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_REMOVE;
    rq.a = (int64_t)w->hwnd;
    wbs_call(&rq, -1, &rs, NULL);
}

void share_sync_style(wwin *w)
{
    if (!w->shared) return;
    w->shared->style = w->style | (w->visible ? WS_VISIBLE : 0);
    w->shared->exstyle = w->exstyle;
}

/* ---------------- windows of other processes ---------------- */

typedef struct {
    uint64_t hwnd;
    struct wb_shared_hdr *hdr;         /* current mapping */
    size_t   size;
    void    *old;                      /* the one before: a DC may still draw there */
    size_t   old_size;
    int      evfd;                     /* the owner's eventfd */
    uint32_t layout;                   /* bumped on every remap: window DCs reload */
    uint32_t used;                     /* LRU stamp */
    wb_surface surf;
} rwin;

#define MAX_REMOTE 8
static rwin rwins[MAX_REMOTE];
static uint32_t rstamp;
static pthread_mutex_t rlock = PTHREAD_MUTEX_INITIALIZER;

static int foreign(uint64_t h)
{
    if (h < WB_HWND_DESKTOP + 4 || (h - WB_HWND_DESKTOP) % 4) return 0;
    uint64_t slot = (h - WB_HWND_DESKTOP) / 4 / MAX_WINDOWS;
    return slot && slot != win_slot && slot < WBS_WIN_SLOTS;
}

static void drop_mapping(rwin *r)
{
    if (r->old) munmap(r->old, r->old_size);
    r->old = r->hdr;
    r->old_size = r->size;
    r->hdr = NULL;
    r->size = 0;
}

/* (re)map the window's pixels; rlock held */
static int remap(rwin *r)
{
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_QUERY;
    rq.a = (int64_t)r->hwnd;
    int fd = -1;
    if (!NT_SUCCESS(wbs_call(&rq, -1, &rs, &fd)) || fd < 0) return -1;
    struct stat st;
    void *m = MAP_FAILED;
    if (!fstat(fd, &st) && (size_t)st.st_size > WB_SHARED_HDR)
        m = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return -1;
    struct wb_shared_hdr *h = m;
    if (h->magic != WB_SHARED_MAGIC
        || (size_t)h->stride * (size_t)h->height * 4 + WB_SHARED_HDR > (size_t)st.st_size) {
        munmap(m, (size_t)st.st_size);
        return -1;
    }
    if (r->evfd < 0) {
        memset(&rq, 0, sizeof rq);
        rq.op = WBS_WIN_NOTIFY;
        rq.a = (int64_t)r->hwnd;
        int e = -1;
        if (NT_SUCCESS(wbs_call(&rq, -1, &rs, &e))) r->evfd = e;
    }
    drop_mapping(r);
    r->hdr = h;
    r->size = (size_t)st.st_size;
    r->surf.bits = (uint32_t *)((char *)m + WB_SHARED_HDR);
    r->surf.width = h->width;
    r->surf.height = h->height;
    r->surf.stride = h->stride;
    r->surf.dirty = (wb_rect){ 0, 0, 0, 0 };
    r->surf.generation++;
    r->surf.layout = &r->layout;
    r->layout++;
    return 0;
}

/* the cached window, mapped and current; rlock held */
static rwin *lookup(uint64_t h)
{
    if (!foreign(h)) return NULL;
    rwin *r = NULL, *lru = &rwins[0];
    for (int i = 0; i < MAX_REMOTE; i++) {
        if (rwins[i].hwnd == h) { r = &rwins[i]; break; }
        if (rwins[i].used < lru->used) lru = &rwins[i];
    }
    if (!r) {
        r = lru;
        if (r->hwnd) {
            drop_mapping(r);
            drop_mapping(r);
            if (r->evfd >= 0) close(r->evfd);
        }
        memset(r, 0, sizeof *r);
        r->hwnd = h;
        r->evfd = -1;
    }
    if ((!r->hdr || r->hdr->stale) && remap(r) < 0) {
        drop_mapping(r);
        return NULL;
    }
    r->used = ++rstamp;
    return r;
}

NTSTATUS remote_get_surface(uint64_t hwnd, wb_surface_info *si)
{
    pthread_mutex_lock(&rlock);
    rwin *r = lookup(hwnd);
    if (!r) { pthread_mutex_unlock(&rlock); return STATUS_INVALID_HANDLE; }
    memset(si, 0, sizeof *si);
    si->surface = &r->surf;
    si->clips[0] = (wb_rect){ 0, 0, r->surf.width, r->surf.height };
    si->nclip = 1;
    si->clip = si->clips[0];
    pthread_mutex_unlock(&rlock);
    return STATUS_SUCCESS;
}

NTSTATUS remote_flush(uint64_t hwnd)
{
    pthread_mutex_lock(&rlock);
    rwin *r = NULL;
    for (int i = 0; i < MAX_REMOTE && foreign(hwnd); i++) if (rwins[i].hwnd == hwnd) r = &rwins[i];
    if (!r || !r->hdr) { pthread_mutex_unlock(&rlock); return foreign(hwnd) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE; }
    wb_rect d = r->surf.dirty;
    r->surf.dirty = (wb_rect){ 0, 0, 0, 0 };
    int ev = -1;
    if (!rect_empty(&d) && !r->hdr->stale) {
        struct wb_shared_hdr *h = r->hdr;
        while (__atomic_exchange_n(&h->lock, 1, __ATOMIC_ACQUIRE)) {}
        rect_union(&h->dirty, &d);
        h->pending = 1;
        __atomic_store_n(&h->lock, 0, __ATOMIC_RELEASE);
        ev = r->evfd;
    }
    if (ev >= 0) {
        uint64_t one = 1;
        if (write(ev, &one, sizeof one) < 0) {}
    }
    pthread_mutex_unlock(&rlock);
    return STATUS_SUCCESS;
}

NTSTATUS remote_window_long(uint64_t hwnd, LONG index, uint64_t *v)
{
    pthread_mutex_lock(&rlock);
    rwin *r = lookup(hwnd);
    NTSTATUS st = STATUS_SUCCESS;
    if (!r) st = STATUS_INVALID_HANDLE;
    else if (index == GWL_STYLE) *v = r->hdr->style;
    else if (index == GWL_EXSTYLE) *v = r->hdr->exstyle;
    else *v = 0;                       /* the rest stays with the owner */
    pthread_mutex_unlock(&rlock);
    return st;
}

/* ---------------- messages between processes ----------------
 *
 * Chromium's (and Electron's) single-instance lock: the first process
 * makes a message-only window (parent HWND_MESSAGE) titled with its
 * profile folder; a later one finds it with FindWindowEx(HWND_MESSAGE,
 * "Chrome_MessageWindow", folder) and sends WM_COPYDATA with its command
 * line, then exits. Here the owner names such windows in the wbserver
 * (WBS_WIN_NAME, key "<CLASS>\n<title>") and listens on an abstract Unix
 * socket "winbridge-msg-<uid>-<pid>"; a sender finds the window
 * (WBS_WIN_FIND), connects and sends the message. A thread of the owner
 * queues it to the window's thread as a sent message and returns the
 * result. Only WM_COPYDATA (its data travels) and messages without
 * pointers (WM_NULL, WM_CLOSE) go across.
 */

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#ifndef WM_COPYDATA
#define WM_COPYDATA 0x004A
#endif
#define REMOTE_DATA_MAX (16u << 20)

typedef struct {
    uint64_t hwnd, wparam, lparam, dw_data;
    uint32_t msg, cb_data;
} remote_msg;

typedef struct {
    NTSTATUS status;
    uint32_t pad;
    uint64_t result;
} remote_reply;

static int msg_listen_fd = -1;

static socklen_t msg_addr(struct sockaddr_un *a, uint32_t pid)
{
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    int n = snprintf(a->sun_path + 1, sizeof a->sun_path - 1, "winbridge-msg-%u-%u", (unsigned)getuid(), (unsigned)pid);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n);
}

static int io_all(int fd, void *p, size_t n, int writing, int timeout_ms)
{
    char *c = p;
    while (n) {
        if (timeout_ms >= 0) {
            struct pollfd pf = { fd, writing ? POLLOUT : POLLIN, 0 };
            int r = poll(&pf, 1, timeout_ms);
            if (r < 0 && errno == EINTR) continue;
            if (r == 0) return -2;
            if (r < 0) return -1;
        }
        ssize_t k = writing ? send(fd, c, n, MSG_NOSIGNAL) : recv(fd, c, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        c += k;
        n -= (size_t)k;
    }
    return 0;
}

/* one message from another process, delivered to the window's thread */
static void *msg_serve(void *arg)
{
    int fd = (int)(intptr_t)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    remote_msg m;
    remote_reply rp = { STATUS_INVALID_PARAMETER, 0, 0 };
    void *data = NULL;
    struct { uint64_t dw_data; uint32_t cb_data, pad; uint64_t lp_data; } *cds = NULL;   /* COPYDATASTRUCT */
    if (io_all(fd, &m, sizeof m, 0, 10000) < 0 || m.cb_data > REMOTE_DATA_MAX) goto out;
    if (m.msg == WM_COPYDATA) {
        cds = calloc(1, sizeof *cds);
        data = m.cb_data ? malloc(m.cb_data) : NULL;
        if (!cds || (m.cb_data && !data) || (m.cb_data && io_all(fd, data, m.cb_data, 0, 10000) < 0)) goto out;
        cds->dw_data = m.dw_data;
        cds->cb_data = m.cb_data;
        cds->lp_data = (uint64_t)(uintptr_t)data;
        m.lparam = (uint64_t)(uintptr_t)cds;
    }
    /* one at a time, on a queue of our own woken by the reply (the waiter is not a Windows thread) */
    static pthread_mutex_t serve_lock = PTHREAD_MUTEX_INITIALIZER;
    const uint32_t me_tid = 0xFFFFFFF0u;
    pthread_mutex_lock(&serve_lock);
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win(m.hwnd);
    queue *q = w ? get_queue(w->tid, 1) : NULL;
    queue *me = q ? get_queue(me_tid, 1) : NULL;
    sent *s = me ? calloc(1, sizeof *s) : NULL;
    if (!s) {
        rp.status = w ? STATUS_NO_MEMORY : STATUS_INVALID_HANDLE;
        pthread_mutex_unlock(&win_lock);
        pthread_mutex_unlock(&serve_lock);
        goto out;
    }
    fill_msg(&s->m, w->hwnd, m.msg, m.wparam, m.lparam);
    s->from = me;
    if (q->sent_tail) q->sent_tail->next = s; else q->sent_head = s;
    q->sent_tail = s;
    wake(q);
    while (!s->done) {
        wb_event_signal(me->event, 0);
        wb_object *ev = me->event;
        pthread_mutex_unlock(&win_lock);
        wb_event_wait(ev, NULL);
        pthread_mutex_lock(&win_lock);
    }
    rp.status = STATUS_SUCCESS;
    rp.result = s->result;
    free(s);
    pthread_mutex_unlock(&win_lock);
    pthread_mutex_unlock(&serve_lock);
out:
    io_all(fd, &rp, sizeof rp, 1, 10000);
    close(fd);
    free(data);
    free(cds);
    return NULL;
}

static void *msg_listener(void *arg)
{
    (void)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    for (;;) {
        int c = accept4(msg_listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; return NULL; }
        pthread_t t;
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 128 * 1024);
        if (pthread_create(&t, &a, msg_serve, (void *)(intptr_t)c)) close(c);
        pthread_attr_destroy(&a);
    }
}

static void msg_listen_init(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un a;
    socklen_t l = msg_addr(&a, (uint32_t)getpid());
    if (bind(fd, (struct sockaddr *)&a, l) || listen(fd, 16)) { close(fd); return; }
    msg_listen_fd = fd;
    pthread_t t;
    if (pthread_create(&t, NULL, msg_listener, NULL)) { close(fd); msg_listen_fd = -1; return; }
    pthread_detach(t);
}

/* "<CLASS>\n<title>": the class in upper case (class names do not care), the title as is */
static uint32_t named_key(const WCHAR *cls, const WCHAR *title, WCHAR *key)
{
    uint32_t n = 0;
    for (; cls && *cls && n < WBS_NAME_MAX - 1; cls++) key[n++] = *cls >= 'a' && *cls <= 'z' ? (WCHAR)(*cls - 32) : *cls;
    if (n < WBS_NAME_MAX) key[n++] = '\n';
    for (; title && *title && n < WBS_NAME_MAX; title++) key[n++] = *title;
    return n;
}

/* a message-only window with a title is named in the wbserver; win_lock held */
void win_name_sync(wwin *w, int gone)
{
    if (!w->msgonly || !win_slot) return;
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    if (!gone) pthread_once(&once, msg_listen_init);
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_NAME;
    rq.a = (int64_t)w->hwnd;
    rq.b = getpid();
    rq.tid = w->tid;
    if (!gone && w->text && w->text[0] && msg_listen_fd >= 0) rq.name_len = named_key(w->cls->name, w->text, rq.name);
    wbs_call(&rq, -1, &rs, NULL);
}

static int name_eq_ci(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = *a >= 'a' && *a <= 'z' ? (WCHAR)(*a - 32) : *a, y = *b >= 'a' && *b <= 'z' ? (WCHAR)(*b - 32) : *b;
        if (x != y) return 0;
        if (!x) return 1;
    }
}

/* FindWindowEx(HWND_MESSAGE, NULL, class, title): ours first, then other processes' */
NTSTATUS wb_NtUserFindMessageWindow(PVOID ClassName, PVOID Title, PHANDLE Window)
{
    const WCHAR *cls = ClassName, *title = Title;
    if (!Window) return STATUS_ACCESS_VIOLATION;
    *Window = NULL;
    pthread_mutex_lock(&win_lock);
    for (int i = 1; i < win_hi; i++) {
        wwin *w = windows[i];
        if (!w || !w->used || !w->msgonly) continue;
        if (cls && !name_eq_ci(w->cls->name, cls)) continue;
        if (title) {
            static const WCHAR none[1] = { 0 };
            const WCHAR *t = w->text ? w->text : none;
            size_t k = 0;
            while (t[k] && t[k] == title[k]) k++;
            if (t[k] != title[k]) continue;
        }
        *Window = (HANDLE)(uintptr_t)w->hwnd;
        pthread_mutex_unlock(&win_lock);
        return STATUS_SUCCESS;
    }
    pthread_mutex_unlock(&win_lock);
    if (!cls || !title) return STATUS_OBJECT_NAME_NOT_FOUND;   /* the wbserver knows windows by both */
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_FIND;
    rq.name_len = named_key(cls, title, rq.name);
    NTSTATUS st = wbs_call(&rq, -1, &rs, NULL);
    if (!NT_SUCCESS(st)) return STATUS_OBJECT_NAME_NOT_FOUND;
    *Window = (HANDLE)(uintptr_t)(uint64_t)rs.value;
    return STATUS_SUCCESS;
}

/* the owner of a named window of another process */
NTSTATUS remote_window_owner(uint64_t hwnd, uint32_t *pid, uint32_t *tid)
{
    if (!foreign(hwnd)) return STATUS_INVALID_HANDLE;
    wbs_req rq;
    wbs_rsp rs;
    memset(&rq, 0, sizeof rq);
    rq.op = WBS_WIN_OWNER;
    rq.a = (int64_t)hwnd;
    NTSTATUS st = wbs_call(&rq, -1, &rs, NULL);
    if (!NT_SUCCESS(st)) return STATUS_INVALID_HANDLE;
    *pid = (uint32_t)rs.value2;
    *tid = (uint32_t)rs.index;
    return STATUS_SUCCESS;
}

/* SendMessage to a window of another process; Timeout in ms, 0 = wait for good */
NTSTATUS wb_NtUserSendRemoteMessage(HANDLE Window, ULONG Msg, ULONG_PTR WParam, ULONG_PTR LParam, ULONG Timeout, PVOID Result)
{
    uint64_t hwnd = (uint64_t)(uintptr_t)Window;
    uint32_t pid, tid;
    if (!NT_SUCCESS(remote_window_owner(hwnd, &pid, &tid))) return STATUS_INVALID_HANDLE;
    remote_msg m = { hwnd, WParam, 0, 0, Msg, 0 };
    const void *data = NULL;
    if (Msg == WM_COPYDATA) {
        const struct { uint64_t dw_data; uint32_t cb_data, pad; uint64_t lp_data; } *cds = (const void *)LParam;
        if (!cds) return STATUS_INVALID_PARAMETER;
        if (cds->cb_data > REMOTE_DATA_MAX) return STATUS_INVALID_PARAMETER;
        m.dw_data = cds->dw_data;
        m.cb_data = cds->cb_data;
        data = (const void *)(uintptr_t)cds->lp_data;
        if (m.cb_data && !data) return STATUS_INVALID_PARAMETER;
    } else if (Msg == 0 /* WM_NULL */ || Msg == 0x0010 /* WM_CLOSE */) {
        m.lparam = LParam;
    } else {
        return STATUS_NOT_SUPPORTED;                /* its pointers would not mean anything there */
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return STATUS_NO_MEMORY;
    struct sockaddr_un a;
    socklen_t l = msg_addr(&a, pid);
    int to = Timeout ? (int)Timeout : -1;
    NTSTATUS st = STATUS_INVALID_HANDLE;
    remote_reply rp;
    if (connect(fd, (struct sockaddr *)&a, l) == 0 && io_all(fd, &m, sizeof m, 1, to) == 0 &&
        (!m.cb_data || io_all(fd, (void *)data, m.cb_data, 1, to) == 0)) {
        int r = io_all(fd, &rp, sizeof rp, 0, to);
        if (r == -2) st = STATUS_TIMEOUT;
        else if (r == 0) {
            st = rp.status;
            if (NT_SUCCESS(st) && Result) memcpy(Result, &rp.result, 8);
        }
    }
    close(fd);
    return st;
}
