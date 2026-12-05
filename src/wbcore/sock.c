/* sock.c - sockets: files opened on \Device\Afd, driven by the private
 * ioctls of include/wb/afd.h.
 *
 * Every socket is a non-blocking Linux socket. An operation is tried at
 * once; when it would block it either fails with STATUS_DEVICE_NOT_READY
 * (WSAEWOULDBLOCK: non-blocking socket, call not overlapped), waits in the
 * host (no event and no ApcContext: a blocking call), or pends: the
 * operation is queued on the socket and the reactor thread finishes it.
 *
 * The reactor is one thread per process around an edge-triggered epoll.
 * Sockets live in a table under sock_lock and epoll carries (slot,
 * generation), so an event for a socket closed meanwhile is dropped.
 * Finished operations are delivered after sock_lock is released (IOSB,
 * event, completion port): lock order is sock_lock, then the dispatcher
 * and window locks.
 *
 * WSAEventSelect/WSAAsyncSelect follow the Windows re-enabling rules: an
 * event is recorded once, and recv/accept/a send that would block enable it
 * again; the level is then re-checked with poll(), so data left over
 * signals FD_READ again.
 *
 * Not modelled: CancelIo limited to the calling thread (all of the file's
 * operations are cancelled), AF_UNIX, raw sockets without CAP_NET_RAW,
 * TransmitFile, socket handle inheritance by child processes.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"
#include "wb/afd.h"
#include "wb/fileinfo.h"

#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ---- Windows constants ---- */
#define W_AF_INET  2
#define W_AF_INET6 23

#define W_MSG_OOB      0x1
#define W_MSG_PEEK     0x2
#define W_MSG_DONTROUTE 0x4
#define W_MSG_WAITALL  0x8
#define W_MSG_TRUNC    0x0100
#define W_MSG_CTRUNC   0x0200

#define FD_READ    0x01
#define FD_WRITE   0x02
#define FD_OOB     0x04
#define FD_ACCEPT  0x08
#define FD_CONNECT 0x10
#define FD_CLOSE   0x20
#define FD_ALL     0x3F

#define STATUS_DEVICE_NOT_READY        ((NTSTATUS)0xC00000A3)
#define STATUS_CANCELLED_              ((NTSTATUS)0xC0000120)
#define STATUS_NOT_FOUND_              ((NTSTATUS)0xC0000225)
#define STATUS_BUFFER_OVERFLOW_        ((NTSTATUS)0x80000005)
#define STATUS_IO_TIMEOUT_             ((NTSTATUS)0xC00000B5)
#define STATUS_CONNECTION_REFUSED      ((NTSTATUS)0xC0000236)
#define STATUS_CONNECTION_RESET        ((NTSTATUS)0xC000020D)
#define STATUS_CONNECTION_ABORTED      ((NTSTATUS)0xC0000241)
#define STATUS_NETWORK_UNREACHABLE     ((NTSTATUS)0xC000023C)
#define STATUS_HOST_UNREACHABLE        ((NTSTATUS)0xC000023D)
#define STATUS_INVALID_CONNECTION      ((NTSTATUS)0xC0000140)
#define STATUS_CONNECTION_ACTIVE       ((NTSTATUS)0xC000023B)
#define STATUS_ADDRESS_ALREADY_EXISTS  ((NTSTATUS)0xC000020A)
#define STATUS_INVALID_ADDRESS_COMPONENT ((NTSTATUS)0xC0000207)
#define STATUS_INSUFFICIENT_RESOURCES_ ((NTSTATUS)0xC000009A)

#define WSAEINTR        10004
#define WSAEACCES       10013
#define WSAEFAULT       10014
#define WSAEINVAL       10022
#define WSAEMFILE       10024
#define WSAEWOULDBLOCK  10035
#define WSAEINPROGRESS  10036
#define WSAEALREADY     10037
#define WSAENOTSOCK     10038
#define WSAEDESTADDRREQ 10039
#define WSAEMSGSIZE     10040
#define WSAEPROTOTYPE   10041
#define WSAENOPROTOOPT  10042
#define WSAEPROTONOSUPPORT 10043
#define WSAESOCKTNOSUPPORT 10044
#define WSAEOPNOTSUPP   10045
#define WSAEAFNOSUPPORT 10047
#define WSAEADDRINUSE   10048
#define WSAEADDRNOTAVAIL 10049
#define WSAENETDOWN     10050
#define WSAENETUNREACH  10051
#define WSAENETRESET    10052
#define WSAECONNABORTED 10053
#define WSAECONNRESET   10054
#define WSAENOBUFS      10055
#define WSAEISCONN      10056
#define WSAENOTCONN     10057
#define WSAESHUTDOWN    10058
#define WSAETIMEDOUT    10060
#define WSAECONNREFUSED 10061
#define WSAEHOSTDOWN    10064
#define WSAEHOSTUNREACH 10065

static int errno_to_wsa(int e)
{
    switch (e) {
    case 0:              return 0;
    case EINTR:          return WSAEINTR;
    case EACCES:
    case EPERM:          return WSAEACCES;
    case EFAULT:         return WSAEFAULT;
    case EINVAL:         return WSAEINVAL;
    case EMFILE:
    case ENFILE:         return WSAEMFILE;
    case EAGAIN:         return WSAEWOULDBLOCK;
    case EINPROGRESS:    return WSAEINPROGRESS;
    case EALREADY:       return WSAEALREADY;
    case ENOTSOCK:
    case EBADF:          return WSAENOTSOCK;
    case EDESTADDRREQ:   return WSAEDESTADDRREQ;
    case EMSGSIZE:       return WSAEMSGSIZE;
    case EPROTOTYPE:     return WSAEPROTOTYPE;
    case ENOPROTOOPT:    return WSAENOPROTOOPT;
    case EPROTONOSUPPORT: return WSAEPROTONOSUPPORT;
    case ESOCKTNOSUPPORT: return WSAESOCKTNOSUPPORT;
    case EOPNOTSUPP:     return WSAEOPNOTSUPP;
    case EAFNOSUPPORT:   return WSAEAFNOSUPPORT;
    case EADDRINUSE:     return WSAEADDRINUSE;
    case EADDRNOTAVAIL:  return WSAEADDRNOTAVAIL;
    case ENETDOWN:       return WSAENETDOWN;
    case ENETUNREACH:    return WSAENETUNREACH;
    case ENETRESET:      return WSAENETRESET;
    case ECONNABORTED:   return WSAECONNABORTED;
    case EPIPE:
    case ECONNRESET:     return WSAECONNRESET;
    case ENOBUFS:
    case ENOMEM:         return WSAENOBUFS;
    case EISCONN:        return WSAEISCONN;
    case ENOTCONN:       return WSAENOTCONN;
    case ESHUTDOWN:      return WSAESHUTDOWN;
    case ETIMEDOUT:      return WSAETIMEDOUT;
    case ECONNREFUSED:   return WSAECONNREFUSED;
    case EHOSTDOWN:      return WSAEHOSTDOWN;
    case EHOSTUNREACH:   return WSAEHOSTUNREACH;
    default:             return WSAEINVAL;
    }
}

/* errors an asynchronous operation can end with keep their NTSTATUS (what
 * GetOverlappedResult reports on Windows); the others travel as WSA codes */
static NTSTATUS errno_to_status(int e)
{
    switch (e) {
    case EAGAIN:         return STATUS_DEVICE_NOT_READY;
    case ECONNREFUSED:   return STATUS_CONNECTION_REFUSED;
    case ECONNRESET:     return STATUS_CONNECTION_RESET;
    case ECONNABORTED:   return STATUS_CONNECTION_ABORTED;
    case ENETDOWN:
    case ENETUNREACH:    return STATUS_NETWORK_UNREACHABLE;
    case EHOSTDOWN:
    case EHOSTUNREACH:   return STATUS_HOST_UNREACHABLE;
    case ETIMEDOUT:      return STATUS_IO_TIMEOUT_;
    case ENOTCONN:       return STATUS_INVALID_CONNECTION;
    case EISCONN:        return STATUS_CONNECTION_ACTIVE;
    case EADDRINUSE:     return STATUS_ADDRESS_ALREADY_EXISTS;
    case EADDRNOTAVAIL:  return STATUS_INVALID_ADDRESS_COMPONENT;
    case EACCES:
    case EPERM:          return STATUS_ACCESS_DENIED;
    case EFAULT:         return STATUS_ACCESS_VIOLATION;
    case EINVAL:         return STATUS_INVALID_PARAMETER;
    case ENOMEM:
    case ENOBUFS:        return STATUS_INSUFFICIENT_RESOURCES_;
    default:             return WB_STATUS_WSA(errno_to_wsa(e));
    }
}

/* ---- addresses: Windows layout <-> Linux ---- */

static int addr_from_win(const void *w, ULONG wlen, struct sockaddr_storage *out, socklen_t *olen)
{
    if (!w || wlen < 2) return -EFAULT;
    uint16_t fam = *(const uint16_t *)w;
    memset(out, 0, sizeof *out);
    if (fam == W_AF_INET) {
        if (wlen < sizeof(struct sockaddr_in)) return -EFAULT;
        memcpy(out, w, sizeof(struct sockaddr_in));
        out->ss_family = AF_INET;
        *olen = sizeof(struct sockaddr_in);
        return 0;
    }
    if (fam == W_AF_INET6) {
        if (wlen < 24) return -EFAULT;               /* old SOCKADDR_IN6 without scope id */
        memcpy(out, w, wlen < sizeof(struct sockaddr_in6) ? wlen : sizeof(struct sockaddr_in6));
        out->ss_family = AF_INET6;
        *olen = sizeof(struct sockaddr_in6);
        return 0;
    }
    if (fam == 0) { out->ss_family = AF_UNSPEC; *olen = sizeof(struct sockaddr); return 0; }
    return -EAFNOSUPPORT;
}

static ULONG addr_to_win(const struct sockaddr_storage *a, void *w)
{
    if (a->ss_family == AF_INET) {
        memcpy(w, a, sizeof(struct sockaddr_in));
        *(uint16_t *)w = W_AF_INET;
        return sizeof(struct sockaddr_in);
    }
    if (a->ss_family == AF_INET6) {
        memcpy(w, a, sizeof(struct sockaddr_in6));
        *(uint16_t *)w = W_AF_INET6;
        return sizeof(struct sockaddr_in6);
    }
    memset(w, 0, 16);
    return 16;
}

/* WB_SOCK_TRACE=1: one line per datagram-socket operation, for transport bugs */
static int sock_trace(void)
{
    static int t = -1;
    if (t < 0) t = getenv("WB_SOCK_TRACE") != NULL;
    return t;
}

static void trace_addr(const char *what, int fd, const struct sockaddr_storage *a, long r, int err)
{
    char host[64] = "-";
    int port = 0;
    if (a && a->ss_family == AF_INET) {
        const struct sockaddr_in *i = (const struct sockaddr_in *)a;
        inet_ntop(AF_INET, &i->sin_addr, host, sizeof host);
        port = ntohs(i->sin_port);
    } else if (a && a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *i = (const struct sockaddr_in6 *)a;
        inet_ntop(AF_INET6, &i->sin6_addr, host, sizeof host);
        port = ntohs(i->sin6_port);
    }
    fprintf(stderr, "winbridge: udp fd %d %s %s:%d -> %ld%s%s\n", fd, what, host, port, r,
            err ? " " : "", err ? strerror(err) : "");
}

/* ---- sockets and operations ---- */

enum { OP_RECV = 1, OP_SEND, OP_ACCEPT, OP_CONNECT, OP_POLL };

/* IOCTL_AFD_POLL, the real AFD's readiness poll (Windows ABI). mio, under
 * Tokio, polls every socket this way through a handle on \\Device\\Afd\\Mio;
 * libuv's uv_poll too. */
#define AFD_IOCTL_POLL             0x00012024u
#define AFD_POLL_RECEIVE           0x0001u
#define AFD_POLL_RECEIVE_EXPEDITED 0x0002u
#define AFD_POLL_SEND              0x0004u
#define AFD_POLL_DISCONNECT        0x0008u
#define AFD_POLL_ABORT             0x0010u
#define AFD_POLL_LOCAL_CLOSE       0x0020u
#define AFD_POLL_ACCEPT            0x0080u
#define AFD_POLL_CONNECT_FAIL      0x0100u
typedef struct { HANDLE handle; ULONG events; NTSTATUS status; } afd_poll_handle;
typedef struct { LARGE_INTEGER timeout; ULONG count; ULONG exclusive; afd_poll_handle h[1]; } afd_poll_info;
#define AFD_POLL_SIZE(n) (offsetof(afd_poll_info, h) + (size_t)(n) * sizeof(afd_poll_handle))

typedef struct sock_op sock_op;
struct sock_op {
    sock_op *next;
    int kind;
    IO_STATUS_BLOCK *iosb;
    wb_object *event;              /* referenced, may be NULL */
    PVOID apc_ctx;
    wb_object *port;               /* completion port of the socket at issue time (referenced) */
    ULONG_PTR key;
    NTSTATUS st;
    ULONG_PTR info;
    /* recv / send */
    WB_WSABUF *bufs;               /* private copy of the WSABUF array */
    ULONG count;
    ULONG flags;                   /* Windows MSG_* */
    void *addr;
    int *addr_len;
    ULONG *out_flags;
    void *control;                 /* WSABUF of the control data (WSARecvMsg) */
    ULONG *control_len;
    struct sockaddr_storage dest;
    socklen_t dest_len;
    size_t done;
    /* accept */
    wb_object *target;             /* referenced */
    wb_afd_accept acc;
    /* poll: the caller's output buffer, the sockets watched, the AFD handle it came on */
    afd_poll_info *poll;
    struct poll_target { uint32_t slot, gen; HANDLE handle; ULONG events; } *ph;
    ULONG pn;
    uint32_t owner_slot, owner_gen;
};

struct wb_sock {
    int fd;
    uint32_t slot, gen;
    int family, type, protocol;    /* Windows numbering */
    ULONG state;                   /* WB_AFD_STATE_* */
    int reuse;                     /* SO_REUSEADDR as the program set it */
    int exclusive;                 /* SO_EXCLUSIVEADDRUSE */
    int connect_err;               /* errno of a failed non-blocking connect */
    ULONG rcvtimeo, sndtimeo;
    struct timespec connected_at;
    sock_op *rq, *wq;              /* rq: recv, accept; wq: connect, send */
    /* WSAEventSelect / WSAAsyncSelect */
    ULONG ev_mask, ev_pending, ev_enabled;
    int ev_err[WB_FD_MAX_EVENTS];
    wb_object *ev_event;
    HANDLE as_hwnd;
    ULONG as_msg;
    ULONG_PTR as_socket;
};

static pthread_mutex_t sock_lock = PTHREAD_MUTEX_INITIALIZER;
static struct wb_sock **table;
static uint32_t *table_gen;
static uint32_t table_cap;
static int epfd = -1;
static pthread_once_t reactor_once = PTHREAD_ONCE_INIT;

/* ops finished under sock_lock, delivered after it */
typedef struct { sock_op *head, *tail; } op_list;

static void list_add(op_list *l, sock_op *op)
{
    op->next = NULL;
    if (l->tail) l->tail->next = op;
    else l->head = op;
    l->tail = op;
}

static void op_free(sock_op *op)
{
    if (op->event) wb_obj_release(op->event);
    if (op->port) wb_obj_release(op->port);
    if (op->target) wb_obj_release(op->target);
    free(op->bufs);
    free(op->ph);
    free(op);
}

#define IS_ERROR(st) (((uint32_t)(st) >> 30) == 3)

/* IOSB, event, completion port; synchronous: returned by the call itself */
static void deliver(sock_op *op, int synchronous, ULONG cflags)
{
    if (synchronous && IS_ERROR(op->st)) {
        if (op->iosb) { op->iosb->Information = op->info; __atomic_store_n(&op->iosb->u.Status, op->st, __ATOMIC_RELEASE); }
    } else {
        if (op->iosb) {
            op->iosb->Information = op->info;
            __atomic_store_n(&op->iosb->u.Status, op->st, __ATOMIC_RELEASE);
        }
        if (op->event) wb_event_set_obj(op->event);
        if (op->port && op->apc_ctx && !(synchronous && (cflags & 1)))
            wb_iocp_post(op->port, op->key, (ULONG_PTR)op->apc_ctx, op->st, op->info);
    }
    op_free(op);
}

static void deliver_all(op_list *l)
{
    sock_op *op = l->head;
    while (op) {
        sock_op *n = op->next;
        deliver(op, 0, 0);
        op = n;
    }
    l->head = l->tail = NULL;
}

/* ---- AFD polls (sock_lock held) ---- */

static sock_op *polls;                  /* pending IOCTL_AFD_POLL, any socket */
static struct wb_sock *table_get(uint32_t slot, uint32_t gen);
static void check_connect(struct wb_sock *s);

/* the AFD_POLL_* conditions a socket is in now */
static ULONG poll_state(struct wb_sock *s)
{
    if (!s || s->fd < 0) return AFD_POLL_LOCAL_CLOSE;
    check_connect(s);
    if (s->state & WB_AFD_STATE_CONNECTING) return 0;
    if (s->connect_err && !(s->state & WB_AFD_STATE_CONNECTED)) return AFD_POLL_CONNECT_FAIL;
    struct pollfd p = { s->fd, POLLIN | POLLOUT | POLLPRI | POLLRDHUP, 0 };
    if (poll(&p, 1, 0) < 0) return 0;
    ULONG r = 0;
    int stream = s->type == 1;
    if (s->state & WB_AFD_STATE_LISTENING) return (p.revents & POLLIN) ? AFD_POLL_ACCEPT : 0;
    if (stream && !(s->state & WB_AFD_STATE_CONNECTED)) return 0;   /* a fresh stream socket */
    int avail = 0;
    if (p.revents & POLLIN) ioctl(s->fd, FIONREAD, &avail);
    if (avail > 0 || (!stream && (p.revents & POLLIN))) r |= AFD_POLL_RECEIVE;
    if (p.revents & POLLPRI) r |= AFD_POLL_RECEIVE_EXPEDITED;
    if ((p.revents & POLLOUT) && !(s->state & WB_AFD_STATE_SHUT_WR)) r |= AFD_POLL_SEND;
    if (stream && (p.revents & (POLLRDHUP | POLLHUP))) r |= AFD_POLL_DISCONNECT;
    if (p.revents & POLLERR) r |= AFD_POLL_ABORT;
    return r;
}

/* 1 = some socket is ready: the caller's buffer holds the ready ones */
static int poll_try(sock_op *op, int force)
{
    ULONG n = 0;
    for (ULONG i = 0; i < op->pn; i++) {
        struct wb_sock *t = table_get(op->ph[i].slot, op->ph[i].gen);
        ULONG ev = poll_state(t);
        ev = t ? ev & op->ph[i].events : AFD_POLL_LOCAL_CLOSE;
        if (!ev) continue;
        op->poll->h[n].handle = op->ph[i].handle;
        op->poll->h[n].events = ev;
        op->poll->h[n].status = STATUS_SUCCESS;
        n++;
    }
    if (!n && !force) return 0;
    op->poll->count = n;
    op->st = STATUS_SUCCESS;
    op->info = AFD_POLL_SIZE(n);
    return 1;
}

/* re-check the polls watching socket (slot, gen); slot 0: all of them */
static void poll_scan(uint32_t slot, uint32_t gen, op_list *done)
{
    sock_op **pp = &polls;
    while (*pp) {
        sock_op *op = *pp;
        int hit = !slot;
        for (ULONG i = 0; i < op->pn && !hit; i++) hit = op->ph[i].slot == slot && op->ph[i].gen == gen;
        if (hit && poll_try(op, 0)) { *pp = op->next; list_add(done, op); }
        else pp = &op->next;
    }
}

/* cancel the polls issued on AFD handle (slot, gen); which NULL = all */
static void poll_cancel(uint32_t slot, uint32_t gen, PIO_STATUS_BLOCK which, op_list *done, int *found)
{
    sock_op **pp = &polls;
    while (*pp) {
        sock_op *op = *pp;
        if (op->owner_slot == slot && op->owner_gen == gen && (!which || op->iosb == which)) {
            *pp = op->next;
            op->st = STATUS_CANCELLED_;
            op->info = 0;
            list_add(done, op);
            (*found)++;
        } else pp = &op->next;
    }
}

/* ---- the reactor ---- */

static void process(struct wb_sock *s, uint32_t events, op_list *done);

static void *reactor_main(void *arg)
{
    (void)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    struct epoll_event evs[64];
    for (;;) {
        int n = epoll_wait(epfd, evs, 64, -1);
        if (n < 0) { if (errno == EINTR) continue; break; }
        op_list done = { 0, 0 };
        pthread_mutex_lock(&sock_lock);
        for (int i = 0; i < n; i++) {
            uint32_t slot = (uint32_t)evs[i].data.u64, gen = (uint32_t)(evs[i].data.u64 >> 32);
            if (slot >= table_cap || !table[slot] || table_gen[slot] != gen) continue;
            process(table[slot], evs[i].events, &done);
        }
        pthread_mutex_unlock(&sock_lock);
        deliver_all(&done);
    }
    return NULL;
}

static void reactor_start(void)
{
    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return;
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 * 1024);
    if (pthread_create(&t, &a, reactor_main, NULL) != 0) { close(epfd); epfd = -1; }
    pthread_attr_destroy(&a);
}

static void watch(struct wb_sock *s)
{
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLPRI | EPOLLET;
    ev.data.u64 = ((uint64_t)s->gen << 32) | s->slot;
    epoll_ctl(epfd, EPOLL_CTL_ADD, s->fd, &ev);
}

/* sock_lock held */
static int table_insert(struct wb_sock *s)
{
    uint32_t i;
    for (i = 1; i < table_cap && table[i]; i++) {}
    if (i >= table_cap) {
        uint32_t cap = table_cap ? table_cap * 2 : 64;
        struct wb_sock **t = realloc(table, cap * sizeof *t);
        if (!t) return -1;
        table = t;
        uint32_t *g = realloc(table_gen, cap * sizeof *g);
        if (!g) return -1;
        table_gen = g;
        for (uint32_t k = table_cap; k < cap; k++) { table[k] = NULL; table_gen[k] = 0; }
        if (!table_cap) i = 1;
        table_cap = cap;
    }
    table[i] = s;
    s->slot = i;
    s->gen = ++table_gen[i];
    return 0;
}

static struct wb_sock *table_get(uint32_t slot, uint32_t gen)
{
    return slot && slot < table_cap && table[slot] && table_gen[slot] == gen ? table[slot] : NULL;
}

/* ---- event select (sock_lock held) ---- */

static int ev_index(ULONG bit)
{
    int i = 0;
    while (bit > 1) { bit >>= 1; i++; }
    return i;
}

static void ev_signal(struct wb_sock *s, ULONG bits, int err)
{
    bits &= s->ev_mask & s->ev_enabled;
    if (!bits) return;
    s->ev_enabled &= ~bits;
    s->ev_pending |= bits;
    for (ULONG b = 1; b <= FD_CLOSE; b <<= 1)
        if (bits & b) s->ev_err[ev_index(b)] = err;
    if (s->ev_event) wb_event_set_obj(s->ev_event);
    if (s->as_hwnd)
        for (ULONG b = 1; b <= FD_CLOSE; b <<= 1)
            if (bits & b)
                wb_NtUserPostMessage(s->as_hwnd, s->as_msg, s->as_socket,
                                     (ULONG_PTR)(b | ((ULONG)(uint16_t)err << 16)));
}

/* re-check the level conditions of the enabled events */
static void ev_update(struct wb_sock *s)
{
    if (!(s->ev_mask & s->ev_enabled) || s->fd < 0) return;
    struct pollfd p = { s->fd, POLLIN | POLLOUT | POLLPRI | POLLRDHUP, 0 };
    if (poll(&p, 1, 0) <= 0) return;
    int stream = s->type == 1;
    if (s->state & WB_AFD_STATE_LISTENING) {
        if (p.revents & POLLIN) ev_signal(s, FD_ACCEPT, 0);
        return;
    }
    if (stream && !(s->state & WB_AFD_STATE_CONNECTED)) return;
    int avail = 0;
    if (p.revents & POLLIN) ioctl(s->fd, FIONREAD, &avail);
    if (avail > 0 || (!stream && (p.revents & POLLIN))) ev_signal(s, FD_READ, 0);
    if (p.revents & POLLPRI) ev_signal(s, FD_OOB, 0);
    if (p.revents & POLLOUT) ev_signal(s, FD_WRITE, 0);
    if (stream && avail == 0 && (p.revents & (POLLRDHUP | POLLHUP | POLLERR))) {
        int err = 0;
        socklen_t l = sizeof err;
        if (p.revents & POLLERR) getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &l);
        ev_signal(s, FD_CLOSE, errno_to_wsa(err));
    }
}

/* ---- the operations (sock_lock held); 1 = finished (op->st/info set) ---- */

static int build_iov(sock_op *op, struct iovec *iov, int max, size_t *total)
{
    size_t skip = op->done;
    int n = 0;
    *total = 0;
    for (ULONG i = 0; i < op->count; i++) {
        size_t len = op->bufs[i].len;
        *total += len;
        if (skip >= len) { skip -= len; continue; }
        if (n < max) {
            iov[n].iov_base = op->bufs[i].buf + skip;
            iov[n].iov_len = len - skip;
            n++;
        }
        skip = 0;
    }
    return n;
}

/* translate the control messages Windows programs ask for (packet info) */
static ULONG cmsg_to_win(struct msghdr *mh, uint8_t *out, ULONG cap)
{
    ULONG used = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(mh); c; c = CMSG_NXTHDR(mh, c)) {
        uint8_t data[20];
        ULONG dlen = 0;
        int level = c->cmsg_level, type = 0;
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(c);
            memcpy(data, &pi->ipi_addr, 4);
            memcpy(data + 4, &pi->ipi_ifindex, 4);
            dlen = 8; type = 19;
        } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
            memcpy(data, CMSG_DATA(c), 20);
            dlen = 20; type = 19;
        } else continue;
        ULONG need = 16 + ((dlen + 7) & ~7u);
        if (used + need > cap) { mh->msg_flags |= MSG_CTRUNC; break; }
        uint64_t len = 16 + dlen;
        memcpy(out + used, &len, 8);
        memcpy(out + used + 8, &level, 4);
        memcpy(out + used + 12, &type, 4);
        memcpy(out + used + 16, data, dlen);
        used += need;
    }
    return used;
}

static int try_recv(struct wb_sock *s, sock_op *op)
{
    struct iovec iov[64];
    size_t total;
    int n = build_iov(op, iov, 64, &total);
    struct sockaddr_storage from;
    char cbuf[256];
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = iov;
    mh.msg_iovlen = n;
    if (op->addr) { mh.msg_name = &from; mh.msg_namelen = sizeof from; }
    if (op->control) { mh.msg_control = cbuf; mh.msg_controllen = sizeof cbuf; }
    int fl = MSG_DONTWAIT | MSG_NOSIGNAL;
    if (op->flags & W_MSG_OOB) fl |= MSG_OOB;
    if (op->flags & W_MSG_PEEK) fl |= MSG_PEEK;
    s->ev_enabled |= (op->flags & W_MSG_OOB) ? FD_OOB : FD_READ;

    ssize_t r;
    if (total) {
        r = recvmsg(s->fd, &mh, fl);
    } else {
        /* A zero-byte receive is a readiness probe (libuv issues one per TCP
         * read, then reads non-blocking): on Windows it completes only when
         * data or the end of the stream arrives. Completing it at once spins
         * the caller's loop. Peek one byte without consuming it. */
        char probe;
        r = recv(s->fd, &probe, 1, (fl & ~MSG_WAITALL) | MSG_PEEK);
        if (r > 0) r = 0;
    }
    if (s->type == 2 && sock_trace() && !(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
        int e = r < 0 ? errno : 0;
        trace_addr("recv", s->fd, op->addr && r >= 0 ? &from : NULL, (long)r, e);
        errno = e;
    }
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        op->st = errno == EPIPE ? STATUS_CONNECTION_RESET : errno_to_status(errno);
        op->info = op->done;
        return 1;
    }
    op->done += (size_t)r;
    if ((op->flags & W_MSG_WAITALL) && s->type == 1 && r > 0 && op->done < total) return 0;
    op->st = STATUS_SUCCESS;
    op->info = op->done;
    ULONG wflags = 0;
    if (mh.msg_flags & MSG_TRUNC) { wflags |= W_MSG_TRUNC; op->st = STATUS_BUFFER_OVERFLOW_; }
    if (mh.msg_flags & MSG_CTRUNC) wflags |= W_MSG_CTRUNC;
    if (op->addr && op->addr_len) {
        uint8_t w[28];
        ULONG wl = addr_to_win(&from, w);
        int cap = *op->addr_len;
        memcpy(op->addr, w, cap < (int)wl ? (size_t)(cap > 0 ? cap : 0) : wl);
        *op->addr_len = (int)wl;
    }
    if (op->control && op->control_len) {
        WB_WSABUF *cb = op->control;
        ULONG used = cmsg_to_win(&mh, (uint8_t *)cb->buf, cb->len);
        *op->control_len = used;
        if (mh.msg_flags & MSG_CTRUNC) wflags |= W_MSG_CTRUNC;
    }
    if (op->out_flags) *op->out_flags = wflags;
    return 1;
}

static int try_send(struct wb_sock *s, sock_op *op)
{
    struct iovec iov[64];
    size_t total;
    int n = build_iov(op, iov, 64, &total);
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = iov;
    mh.msg_iovlen = n;
    if (op->dest_len) { mh.msg_name = &op->dest; mh.msg_namelen = op->dest_len; }
    int fl = MSG_DONTWAIT | MSG_NOSIGNAL;
    if (op->flags & W_MSG_OOB) fl |= MSG_OOB;
    if (op->flags & W_MSG_DONTROUTE) fl |= MSG_DONTROUTE;

    for (;;) {
        ssize_t r = sendmsg(s->fd, &mh, fl);
        if (s->type == 2 && sock_trace()) {
            int e = r < 0 ? errno : 0;
            trace_addr("send", s->fd, op->dest_len ? &op->dest : NULL, (long)r, e);
            errno = e;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) { s->ev_enabled |= FD_WRITE; return 0; }
            if (errno == EPIPE)
                op->st = (s->state & WB_AFD_STATE_SHUT_WR) ? WB_STATUS_WSA(WSAESHUTDOWN) : STATUS_CONNECTION_RESET;
            else op->st = errno_to_status(errno);
            op->info = op->done;
            return 1;
        }
        op->done += (size_t)r;
        if (op->done >= total || s->type != 1) break;
        n = build_iov(op, iov, 64, &total);
        mh.msg_iovlen = n;
    }
    op->st = STATUS_SUCCESS;
    op->info = op->done;
    return 1;
}

static void sock_inherit(struct wb_sock *t, const struct wb_sock *s)
{
    t->family = s->family;
    t->type = s->type;
    t->protocol = s->protocol;
    t->state = WB_AFD_STATE_BOUND | WB_AFD_STATE_CONNECTED | (s->state & WB_AFD_STATE_NONBLOCK);
    t->rcvtimeo = s->rcvtimeo;
    t->sndtimeo = s->sndtimeo;
    clock_gettime(CLOCK_MONOTONIC, &t->connected_at);
    if (t->ev_event) wb_obj_release(t->ev_event);
    t->ev_event = s->ev_event;
    if (t->ev_event) wb_obj_ref(t->ev_event);
    t->ev_mask = s->ev_mask;
    t->ev_enabled = FD_ALL;
    t->ev_pending = 0;
    t->as_hwnd = s->as_hwnd;
    t->as_msg = s->as_msg;
    t->as_socket = 0;              /* the program learns the new socket from accept() */
}

/* 1 finished, 0 would block, 2 moved to the accepted socket (AcceptEx with data) */
static int try_accept(struct wb_sock *s, sock_op *op)
{
    struct sockaddr_storage peer;
    socklen_t plen = sizeof peer;
    s->ev_enabled |= FD_ACCEPT;
    int nfd = accept4(s->fd, (struct sockaddr *)&peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (nfd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        op->st = errno_to_status(errno);
        op->info = 0;
        return 1;
    }
    struct wb_sock *t = op->target ? op->target->u.file.sock : NULL;
    if (!t) { close(nfd); op->st = STATUS_INVALID_HANDLE; op->info = 0; return 1; }
    if (t->fd >= 0) { epoll_ctl(epfd, EPOLL_CTL_DEL, t->fd, NULL); close(t->fd); }
    t->fd = nfd;
    op->target->u.file.fd = nfd;
    sock_inherit(t, s);
    watch(t);
    op->st = STATUS_SUCCESS;
    op->info = 0;
    if (op->acc.buf) {                                /* AcceptEx: [ULONG len][address] twice */
        uint8_t *b = (uint8_t *)op->acc.buf + op->acc.recv_len;
        struct sockaddr_storage local;
        socklen_t llen = sizeof local;
        getsockname(nfd, (struct sockaddr *)&local, &llen);
        if (op->acc.local_len >= 4 + 16) {
            ULONG l = addr_to_win(&local, b + 4);
            *(ULONG *)b = l;
        }
        b += op->acc.local_len;
        if (op->acc.remote_len >= 4 + 16) {
            ULONG l = addr_to_win(&peer, b + 4);
            *(ULONG *)b = l;
        }
        if (op->acc.recv_len) {                       /* then wait for the first data */
            op->kind = OP_RECV;
            op->bufs = malloc(sizeof *op->bufs);
            if (!op->bufs) { op->st = STATUS_NO_MEMORY; return 1; }
            op->bufs[0].len = op->acc.recv_len;
            op->bufs[0].buf = op->acc.buf;
            op->count = 1;
            op->flags = 0;
            if (try_recv(t, op)) return 1;
            op->next = NULL;
            sock_op **pp = &t->rq;
            while (*pp) pp = &(*pp)->next;
            *pp = op;
            return 2;
        }
    }
    return 1;
}

static void connect_finished(struct wb_sock *s, int err)
{
    s->state &= ~WB_AFD_STATE_CONNECTING;
    if (!err) {
        s->state |= WB_AFD_STATE_CONNECTED | WB_AFD_STATE_BOUND;
        s->connect_err = 0;
        clock_gettime(CLOCK_MONOTONIC, &s->connected_at);
    } else s->connect_err = err;
    ev_signal(s, FD_CONNECT, errno_to_wsa(err));
}

/* a pending non-blocking connect: look whether it is over */
static void check_connect(struct wb_sock *s)
{
    if (!(s->state & WB_AFD_STATE_CONNECTING)) return;
    struct pollfd p = { s->fd, POLLOUT, 0 };
    if (poll(&p, 1, 0) <= 0 || !p.revents) return;
    int err = 0;
    socklen_t l = sizeof err;
    if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &l) < 0) err = errno;
    connect_finished(s, err);
}

/* ConnectEx data: whatever fits now */
static void connect_send(struct wb_sock *s, sock_op *op)
{
    if (op->st == STATUS_SUCCESS && op->bufs && op->count) {
        op->done = 0;
        struct iovec iov = { op->bufs[0].buf, op->bufs[0].len };
        ssize_t r = send(s->fd, iov.iov_base, iov.iov_len, MSG_DONTWAIT | MSG_NOSIGNAL);
        op->info = r > 0 ? (ULONG_PTR)r : 0;
    }
}

static void run_queues(struct wb_sock *s, op_list *done)
{
    while (s->wq && s->wq->kind == OP_CONNECT) {
        if (s->state & WB_AFD_STATE_CONNECTING) break;
        sock_op *op = s->wq;
        s->wq = op->next;
        op->st = s->connect_err ? errno_to_status(s->connect_err) : STATUS_SUCCESS;
        op->info = 0;
        connect_send(s, op);
        list_add(done, op);
    }
    while (s->wq && s->wq->kind == OP_SEND && !(s->state & WB_AFD_STATE_CONNECTING)) {
        sock_op *op = s->wq;
        if (!try_send(s, op)) break;
        s->wq = op->next;
        list_add(done, op);
    }
    while (s->rq) {
        sock_op *op = s->rq;
        int r = op->kind == OP_ACCEPT ? try_accept(s, op) : try_recv(s, op);
        if (!r) break;
        s->rq = op->next;
        if (r == 1) list_add(done, op);
    }
}

static void process(struct wb_sock *s, uint32_t events, op_list *done)
{
    (void)events;
    if (s->fd < 0) return;
    check_connect(s);
    run_queues(s, done);
    ev_update(s);
    if (polls) poll_scan(s->slot, s->gen, done);
}

/* ---- the file side ---- */

int wb_sock_is_path(const OBJECT_ATTRIBUTES *oa)
{
    static const char pfx[] = "\\Device\\Afd";
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return 0;
    const UNICODE_STRING *n = oa->ObjectName;
    size_t len = n->Length / 2, k = sizeof pfx - 1;
    if (len < k) return 0;
    for (size_t i = 0; i < k; i++) {
        WCHAR c = n->Buffer[i];
        if (c >= 'a' && c <= 'z') c -= 32;
        char p = pfx[i];
        if (p >= 'a' && p <= 'z') p -= 32;
        if (c != (WCHAR)p) return 0;
    }
    return len == k || n->Buffer[k] == '\\';
}

NTSTATUS wb_sock_open(PHANDLE out, const OBJECT_ATTRIBUTES *oa, PIO_STATUS_BLOCK iosb)
{
    (void)oa;
    pthread_once(&reactor_once, reactor_start);
    if (epfd < 0) return STATUS_INSUFFICIENT_RESOURCES_;
    struct wb_sock *s = calloc(1, sizeof *s);
    if (!s) return STATUS_NO_MEMORY;
    s->fd = -1;
    s->ev_enabled = FD_ALL;
    wb_object *o = wb_obj_new(WB_OBJ_FILE);
    if (!o) { free(s); return STATUS_NO_MEMORY; }
    o->u.file.fd = -1;
    o->u.file.is_pipe = 1;
    pthread_mutex_lock(&sock_lock);
    int bad = table_insert(s);
    pthread_mutex_unlock(&sock_lock);
    if (bad) { free(s); wb_obj_release(o); return STATUS_NO_MEMORY; }
    o->u.file.sock = s;
    NTSTATUS st = wb_handle_alloc(o, out);
    wb_obj_release(o);
    if (NT_SUCCESS(st)) { iosb->u.Status = STATUS_SUCCESS; iosb->Information = 1; /* FILE_OPENED */ }
    return st;
}

static void cancel_list(sock_op **head, PIO_STATUS_BLOCK which, op_list *out, int *found)
{
    sock_op **pp = head;
    while (*pp) {
        sock_op *op = *pp;
        if (!which || op->iosb == which) {
            *pp = op->next;
            op->st = STATUS_CANCELLED_;
            op->info = op->kind == OP_SEND || op->kind == OP_RECV ? op->done : 0;
            list_add(out, op);
            (*found)++;
        } else pp = &op->next;
    }
}

void wb_sock_destroy(wb_object *file)
{
    op_list done = { 0, 0 };
    int found = 0;
    pthread_mutex_lock(&sock_lock);
    struct wb_sock *s = file->u.file.sock;
    file->u.file.sock = NULL;
    file->u.file.fd = -1;
    if (s) {
        uint32_t slot = s->slot, gen = s->gen;
        table[s->slot] = NULL;
        table_gen[s->slot]++;
        if (s->fd >= 0) { epoll_ctl(epfd, EPOLL_CTL_DEL, s->fd, NULL); close(s->fd); }
        cancel_list(&s->rq, NULL, &done, &found);
        cancel_list(&s->wq, NULL, &done, &found);
        if (polls) {
            poll_cancel(slot, gen, NULL, &done, &found);   /* issued on this AFD handle */
            poll_scan(slot, gen, &done);                   /* watching it: AFD_POLL_LOCAL_CLOSE */
        }
    }
    pthread_mutex_unlock(&sock_lock);
    deliver_all(&done);
    if (s) {
        if (s->ev_event) wb_obj_release(s->ev_event);
        free(s);
    }
}

NTSTATUS wb_sock_cancel(wb_object *file, PIO_STATUS_BLOCK which)
{
    op_list done = { 0, 0 };
    int found = 0;
    pthread_mutex_lock(&sock_lock);
    struct wb_sock *s = file->u.file.sock;
    if (s) {
        cancel_list(&s->rq, which, &done, &found);
        cancel_list(&s->wq, which, &done, &found);
        if (polls) poll_cancel(s->slot, s->gen, which, &done, &found);
        if (found && (s->state & WB_AFD_STATE_CONNECTING) && !s->wq) {
            /* an abandoned connect: the socket can no longer be used, like on Windows */
        }
    }
    pthread_mutex_unlock(&sock_lock);
    deliver_all(&done);
    return found ? STATUS_SUCCESS : STATUS_NOT_FOUND_;
}

NTSTATUS wb_NtCancelIoFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock)
{
    if (!IoStatusBlock) return STATUS_ACCESS_VIOLATION;
    NTSTATUS st;
    wb_object *o = wb_handle_ref(FileHandle, WB_OBJ_FILE, &st);
    if (!o) return st;
    if (o->u.file.sock) wb_sock_cancel(o, NULL);
    else if (o->u.file.npipe) wb_pipe_cancel(o, NULL);
    wb_obj_release(o);
    IoStatusBlock->u.Status = STATUS_SUCCESS;
    IoStatusBlock->Information = 0;
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtCancelIoFileEx(HANDLE FileHandle, PIO_STATUS_BLOCK IoRequestToCancel, PIO_STATUS_BLOCK IoStatusBlock)
{
    if (!IoStatusBlock) return STATUS_ACCESS_VIOLATION;
    NTSTATUS st;
    wb_object *o = wb_handle_ref(FileHandle, WB_OBJ_FILE, &st);
    if (!o) return st;
    st = o->u.file.sock ? wb_sock_cancel(o, IoRequestToCancel) :
         o->u.file.npipe ? wb_pipe_cancel(o, IoRequestToCancel) : STATUS_NOT_FOUND_;
    wb_obj_release(o);
    IoStatusBlock->u.Status = st;
    IoStatusBlock->Information = 0;
    return st;
}

/* ---- issuing an operation that may pend ----
 * Called with sock_lock held and the file referenced; drops both. */

static NTSTATUS op_setup(wb_object *file, sock_op *op, HANDLE event, PVOID apc_ctx, int async, PIO_STATUS_BLOCK iosb,
                         wb_object **wait_ev)
{
    op->iosb = iosb;
    op->apc_ctx = apc_ctx;
    *wait_ev = NULL;
    if (event) {
        NTSTATUS st;
        op->event = wb_handle_ref(event, WB_OBJ_EVENT, &st);
        if (!op->event) return st;
        if (op->event->sid > 0) wb_NtResetEvent(event, NULL);
        else wb_event_signal(op->event, 0);
    } else if (!apc_ctx && !async) {                 /* a blocking call: the host waits */
        wb_object *ev = wb_obj_new(WB_OBJ_EVENT);
        if (!ev) return STATUS_NO_MEMORY;
        ev->u.event.manual = 1;
        op->event = ev;
        wb_obj_ref(ev);
        *wait_ev = ev;
    }
    if (file->u.file.cport) {
        op->port = file->u.file.cport;
        wb_obj_ref(op->port);
        op->key = file->u.file.ckey;
    }
    return STATUS_SUCCESS;
}

/* wait for a blocking call; timeout_ms 0 = none */
/* cancel by table position: the waiting thread holds no reference on the
 * file, so closing the socket from another thread wakes it (as on Windows) */
static int cancel_slot(uint32_t slot, uint32_t gen, PIO_STATUS_BLOCK iosb)
{
    op_list done = { 0, 0 };
    int found = 0;
    pthread_mutex_lock(&sock_lock);
    if (slot < table_cap && table[slot] && table_gen[slot] == gen) {
        cancel_list(&table[slot]->rq, iosb, &done, &found);
        cancel_list(&table[slot]->wq, iosb, &done, &found);
    }
    pthread_mutex_unlock(&sock_lock);
    deliver_all(&done);
    return found;
}

static NTSTATUS op_wait(uint32_t slot, uint32_t gen, wb_object *ev, PIO_STATUS_BLOCK iosb, ULONG timeout_ms)
{
    struct timespec dl, *pdl = NULL;
    if (timeout_ms) {
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += timeout_ms / 1000;
        dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
        if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
        pdl = &dl;
    }
    int timed_out = 0;
    if (!wb_event_wait(ev, pdl)) {
        timed_out = cancel_slot(slot, gen, iosb);
        wb_event_wait(ev, NULL);
    }
    wb_obj_release(ev);
    NTSTATUS st = __atomic_load_n(&iosb->u.Status, __ATOMIC_ACQUIRE);
    if (timed_out) {
        st = WB_STATUS_WSA(WSAETIMEDOUT);
        iosb->u.Status = st;
    }
    return st;
}

/* lock held on entry, released here */
static NTSTATUS op_issue(wb_object *file, struct wb_sock *s, sock_op *op, wb_object *wait_ev, int async,
                         ULONG timeout_ms)
{
    sock_op **queue = (op->kind == OP_RECV || op->kind == OP_ACCEPT) ? &s->rq : &s->wq;
    int r = 0;
    if (!*queue) {
        switch (op->kind) {
        case OP_RECV:   r = try_recv(s, op); break;
        case OP_SEND:   r = (s->state & WB_AFD_STATE_CONNECTING) ? 0 : try_send(s, op); break;
        case OP_ACCEPT: r = try_accept(s, op); break;
        case OP_CONNECT:
            r = !(s->state & WB_AFD_STATE_CONNECTING);
            if (r) {
                op->st = s->connect_err ? errno_to_status(s->connect_err) : STATUS_SUCCESS;
                connect_send(s, op);
            }
            /* Windows: a non-blocking stream connect always reports WSAEWOULDBLOCK, even when
               done; a datagram connect only sets the peer and succeeds at once */
            if (r && !async && s->type == 1 && (s->state & WB_AFD_STATE_NONBLOCK) && op->st == STATUS_SUCCESS)
                r = 0;
            break;
        }
    }
    if (r == 1) {
        ev_update(s);
        pthread_mutex_unlock(&sock_lock);
        ULONG cflags = file->u.file.cflags;
        NTSTATUS st = op->st;
        if (wait_ev) wb_obj_release(wait_ev);
        deliver(op, 1, cflags);
        wb_obj_release(file);
        return st;
    }
    if (r == 2) {                                     /* AcceptEx now waits on the new socket */
        PIO_STATUS_BLOCK iosb = op->iosb;             /* op belongs to the new socket now */
        __atomic_store_n(&iosb->u.Status, STATUS_PENDING, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&sock_lock);
        NTSTATUS st = STATUS_PENDING;
        if (wait_ev) {
            wb_event_wait(wait_ev, NULL);
            wb_obj_release(wait_ev);
            st = __atomic_load_n(&iosb->u.Status, __ATOMIC_ACQUIRE);
        }
        wb_obj_release(file);
        return st;
    }
    if (!async && (s->state & WB_AFD_STATE_NONBLOCK)) {   /* WSAEWOULDBLOCK */
        if (op->kind == OP_SEND && op->done) {             /* a partial send on a non-blocking socket */
            op->st = STATUS_SUCCESS;
            op->info = op->done;
            pthread_mutex_unlock(&sock_lock);
            if (wait_ev) wb_obj_release(wait_ev);
            NTSTATUS st = op->st;
            deliver(op, 1, file->u.file.cflags);
            wb_obj_release(file);
            return st;
        }
        ev_update(s);
        pthread_mutex_unlock(&sock_lock);
        if (wait_ev) wb_obj_release(wait_ev);
        if (op->iosb) { op->iosb->u.Status = STATUS_DEVICE_NOT_READY; op->iosb->Information = 0; }
        op_free(op);
        wb_obj_release(file);
        return STATUS_DEVICE_NOT_READY;
    }
    op->next = NULL;
    while (*queue) queue = &(*queue)->next;
    *queue = op;
    PIO_STATUS_BLOCK iosb = op->iosb;
    __atomic_store_n(&iosb->u.Status, STATUS_PENDING, __ATOMIC_RELEASE);
    ev_update(s);
    uint32_t slot = s->slot, gen = s->gen;
    pthread_mutex_unlock(&sock_lock);
    if (wait_ev) {
        wb_obj_release(file);
        return op_wait(slot, gen, wait_ev, iosb, timeout_ms);
    }
    wb_obj_release(file);
    return STATUS_PENDING;
}

NTSTATUS wb_sock_io(wb_object *file, HANDLE event, PVOID apc_ctx, PIO_STATUS_BLOCK iosb,
                    void *buf, ULONG len, int is_write)
{
    /* the caller's reference is ours: op_issue drops it before a blocking wait */
    sock_op *op = calloc(1, sizeof *op);
    if (!op) { wb_obj_release(file); return STATUS_NO_MEMORY; }
    op->kind = is_write ? OP_SEND : OP_RECV;
    op->bufs = malloc(sizeof *op->bufs);
    if (!op->bufs) { free(op); wb_obj_release(file); return STATUS_NO_MEMORY; }
    op->bufs[0].len = len;
    op->bufs[0].buf = buf;
    op->count = 1;
    wb_object *wait_ev;
    NTSTATUS st = op_setup(file, op, event, apc_ctx, 0, iosb, &wait_ev);
    if (!NT_SUCCESS(st)) { op_free(op); wb_obj_release(file); return st; }
    pthread_mutex_lock(&sock_lock);
    struct wb_sock *s = file->u.file.sock;
    if (!s || s->fd < 0) {
        pthread_mutex_unlock(&sock_lock);
        if (wait_ev) wb_obj_release(wait_ev);
        op_free(op);
        wb_obj_release(file);
        return STATUS_INVALID_CONNECTION;
    }
    return op_issue(file, s, op, wait_ev, apc_ctx != NULL || event != NULL,
                    is_write ? s->sndtimeo : s->rcvtimeo);
}

/* ---- socket options ---- */

enum { OPT_INT = 1, OPT_IGNORE, OPT_ZERO };
typedef struct { int wl, wn, ll, ln, kind; } optmap;
static const optmap opts[] = {
    { 0xffff, 0x0004, SOL_SOCKET, SO_REUSEADDR, 0 },          /* special: remembered */
    { 0xffff, 0x0008, SOL_SOCKET, SO_KEEPALIVE, OPT_INT },
    { 0xffff, 0x0020, SOL_SOCKET, SO_BROADCAST, OPT_INT },
    { 0xffff, 0x0100, SOL_SOCKET, SO_OOBINLINE, OPT_INT },
    { 0xffff, 0x1001, SOL_SOCKET, SO_SNDBUF, OPT_INT },
    { 0xffff, 0x1002, SOL_SOCKET, SO_RCVBUF, OPT_INT },
    { 0xffff, 0x1003, SOL_SOCKET, SO_SNDLOWAT, OPT_INT },
    { 0xffff, 0x1004, SOL_SOCKET, SO_RCVLOWAT, OPT_INT },
    { 0xffff, 0x0001, 0, 0, OPT_IGNORE },                     /* SO_DEBUG */
    { 0xffff, 0x0010, 0, 0, OPT_IGNORE },                     /* SO_DONTROUTE */
    { 0xffff, 0x3002, 0, 0, OPT_IGNORE },                     /* SO_CONDITIONAL_ACCEPT */
    { 0xffff, 0x3005, 0, 0, OPT_IGNORE },                     /* SO_RANDOMIZE_PORT */
    { 0xffff, 0x3006, 0, 0, OPT_IGNORE },                     /* SO_PORT_SCALABILITY */
    { 0xffff, 0x3007, 0, 0, OPT_IGNORE },                     /* SO_REUSE_UNICASTPORT */
    { 0xffff, 0x700B, 0, 0, OPT_IGNORE },                     /* SO_UPDATE_ACCEPT_CONTEXT */
    { 0xffff, 0x7010, 0, 0, OPT_IGNORE },                     /* SO_UPDATE_CONNECT_CONTEXT */
    { 0xffff, 0x2001, 0, 0, OPT_ZERO },                       /* SO_GROUP_ID */
    { 0xffff, 0x2002, 0, 0, OPT_ZERO },                       /* SO_GROUP_PRIORITY */
    { 6, 1,  IPPROTO_TCP, TCP_NODELAY, OPT_INT },
    { 6, 2,  0, 0, OPT_IGNORE },                              /* TCP_EXPEDITED_1122 */
    { 6, 3,  IPPROTO_TCP, TCP_KEEPIDLE, OPT_INT },            /* TCP_KEEPALIVE (seconds) */
    { 6, 4,  IPPROTO_TCP, TCP_MAXSEG, OPT_INT },
    { 6, 5,  0, 0, OPT_IGNORE },                              /* TCP_MAXRT */
    { 6, 15, IPPROTO_TCP, TCP_FASTOPEN, OPT_IGNORE },
    { 6, 16, IPPROTO_TCP, TCP_KEEPCNT, OPT_INT },
    { 6, 17, IPPROTO_TCP, TCP_KEEPINTVL, OPT_INT },
    { 6, 18, 0, 0, OPT_IGNORE },                              /* TCP_FAIL_CONNECT_ON_ICMP_ERROR */
    { 0, 1,  IPPROTO_IP, IP_OPTIONS, OPT_INT },
    { 0, 2,  IPPROTO_IP, IP_HDRINCL, OPT_INT },
    { 0, 3,  IPPROTO_IP, IP_TOS, OPT_INT },
    { 0, 4,  IPPROTO_IP, IP_TTL, OPT_INT },
    { 0, 9,  IPPROTO_IP, IP_MULTICAST_IF, 0 },                /* raw bytes (IN_ADDR) */
    { 0, 10, IPPROTO_IP, IP_MULTICAST_TTL, OPT_INT },
    { 0, 11, IPPROTO_IP, IP_MULTICAST_LOOP, OPT_INT },
    { 0, 12, IPPROTO_IP, IP_ADD_MEMBERSHIP, 0 },
    { 0, 13, IPPROTO_IP, IP_DROP_MEMBERSHIP, 0 },
    { 0, 19, IPPROTO_IP, IP_PKTINFO, OPT_INT },
    { 0, 31, 0, 0, OPT_IGNORE },                              /* IP_UNICAST_IF */
    { 0, 73, IPPROTO_IP, IP_MTU, OPT_INT },
    { 41, 4,  IPPROTO_IPV6, IPV6_UNICAST_HOPS, OPT_INT },
    { 41, 9,  IPPROTO_IPV6, IPV6_MULTICAST_IF, OPT_INT },
    { 41, 10, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, OPT_INT },
    { 41, 11, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, OPT_INT },
    { 41, 12, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, 0 },
    { 41, 13, IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP, 0 },
    { 41, 14, IPPROTO_IPV6, IPV6_DONTFRAG, OPT_INT },
    { 41, 19, IPPROTO_IPV6, IPV6_RECVPKTINFO, OPT_INT },
    { 41, 27, IPPROTO_IPV6, IPV6_V6ONLY, OPT_INT },
    { 41, 31, 0, 0, OPT_IGNORE },                             /* IPV6_UNICAST_IF */
    { 41, 72, IPPROTO_IPV6, IPV6_MTU, OPT_INT },
    { 17, 1, 0, 0, OPT_IGNORE },                              /* UDP_NOCHECKSUM */
    { 17, 2, 0, 0, OPT_ZERO },                                /* UDP_SEND_MSG_SIZE */
    { 17, 3, 0, 0, OPT_ZERO },                                /* UDP_RECV_MAX_COALESCED_SIZE */
};

static int opt_get_int(const void *v, ULONG len, int *out)
{
    if (len >= 4) { memcpy(out, v, 4); return 0; }
    if (len >= 1) { *out = *(const uint8_t *)v; return 0; }
    return -1;
}

static NTSTATUS set_opt(struct wb_sock *s, int level, int name, const void *val, ULONG len)
{
    int v;
    if (level == 0xffff) {
        switch (name) {
        case 0x1005: case 0x1006:                     /* SO_SNDTIMEO, SO_RCVTIMEO (ms) */
            if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
            if (name == 0x1005) s->sndtimeo = (ULONG)v; else s->rcvtimeo = (ULONG)v;
            return STATUS_SUCCESS;
        case 0x0004:                                  /* SO_REUSEADDR */
            if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
            s->reuse = v != 0;
            if (s->type != 1 || v) {                  /* stream sockets always have it (TIME_WAIT like Windows) */
                setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &v, sizeof v);
                if (s->type == 2) setsockopt(s->fd, SOL_SOCKET, SO_REUSEPORT, &v, sizeof v);
            }
            return STATUS_SUCCESS;
        case (int)0xFFFFFFFB:                         /* SO_EXCLUSIVEADDRUSE */
            if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
            s->exclusive = v != 0;
            return STATUS_SUCCESS;
        case 0x0080: {                                /* SO_LINGER {u_short onoff, linger} */
            if (len < 4) return STATUS_ACCESS_VIOLATION;
            struct linger l = { ((const uint16_t *)val)[0] != 0, ((const uint16_t *)val)[1] };
            return setsockopt(s->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l) ? errno_to_status(errno) : STATUS_SUCCESS;
        }
        case (int)0xFFFFFF7F: {                       /* SO_DONTLINGER */
            if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
            struct linger l = { !v, 0 };
            return setsockopt(s->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l) ? errno_to_status(errno) : STATUS_SUCCESS;
        }
        }
    }
    if ((level == 0 || level == 41) && name == 71) {  /* IP(V6)_MTU_DISCOVER: Windows NOT_SET 0, DO 1, DONT 2, PROBE 3 */
        if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
        int lv = v == 1 ? IP_PMTUDISC_DO : v == 2 ? IP_PMTUDISC_DONT : v == 3 ? IP_PMTUDISC_PROBE : IP_PMTUDISC_WANT;
        int r = level == 0 ? setsockopt(s->fd, IPPROTO_IP, IP_MTU_DISCOVER, &lv, sizeof lv)
                           : setsockopt(s->fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &lv, sizeof lv);
        return r ? errno_to_status(errno) : STATUS_SUCCESS;
    }
    if (level == 0 && name == 14) {                   /* IP_DONTFRAGMENT */
        if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
        int lv = v ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
        return setsockopt(s->fd, IPPROTO_IP, IP_MTU_DISCOVER, &lv, sizeof lv) ? errno_to_status(errno) : STATUS_SUCCESS;
    }
    for (size_t i = 0; i < sizeof opts / sizeof *opts; i++) {
        const optmap *m = &opts[i];
        if (m->wl != level || m->wn != name) continue;
        if (m->kind == OPT_IGNORE || m->kind == OPT_ZERO) return STATUS_SUCCESS;
        if (m->kind == OPT_INT) {
            if (opt_get_int(val, len, &v)) return STATUS_ACCESS_VIOLATION;
            return setsockopt(s->fd, m->ll, m->ln, &v, sizeof v) ? errno_to_status(errno) : STATUS_SUCCESS;
        }
        return setsockopt(s->fd, m->ll, m->ln, val, len) ? errno_to_status(errno) : STATUS_SUCCESS;
    }
    return WB_STATUS_WSA(WSAENOPROTOOPT);
}

static NTSTATUS get_opt(struct wb_sock *s, int level, int name, void *out, ULONG cap, ULONG *got)
{
    int v = 0;
    socklen_t l = sizeof v;
    if (cap < 1) return STATUS_ACCESS_VIOLATION;
    if (level == 0xffff) {
        switch (name) {
        case 0x1005: v = (int)s->sndtimeo; goto put;
        case 0x1006: v = (int)s->rcvtimeo; goto put;
        case 0x0004: v = s->reuse; goto put;
        case (int)0xFFFFFFFB: v = s->exclusive; goto put;
        case 0x0002: v = (s->state & WB_AFD_STATE_LISTENING) != 0; goto put;   /* SO_ACCEPTCONN */
        case 0x1008: v = s->type; goto put;                                    /* SO_TYPE */
        case 0x1007:                                                           /* SO_ERROR */
            if (s->fd >= 0) getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &v, &l);
            if (!v && s->connect_err) v = s->connect_err;
            v = errno_to_wsa(v);
            goto put;
        case 0x2003: v = s->type == 1 ? 0x7FFFFFFF : 65507; goto put;          /* SO_MAX_MSG_SIZE */
        case 0x700C:                                                           /* SO_CONNECT_TIME */
            if (s->state & WB_AFD_STATE_CONNECTED) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                v = (int)(now.tv_sec - s->connected_at.tv_sec);
            } else v = -1;
            goto put;
        case 0x0080: {
            struct linger lg = { 0, 0 };
            socklen_t ll = sizeof lg;
            if (cap < 4) return STATUS_ACCESS_VIOLATION;
            getsockopt(s->fd, SOL_SOCKET, SO_LINGER, &lg, &ll);
            ((uint16_t *)out)[0] = (uint16_t)lg.l_onoff;
            ((uint16_t *)out)[1] = (uint16_t)lg.l_linger;
            *got = 4;
            return STATUS_SUCCESS;
        }
        case (int)0xFFFFFF7F: {
            struct linger lg = { 0, 0 };
            socklen_t ll = sizeof lg;
            getsockopt(s->fd, SOL_SOCKET, SO_LINGER, &lg, &ll);
            v = !lg.l_onoff;
            goto put;
        }
        }
    }
    if ((level == 0 && name == 14) || ((level == 0 || level == 41) && name == 71)) {
        int lv = 0;
        if (level == 0) getsockopt(s->fd, IPPROTO_IP, IP_MTU_DISCOVER, &lv, &l);
        else getsockopt(s->fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &lv, &l);
        if (name == 14) v = lv == IP_PMTUDISC_DO;
        else v = lv == IP_PMTUDISC_DO ? 1 : lv == IP_PMTUDISC_DONT ? 2 : lv == IP_PMTUDISC_PROBE ? 3 : 0;
        goto put;
    }
    for (size_t i = 0; i < sizeof opts / sizeof *opts; i++) {
        const optmap *m = &opts[i];
        if (m->wl != level || m->wn != name) continue;
        if (m->kind == OPT_IGNORE || m->kind == OPT_ZERO) { v = 0; goto put; }
        if (m->kind == OPT_INT) {
            if (getsockopt(s->fd, m->ll, m->ln, &v, &l)) return errno_to_status(errno);
            goto put;
        }
        socklen_t rl = cap;
        if (getsockopt(s->fd, m->ll, m->ln, out, &rl)) return errno_to_status(errno);
        *got = rl;
        return STATUS_SUCCESS;
    }
    return WB_STATUS_WSA(WSAENOPROTOOPT);
put:
    if (cap >= 4) { memcpy(out, &v, 4); *got = 4; }
    else { *(uint8_t *)out = (uint8_t)v; *got = 1; }
    return STATUS_SUCCESS;
}

/* ---- the ioctls ---- */

static NTSTATUS do_create(struct wb_sock *s, const wb_afd_create *c)
{
    if (s->fd >= 0) return STATUS_INVALID_PARAMETER;
    int fam = c->family == W_AF_INET ? AF_INET : c->family == W_AF_INET6 ? AF_INET6 : -1;
    if (fam < 0) return WB_STATUS_WSA(WSAEAFNOSUPPORT);
    int type = c->type, proto = c->protocol;
    if (type < 1 || type > 5) return WB_STATUS_WSA(WSAESOCKTNOSUPPORT);
    int fd = socket(fam, type | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
    if (fd < 0 && type == 3 && proto == 1 && errno == EPERM)      /* raw ICMP: fall back to a ping socket */
        fd = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0) return errno == EINVAL ? WB_STATUS_WSA(WSAESOCKTNOSUPPORT) : errno_to_status(errno);
    int one = 1;
    if (fam == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);   /* Windows default */
    if (type == 1) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    s->fd = fd;
    s->family = c->family;
    s->type = type;
    if (!proto) proto = type == 1 ? 6 : type == 2 ? 17 : 0;
    s->protocol = proto;
    watch(s);
    return STATUS_SUCCESS;
}

static NTSTATUS do_bind(struct wb_object *file, struct wb_sock *s, const void *in, ULONG in_len,
                        void *out, ULONG out_len, ULONG_PTR *info)
{
    struct sockaddr_storage a;
    socklen_t al;
    int r = addr_from_win(in, in_len, &a, &al);
    if (r) return r == -EFAULT ? STATUS_ACCESS_VIOLATION : WB_STATUS_WSA(WSAEAFNOSUPPORT);
    if (s->state & WB_AFD_STATE_BOUND) return STATUS_INVALID_PARAMETER;
    int br = bind(s->fd, (struct sockaddr *)&a, al);
    if (s->type == 2 && sock_trace()) { int e = br < 0 ? errno : 0; trace_addr("bind", s->fd, &a, br, e); errno = e; }
    if (br < 0) return errno_to_status(errno);
    s->state |= WB_AFD_STATE_BOUND;
    (void)file;
    if (out && out_len >= 16) {
        struct sockaddr_storage b;
        socklen_t bl = sizeof b;
        getsockname(s->fd, (struct sockaddr *)&b, &bl);
        uint8_t w[28];
        ULONG wl = addr_to_win(&b, w);
        memcpy(out, w, wl < out_len ? wl : out_len);
        *info = wl;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS do_getname(struct wb_sock *s, int peer, void *out, ULONG out_len, ULONG_PTR *info)
{
    struct sockaddr_storage a;
    socklen_t al = sizeof a;
    if (!peer && !(s->state & (WB_AFD_STATE_BOUND | WB_AFD_STATE_CONNECTED | WB_AFD_STATE_CONNECTING)))
        return STATUS_INVALID_PARAMETER;              /* WSAEINVAL: not bound */
    if ((peer ? getpeername(s->fd, (struct sockaddr *)&a, &al) : getsockname(s->fd, (struct sockaddr *)&a, &al)) < 0)
        return errno_to_status(errno);
    uint8_t w[28];
    ULONG wl = addr_to_win(&a, w);
    if (out_len < wl) return STATUS_ACCESS_VIOLATION;   /* WSAEFAULT */
    memcpy(out, w, wl);
    *info = wl;
    return STATUS_SUCCESS;
}

/* IOCTL_AFD_POLL on any \Device\Afd handle (the file referenced here is
 * dropped). Pends until a watched socket is in one of the asked states;
 * completes like the other operations (IOSB, event, completion port). A
 * timeout of 0 answers at once; other finite timeouts are kept only by a
 * blocking call (mio and libuv pass the largest value: none). */
static NTSTATUS afd_poll(wb_object *file, HANDLE event, PVOID apc_ctx, PIO_STATUS_BLOCK iosb,
                         const void *in, ULONG in_len, void *out, ULONG out_len)
{
    const afd_poll_info *pi = in;
    if (!pi || in_len < offsetof(afd_poll_info, h)) { wb_obj_release(file); return STATUS_INVALID_PARAMETER; }
    ULONG n = pi->count;
    if (!n || n > 4096 || in_len < AFD_POLL_SIZE(n) || !out || out_len < AFD_POLL_SIZE(n)) {
        wb_obj_release(file);
        return STATUS_INVALID_PARAMETER;
    }
    LARGE_INTEGER timeout = pi->timeout;
    sock_op *op = calloc(1, sizeof *op);
    if (op) op->ph = calloc(n, sizeof *op->ph);
    if (!op || !op->ph) { if (op) op_free(op); wb_obj_release(file); return STATUS_NO_MEMORY; }
    op->kind = OP_POLL;
    op->pn = n;
    op->poll = out;
    for (ULONG i = 0; i < n; i++) {                  /* read all of the input before writing the output */
        NTSTATUS hs;
        op->ph[i].handle = pi->h[i].handle;
        op->ph[i].events = pi->h[i].events;
        wb_object *t = wb_handle_ref(pi->h[i].handle, WB_OBJ_FILE, &hs);
        pthread_mutex_lock(&sock_lock);
        if (t && t->u.file.sock) { op->ph[i].slot = t->u.file.sock->slot; op->ph[i].gen = t->u.file.sock->gen; }
        pthread_mutex_unlock(&sock_lock);
        if (t) wb_obj_release(t);
    }
    wb_object *wait_ev;
    NTSTATUS st = op_setup(file, op, event, apc_ctx, 0, iosb, &wait_ev);
    if (!NT_SUCCESS(st)) { op_free(op); wb_obj_release(file); return st; }

    pthread_mutex_lock(&sock_lock);
    struct wb_sock *owner = file->u.file.sock;
    if (owner) { op->owner_slot = owner->slot; op->owner_gen = owner->gen; }
    if (!owner || poll_try(op, timeout.QuadPart == 0)) {
        if (!owner) { op->st = STATUS_INVALID_HANDLE; op->info = 0; }
        pthread_mutex_unlock(&sock_lock);
        st = op->st;
        if (wait_ev) wb_obj_release(wait_ev);
        deliver(op, 1, file->u.file.cflags);
        wb_obj_release(file);
        return st;
    }
    op->next = polls;
    polls = op;
    __atomic_store_n(&iosb->u.Status, STATUS_PENDING, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&sock_lock);
    wb_obj_release(file);
    if (!wait_ev) return STATUS_PENDING;

    /* a blocking call: wait here, then answer "nothing ready" at the timeout */
    struct timespec dl;
    int has_dl = timeout.QuadPart != INT64_MAX && wb_timeout_deadline(&timeout, &dl);
    if (!wb_event_wait(wait_ev, has_dl ? &dl : NULL)) {
        op_list done = { 0, 0 };
        pthread_mutex_lock(&sock_lock);
        for (sock_op **pp = &polls; *pp; pp = &(*pp)->next)
            if (*pp == op) {
                *pp = op->next;
                poll_try(op, 1);
                list_add(&done, op);
                break;
            }
        pthread_mutex_unlock(&sock_lock);
        deliver_all(&done);
        wb_event_wait(wait_ev, NULL);
    }
    wb_obj_release(wait_ev);
    return __atomic_load_n(&iosb->u.Status, __ATOMIC_ACQUIRE);
}

NTSTATUS wb_NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                  PIO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer,
                                  ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength)
{
    if (!IoStatusBlock) return STATUS_ACCESS_VIOLATION;
    if (ApcRoutine) {                                 /* no user APCs yet */
        if (getenv("WB_DEBUG")) fprintf(stderr, "winbridge: afd ioctl %#x with an APC routine\n", (unsigned)IoControlCode);
        return STATUS_NOT_IMPLEMENTED;
    }
    NTSTATUS st;
    wb_object *file = wb_handle_ref(FileHandle, WB_OBJ_FILE, &st);
    if (!file) return st;
    if (!file->u.file.sock) { wb_obj_release(file); return STATUS_INVALID_DEVICE_REQUEST; }
    if (IoControlCode == AFD_IOCTL_POLL)
        return afd_poll(file, Event, ApcContext, IoStatusBlock, InputBuffer, InputBufferLength,
                        OutputBuffer, OutputBufferLength);

    /* operations that may pend */
    if (IoControlCode == WB_AFD_RECV || IoControlCode == WB_AFD_SEND ||
        IoControlCode == WB_AFD_ACCEPT || IoControlCode == WB_AFD_CONNECT) {
        sock_op *op = calloc(1, sizeof *op);
        if (!op) { wb_obj_release(file); return STATUS_NO_MEMORY; }
        ULONG flags = 0;
        st = STATUS_SUCCESS;
        if (IoControlCode == WB_AFD_RECV || IoControlCode == WB_AFD_SEND) {
            const wb_afd_xfer *x = InputBuffer;
            if (!x || InputBufferLength < sizeof *x || (x->count && !x->bufs)) st = STATUS_ACCESS_VIOLATION;
            else {
                op->kind = IoControlCode == WB_AFD_RECV ? OP_RECV : OP_SEND;
                op->count = x->count;
                op->bufs = malloc((x->count ? x->count : 1) * sizeof *op->bufs);
                if (!op->bufs) st = STATUS_NO_MEMORY;
                else if (x->count) memcpy(op->bufs, x->bufs, x->count * sizeof *op->bufs);
                flags = x->flags;
                op->flags = x->flags & ~WB_AFD_ASYNC;
                if (op->kind == OP_RECV) {
                    op->addr = x->addr;
                    op->addr_len = x->addr_len;
                    op->out_flags = x->out_flags;
                    op->control = x->control;
                    op->control_len = x->control_len;
                } else if (x->addr && x->addr_len) {
                    int r = addr_from_win(x->addr, (ULONG)*x->addr_len, &op->dest, &op->dest_len);
                    if (r) st = r == -EFAULT ? STATUS_ACCESS_VIOLATION : WB_STATUS_WSA(WSAEAFNOSUPPORT);
                }
            }
        } else if (IoControlCode == WB_AFD_ACCEPT) {
            const wb_afd_accept *a = InputBuffer;
            if (!a || InputBufferLength < sizeof *a) st = STATUS_ACCESS_VIOLATION;
            else {
                op->kind = OP_ACCEPT;
                op->acc = *a;
                flags = a->flags;
                op->target = wb_handle_ref(a->target, WB_OBJ_FILE, &st);
                if (op->target && !op->target->u.file.sock) st = WB_STATUS_WSA(WSAENOTSOCK);
            }
        } else {
            const wb_afd_connect *c = InputBuffer;
            if (!c || InputBufferLength < sizeof *c) st = STATUS_ACCESS_VIOLATION;
            else {
                op->kind = OP_CONNECT;
                flags = c->flags;
                if (c->send_buf && c->send_len) {
                    op->bufs = malloc(sizeof *op->bufs);
                    if (op->bufs) { op->bufs[0].buf = (char *)c->send_buf; op->bufs[0].len = c->send_len; op->count = 1; }
                }
            }
        }
        if (!NT_SUCCESS(st)) { op_free(op); wb_obj_release(file); return st; }

        wb_object *wait_ev;
        st = op_setup(file, op, Event, ApcContext, (flags & WB_AFD_ASYNC) != 0, IoStatusBlock, &wait_ev);
        if (!NT_SUCCESS(st)) { op_free(op); wb_obj_release(file); return st; }
        pthread_mutex_lock(&sock_lock);
        struct wb_sock *s = file->u.file.sock;
        st = STATUS_SUCCESS;
        if (!s || s->fd < 0) st = WB_STATUS_WSA(WSAENOTSOCK);
        else if (op->kind == OP_ACCEPT && !(s->state & WB_AFD_STATE_LISTENING)) st = STATUS_INVALID_PARAMETER;
        else if (op->kind == OP_CONNECT) {
            const wb_afd_connect *c = InputBuffer;
            struct sockaddr_storage a;
            socklen_t al;
            int r = addr_from_win(c->addr, c->addr_len, &a, &al);
            if (r) st = r == -EFAULT ? STATUS_ACCESS_VIOLATION : WB_STATUS_WSA(WSAEAFNOSUPPORT);
            else if (s->state & WB_AFD_STATE_LISTENING) st = STATUS_INVALID_PARAMETER;
            else if ((s->state & WB_AFD_STATE_CONNECTED) && s->type == 1) st = STATUS_CONNECTION_ACTIVE;
            else if (s->state & WB_AFD_STATE_CONNECTING) st = WB_STATUS_WSA(WSAEALREADY);
            else if (s->type == 2 && sock_trace() && (trace_addr("connect", s->fd, &a, 0, 0), 0)) {}
            else if (connect(s->fd, (struct sockaddr *)&a, al) == 0) {
                if (a.ss_family == AF_UNSPEC) s->state &= ~WB_AFD_STATE_CONNECTED;
                else connect_finished(s, 0);
            } else if (errno == EINPROGRESS) {
                s->state |= WB_AFD_STATE_CONNECTING | WB_AFD_STATE_BOUND;
                s->connect_err = 0;
            } else st = errno_to_status(errno);
        }
        if (!NT_SUCCESS(st)) {
            pthread_mutex_unlock(&sock_lock);
            if (wait_ev) wb_obj_release(wait_ev);
            op_free(op);
            wb_obj_release(file);
            IoStatusBlock->u.Status = st;
            return st;
        }
        int async = (flags & WB_AFD_ASYNC) || Event || ApcContext;
        ULONG tmo = op->kind == OP_RECV ? s->rcvtimeo : op->kind == OP_SEND ? s->sndtimeo : 0;
        return op_issue(file, s, op, wait_ev, async, tmo);
    }

    /* immediate operations */
    ULONG_PTR info = 0;
    pthread_mutex_lock(&sock_lock);
    struct wb_sock *s = file->u.file.sock;
    st = STATUS_SUCCESS;
    if (!s) st = WB_STATUS_WSA(WSAENOTSOCK);
    else if (s->fd < 0 && IoControlCode != WB_AFD_CREATE) st = WB_STATUS_WSA(WSAENOTSOCK);
    else switch (IoControlCode) {
    case WB_AFD_CREATE:
        if (!InputBuffer || InputBufferLength < sizeof(wb_afd_create)) st = STATUS_ACCESS_VIOLATION;
        else st = do_create(s, InputBuffer);
        if (NT_SUCCESS(st)) file->u.file.fd = s->fd;
        break;
    case WB_AFD_BIND:
        st = do_bind(file, s, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, &info);
        break;
    case WB_AFD_LISTEN:
        if (!InputBuffer || InputBufferLength < 4) { st = STATUS_ACCESS_VIOLATION; break; }
        if (!(s->state & WB_AFD_STATE_BOUND) || s->type != 1) { st = STATUS_INVALID_PARAMETER; break; }
        if (s->state & WB_AFD_STATE_CONNECTED) { st = STATUS_CONNECTION_ACTIVE; break; }
        if (listen(s->fd, (int)*(ULONG *)InputBuffer > 0x7fffffff - 1 ? 4096 : (int)*(ULONG *)InputBuffer) < 0)
            st = errno_to_status(errno);
        else s->state |= WB_AFD_STATE_LISTENING;
        break;
    case WB_AFD_SHUTDOWN: {
        if (!InputBuffer || InputBufferLength < 4) { st = STATUS_ACCESS_VIOLATION; break; }
        ULONG how = *(ULONG *)InputBuffer;
        if (how > 2) { st = STATUS_INVALID_PARAMETER; break; }
        if (shutdown(s->fd, (int)how) < 0) { st = errno_to_status(errno); break; }
        if (how != 1) s->state |= WB_AFD_STATE_SHUT_RD;
        if (how != 0) s->state |= WB_AFD_STATE_SHUT_WR;
        break;
    }
    case WB_AFD_GETSOCKOPT: {
        const wb_afd_sockopt *o = InputBuffer;
        if (!o || InputBufferLength < sizeof *o || !OutputBuffer) { st = STATUS_ACCESS_VIOLATION; break; }
        ULONG got = 0;
        st = get_opt(s, o->level, o->name, OutputBuffer, OutputBufferLength, &got);
        info = got;
        break;
    }
    case WB_AFD_SETSOCKOPT: {
        const wb_afd_sockopt *o = InputBuffer;
        if (!o || InputBufferLength < sizeof *o || InputBufferLength - sizeof *o < o->len) { st = STATUS_ACCESS_VIOLATION; break; }
        st = set_opt(s, o->level, o->name, o + 1, o->len);
        if (s->type == 2 && sock_trace())
            fprintf(stderr, "winbridge: udp fd %d setsockopt %d/%d = %d -> %#x\n", s->fd, o->level, o->name,
                    o->len >= 4 ? *(const int *)(o + 1) : -1, (unsigned)st);
        break;
    }
    case WB_AFD_GETNAME:
        if (!InputBuffer || InputBufferLength < 4 || !OutputBuffer) { st = STATUS_ACCESS_VIOLATION; break; }
        st = do_getname(s, *(ULONG *)InputBuffer != 0, OutputBuffer, OutputBufferLength, &info);
        break;
    case WB_AFD_NBIO:
        if (!InputBuffer || InputBufferLength < 4) { st = STATUS_ACCESS_VIOLATION; break; }
        if (!*(ULONG *)InputBuffer && (s->ev_mask || s->as_hwnd)) { st = STATUS_INVALID_PARAMETER; break; }
        if (*(ULONG *)InputBuffer) s->state |= WB_AFD_STATE_NONBLOCK;
        else s->state &= ~WB_AFD_STATE_NONBLOCK;
        break;
    case WB_AFD_NREAD: {
        if (!OutputBuffer || OutputBufferLength < 4) { st = STATUS_ACCESS_VIOLATION; break; }
        int n = 0;
        if (!(s->state & WB_AFD_STATE_LISTENING)) ioctl(s->fd, FIONREAD, &n);
        *(ULONG *)OutputBuffer = (ULONG)n;
        info = 4;
        break;
    }
    case WB_AFD_ATMARK: {
        if (!OutputBuffer || OutputBufferLength < 4) { st = STATUS_ACCESS_VIOLATION; break; }
        struct pollfd p = { s->fd, POLLPRI, 0 };
        *(ULONG *)OutputBuffer = !(poll(&p, 1, 0) > 0 && (p.revents & POLLPRI));
        info = 4;
        break;
    }
    case WB_AFD_EVENT_SELECT: {
        const wb_afd_event_select *e = InputBuffer;
        if (!e || InputBufferLength < sizeof *e) { st = STATUS_ACCESS_VIOLATION; break; }
        wb_object *ev = NULL;
        if (e->event && !(ev = wb_handle_ref(e->event, WB_OBJ_EVENT, &st))) break;
        if (s->ev_event) wb_obj_release(s->ev_event);
        s->ev_event = ev;
        s->as_hwnd = NULL;
        s->ev_mask = ev ? e->mask : 0;
        s->ev_enabled = FD_ALL;
        if (s->ev_mask) s->state |= WB_AFD_STATE_NONBLOCK;
        check_connect(s);
        ev_update(s);
        break;
    }
    case WB_AFD_ASYNC_SELECT: {
        const wb_afd_async_select *a = InputBuffer;
        if (!a || InputBufferLength < sizeof *a) { st = STATUS_ACCESS_VIOLATION; break; }
        if (s->ev_event) { wb_obj_release(s->ev_event); s->ev_event = NULL; }
        s->as_hwnd = a->mask ? a->hwnd : NULL;
        s->as_msg = a->msg;
        s->as_socket = a->socket;
        s->ev_mask = a->hwnd ? a->mask : 0;
        s->ev_enabled = FD_ALL;
        s->ev_pending = 0;
        s->state |= WB_AFD_STATE_NONBLOCK;
        check_connect(s);
        ev_update(s);
        break;
    }
    case WB_AFD_ENUM_EVENTS: {
        if (!OutputBuffer || OutputBufferLength < sizeof(wb_afd_events)) { st = STATUS_ACCESS_VIOLATION; break; }
        check_connect(s);
        wb_afd_events *e = OutputBuffer;
        e->events = s->ev_pending;
        for (int i = 0; i < WB_FD_MAX_EVENTS; i++) e->errors[i] = (s->ev_pending >> i) & 1 ? s->ev_err[i] : 0;
        s->ev_pending = 0;
        if (InputBuffer && InputBufferLength >= sizeof(HANDLE) && *(HANDLE *)InputBuffer)
            wb_NtResetEvent(*(HANDLE *)InputBuffer, NULL);
        info = sizeof *e;
        break;
    }
    case WB_AFD_INFO: {
        if (!OutputBuffer || OutputBufferLength < sizeof(wb_afd_info)) { st = STATUS_ACCESS_VIOLATION; break; }
        check_connect(s);
        wb_afd_info *i = OutputBuffer;
        i->family = s->family;
        i->type = s->type;
        i->protocol = s->protocol;
        i->state = s->state;
        i->rcvtimeo = s->rcvtimeo;
        i->sndtimeo = s->sndtimeo;
        i->connect_time = ~0u;
        if (s->state & WB_AFD_STATE_CONNECTED) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            i->connect_time = (ULONG)(now.tv_sec - s->connected_at.tv_sec);
        }
        info = sizeof *i;
        break;
    }
    default:
        st = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    pthread_mutex_unlock(&sock_lock);
    static int debug = -1;
    if (debug < 0) debug = getenv("WB_DEBUG") != NULL;
    if (debug && !NT_SUCCESS(st))
        fprintf(stderr, "winbridge: afd ioctl %#x failed %#x\n", (unsigned)IoControlCode, (unsigned)st);
    wb_object *ev = NULL;
    if (Event) {
        NTSTATUS es;
        ev = wb_handle_ref(Event, WB_OBJ_EVENT, &es);
    }
    wb_io_complete(file, IoStatusBlock, ev, ApcContext, st, info, 1);
    if (ev) wb_obj_release(ev);
    wb_obj_release(file);
    return st;
}

/* ---- WSAPoll / select ---- */

NTSTATUS wb_NtWbSockPoll(PVOID Entries, ULONG Count, PLARGE_INTEGER Timeout, PULONG Ready)
{
    wb_sock_pollfd *e = Entries;
    if (!Ready || (Count && !e)) return STATUS_ACCESS_VIOLATION;
    if (Count > 65536) return STATUS_INVALID_PARAMETER;
    struct pollfd *p = calloc(Count ? Count : 1, sizeof *p);
    wb_object **objs = calloc(Count ? Count : 1, sizeof *objs);
    if (!p || !objs) { free(p); free(objs); return STATUS_NO_MEMORY; }
    ULONG ready = 0;
    int immediate = 0;

    for (ULONG i = 0; i < Count; i++) {
        NTSTATUS st;
        e[i].revents = 0;
        p[i].fd = -1;
        objs[i] = wb_handle_ref((HANDLE)e[i].handle, WB_OBJ_FILE, &st);
        if (!objs[i] || !objs[i]->u.file.sock) { immediate = 1; continue; }
        short want = 0;
        if (e[i].events & WB_POLLRDNORM) want |= POLLIN;
        if (e[i].events & (WB_POLLRDBAND | WB_POLLPRI)) want |= POLLPRI;
        if (e[i].events & (WB_POLLWRNORM | WB_POLLWRBAND)) want |= POLLOUT;
        pthread_mutex_lock(&sock_lock);
        struct wb_sock *s = objs[i]->u.file.sock;
        if (s) check_connect(s);
        if (!s || s->fd < 0 || s->connect_err) immediate = 1;   /* reported below without waiting */
        else if (s->type != 1 || (s->state & (WB_AFD_STATE_CONNECTED | WB_AFD_STATE_LISTENING |
                                               WB_AFD_STATE_CONNECTING)))
            p[i].fd = s->fd;                          /* a fresh stream socket waits for nothing */
        pthread_mutex_unlock(&sock_lock);
        p[i].events = want | POLLRDHUP;
    }

    struct timespec dl, *pdl = NULL, zero = { 0, 0 };
    if (immediate) pdl = &zero;
    else if (Timeout) {
        int64_t t = Timeout->QuadPart;
        if (t >= 0) t = 0;                                /* absolute times: treat as "now" */
        t = -t;
        dl.tv_sec = t / 10000000;
        dl.tv_nsec = (t % 10000000) * 100;
        pdl = &dl;
    }
    int r;
    for (;;) {
        /* a fresh stream socket reports POLLOUT|POLLHUP on Linux: count nothing for it */
        r = ppoll(p, Count, pdl, NULL);
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    if (r < 0) r = 0;

    pthread_mutex_lock(&sock_lock);
    for (ULONG i = 0; i < Count; i++) {
        int16_t rev = 0;
        struct wb_sock *s = objs[i] ? objs[i]->u.file.sock : NULL;
        if (!s || s->fd < 0) { e[i].revents = WB_POLLNVAL; ready++; continue; }
        check_connect(s);
        short lr = p[i].revents;
        int stream = s->type == 1;
        int live = !stream || (s->state & (WB_AFD_STATE_CONNECTED | WB_AFD_STATE_LISTENING));
        if (s->connect_err) {
            rev |= WB_POLLHUP | WB_POLLERR;
            if (e[i].events & WB_POLLCONNFAIL) rev |= WB_POLLCONNFAIL;
        } else if (live) {
            if ((lr & POLLIN) && (e[i].events & WB_POLLRDNORM)) rev |= WB_POLLRDNORM;
            if ((lr & POLLPRI) && (e[i].events & (WB_POLLRDBAND | WB_POLLPRI))) rev |= WB_POLLRDBAND;
            if ((lr & POLLOUT) && (e[i].events & (WB_POLLWRNORM | WB_POLLWRBAND)) &&
                !(s->state & WB_AFD_STATE_LISTENING)) rev |= WB_POLLWRNORM;
            if (stream && (lr & (POLLHUP | POLLRDHUP)) && (s->state & WB_AFD_STATE_CONNECTED)) rev |= WB_POLLHUP;
            if (lr & POLLERR) rev |= WB_POLLERR;
        }
        e[i].revents = rev;
        if (rev) ready++;
    }
    pthread_mutex_unlock(&sock_lock);
    for (ULONG i = 0; i < Count; i++) if (objs[i]) wb_obj_release(objs[i]);
    free(p);
    free(objs);
    *Ready = ready;
    return STATUS_SUCCESS;
}
