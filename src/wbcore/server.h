/* server.h - wbserver protocol: named objects shared between the WinBridge
 * processes of one prefix.
 *
 * Transport: SOCK_SEQPACKET on an abstract Unix socket
 *   "\0winbridge-<hash of uid + prefix path>"
 * one fixed-size request -> one fixed-size reply; a request or a reply may
 * carry one fd (SCM_RIGHTS), used for section memory.
 *
 * The server owns all object state; clients never touch it. To wait,
 * a client asks the server to try the wait atomically (WBS_TRY_WAIT) and,
 * if nothing is signaled, sleeps with futex_waitv on the generation
 * counters of the objects: one 32-bit word per object id in a memfd the
 * server hands out at connect, bumped (and futex-woken) on every change.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef WB_SERVER_H
#define WB_SERVER_H

#include "wb/nttypes.h"

#define WBS_VERSION      4
#define WBS_MAX_OBJECTS  16384          /* ids 1..MAX-1; one futex word each */
#define WBS_MAX_WAIT     64
#define WBS_NAME_MAX     260
#define WBS_INLINE_MAX   (64 * 1024)      /* larger payloads travel in a memfd */
#define WBS_PAYLOAD_MAX  (16 * 1024 * 1024)

enum wbs_type { WBS_EVENT = 1, WBS_MUTANT, WBS_SEMAPHORE, WBS_SECTION };

enum wbs_op {
    WBS_HELLO = 1,      /* a = version -> fd of the generation memfd */
    WBS_CREATE,         /* type, name, flags, a/b = initial state (+fd for sections) -> id, value (+fd) */
    WBS_OPEN,           /* type, name -> id, value (+fd for sections) */
    WBS_CLOSE,          /* ids[0] */
    WBS_EVENT_SET,      /* ids[0] -> value = previous state */
    WBS_EVENT_RESET,    /* ids[0] -> value = previous state */
    WBS_EVENT_PULSE,    /* ids[0] -> value = previous state */
    WBS_MUTANT_RELEASE, /* ids[0], tid -> value = previous count */
    WBS_SEM_RELEASE,    /* ids[0], a = count -> value = previous count */
    WBS_TRY_WAIT,       /* n, ids, flags & WAIT_ALL, tid -> index (-1: nothing signaled), abandoned */
    WBS_REG,            /* type = wbs_reg service, a = key handle in the server, ids = ULONG args,
                           payload = blobs -> id (new key), value (ResultLength), value2 (Disposition),
                           payload = output buffer */
    WBS_REG_CLOSE,      /* a = key handle in the server */
    WBS_PIPE_CREATE,    /* name, a = flags (WBS_PIPE_*), b = max instances -> id (+fd: our end) */
    WBS_PIPE_OPEN,      /* name -> id (+fd: client end) */
    WBS_PIPE_LISTEN,    /* ids[0] -> index = 1 if a client is connected */
    WBS_PIPE_DISCONNECT,/* ids[0] -> (+fd: our new end) */
    WBS_PIPE_CLOSE,     /* ids[0] */
    WBS_PIPE_PEEK,      /* name -> index = 1 if an instance is free, status NOT_FOUND if no such pipe */
    WBS_GIVE,           /* ids[0] -> value = token: one more reference kept for another process (inheritance) */
    WBS_TAKE,           /* a = token -> id, type, value/value2 (+fd for sections): that reference becomes ours */
    /* windows shared with other processes (win_remote.c) */
    WBS_WIN_SLOT,       /* -> value = this client's HWND slot (1..WBS_WIN_SLOTS-1) */
    WBS_WIN_PUBLISH,    /* a = HWND, +fd = memfd of the top-level's pixels (replaces an earlier one) */
    WBS_WIN_REMOVE,     /* a = HWND */
    WBS_WIN_QUERY,      /* a = HWND -> +fd = its pixels memfd; STATUS_INVALID_HANDLE if not published */
    WBS_WIN_NOTIFY,     /* +fd: register this client's eventfd; no fd: a = HWND -> +fd = its owner's eventfd */
    /* message-only windows found by name (FindWindowEx(HWND_MESSAGE, ...)) */
    WBS_WIN_NAME,       /* a = HWND, b = pid, tid, name = "<CLASS>\n<title>" (empty: forget it) */
    WBS_WIN_FIND,       /* name = "<CLASS>\n<title>" -> value = HWND, value2 = pid, index = tid */
    WBS_WIN_OWNER,      /* a = HWND -> value2 = pid, index = tid (named windows only) */
};
#define WBS_WIN_SLOTS 65536

/* CREATE parameters:
 *   event:     a = manual reset, b = initially signaled
 *   mutant:    a = initially owned by tid
 *   semaphore: a = initial count, b = maximum
 *   section:   a = size, b = page protection; the request carries the memory fd */

typedef struct {
    uint32_t op;
    uint32_t type;
    uint32_t flags;               /* WBS_F_* */
    uint32_t tid;
    int64_t  a, b;
    uint32_t n;
    int32_t  ids[WBS_MAX_WAIT];
    uint32_t name_len;            /* chars */
    WCHAR    name[WBS_NAME_MAX];
    uint32_t payload_len;         /* bytes after the header (or in the memfd: WBS_F_PAYLOAD_FD) */
} wbs_req;

#define WBS_F_OPEN_IF   0x1       /* create: open an existing object (STATUS_OBJECT_NAME_EXISTS) */
#define WBS_F_WAIT_ALL  0x2
#define WBS_F_PAYLOAD_FD 0x4      /* the payload is in the attached memfd */
#define WBS_F_ANON      0x8       /* create: an unnamed object (shared by inheritance only) */

/* registry services (WBS_REG type) */
enum wbs_reg { WBR_CREATE = 1, WBR_OPEN, WBR_DELETE, WBR_SET_VALUE, WBR_QUERY_VALUE, WBR_DELETE_VALUE,
               WBR_ENUM_KEY, WBR_ENUM_VALUE, WBR_QUERY_KEY, WBR_FLUSH };

/* named pipe flags (WBS_PIPE_CREATE a) */
#define WBS_PIPE_MESSAGE 0x1      /* message-type pipe: SOCK_SEQPACKET */
#define WBS_PIPE_FIRST   0x2      /* FILE_FLAG_FIRST_PIPE_INSTANCE: fail if the name exists */

typedef struct {
    NTSTATUS status;
    int32_t  id;
    int32_t  index;               /* TRY_WAIT: satisfied index, -1 if none */
    uint32_t abandoned;           /* TRY_WAIT: a mutant was abandoned by a dead process */
    int64_t  value;               /* previous state / count; section size */
    int64_t  value2;              /* section page protection; registry disposition */
    uint32_t flags;               /* WBS_F_PAYLOAD_FD */
    uint32_t payload_len;
} wbs_rsp;

/* ---- client side (server_client.c) ---- */

/* One round trip. fd_in (-1: none) is sent, not closed; *fd_out gets the
 * fd of the reply or -1 (fd_out may be NULL: a received fd is closed).
 * Returns the transport status or rsp->status. */
NTSTATUS wbs_call(const wbs_req *req, int fd_in, wbs_rsp *rsp, int *fd_out);
/* with a request payload (req->payload_len bytes) and an output buffer:
 * up to out_cap reply bytes are copied to out; rsp->payload_len has the full size */
NTSTATUS wbs_call_ex(wbs_req *req, const void *payload, int fd_in, wbs_rsp *rsp, void *out, uint32_t out_cap, int *fd_out);
/* futex word of a shared object (memfd mapped at connect) */
volatile uint32_t *wbs_gen(int id);
/* object name from OBJECT_ATTRIBUTES, without \BaseNamedObjects\, Global\, Local\ */
NTSTATUS wbs_name_from_oa(const OBJECT_ATTRIBUTES *oa, WCHAR *out, uint32_t *len);
/* drop this process's reference to a shared object */
void wbs_close(int id);
/* the socket address of the server for the current prefix */
struct sockaddr_un;
int  wbs_address(struct sockaddr_un *addr, unsigned *len);
/* message framing shared by both sides (server_client.c) */
int  wbs_msg_send(int s, void *hdr, size_t hlen, uint32_t *hflags, uint32_t *hplen,
                  const void *payload, uint32_t plen, int fd);
int  wbs_msg_recv(int s, void *hdr, size_t hlen, const uint32_t *hflags, const uint32_t *hplen,
                  void **payload, int *fd);
/* registry key handle (in the server) of this process; close it */
void wbs_reg_close(int key);

/* ---- server side (server.c) ---- */
int  wb_server_main(void);

#endif
