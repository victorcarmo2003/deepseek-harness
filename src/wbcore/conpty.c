/* conpty.c - pseudo consoles (CreatePseudoConsole) on a Linux pty.
 *
 * Windows' ConPTY puts a console between a program and two pipes: what is
 * written into the input pipe is typed into the console, and the console
 * writes what the program shows into the output pipe as text with VT
 * sequences. Here the console is a Linux pseudo terminal. The pty master
 * stays in this process with two threads copying the input pipe into it and
 * its output into the output pipe; a process created with
 * PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE gets the slave as fds 0, 1 and 2 and
 * as its controlling terminal (a new session), so bash, git or a Windows
 * program's std handles all talk to a terminal, with job control, Ctrl+C
 * (0x03 in the input) and SIGWINCH on ResizePseudoConsole.
 *
 *   NtWbCreatePseudoConsole(In, Out, Size, Flags, &Console)
 *       In / Out: handles whose fds the threads read and write (duplicated:
 *       the caller may close its own); Size: COORD (cols | rows << 16)
 *   NtWbResizePseudoConsole(Console, Size)
 *   NtClose(Console) = ClosePseudoConsole: the master closes, the terminal
 *       hangs up (SIGHUP to its session), the output pipe ends.
 *
 * The slave is held open until then, as Windows keeps the console: the
 * output pipe does not end when the program exits, and a program attached
 * later still finds a terminal.
 *   NtWbReleasePseudoConsole(Console) (conpty.dll's ConptyReleasePseudoConsole,
 *       which node-pty calls once its program runs): the slave is let go,
 *       and the output pipe ends when the last program on it exits.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

struct wb_pcon {
    atomic_int refs;           /* the object and each running thread */
    int master, slave;
    int in, out;               /* the caller's pipes (our duplicates) */
    int wake;                  /* eventfd: the object is gone */
    _Atomic int released;      /* ConptyReleasePseudoConsole: ends with its last program */
};

static void pcon_put(struct wb_pcon *c)
{
    if (atomic_fetch_sub(&c->refs, 1) != 1) return;
    if (c->master >= 0) close(c->master);     /* hangs the terminal up */
    if (c->slave >= 0) close(c->slave);
    if (c->in >= 0) close(c->in);
    if (c->out >= 0) close(c->out);          /* the reader sees the end */
    if (c->wake >= 0) close(c->wake);
    free(c);
}

/* writes all of p to fd (which may be non-blocking); 0, or -1 when the
 * reader is gone or the console was closed */
static int put_all(struct wb_pcon *c, int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w > 0) { p += w; n -= (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && errno == EAGAIN) {
            struct pollfd pf[2] = { { fd, POLLOUT, 0 }, { c->wake, POLLIN, 0 } };
            if (poll(pf, 2, -1) < 0 && errno != EINTR) return -1;
            if (pf[1].revents) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

/* src -> dst until src ends, dst goes away or the console is closed */
static void pump(struct wb_pcon *c, int src, int dst, int drain_on_close)
{
    char buf[16384];
    for (;;) {
        struct pollfd pf[2] = { { src, POLLIN, 0 }, { c->wake, POLLIN, 0 } };
        if (poll(pf, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pf[1].revents) {
            /* closed: what the program wrote last still goes out */
            while (drain_on_close) {
                struct pollfd d = { src, POLLIN, 0 };
                if (poll(&d, 1, 0) <= 0 || !(d.revents & POLLIN)) break;
                ssize_t r = read(src, buf, sizeof buf);
                if (r <= 0 || put_all(c, dst, buf, (size_t)r) < 0) break;
            }
            break;
        }
        if (!pf[0].revents) continue;
        ssize_t r = read(src, buf, sizeof buf);
        if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (r <= 0) {
            /* every program of a released console is gone: the output ends, as
             * Windows' console host exits with its last client */
            if (src == c->master && atomic_load(&c->released) && c->out >= 0) { close(c->out); c->out = -1; }
            /* the input pipe ended, or (master) the terminal hung up: wait for the close */
            struct pollfd w = { c->wake, POLLIN, 0 };
            while (poll(&w, 1, -1) < 0 && errno == EINTR) {}
            break;
        }
        if (put_all(c, dst, buf, (size_t)r) < 0) {
            struct pollfd w = { c->wake, POLLIN, 0 };
            while (poll(&w, 1, -1) < 0 && errno == EINTR) {}
            break;
        }
    }
}

static void *input_thread(void *arg)
{
    struct wb_pcon *c = arg;
    pump(c, c->in, c->master, 0);
    pcon_put(c);
    return NULL;
}

static void *output_thread(void *arg)
{
    struct wb_pcon *c = arg;
    pump(c, c->master, c->out, 1);
    pcon_put(c);
    return NULL;
}

void wb_pcon_destroy(wb_object *o)
{
    struct wb_pcon *c = o->u.pcon;
    if (!c) return;
    uint64_t one = 1;
    if (write(c->wake, &one, sizeof one) < 0) {}
    pcon_put(c);
}

static int pipe_fd(HANDLE h, NTSTATUS *st)
{
    wb_object *o = wb_handle_ref(h, WB_OBJ_FILE, st);
    if (!o) return -1;
    int fd = o->u.file.fd >= 0 ? fcntl(o->u.file.fd, F_DUPFD_CLOEXEC, 3) : -1;
    if (fd < 0) *st = o->u.file.fd >= 0 ? wb_errno_to_status(errno) : STATUS_INVALID_HANDLE;
    wb_obj_release(o);
    return fd;
}

static void set_size(int fd, ULONG size)
{
    struct winsize ws = { .ws_col = (unsigned short)(size & 0xFFFF), .ws_row = (unsigned short)(size >> 16) };
    if (!ws.ws_col) ws.ws_col = 80;
    if (!ws.ws_row) ws.ws_row = 25;
    ioctl(fd, TIOCSWINSZ, &ws);
}

NTSTATUS wb_NtWbCreatePseudoConsole(HANDLE Input, HANDLE Output, ULONG Size, ULONG Flags, PHANDLE Console)
{
    (void)Flags;                                   /* PSEUDOCONSOLE_INHERIT_CURSOR: nothing to ask */
    if (!Console) return STATUS_ACCESS_VIOLATION;
    if ((Size & 0x8000) || (Size & 0x80000000u)) return STATUS_INVALID_PARAMETER;
    struct wb_pcon *c = calloc(1, sizeof *c);
    if (!c) return STATUS_NO_MEMORY;
    c->master = c->slave = c->in = c->out = c->wake = -1;
    atomic_init(&c->refs, 1);
    NTSTATUS st = STATUS_SUCCESS;
    if ((c->in = pipe_fd(Input, &st)) < 0 || (c->out = pipe_fd(Output, &st)) < 0) { pcon_put(c); return st; }

    c->master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (c->master < 0 || grantpt(c->master) || unlockpt(c->master)) { st = wb_errno_to_status(errno); pcon_put(c); return st; }
#ifdef TIOCGPTPEER
    c->slave = ioctl(c->master, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
#endif
    if (c->slave < 0) {
        char name[64];
        if (!ptsname_r(c->master, name, sizeof name)) c->slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    }
    c->wake = eventfd(0, EFD_CLOEXEC);
    if (c->slave < 0 || c->wake < 0) { st = wb_errno_to_status(errno); pcon_put(c); return st; }
    set_size(c->master, Size);

    /* a console's defaults: UTF-8, and the erase key Windows terminals send (DEL) */
    struct termios t;
    if (!tcgetattr(c->slave, &t)) {
        t.c_iflag |= IUTF8;
        t.c_cc[VERASE] = 0x7F;
        tcsetattr(c->slave, TCSANOW, &t);
    }

    pthread_attr_t pa;
    pthread_attr_init(&pa);
    pthread_attr_setdetachstate(&pa, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&pa, 128 * 1024);
    pthread_t th;
    atomic_fetch_add(&c->refs, 1);
    if (pthread_create(&th, &pa, input_thread, c)) { atomic_fetch_sub(&c->refs, 1); pthread_attr_destroy(&pa); pcon_put(c); return STATUS_NO_MEMORY; }
    atomic_fetch_add(&c->refs, 1);
    if (pthread_create(&th, &pa, output_thread, c)) {
        atomic_fetch_sub(&c->refs, 1);
        pthread_attr_destroy(&pa);
        uint64_t one = 1;
        if (write(c->wake, &one, sizeof one) < 0) {}
        pcon_put(c);
        return STATUS_NO_MEMORY;
    }
    pthread_attr_destroy(&pa);

    wb_object *o = wb_obj_new(WB_OBJ_PCON);
    if (!o) { uint64_t one = 1; if (write(c->wake, &one, sizeof one) < 0) {} pcon_put(c); return STATUS_NO_MEMORY; }
    o->u.pcon = c;
    HANDLE h;
    st = wb_handle_alloc(o, &h);
    wb_obj_release(o);
    if (NT_SUCCESS(st)) *Console = h;
    return st;
}

NTSTATUS wb_NtWbResizePseudoConsole(HANDLE Console, ULONG Size)
{
    if ((Size & 0x8000) || (Size & 0x80000000u)) return STATUS_INVALID_PARAMETER;
    NTSTATUS st;
    wb_object *o = wb_handle_ref(Console, WB_OBJ_PCON, &st);
    if (!o) return st;
    set_size(o->u.pcon->master, Size);              /* the foreground group gets SIGWINCH */
    wb_obj_release(o);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtWbReleasePseudoConsole(HANDLE Console)
{
    NTSTATUS st;
    wb_object *o = wb_handle_ref(Console, WB_OBJ_PCON, &st);
    if (!o) return st;
    struct wb_pcon *c = o->u.pcon;
    if (!atomic_exchange(&c->released, 1)) {
        /* the slave stays until wb_pcon_slave callers are done: they dup it under the object ref */
        int fd = c->slave;
        c->slave = -1;
        if (fd >= 0) close(fd);
    }
    wb_obj_release(o);
    return STATUS_SUCCESS;
}

/* the terminal for a process created on this console: a new fd on the
 * slave, or -1 with *st set */
int wb_pcon_slave(HANDLE Console, NTSTATUS *st)
{
    wb_object *o = wb_handle_ref(Console, WB_OBJ_PCON, st);
    if (!o) return -1;
    int fd = o->u.pcon->slave >= 0 ? fcntl(o->u.pcon->slave, F_DUPFD_CLOEXEC, 3) : -1;
    if (fd < 0) *st = o->u.pcon->slave >= 0 ? wb_errno_to_status(errno) : STATUS_INVALID_HANDLE;
    wb_obj_release(o);
    return fd;
}
