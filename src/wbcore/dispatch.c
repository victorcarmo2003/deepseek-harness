/* dispatch.c - service table lookup behind the gate.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wbcore.h"
#include "ntsvc_table.h"   /* generated, included exactly once */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int wb_trace;
__thread const uint64_t *wb_gate_regs;
static atomic_ulong stub_calls[WB_NTSVC_COUNT];

uint64_t wb_dispatch(uint32_t num, const uint64_t *regs, const uint64_t *stack);

/* WB_TRACE_FILE=<path>: each process writes its trace to <path>.<pid>
 * instead of stderr, which a child's parent may be reading as a pipe */
static int trace_fd(void)
{
    static int fd = -2;
    if (fd == -2) {
        const char *p = getenv("WB_TRACE_FILE");
        char name[4096];
        int f = -1;
        if (p && snprintf(name, sizeof name, "%s.%d", p, (int)getpid()) < (int)sizeof name)
            f = open(name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        fd = f >= 0 ? fcntl(f, F_DUPFD_CLOEXEC, 200) : 2;
        if (f >= 0 && fd != f) close(f);
        if (fd < 0) fd = 2;
    }
    return fd;
}

uint64_t wb_dispatch(uint32_t num, const uint64_t *regs, const uint64_t *stack)
{
    if (num >= WB_NTSVC_COUNT) {
        if (wb_trace) fprintf(stderr, "[gate] invalid service %u\n", num);
        return (uint32_t)STATUS_INVALID_SYSTEM_SERVICE;
    }
    const wb_ntsvc *s = &wb_ntsvc_table[num];

    uint64_t a[WB_NTSVC_MAXARGS];
    for (unsigned i = 0; i < s->nargs; i++)
        a[i] = i < 4 ? regs[i] : stack[i - 4];

    if (s->stub) atomic_fetch_add(&stub_calls[num], 1);

    /* WB_TRACE=main: the main thread of each process only, announced before
     * the call too (a call that never returns still shows) */
    int main_thread = wb_trace == 3 && syscall(SYS_gettid) == getpid();
    if (main_thread) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        fprintf(stderr, "[main %d %ld.%03ld] > %s(0x%llx, 0x%llx)\n", getpid(), (long)ts.tv_sec % 100,
                ts.tv_nsec / 1000000, s->name, (unsigned long long)regs[0], (unsigned long long)regs[1]);
    }

    /* WB_TRACE=slow: main thread only, services that block > 100 ms and
     * > 200 ms spent in program code between two services (a busy loop) */
    static __thread uint64_t slow_last;
    uint64_t slow_t0 = 0;
    if (wb_trace == 4 && syscall(SYS_gettid) == getpid()) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        slow_t0 = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
        if (slow_last && slow_t0 - slow_last > 200)
            fprintf(stderr, "[slow %lu] %lu ms in program code before %s\n", (unsigned long)(slow_t0 % 100000),
                    (unsigned long)(slow_t0 - slow_last), s->name);
    }

    const uint64_t *prev = wb_gate_regs;
    wb_gate_regs = regs;
    NTSTATUS st = s->fn(a);
    if (slow_t0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        slow_last = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
        if (slow_last - slow_t0 > 100)
            fprintf(stderr, "[slow %lu] %s(0x%llx, 0x%llx, 0x%llx) took %lu ms = 0x%08x\n", (unsigned long)(slow_t0 % 100000), s->name,
                    (unsigned long long)a[0], (unsigned long long)(s->nargs > 1 ? a[1] : 0),
                    (unsigned long long)(s->nargs > 2 ? a[2] : 0), (unsigned long)(slow_last - slow_t0), (uint32_t)st);
    }
    wb_thread_service_exit();            /* SuspendThread while inside the service: park now */
    wb_gate_regs = prev;

    /* WB_TRACE=fail: only the calls that fail (error severity) */
    if ((wb_trace == 1 || main_thread || (wb_trace == 2 && (uint32_t)st >= 0xC0000000u)) || (s->stub && getenv("WB_STUBS"))) {
        /* one write per line, so threads do not interleave; seconds.ms first */
        char line[1024];
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        int n = snprintf(line, sizeof line, "[gate %04x %ld.%03ld] %s(", wb_cur_thread ? wb_cur_thread->u.thread.tid : 0,
                         (long)ts.tv_sec % 100, ts.tv_nsec / 1000000, s->name);
        for (unsigned i = 0; i < s->nargs; i++)
            n += snprintf(line + n, sizeof line - (size_t)n, "%s0x%llx", i ? ", " : "", (unsigned long long)a[i]);
        n += snprintf(line + n, sizeof line - (size_t)n, ") = 0x%08x%s", (uint32_t)st, s->stub ? " [stub]" : "");
        /* the object name of open/create calls (OBJECT_ATTRIBUTES is arg 2, or 0 for the attribute queries) */
        int oa = !strncmp(s->name, "NtOpen", 6) || !strncmp(s->name, "NtCreate", 8) ? 2 :
                 !strncmp(s->name, "NtQuery", 7) && strstr(s->name, "AttributesFile") ? 0 : -1;
        if (oa >= 0 && (unsigned)oa < s->nargs && a[oa]) {
            const OBJECT_ATTRIBUTES *attr = (const OBJECT_ATTRIBUTES *)a[oa];
            const UNICODE_STRING *u = attr->Length >= sizeof *attr ? attr->ObjectName : NULL;
            if (u && u->Buffer) {
                line[n++] = ' ';
                line[n++] = '"';
                for (unsigned i = 0; i < u->Length / 2 && i < 200; i++)
                    line[n++] = u->Buffer[i] < 0x80 ? (char)u->Buffer[i] : '?';
                line[n++] = '"';
            }
        }
        line[n++] = '\n';
        if (write(trace_fd(), line, (size_t)n) < 0) {}
    }
    return (uint32_t)st;
}

void wb_stats_dump(void)
{
    if (!getenv("WB_STUBS")) return;
    int any = 0;
    for (unsigned i = 0; i < WB_NTSVC_COUNT; i++) {
        unsigned long n = atomic_load(&stub_calls[i]);
        if (!n) continue;
        if (!any) fprintf(stderr, "winbridge: unimplemented services called:\n");
        fprintf(stderr, "  %8lu  %s\n", n, wb_ntsvc_table[i].name);
        any = 1;
    }
}
