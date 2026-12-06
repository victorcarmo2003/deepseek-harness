/* process.c - child processes, pipes, handle duplication.
 *
 * A Windows child process is a real Linux process: fork + exec of another
 * winbridge with the child's exe. The Linux pid is the Windows process id.
 * Creator -> child, through inherited descriptors named in the environment:
 *   WB_STARTUP_FD  memfd: command line, current directory, environment
 *   WB_STATUS_FD   pipe: the child writes its full 32-bit exit code here
 *   WB_RESUME_FD   pipe: CREATE_SUSPENDED children wait for one byte
 *   WB_CTL_FD      socket: the creator duplicates handles into and out of
 *                  the child through it (inherit.c)
 * The child's std streams are its fds 0/1/2 (dup2'ed before exec).
 * A reaper thread per child collects the exit code and signals the
 * process (and its main thread) object.
 *
 * An ELF image is a Linux program and runs as itself (create_host_process).
 * On a pseudo console (conpty.c) the std streams are its terminal, in a new session.
 * Inheritable handles go along with bInheritHandles (inherit.c).
 * Not yet: OpenProcess by pid, job objects.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"
#include "loader/image.h"
#include "wb/procinfo.h"
#include "wb/fileinfo.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define STARTUP_MAGIC 0x54535742u   /* "WBST" */

wb_startup_info *wb_startup;
static int status_fd = -1, resume_fd = -1, ctl_fd = -1;

/* ------------------------------------------------------------------ */
/* child side                                                          */

static int env_fd(const char *name)
{
    const char *v = getenv(name);
    int fd = v ? atoi(v) : -1;
    unsetenv(name);                                   /* grandchildren must not see it */
    return fd;
}

int wb_child_init(void)
{
    int sfd = env_fd("WB_STARTUP_FD");
    status_fd = env_fd("WB_STATUS_FD");
    resume_fd = env_fd("WB_RESUME_FD");
    ctl_fd = env_fd("WB_CTL_FD");
    if (ctl_fd >= 0) fcntl(ctl_fd, F_SETFD, FD_CLOEXEC);
    if (status_fd >= 0) fcntl(status_fd, F_SETFD, FD_CLOEXEC);
    if (resume_fd >= 0) fcntl(resume_fd, F_SETFD, FD_CLOEXEC);
    if (sfd < 0) return 0;

    uint32_t hdr[6];                                  /* magic, cmdline chars, cwd chars, env bytes, handle bytes, runtime bytes */
    if (pread(sfd, hdr, sizeof hdr, 0) != sizeof hdr || hdr[0] != STARTUP_MAGIC) { close(sfd); return -1; }
    static wb_startup_info info;
    size_t cl = hdr[1], cw = hdr[2], eb = hdr[3], hb = hdr[4], rb = hdr[5];
    info.cmdline = calloc(cl + 1, sizeof(WCHAR));
    info.cwd = calloc(cw + 1, sizeof(WCHAR));
    info.env = eb ? malloc(eb) : NULL;
    info.handles = hb ? malloc(hb) : NULL;
    off_t off = sizeof hdr;
    if (pread(sfd, info.cmdline, cl * 2, off) != (ssize_t)(cl * 2)) { close(sfd); return -1; }
    off += (off_t)(cl * 2);
    if (pread(sfd, info.cwd, cw * 2, off) != (ssize_t)(cw * 2)) { close(sfd); return -1; }
    off += (off_t)(cw * 2);
    if (eb && pread(sfd, info.env, eb, off) != (ssize_t)eb) { close(sfd); return -1; }
    off += (off_t)eb;
    if (hb && pread(sfd, info.handles, hb, off) != (ssize_t)hb) { close(sfd); return -1; }
    off += (off_t)hb;
    info.runtime = rb ? malloc(rb) : NULL;
    if (rb && (!info.runtime || pread(sfd, info.runtime, rb, off) != (ssize_t)rb)) { close(sfd); return -1; }
    info.runtime_bytes = info.runtime ? rb : 0;
    info.env_bytes = eb;
    info.handles_bytes = hb;
    close(sfd);
    wb_startup = &info;
    return 0;
}

/* the control socket from the creator, once (-1: none) */
int wb_child_take_ctl_fd(void)
{
    int fd = ctl_fd;
    ctl_fd = -1;
    return fd;
}

void wb_child_wait_resume(void)
{
    if (resume_fd < 0) return;
    char c;
    while (read(resume_fd, &c, 1) < 0 && errno == EINTR) {}
    close(resume_fd);
    resume_fd = -1;
}

void wb_child_report_exit(int code)
{
    if (status_fd < 0) return;
    uint32_t c = (uint32_t)code;
    ssize_t r = write(status_fd, &c, 4);
    (void)r;
    status_fd = -1;
}

/* ------------------------------------------------------------------ */
/* parent side                                                         */

static NTSTATUS signal_to_status(int sig)
{
    switch (sig) {
    case SIGSEGV: case SIGBUS: return (NTSTATUS)0xC0000005;   /* ACCESS_VIOLATION */
    case SIGILL:  return (NTSTATUS)0xC000001D;
    case SIGFPE:  return (NTSTATUS)0xC0000094;
    case SIGABRT: return 3;                                    /* abort() */
    default:      return (NTSTATUS)(0xC000013A);               /* STATUS_CONTROL_C_EXIT */
    }
}

static void *reaper(void *arg)
{
    wb_object *p = arg;
    uint32_t code = 0;
    size_t got = 0;
    while (got < 4) {
        ssize_t n = read(p->u.process.status_fd, (char *)&code + got, 4 - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
    }
    int st = 0;
    while (waitpid(p->u.process.pid, &st, 0) < 0 && errno == EINTR) {}

    pthread_mutex_lock(&wb_disp_lock);
    if (p->u.process.killed) p->u.process.exit_code = p->u.process.forced_code;
    else if (got == 4) p->u.process.exit_code = (NTSTATUS)code;
    else if (WIFSIGNALED(st)) p->u.process.exit_code = signal_to_status(WTERMSIG(st));
    else p->u.process.exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    p->u.process.exited = 1;
    wb_disp_wake_all();
    pthread_mutex_unlock(&wb_disp_lock);
    if (getenv("WB_DEBUG"))                              /* how a child really ended */
        fprintf(stderr, "winbridge: child %d ended: %s %d, status %s %#x%s\n", (int)p->u.process.pid,
                WIFSIGNALED(st) ? "signal" : "exit", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st),
                got == 4 ? "reported" : "not reported", (unsigned)p->u.process.exit_code,
                p->u.process.killed ? " (TerminateProcess)" : "");

    close(p->u.process.status_fd);
    p->u.process.status_fd = -1;
    wb_obj_release(p);
    return NULL;
}

static int handle_fd(HANDLE h, int fallback)
{
    if (!h) return fallback;
    NTSTATUS st;
    wb_object *o = wb_handle_ref(h, WB_OBJ_FILE, &st);
    if (!o) return fallback;
    int fd = o->u.file.fd;
    wb_obj_release(o);
    return fd;
}

static int write_all(int fd, const void *p, size_t n)
{
    const char *c = p;
    while (n) {
        ssize_t w = write(fd, c, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        c += w;
        n -= (size_t)w;
    }
    return 0;
}

/* the process and thread objects of a forked child, its reaper, the handles */
static NTSTATUS finish_child(pid_t pid, int status_rd, int resume_wr, int ctl_rd, int suspended,
                             PHANDLE ProcessHandle, PHANDLE ThreadHandle, PVOID ClientId)
{
    NTSTATUS st;
    wb_object *p = wb_obj_new(WB_OBJ_PROCESS);
    wb_object *t = wb_obj_new(WB_OBJ_THREAD);
    if (!p || !t) { kill(pid, SIGKILL); return STATUS_NO_MEMORY; }
    p->u.process.pid = pid;
    p->u.process.status_fd = status_rd;
    p->u.process.resume_fd = resume_wr;
    p->u.process.ctl_fd = ctl_rd;
    t->u.thread.remote = p;
    wb_obj_ref(p);                                    /* the thread object keeps the process */
    t->u.thread.tid = (uint32_t)pid;
    t->u.thread.started = 1;
    t->u.thread.suspend_count = suspended ? 1 : 0;

    wb_job_on_child(p, 0);
    wb_obj_ref(p);                                    /* for the reaper */
    pthread_t th;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 64 * 1024);
    if (pthread_create(&th, &a, reaper, p) != 0) wb_obj_release(p);
    pthread_attr_destroy(&a);

    HANDLE hp, ht = NULL;
    st = wb_handle_alloc(p, &hp);
    if (NT_SUCCESS(st) && ThreadHandle) st = wb_handle_alloc(t, &ht);
    wb_obj_release(p);
    wb_obj_release(t);
    if (!NT_SUCCESS(st)) return st;
    *ProcessHandle = hp;
    if (ThreadHandle) *ThreadHandle = ht;
    if (ClientId) {
        CLIENT_ID *cid = ClientId;
        cid->UniqueProcess = (HANDLE)(uintptr_t)pid;
        cid->UniqueThread = (HANDLE)(uintptr_t)pid;
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Linux programs started by Windows ones                              */
/*
 * An image that is an ELF file (C:\windows\system32\git.exe is a link to
 * the host's git, prefix.c) runs as itself: no winbridge, the std handles
 * as fds 0/1/2, the command line split with the MSVC rules, arguments and
 * the directory that are Windows paths turned into Unix ones. It sees the
 * host's environment plus the Windows block's own variables (TERM, PS1,
 * GIT_*...; not Windows' system ones, win_own_var), paths translated. Its
 * exit code is its exit status (8 bits).
 */

/* one argument of a command line (MSVC rules); NULL at the end */
static const WCHAR *next_arg(const WCHAR *s, const WCHAR *end, WCHAR *out, size_t *len)
{
    while (s < end && (*s == ' ' || *s == '\t')) s++;
    if (s >= end || !*s) return NULL;
    size_t n = 0;
    int quoted = 0;
    while (s < end && *s && (quoted || (*s != ' ' && *s != '\t'))) {
        size_t bs = 0;
        while (s < end && *s == '\\') { bs++; s++; }
        if (s < end && *s == '"') {
            for (size_t i = 0; i < bs / 2; i++) out[n++] = '\\';
            if (bs % 2) { out[n++] = '"'; s++; }
            else if (quoted && s + 1 < end && s[1] == '"') { out[n++] = '"'; s += 2; }
            else { quoted = !quoted; s++; }
        } else {
            for (size_t i = 0; i < bs; i++) out[n++] = '\\';
            if (s < end && *s && (quoted || (*s != ' ' && *s != '\t'))) out[n++] = *s++;
        }
    }
    *len = n;
    return s;
}

/* "C:\x", "C:/x", "\\?\C:\x" -> the Unix path; anything else unchanged */
static char *host_arg(const char *a)
{
    const char *p = a;
    if (!strncmp(p, "\\\\?\\", 4)) p += 4;
    if (!isalpha((unsigned char)p[0]) || p[1] != ':' || (p[2] != '\\' && p[2] != '/')) return strdup(a);
    char nt[PATH_MAX];
    if (snprintf(nt, sizeof nt, "\\??\\%s", p) >= (int)sizeof nt) return strdup(a);
    for (char *q = nt + 4; *q; q++) if (*q == '/') *q = '\\';
    WCHAR w[PATH_MAX];
    int wn = wb_utf8_to_utf16(nt, w, PATH_MAX);
    if (wn < 0) return strdup(a);
    UNICODE_STRING us = { (USHORT)(wn * 2), (USHORT)(wn * 2), w };
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &us, OBJ_CASE_INSENSITIVE, NULL, NULL };
    char ux[PATH_MAX];
    if (!NT_SUCCESS(wb_nt_path_to_unix(&oa, ux, sizeof ux))) return strdup(a);
    size_t l = strlen(ux);                           /* "C:\dir\" stays a directory */
    if (l > 1 && (p[strlen(p) - 1] == '\\' || p[strlen(p) - 1] == '/') && ux[l - 1] != '/') strcat(ux, "/");
    return strdup(ux);
}

/* "--opt=C:\x" translates the value */
static char *host_arg_opt(const char *a)
{
    const char *eq = a[0] == '-' ? strchr(a, '=') : NULL;
    if (!eq) return host_arg(a);
    char *v = host_arg(eq + 1);
    if (!v) return NULL;
    size_t n = (size_t)(eq + 1 - a), l = strlen(v);
    char *r = malloc(n + l + 1);
    if (r) { memcpy(r, a, n); memcpy(r + n, v, l + 1); }
    free(v);
    return r;
}

static void free_strv(char **v)
{
    if (!v) return;
    for (size_t i = 0; v[i]; i++) free(v[i]);
    free(v);
}

static int is_elf(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char m[4];
    int r = read(fd, m, 4) == 4 && !memcmp(m, "\177ELF", 4);
    close(fd);
    return r;
}

/* variables of a Windows environment that only mean something there (or
 * that the host's own value must win over): a Linux program keeps the
 * host's PATH, HOME, temporary directory... */
static int win_own_var(const char *name, size_t n)
{
    static const char *const own[] = {
        "ALLUSERSPROFILE", "APPDATA", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432",
        "COMPUTERNAME", "ComSpec", "DriverData", "HOME", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "LOGONSERVER",
        "NUMBER_OF_PROCESSORS", "OLDPWD", "OS", "PATH", "PATHEXT", "ProgramData", "ProgramFiles",
        "ProgramFiles(x86)", "ProgramW6432", "PSModulePath", "PUBLIC", "PWD", "SESSIONNAME", "SHELL",
        "SystemDrive", "SystemRoot", "TEMP", "TMP", "TMPDIR", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE",
        "USERNAME", "USERPROFILE", "windir", "ELECTRON_RUN_AS_NODE",
    };
    if (name[0] == '=') return 1;                      /* =C: (per-drive directories) */
    if (n > 10 && !strncasecmp(name, "PROCESSOR_", 10)) return 1;
    for (size_t i = 0; i < sizeof own / sizeof *own; i++)
        if (strlen(own[i]) == n && !strncasecmp(name, own[i], n)) return 1;
    return 0;
}

static NTSTATUS create_host_process(const WB_PROCESS_PARAMS *pp, const char *exe,
                                    PHANDLE ProcessHandle, PHANDLE ThreadHandle, PVOID ClientId)
{
    char real[PATH_MAX];
    if (!realpath(exe, real)) return wb_errno_to_status(errno);
    if (access(real, X_OK)) return STATUS_ACCESS_DENIED;

    /* argv: the program's own name, then the command line after the first argument */
    const WCHAR *cl = pp->CommandLine.Buffer, *end = cl ? cl + pp->CommandLine.Length / 2 : NULL;
    size_t cap = 16, n = 0;
    char **argv = calloc(cap, sizeof *argv);
    WCHAR *buf = cl ? malloc((pp->CommandLine.Length / 2 + 1) * sizeof(WCHAR)) : NULL;
    if (!argv || (cl && !buf)) { free(argv); free(buf); return STATUS_NO_MEMORY; }
    const char *base = strrchr(real, '/');
    argv[n++] = strdup(base ? base + 1 : real);
    size_t len;
    int first = 1;
    for (const WCHAR *s = cl; s && (s = next_arg(s, end, buf, &len)); first = 0) {
        if (first) continue;
        char u[PATH_MAX * 2];
        if (wb_utf16_to_utf8(buf, len, u, sizeof u) < 0) u[0] = 0;
        if (n + 2 > cap) {
            char **g = realloc(argv, (cap *= 2) * sizeof *argv);
            if (!g) { free_strv(argv); free(buf); return STATUS_NO_MEMORY; }
            argv = g;
        }
        argv[n++] = host_arg_opt(u);
        argv[n] = NULL;
    }
    argv[n] = NULL;
    free(buf);

    /* the directory */
    char cwd[PATH_MAX] = "";
    if (pp->CurrentDirectory.Buffer && pp->CurrentDirectory.Length) {
        char d[PATH_MAX];
        if (wb_utf16_to_utf8(pp->CurrentDirectory.Buffer, pp->CurrentDirectory.Length / 2, d, sizeof d) >= 0) {
            char *u = host_arg(d);
            if (u && u[0] == '/') snprintf(cwd, sizeof cwd, "%s", u);
            free(u);
        }
        struct stat cs;                                /* CreateProcess fails with ERROR_DIRECTORY */
        if (cwd[0] && (stat(cwd, &cs) || !S_ISDIR(cs.st_mode))) { free_strv(argv); return STATUS_NOT_A_DIRECTORY; }
    }

    /* the host's environment, then what the Windows block adds (win_own_var) */
    extern char **environ;
    size_t ne = 0, nw = 0;
    while (environ[ne]) ne++;
    const WCHAR *env = pp->Environment;
    size_t envn = pp->Environment ? pp->EnvironmentSize / sizeof(WCHAR) : 0;
    for (size_t i = 0; i < envn && env[i]; i++) { nw++; while (i < envn && env[i]) i++; }
    char **envp = calloc(ne + nw + 1, sizeof *envp);
    if (!envp) { free_strv(argv); return STATUS_NO_MEMORY; }
    size_t k = 0;
    for (size_t i = 0; i < ne; i++)
        if (strncmp(environ[i], "WB_STARTUP_FD=", 14) && strncmp(environ[i], "WB_STATUS_FD=", 13) &&
            strncmp(environ[i], "WB_RESUME_FD=", 13) && strncmp(environ[i], "WB_CTL_FD=", 10))
            envp[k++] = strdup(environ[i]);
    for (size_t i = 0; i < envn && env[i];) {
        size_t s = i;
        while (i < envn && env[i]) i++;
        char v[PATH_MAX * 2];
        if (wb_utf16_to_utf8(env + s, i - s, v, sizeof v) >= 0) {
            char *eq = strchr(v, '=');
            if (eq && eq != v && !win_own_var(v, (size_t)(eq - v))) {
                char *val = host_arg(eq + 1);
                size_t nl = (size_t)(eq - v);
                for (size_t j = 0; j < k; j++)          /* replaces the host's own value */
                    if (!strncmp(envp[j], v, nl + 1)) { free(envp[j]); envp[j] = envp[--k]; break; }
                char *e = val ? malloc(nl + 2 + strlen(val)) : NULL;
                if (e) { memcpy(e, v, nl + 1); strcpy(e + nl + 1, val); envp[k++] = e; }
                free(val);
            }
        }
        i++;
    }
    envp[k] = NULL;

    int std_fd[3] = { handle_fd(pp->StdInput, 0), handle_fd(pp->StdOutput, 1), handle_fd(pp->StdError, 2) };
    int tty = -1;
    if (pp->PseudoConsole) {                           /* the console's terminal instead */
        NTSTATUS ts;
        if ((tty = wb_pcon_slave(pp->PseudoConsole, &ts)) < 0) { free_strv(argv); free_strv(envp); return ts; }
        std_fd[0] = std_fd[1] = std_fd[2] = tty;
    }
    int status_pipe[2];                                /* never written: the reaper takes the exit status */
    if (pipe2(status_pipe, O_CLOEXEC) < 0) { if (tty >= 0) close(tty); free_strv(argv); free_strv(envp); return wb_errno_to_status(errno); }
    close(status_pipe[1]);

    pid_t pid = fork();
    if (pid == 0) {
        int s0 = fcntl(std_fd[0], F_DUPFD, 110), s1 = fcntl(std_fd[1], F_DUPFD, 110), s2 = fcntl(std_fd[2], F_DUPFD, 110);
        dup2(s0, 0); dup2(s1, 1); dup2(s2, 2);
        if (tty >= 0) { setsid(); ioctl(0, TIOCSCTTY, 0); }
        if (cwd[0] && chdir(cwd)) _exit(127);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        execve(real, argv, envp);
        _exit(127);
    }
    int err = errno;
    if (pid > 0 && getenv("WB_DEBUG")) {
        fprintf(stderr, "winbridge: process %d: host", (int)pid);
        for (size_t i = 0; argv[i]; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, " (in %s)\n", cwd[0] ? cwd : ".");
    }
    free_strv(argv);
    free_strv(envp);
    if (tty >= 0) close(tty);
    if (pid < 0) { close(status_pipe[0]); return wb_errno_to_status(err); }
    return finish_child(pid, status_pipe[0], -1, -1, 0, ProcessHandle, ThreadHandle, ClientId);
}

NTSTATUS wb_NtWbCreateProcess(PVOID Parameters, PHANDLE ProcessHandle, PHANDLE ThreadHandle, PVOID ClientId)
{
    const WB_PROCESS_PARAMS *pp = Parameters;
    if (!pp || !ProcessHandle) return STATUS_ACCESS_VIOLATION;

    /* the image */
    char exe[PATH_MAX];
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, (PUNICODE_STRING)&pp->ImagePath, OBJ_CASE_INSENSITIVE, NULL, NULL };
    NTSTATUS st = wb_nt_path_to_unix(&oa, exe, sizeof exe);
    if (!NT_SUCCESS(st)) return st;
    if (is_elf(exe)) return create_host_process(pp, exe, ProcessHandle, ThreadHandle, ClientId);
    int efd = open(exe, O_RDONLY | O_CLOEXEC);
    if (efd < 0) return wb_errno_to_status(errno);
    st = wb_image_validate(efd);
    close(efd);
    if (!NT_SUCCESS(st)) return st;

    /* inherited handles */
    wb_inherit_set inh;
    memset(&inh, 0, sizeof inh);
    if (pp->Flags & WB_PROCESS_INHERIT) {
        st = wb_inherit_prepare(pp->HandleList, pp->HandleList ? pp->HandleCount : 0, &inh);
        if (!NT_SUCCESS(st)) return st;
    }

    /* startup block */
    int mfd = memfd_create("wbstartup", MFD_CLOEXEC);
    if (mfd < 0) { wb_inherit_free(&inh); return wb_errno_to_status(errno); }
    uint32_t rt = pp->RuntimeData && pp->RuntimeDataSize <= 0xFFFF ? (uint32_t)pp->RuntimeDataSize : 0;
    uint32_t hdr[6] = { STARTUP_MAGIC, pp->CommandLine.Length / 2u, pp->CurrentDirectory.Length / 2u,
                        pp->Environment ? (uint32_t)pp->EnvironmentSize : 0, (uint32_t)inh.blob_len, rt };
    if (write_all(mfd, hdr, sizeof hdr) || write_all(mfd, pp->CommandLine.Buffer, pp->CommandLine.Length) ||
        write_all(mfd, pp->CurrentDirectory.Buffer, pp->CurrentDirectory.Length) ||
        (hdr[3] && write_all(mfd, pp->Environment, hdr[3])) ||
        (inh.blob_len && write_all(mfd, inh.blob, inh.blob_len)) ||
        (rt && write_all(mfd, pp->RuntimeData, rt))) {
        close(mfd);
        wb_inherit_free(&inh);
        return STATUS_NO_MEMORY;
    }

    int status_pipe[2], resume_pipe[2] = { -1, -1 };
    if (pipe2(status_pipe, O_CLOEXEC) < 0) { close(mfd); wb_inherit_free(&inh); return wb_errno_to_status(errno); }
    int suspended = (pp->Flags & WB_PROCESS_SUSPENDED) != 0;
    if (suspended && pipe2(resume_pipe, O_CLOEXEC) < 0) {
        close(mfd); close(status_pipe[0]); close(status_pipe[1]);
        wb_inherit_free(&inh);
        return wb_errno_to_status(errno);
    }
    int ctl[2] = { -1, -1 };                          /* handle duplication into and out of the child */
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ctl) < 0) ctl[0] = ctl[1] = -1;
    int std_fd[3] = { handle_fd(pp->StdInput, 0), handle_fd(pp->StdOutput, 1), handle_fd(pp->StdError, 2) };
    int tty = -1;
    if (pp->PseudoConsole) {                           /* the console's terminal instead */
        if ((tty = wb_pcon_slave(pp->PseudoConsole, &st)) < 0) {
            close(mfd); close(status_pipe[0]); close(status_pipe[1]);
            if (suspended) { close(resume_pipe[0]); close(resume_pipe[1]); }
            if (ctl[0] >= 0) { close(ctl[0]); close(ctl[1]); }
            wb_inherit_free(&inh);
            return st;
        }
        std_fd[0] = std_fd[1] = std_fd[2] = tty;
    }

    /* argv / envp prepared before fork (only async-signal-safe calls after it) */
    char self[PATH_MAX];
    if (wb_self_exe(self, sizeof self) < 0) { if (tty >= 0) close(tty); close(mfd); close(status_pipe[0]); close(status_pipe[1]); wb_inherit_free(&inh); return STATUS_UNSUCCESSFUL; }
    char *argv[] = { self, exe, NULL };
    extern char **environ;
    size_t ne = 0;
    while (environ[ne]) ne++;
    char **envp = calloc(ne + 5, sizeof *envp);
    char e1[32], e2[32], e3[32], e4[32];
    size_t k = 0;
    for (size_t i = 0; i < ne; i++)
        if (strncmp(environ[i], "WB_STARTUP_FD=", 14) && strncmp(environ[i], "WB_STATUS_FD=", 13) &&
            strncmp(environ[i], "WB_RESUME_FD=", 13) && strncmp(environ[i], "WB_CTL_FD=", 10))
            envp[k++] = environ[i];
    snprintf(e1, sizeof e1, "WB_STARTUP_FD=%d", 100);
    snprintf(e2, sizeof e2, "WB_STATUS_FD=%d", 101);
    envp[k++] = e1;
    envp[k++] = e2;
    if (suspended) { snprintf(e3, sizeof e3, "WB_RESUME_FD=%d", 102); envp[k++] = e3; }
    if (ctl[1] >= 0) { snprintf(e4, sizeof e4, "WB_CTL_FD=%d", 99); envp[k++] = e4; }
    envp[k] = NULL;

    pid_t pid = fork();
    if (pid == 0) {
        /* child: park everything on high fds first so dup2 order cannot clobber */
        int s0 = fcntl(std_fd[0], F_DUPFD, 110), s1 = fcntl(std_fd[1], F_DUPFD, 110), s2 = fcntl(std_fd[2], F_DUPFD, 110);
        dup2(mfd, 100);
        dup2(status_pipe[1], 101);
        if (suspended) dup2(resume_pipe[0], 102);
        if (ctl[1] >= 0) dup2(ctl[1], 99);
        dup2(s0, 0); dup2(s1, 1); dup2(s2, 2);         /* dup2 clears close-on-exec */
        if (tty >= 0) { setsid(); ioctl(0, TIOCSCTTY, 0); }
        for (size_t i = 0; i < inh.nfds; i++) fcntl(inh.fds[i], F_SETFD, 0);   /* inherited handles (>= 103) */
        execve(self, argv, envp);
        _exit(127);
    }
    free(envp);
    close(mfd);
    if (tty >= 0) close(tty);
    if (pid > 0 && getenv("WB_DEBUG")) {                 /* which child is which pid */
        char line[4096];
        size_t n = 0;
        const UNICODE_STRING *cl = &pp->CommandLine;
        for (size_t i = 0; cl->Buffer && i < cl->Length / 2 && n + 1 < sizeof line; i++)
            line[n++] = cl->Buffer[i] < 0x80 ? (char)cl->Buffer[i] : '?';
        line[n] = 0;
        fprintf(stderr, "winbridge: process %d: %s\n", (int)pid, line);
    }
    /* A child holding a handle to us may read our memory (ReadProcessMemory:
     * crash handlers write minidumps of their parent). Yama's ptrace_scope 1
     * only lets ancestors do that, so name this child as our ptracer. One
     * process can name one: the last such child wins. */
    if (pid > 0 && inh.gives_self && !getenv("WB_PTRACER")) prctl(PR_SET_PTRACER, (unsigned long)pid, 0, 0, 0);
    wb_inherit_free(&inh);
    close(status_pipe[1]);
    if (suspended) close(resume_pipe[0]);
    if (ctl[1] >= 0) close(ctl[1]);
    if (pid < 0) {
        close(status_pipe[0]);
        if (suspended) close(resume_pipe[1]);
        if (ctl[0] >= 0) close(ctl[0]);
        return wb_errno_to_status(errno);
    }

    return finish_child(pid, status_pipe[0], suspended ? resume_pipe[1] : -1, ctl[0], suspended,
                        ProcessHandle, ThreadHandle, ClientId);
}

/* NtResumeThread on a child's main thread */
NTSTATUS wb_resume_remote(wb_object *t)
{
    wb_object *p = t->u.thread.remote;
    if (p->u.process.resume_fd >= 0) {
        char c = 1;
        ssize_t r = write(p->u.process.resume_fd, &c, 1);
        (void)r;
        close(p->u.process.resume_fd);
        p->u.process.resume_fd = -1;
    }
    return STATUS_SUCCESS;
}

/* the current process as an object (pseudo handle -1 duplicated) */
static wb_object *self_process(void)
{
    static wb_object *self;
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&m);
    if (!self && (self = wb_obj_new(WB_OBJ_PROCESS))) {
        self->u.process.pid = getpid();
        self->u.process.self = 1;
        self->u.process.status_fd = self->u.process.resume_fd = self->u.process.ctl_fd = -1;
    }
    if (self) wb_obj_ref(self);
    pthread_mutex_unlock(&m);
    return self;
}

/* a process we did not create (inherited from the creator): exit seen
 * through a pidfd; its exit code is not visible from here */
static void *pidfd_watch(void *arg)
{
    wb_object *p = arg;
    struct pollfd pf = { p->u.process.status_fd, POLLIN, 0 };
    while (poll(&pf, 1, -1) < 0 && errno == EINTR) {}
    pthread_mutex_lock(&wb_disp_lock);
    p->u.process.exited = 1;
    p->u.process.exit_code = 0;
    wb_disp_wake_all();
    pthread_mutex_unlock(&wb_disp_lock);
    close(p->u.process.status_fd);
    p->u.process.status_fd = -1;
    wb_obj_release(p);
    return NULL;
}

wb_object *wb_process_from_pid(int pid)
{
    if (pid == getpid()) return self_process();
    wb_object *p = wb_obj_new(WB_OBJ_PROCESS);
    if (!p) return NULL;
    p->u.process.pid = pid;
    p->u.process.resume_fd = -1;
    p->u.process.ctl_fd = -1;
    p->u.process.status_fd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (p->u.process.status_fd < 0) { p->u.process.exited = 1; return p; }   /* already gone */
    fcntl(p->u.process.status_fd, F_SETFD, FD_CLOEXEC);
    wb_obj_ref(p);
    pthread_t th;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 64 * 1024);
    if (pthread_create(&th, &a, pidfd_watch, p) != 0) {
        close(p->u.process.status_fd);
        p->u.process.status_fd = -1;
        wb_obj_release(p);
    }
    pthread_attr_destroy(&a);
    return p;
}

wb_object *wb_process_ref(HANDLE h, NTSTATUS *st)
{
    if (h == NtCurrentProcess()) {
        wb_object *o = self_process();
        *st = o ? STATUS_SUCCESS : STATUS_NO_MEMORY;
        return o;
    }
    return wb_handle_ref(h, WB_OBJ_PROCESS, st);
}

/* KERNEL_USER_TIMES from a /proc/.../stat file (a process or one task):
 * start time since boot, CPU times */
NTSTATUS wb_stat_times(const char *path, int64_t out[4])
{
    char buf[1024];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return STATUS_INVALID_HANDLE;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return STATUS_INVALID_HANDLE;
    buf[n] = 0;
    const char *p = strrchr(buf, ')');                  /* the name may contain spaces */
    if (!p) return STATUS_INVALID_HANDLE;
    unsigned long long f[20] = { 0 };
    /* fields after the name start at 3 (state); utime 14, stime 15, starttime 22 */
    int k = 0;
    for (p += 2; *p && k < 20; k++) {
        while (*p == ' ') p++;
        f[k] = strtoull(p, (char **)&p, 10);
        if (k == 0) { while (*p && *p != ' ') p++; }   /* state letter */
    }
    long hz = sysconf(_SC_CLK_TCK);
    unsigned long long btime = 0;
    FILE *st = fopen("/proc/stat", "re");
    if (st) {
        char line[256];
        while (fgets(line, sizeof line, st)) if (sscanf(line, "btime %llu", &btime) == 1) break;
        fclose(st);
    }
    const int64_t epoch = 116444736000000000LL;         /* 1601 -> 1970 in 100 ns */
    out[0] = epoch + (int64_t)btime * 10000000 + (int64_t)(f[19] * 10000000ULL / (unsigned long long)hz);
    out[1] = 0;
    out[2] = (int64_t)(f[12] * 10000000ULL / (unsigned long long)hz);   /* stime -> KernelTime */
    out[3] = (int64_t)(f[11] * 10000000ULL / (unsigned long long)hz);   /* utime -> UserTime */
    return STATUS_SUCCESS;
}

static NTSTATUS process_times(pid_t pid, int64_t out[4])
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    return wb_stat_times(path, out);
}

NTSTATUS wb_NtQueryInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation,
                                      ULONG ProcessInformationLength, PULONG ReturnLength)
{
    if (ProcessInformationClass == 4 /* ProcessTimes */) {
        if (ProcessInformationLength != 32) return STATUS_INFO_LENGTH_MISMATCH;
        NTSTATUS st;
        wb_object *p = wb_process_ref(ProcessHandle, &st);
        if (!p) return st;
        int64_t t[4];
        st = process_times(p->u.process.pid, t);
        wb_obj_release(p);
        if (!NT_SUCCESS(st)) {
            /* reaped: /proc has nothing left, but Windows still answers for
             * the handle of an exited process (Chromium CHECKs it) */
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            memset(t, 0, sizeof t);
            t[1] = 116444736000000000LL + (int64_t)ts.tv_sec * 10000000 + ts.tv_nsec / 100;
            t[0] = t[1];
        }
        memcpy(ProcessInformation, t, sizeof t);
        if (ReturnLength) *ReturnLength = sizeof t;
        return STATUS_SUCCESS;
    }
    if (ProcessInformationClass != ProcessBasicInformation) return STATUS_NOT_IMPLEMENTED;
    if (ProcessInformationLength != sizeof(PROCESS_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    NTSTATUS st;
    wb_object *p = wb_process_ref(ProcessHandle, &st);
    if (!p) return st;
    PROCESS_BASIC_INFORMATION pbi;
    memset(&pbi, 0, sizeof pbi);
    pthread_mutex_lock(&wb_disp_lock);
    pbi.ExitStatus = p->u.process.exited ? p->u.process.exit_code : STATUS_PENDING;
    pthread_mutex_unlock(&wb_disp_lock);
    pbi.PebBaseAddress = p->u.process.self ? wb_peb() : NULL;
    pbi.AffinityMask = 1;
    pbi.BasePriority = 8;
    pbi.UniqueProcessId = (ULONG_PTR)p->u.process.pid;
    pbi.InheritedFromUniqueProcessId = p->u.process.self ? (ULONG_PTR)getppid() : (ULONG_PTR)getpid();
    wb_obj_release(p);
    memcpy(ProcessInformation, &pbi, sizeof pbi);
    if (ReturnLength) *ReturnLength = sizeof pbi;
    return STATUS_SUCCESS;
}

/* called by NtTerminateProcess for a handle that is not the current process */
NTSTATUS wb_terminate_other(HANDLE h, NTSTATUS code)
{
    NTSTATUS st;
    wb_object *p = wb_process_ref(h, &st);
    if (!p) return st;
    if (p->u.process.self) { wb_obj_release(p); wb_process_exit(code); }
    pthread_mutex_lock(&wb_disp_lock);
    if (!p->u.process.exited) {
        p->u.process.killed = 1;
        p->u.process.forced_code = code;
        kill(p->u.process.pid, SIGKILL);
    }
    pthread_mutex_unlock(&wb_disp_lock);
    wb_obj_release(p);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* pipes / duplication                                                 */

NTSTATUS wb_NtWbCreatePipe(PHANDLE ReadHandle, PHANDLE WriteHandle, ULONG Flags)
{
    (void)Flags;
    if (!ReadHandle || !WriteHandle) return STATUS_ACCESS_VIOLATION;
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) < 0) return wb_errno_to_status(errno);
    HANDLE r, w;
    NTSTATUS st = wb_file_from_fd(fds[0], 1, &r);
    if (!NT_SUCCESS(st)) { close(fds[0]); close(fds[1]); return st; }
    st = wb_file_from_fd(fds[1], 1, &w);
    if (!NT_SUCCESS(st)) { wb_NtClose(r); close(fds[1]); return st; }
    *ReadHandle = r;
    *WriteHandle = w;
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle,
                              PHANDLE TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options)
{
    NTSTATUS st;
    int close_src = (Options & DUPLICATE_CLOSE_SOURCE) != 0;
    uint32_t src_flags = 0;
    uint32_t hflags = (HandleAttributes & OBJ_INHERIT) ? WB_HANDLE_INHERIT : 0;

    /* the processes: NULL for the current one, else a referenced remote process */
    wb_object *sp = NULL, *tp = NULL;
    if (SourceProcessHandle != NtCurrentProcess()) {
        if (!(sp = wb_process_ref(SourceProcessHandle, &st))) return st;
        if (sp->u.process.self) { wb_obj_release(sp); sp = NULL; }
    }
    if (TargetHandle && TargetProcessHandle != NtCurrentProcess()) {
        if (!(tp = wb_process_ref(TargetProcessHandle, &st))) { if (sp) wb_obj_release(sp); return st; }
        if (tp->u.process.self) { wb_obj_release(tp); tp = NULL; }
    }

    /* the object */
    wb_object *o = NULL;
    if (sp) {
        if (!TargetHandle) {                         /* only closing it over there */
            st = close_src ? wb_remote_close(sp, SourceHandle) : STATUS_SUCCESS;
            wb_obj_release(sp);
            return st;
        }
        st = wb_remote_get(sp, SourceHandle, close_src, &o, &src_flags);
        wb_obj_release(sp);
        if (!NT_SUCCESS(st)) { if (tp) wb_obj_release(tp); return st; }
        close_src = 0;                               /* done over there */
    } else {
        o = SourceHandle == NtCurrentProcess() ? self_process() : wb_handle_ref(SourceHandle, 0, &st);
        if (!o) { if (tp) wb_obj_release(tp); return SourceHandle == NtCurrentProcess() ? STATUS_NO_MEMORY : st; }
        if (SourceHandle != NtCurrentProcess()) wb_handle_get_flags(SourceHandle, (ULONG *)&src_flags);
    }

    /* sections keep whether the handle may map for writing: Chromium checks
     * read-only shared memory by asking for FILE_MAP_WRITE and expecting a refusal */
    st = STATUS_SUCCESS;
    if (o->type == WB_OBJ_SECTION) {
        if (Options & DUPLICATE_SAME_ACCESS) {
            hflags |= src_flags & WB_HANDLE_NOWRITE;
        } else {
            int wants_write = (DesiredAccess & (0x0002u /* SECTION_MAP_WRITE */ | 0x40000000u /* GENERIC_WRITE */ |
                                                0x10000000u /* GENERIC_ALL */ | 0x02000000u /* MAXIMUM_ALLOWED */)) != 0;
            if (wants_write && (src_flags & WB_HANDLE_NOWRITE) && !(DesiredAccess & 0x02000000u)) st = STATUS_ACCESS_DENIED;
            if (!wants_write || (src_flags & WB_HANDLE_NOWRITE)) hflags |= WB_HANDLE_NOWRITE;
        }
    }
    if (NT_SUCCESS(st) && TargetHandle) {
        HANDLE h = NULL;
        if (tp) {
            st = wb_remote_put(tp, o, hflags, &h);
        } else {
            st = wb_handle_alloc(o, &h);
            if (NT_SUCCESS(st) && hflags) wb_handle_set_flags(h, WB_HANDLE_INHERIT | WB_HANDLE_NOWRITE, hflags);
        }
        if (NT_SUCCESS(st)) *TargetHandle = h;
    }
    if (tp) wb_obj_release(tp);
    wb_obj_release(o);
    if (NT_SUCCESS(st) && close_src && SourceHandle != NtCurrentProcess() && SourceHandle != NtCurrentThread())
        wb_NtClose(SourceHandle);
    return st;
}

/* ------------------------------------------------------------------ */
/* NtReadVirtualMemory / NtWriteVirtualMemory                          */
/* ------------------------------------------------------------------ */

/* process_vm_readv/writev also for the current process: a bad address
 * gives EFAULT instead of a fault. A partial copy reports what moved. */
static NTSTATUS vm_copy(HANDLE h, PVOID remote, PVOID local, SIZE_T len, PSIZE_T done, int write)
{
    NTSTATUS st;
    if (done) *done = 0;
    if (!len) return STATUS_SUCCESS;
    wb_object *p = wb_process_ref(h, &st);
    if (!p) return st;
    pid_t pid = p->u.process.self ? getpid() : p->u.process.pid;
    int gone = !p->u.process.self && p->u.process.exited;
    wb_obj_release(p);
    if (gone) return STATUS_PROCESS_IS_TERMINATING;
    struct iovec l = { local, len }, r = { remote, len };
    ssize_t n = write ? process_vm_writev(pid, &l, 1, &r, 1, 0) : process_vm_readv(pid, &l, 1, &r, 1, 0);
    if (n < 0) {
        if (errno == EPERM) return STATUS_ACCESS_DENIED;
        if (errno == ESRCH) return STATUS_PROCESS_IS_TERMINATING;
        return STATUS_ACCESS_VIOLATION;              /* EFAULT: nothing at that address */
    }
    if (done) *done = (SIZE_T)n;
    return (SIZE_T)n == len ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;
}

NTSTATUS wb_NtReadVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T Size, PSIZE_T Read)
{
    return vm_copy(ProcessHandle, BaseAddress, Buffer, Size, Read, 0);
}

NTSTATUS wb_NtWriteVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T Size, PSIZE_T Written)
{
    return vm_copy(ProcessHandle, BaseAddress, Buffer, Size, Written, 1);
}
