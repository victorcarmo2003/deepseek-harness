/* shellopen.c - NtWbUnixCall(WB_UNIX_SHELL): URLs open in the host's
 * browser, and the host's file chooser stands in for the Windows file
 * dialogs (see wb/shellinfo.h).
 *
 * The program is found in this order: $WB_BROWSER, xdg-open, wslview, and
 * under WSL the Windows explorer.exe, which opens a URL in the default
 * Windows browser. It runs in a new session through a double fork, so it
 * neither becomes our child nor inherits our descriptors, and nothing
 * passes through a shell.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"
#include "wb/shellinfo.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ERROR_FILE_NOT_FOUND_  2
#define ERROR_ACCESS_DENIED_   5
#define ERROR_NO_ASSOCIATION_  1155

/* http:, https: or mailto:, no control characters or spaces */
static int url_ok(const char *u, size_t n)
{
    static const char *const schemes[] = { "http:", "https:", "mailto:" };
    int scheme = 0;
    for (size_t i = 0; i < sizeof schemes / sizeof *schemes; i++) {
        size_t k = strlen(schemes[i]);
        if (n > k && !strncasecmp(u, schemes[i], k)) scheme = 1;
    }
    if (!scheme) return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)u[i] <= 0x20 || u[i] == 0x7F) return 0;
    return 1;
}

/* path of an executable named prog in $PATH, or prog itself if it has a slash */
static int find_exe(const char *prog, char *out, size_t cap)
{
    if (strchr(prog, '/')) {
        if (access(prog, X_OK)) return 0;
        snprintf(out, cap, "%s", prog);
        return 1;
    }
    const char *path = getenv("PATH");
    if (!path) path = "/usr/local/bin:/usr/bin:/bin";
    while (*path) {
        const char *end = strchr(path, ':');
        size_t len = end ? (size_t)(end - path) : strlen(path);
        if (len && len + 1 + strlen(prog) < cap) {
            snprintf(out, cap, "%.*s/%s", (int)len, path, prog);
            if (!access(out, X_OK)) return 1;
        }
        path += len + (end ? 1 : 0);
    }
    return 0;
}

static int is_wsl(void)
{
    struct stat st;
    return stat("/proc/sys/fs/binfmt_misc/WSLInterop", &st) == 0 || getenv("WSL_DISTRO_NAME") != NULL;
}

static uint32_t open_url(const char *url)
{
    char exe[4096];
    const char *b = getenv("WB_BROWSER");
    if (b && *b) {
        if (!find_exe(b, exe, sizeof exe)) return ERROR_FILE_NOT_FOUND_;
    } else if (!find_exe("xdg-open", exe, sizeof exe) && !find_exe("wslview", exe, sizeof exe) &&
               !(is_wsl() && find_exe("/mnt/c/Windows/explorer.exe", exe, sizeof exe)))
        return ERROR_NO_ASSOCIATION_;

    pid_t pid = fork();
    if (pid < 0) return ERROR_ACCESS_DENIED_;
    if (pid == 0) {
        setsid();
        if (fork() != 0) _exit(0);
        close_range(3, ~0U, 0);
        char *argv[] = { exe, (char *)url, NULL };
        execv(exe, argv);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return 0;
}

/* ---------------- WB_SHELL_PICK: the host's file chooser ---------------- */

#define ERROR_NOT_SUPPORTED_          50
#define ERROR_INSUFFICIENT_BUFFER_    122
#define ERROR_CANCELLED_              1223
#define PICK_OUT_MAX                  (1u << 20)

/* the chooser program; *kde says it takes kdialog's arguments */
static int find_picker(char *exe, size_t cap, int *kde)
{
    const char *p = getenv("WB_FILE_PICKER");
    if (p && *p) {
        if (!find_exe(p, exe, cap)) return 0;
        const char *base = strrchr(exe, '/');
        *kde = strstr(base ? base + 1 : exe, "kdialog") != NULL;
        return 1;
    }
    const char *de = getenv("XDG_CURRENT_DESKTOP");
    if (de && strcasestr(de, "KDE") && find_exe("kdialog", exe, cap)) { *kde = 1; return 1; }
    if (find_exe("zenity", exe, cap)) { *kde = 0; return 1; }
    if (find_exe("kdialog", exe, cap)) { *kde = 1; return 1; }
    return 0;
}

/* "C:\a\b" -> <prefix>/dosdevices/c:/a/b; nothing for other forms */
static int dos_to_unix(const char *dos, char *out, size_t cap)
{
    char d = dos[0];
    if (!((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z')) || dos[1] != ':') return 0;
    if (d >= 'A' && d <= 'Z') d = (char)(d - 'A' + 'a');
    int r = snprintf(out, cap, "%s/dosdevices/%c:%s", wb_prefix_dir(), d, dos[2] ? dos + 2 : "/");
    if (r < 0 || (size_t)r >= cap) return 0;
    for (char *q = out; *q; q++) if (*q == '\\') *q = '/';
    return 1;
}

/* copy n bytes of user memory into a new NUL-terminated string */
static char *user_str(uint64_t p, uint32_t n)
{
    char *s = malloc((size_t)n + 1);
    if (!s) return NULL;
    if (n) memcpy(s, (const void *)(uintptr_t)p, n);
    s[n] = 0;
    for (uint32_t i = 0; i < n; i++) if (!s[i] || s[i] == '\n') s[i] = ' ';
    return s;
}

/* runs the chooser and returns what it printed (malloc'd), or NULL; *status is its exit code */
static char *run_picker(char *const argv[], int *status)
{
    int fd[2];
    if (pipe2(fd, O_CLOEXEC)) return NULL;
    pid_t pid = fork();
    if (pid < 0) { close(fd[0]); close(fd[1]); return NULL; }
    if (pid == 0) {
        int null = open("/dev/null", O_RDONLY);
        if (null >= 0) dup2(null, 0);
        dup2(fd[1], 1);
        close_range(3, ~0U, 0);
        execv(argv[0], argv);
        _exit(127);
    }
    close(fd[1]);
    size_t len = 0, cap = 4096;
    char *buf = malloc(cap);
    for (;;) {
        if (buf && len + 1 >= cap) {
            char *nb = cap < PICK_OUT_MAX ? realloc(buf, cap * 2) : NULL;
            if (!nb) { free(buf); buf = NULL; }
            else { buf = nb; cap *= 2; }
        }
        char sink[512];
        ssize_t r = buf ? read(fd[0], buf + len, cap - len - 1) : read(fd[0], sink, sizeof sink);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        if (buf) len += (size_t)r;
    }
    close(fd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    *status = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    if (buf) buf[len] = 0;
    return buf;
}

static uint32_t pick(wb_shell_pick *p)
{
    char exe[4096];
    int kde = 0;
    if (!find_picker(exe, sizeof exe, &kde)) return ERROR_NOT_SUPPORTED_;

    char *title = p->title_len ? user_str(p->title, p->title_len) : NULL;
    char *start_dos = p->start_len ? user_str(p->start, p->start_len) : NULL;
    char start[PATH_MAX] = "", fname[PATH_MAX + 16], tbuf[1024];
    if (start_dos) dos_to_unix(start_dos, start, sizeof start);
    if (!start[0]) {
        const char *home = getenv("HOME");
        snprintf(start, sizeof start, "%s/", home && *home ? home : "/");
    } else if (!(p->flags & WB_PICK_SAVE)) {
        size_t n = strlen(start);
        if (n + 1 < sizeof start && start[n - 1] != '/') { start[n] = '/'; start[n + 1] = 0; }
    }

    char *argv[16];
    int a = 0;
    argv[a++] = exe;
    if (kde) {
        argv[a++] = (p->flags & WB_PICK_FOLDER) ? "--getexistingdirectory"
                  : (p->flags & WB_PICK_SAVE)   ? "--getsavefilename" : "--getopenfilename";
        argv[a++] = start;
        if ((p->flags & WB_PICK_MULTI) && !(p->flags & (WB_PICK_FOLDER | WB_PICK_SAVE))) {
            argv[a++] = "--multiple";
            argv[a++] = "--separate-output";
        }
        if (title) { argv[a++] = "--title"; argv[a++] = title; }
    } else {
        argv[a++] = "--file-selection";
        if (p->flags & WB_PICK_FOLDER) argv[a++] = "--directory";
        if (p->flags & WB_PICK_SAVE) argv[a++] = "--save";
        if ((p->flags & WB_PICK_MULTI) && !(p->flags & WB_PICK_SAVE)) {
            argv[a++] = "--multiple";
            argv[a++] = "--separator=\n";
        }
        snprintf(fname, sizeof fname, "--filename=%s", start);
        argv[a++] = fname;
        if (title) { snprintf(tbuf, sizeof tbuf, "--title=%s", title); argv[a++] = tbuf; }
    }
    argv[a] = NULL;

    int status = -1;
    char *res = run_picker(argv, &status);
    free(title);
    free(start_dos);
    if (!res) return ERROR_NOT_SUPPORTED_;
    if (status != 0 || !res[0]) { free(res); return status == 0 || status == 1 ? ERROR_CANCELLED_ : ERROR_NOT_SUPPORTED_; }

    char *out = (char *)(uintptr_t)p->out;
    uint32_t used = 0;
    uint32_t err = 0;
    for (char *line = strtok(res, "\n"); line; line = strtok(NULL, "\n")) {
        if (!line[0]) continue;
        char dos[PATH_MAX + 4];
        if (wb_unix_to_dos_path(line, dos, sizeof dos)) continue;
        size_t n = strlen(dos) + 1;
        if (used + n > p->out_cap) { err = ERROR_INSUFFICIENT_BUFFER_; break; }
        memcpy(out + used, dos, n);
        used += (uint32_t)n;
    }
    free(res);
    p->out_len = used;
    if (!err && !used) err = ERROR_CANCELLED_;
    return err;
}

NTSTATUS wb_shell_call(ULONG func, void *params)
{
    if (func == WB_SHELL_PICK && params) {
        wb_shell_pick *pk = params;
        pk->out_len = 0;
        if (!pk->out || !pk->out_cap || pk->title_len > 4096 || pk->start_len > 32768)
            return STATUS_INVALID_PARAMETER;
        pk->error = pick(pk);
        if (getenv("WB_DEBUG")) fprintf(stderr, "winbridge: host file chooser (%u)\n", pk->error);
        return STATUS_SUCCESS;
    }
    if (func != WB_SHELL_OPEN_URL || !params) return STATUS_INVALID_PARAMETER;
    wb_shell_url *p = params;
    if (!p->url || !p->len || p->len > WB_SHELL_URL_MAX) return STATUS_INVALID_PARAMETER;
    char *u = malloc(p->len + 1);
    if (!u) return STATUS_NO_MEMORY;
    memcpy(u, (const void *)(uintptr_t)p->url, p->len);
    u[p->len] = 0;
    p->error = url_ok(u, p->len) ? open_url(u) : ERROR_NO_ASSOCIATION_;
    if (getenv("WB_DEBUG")) fprintf(stderr, "winbridge: open URL in the host browser (%u)\n", p->error);
    free(u);
    return STATUS_SUCCESS;
}
