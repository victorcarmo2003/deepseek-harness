/* teb.c - PEB, process parameters and per-thread TEBs.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"
#include "teb.h"

#include <asm/prctl.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static __thread uint8_t *cur_teb;
static uint8_t *the_peb;
static uint8_t *the_params;   /* RTL_USER_PROCESS_PARAMETERS */

#define PUT64(p, off, v) (*(uint64_t *)((p) + (off)) = (uint64_t)(v))

static void *alloc_page(size_t n)
{
    void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

#define PARAMS_SIZE 0x10000

/* Append a UTF-8 string as UTF-16 into the params string pool and point
 * the UNICODE_STRING at params+field to it. */
static int put_ustr(size_t *pool, unsigned field, const char *utf8)
{
    WCHAR *dst = (WCHAR *)(the_params + *pool);
    size_t room = (PARAMS_SIZE - *pool) / 2;
    int n = wb_utf8_to_utf16(utf8, dst, room);
    if (n < 0) return -1;
    UNICODE_STRING *us = (UNICODE_STRING *)(the_params + field);
    us->Length = (USHORT)(n * 2);
    us->MaximumLength = (USHORT)(n * 2 + 2);
    us->Buffer = dst;
    *pool += ((size_t)n + 1) * 2;
    *pool = (*pool + 7) & ~(size_t)7;
    return 0;
}

/* same, from UTF-16 (child startup data); a directory gets its trailing '\' */
static int put_wstr(size_t *pool, unsigned field, const WCHAR *w)
{
    size_t n = 0;
    while (w[n]) n++;
    WCHAR *dst = (WCHAR *)(the_params + *pool);
    if ((n + 2) * 2 > PARAMS_SIZE - *pool) return -1;
    memcpy(dst, w, n * 2);
    if (field == PARAMS_CURRENT_DIRECTORY && n && dst[n - 1] != '\\') dst[n++] = '\\';
    dst[n] = 0;
    UNICODE_STRING *us = (UNICODE_STRING *)(the_params + field);
    us->Length = (USHORT)(n * 2);
    us->MaximumLength = (USHORT)(n * 2 + 2);
    us->Buffer = dst;
    *pool = (*pool + (n + 1) * 2 + 7) & ~(size_t)7;
    return 0;
}

static int env_cmp(const void *a, const void *b)
{
    const char *x = *(char *const *)a, *y = *(char *const *)b;
    for (;; x++, y++) {                               /* Windows sorts by name, case-insensitive */
        int cx = (*x == '=') ? 0 : toupper((unsigned char)*x), cy = (*y == '=') ? 0 : toupper((unsigned char)*y);
        if (cx != cy || !cx) return cx - cy;
    }
}

/* Windows environment of a new process: a Windows-like default set (not the
 * Linux environment), plus WB_ENV_<NAME>=value overrides from the host. */
static WCHAR *build_environment(size_t *bytes)
{
    const char *u = wb_user_name();
    char host[64] = "WINBRIDGE";
    if (gethostname(host, sizeof host - 1) == 0)
        for (char *p = host; *p; p++) *p = (char)toupper((unsigned char)*p);
    char *vars[256];
    int n = 0;
#define ADD(...) do { if (n < 255 && asprintf(&vars[n], __VA_ARGS__) > 0) n++; } while (0)
    ADD("ALLUSERSPROFILE=C:\\ProgramData");
    ADD("APPDATA=C:\\users\\%s\\AppData\\Roaming", u);
    ADD("CommonProgramFiles=C:\\Program Files\\Common Files");
    ADD("COMPUTERNAME=%s", host);
    ADD("ComSpec=C:\\windows\\system32\\cmd.exe");
    ADD("HOMEDRIVE=C:");
    ADD("HOMEPATH=\\users\\%s", u);
    ADD("LOCALAPPDATA=C:\\users\\%s\\AppData\\Local", u);
    ADD("NUMBER_OF_PROCESSORS=%ld", sysconf(_SC_NPROCESSORS_ONLN));
    ADD("OS=Windows_NT");
    ADD("Path=C:\\windows\\system32;C:\\windows;C:\\windows\\System32\\Wbem");
    ADD("PATHEXT=.COM;.EXE;.BAT;.CMD");
    ADD("PROCESSOR_ARCHITECTURE=AMD64");
    ADD("ProgramData=C:\\ProgramData");
    ADD("ProgramFiles=C:\\Program Files");
    ADD("ProgramFiles(x86)=C:\\Program Files (x86)");
    ADD("ProgramW6432=C:\\Program Files");
    ADD("PUBLIC=C:\\users\\Public");
    ADD("SystemDrive=C:");
    ADD("SystemRoot=C:\\windows");
    ADD("TEMP=C:\\users\\%s\\AppData\\Local\\Temp", u);
    ADD("TMP=C:\\users\\%s\\AppData\\Local\\Temp", u);
    ADD("USERDOMAIN=%s", host);
    ADD("USERNAME=%s", u);
    ADD("USERPROFILE=C:\\users\\%s", u);
    ADD("windir=C:\\windows");
    extern char **environ;
    for (char **e = environ; *e; e++) {
        if (strncmp(*e, "WB_ENV_", 7) || !strchr(*e, '=')) continue;
        const char *def = *e + 7;
        size_t nl = (size_t)(strchr(def, '=') - def);
        for (int i = 0; i < n; i++)                   /* an override replaces the default */
            if (!strncasecmp(vars[i], def, nl) && vars[i][nl] == '=') { free(vars[i]); vars[i] = vars[--n]; break; }
        ADD("%s", def);
    }
#undef ADD
    qsort(vars, (size_t)n, sizeof *vars, env_cmp);

    size_t cap = 64 * 1024 / sizeof(WCHAR), o = 0;
    WCHAR *blk = alloc_page(cap * sizeof(WCHAR));
    if (!blk) return NULL;
    for (int i = 0; i < n; i++) {
        int k = wb_utf8_to_utf16(vars[i], blk + o, cap - o - 1);
        if (k >= 0) o += (size_t)k + 1;
        free(vars[i]);
    }
    blk[o++] = 0;                                     /* double NUL terminates the block */
    *bytes = o * sizeof(WCHAR);
    return blk;
}

int wb_peb_init(void *image_base, int argc, char **argv)
{
    the_peb = alloc_page(0x1000);
    the_params = alloc_page(PARAMS_SIZE);
    if (!the_peb || !the_params) return -1;

    /* ImagePathName, CommandLine, CurrentDirectory as Windows (Z:) paths */
    char buf[8192], dos[4096];
    size_t pool = 0x400;
    if (wb_unix_to_dos_path(argv[0], dos, sizeof dos) < 0 || put_ustr(&pool, PARAMS_IMAGE_PATH_NAME, dos) < 0)
        return -1;
    /* WB_TRACE_ONLY=@first: only the first process (no WinBridge parent) */
    if (getenv("WB_TRACE_ONLY") && (!wb_startup) != !strcmp(getenv("WB_TRACE_ONLY"), "@first")) wb_trace = 0;
    if (wb_startup) {
        /* started by a WinBridge parent: its command line, directory, environment */
        if (put_wstr(&pool, PARAMS_COMMAND_LINE, wb_startup->cmdline) < 0) return -1;
        /* WB_TRACE_ONLY=text: trace only the children whose command line holds it */
        const char *only = getenv("WB_TRACE_ONLY");
        if (only && wb_trace) {
            size_t n = strlen(only), hit = 0;
            for (const WCHAR *w = wb_startup->cmdline; *w && !hit; w++) {
                size_t k = 0;
                while (k < n && w[k] == (unsigned char)only[k]) k++;
                hit = k == n;
            }
            if (!hit) wb_trace = 0;
        }
        if (wb_startup->cwd[0]) put_wstr(&pool, PARAMS_CURRENT_DIRECTORY, wb_startup->cwd);
        /* lpReserved2 of the creator's STARTUPINFO: the CRT's inherited fd table
         * (libuv passes the IPC pipe of Node/Electron children through it) */
        if (wb_startup->runtime_bytes && wb_startup->runtime_bytes < PARAMS_SIZE - pool) {
            memcpy(the_params + pool, wb_startup->runtime, wb_startup->runtime_bytes);
            UNICODE_STRING *rd = (UNICODE_STRING *)(the_params + PARAMS_RUNTIME_DATA);
            rd->Length = rd->MaximumLength = (USHORT)wb_startup->runtime_bytes;
            rd->Buffer = (WCHAR *)(the_params + pool);
            pool = (pool + wb_startup->runtime_bytes + 7) & ~(size_t)7;
        }
    } else {
        size_t o = (size_t)snprintf(buf, sizeof buf, "\"%s\"", dos);
        for (int i = 1; i < argc && o < sizeof buf; i++) {
            /* quoted the way CommandLineToArgvW and the CRT read it back; also
             * when it holds a cmd.exe operator, so "a&b" stays one argument */
            const char *a = argv[i];
            int q = !*a || strpbrk(a, " \t\"&|<>^") != NULL;
            if (o + 2 < sizeof buf) buf[o++] = ' ';
            if (q && o + 1 < sizeof buf) buf[o++] = '"';
            for (size_t k = 0; a[k] && o + 4 < sizeof buf; k++) {
                size_t bs = 0;
                while (a[k] == '\\') { bs++; k++; }
                size_t times = (a[k] == '"' || (!a[k] && q)) ? 2 * bs : bs;   /* backslashes before a quote double */
                for (size_t j = 0; j < times && o + 4 < sizeof buf; j++) buf[o++] = '\\';
                if (!a[k]) break;
                if (a[k] == '"') buf[o++] = '\\';
                buf[o++] = a[k];
            }
            if (q && o + 1 < sizeof buf) buf[o++] = '"';
            if (o + 4 >= sizeof buf) { o = sizeof buf; break; }
            buf[o] = 0;
        }
        if (o >= sizeof buf || put_ustr(&pool, PARAMS_COMMAND_LINE, buf) < 0) return -1;
    }
    if ((!wb_startup || !wb_startup->cwd[0]) && getcwd(buf, sizeof buf - 2) &&
        wb_unix_to_dos_path(buf, dos, sizeof dos - 2) == 0) {
        strcat(dos, "\\");
        put_ustr(&pool, PARAMS_CURRENT_DIRECTORY, dos);
    }
    put_ustr(&pool, PARAMS_DLL_PATH, "");

    size_t env_bytes = 0;
    WCHAR *env;
    if (wb_startup && wb_startup->env) {
        env = alloc_page(wb_startup->env_bytes + 4096);
        if (env) { memcpy(env, wb_startup->env, wb_startup->env_bytes); env_bytes = wb_startup->env_bytes; }
    } else {
        env = build_environment(&env_bytes);
    }
    if (!env) return -1;
    PUT64(the_params, PARAMS_ENVIRONMENT, env);
    PUT64(the_params, 0x3F0, env_bytes);              /* EnvironmentSize */

    PUT64(the_peb, PEB_IMAGE_BASE, image_base);
    PUT64(the_peb, PEB_PROCESS_PARAMETERS, the_params);

    /* standard handles: fd-backed File objects, exactly where kernel32
     * GetStdHandle looks for them on Windows */
    static const unsigned off[3] = { PARAMS_STANDARD_INPUT, PARAMS_STANDARD_OUTPUT, PARAMS_STANDARD_ERROR };
    for (int fd = 0; fd < 3; fd++) {
        HANDLE h;
        if (NT_SUCCESS(wb_file_from_fd(fd, 0, &h)))
            PUT64(the_params, off[fd], h);
    }
    /* The CRT fd table a parent passed in lpReserved2 (int count, BYTE
     * flags[count], HANDLE h[count], unaligned) holds the parent's handles
     * for fds 0-2. Here a child's stdio arrives as Linux fds 0-2 and gets new
     * handles above, so point those entries at them, or the child's CRT
     * (libuv: node's stdout and IPC pipes) writes to handles it lacks. */
    UNICODE_STRING *rd = (UNICODE_STRING *)(the_params + PARAMS_RUNTIME_DATA);
    if (rd->Buffer && rd->Length >= sizeof(int)) {
        uint8_t *t = (uint8_t *)rd->Buffer;
        int count;
        memcpy(&count, t, sizeof count);
        if (count > 0 && (size_t)rd->Length >= sizeof(int) + (size_t)count * 9) {
            for (int fd = 0; fd < 3 && fd < count; fd++) {
                uint64_t h = *(uint64_t *)(the_params + off[fd]);
                if (h) memcpy(t + sizeof(int) + count + fd * 8, &h, 8);
            }
        }
    }
    *(uint32_t *)(the_params + 0) = PARAMS_SIZE; /* MaximumLength */
    *(uint32_t *)(the_params + 4) = PARAMS_SIZE; /* Length */
    *(uint32_t *)(the_params + 8) = 1;           /* Flags: PROCESS_PARAMETERS_NORMALIZED */
    return 0;
}

void *wb_teb_create(void)
{
    uint8_t *teb = alloc_page(TEB_SIZE);
    if (!teb) return NULL;

    pthread_attr_t attr;
    void *stk = NULL;
    size_t stksz = 0;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        pthread_attr_getstack(&attr, &stk, &stksz);
        pthread_attr_destroy(&attr);
    }

    PUT64(teb, TEB_STACK_BASE, (uint8_t *)stk + stksz);   /* high end */
    PUT64(teb, TEB_STACK_LIMIT, stk);                     /* low end */
    PUT64(teb, TEB_SELF, teb);
    PUT64(teb, TEB_CLIENT_PID, getpid());
    PUT64(teb, TEB_CLIENT_TID, syscall(SYS_gettid));
    PUT64(teb, TEB_PEB, the_peb);

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb) != 0) {
        perror("winbridge: arch_prctl(ARCH_SET_GS)");
        munmap(teb, TEB_SIZE);
        return NULL;
    }
    cur_teb = teb;
    return teb;
}

void *wb_teb(void) { return cur_teb; }
void *wb_peb(void) { return the_peb; }
