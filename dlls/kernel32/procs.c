/* procs.c - CreateProcess, process exit codes, pipes, handle duplication,
 * SearchPath.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "k32.h"
#include "wb/procinfo.h"

#define CREATE_UNICODE_ENVIRONMENT 0x00000400
#define STARTF_USESTDHANDLES       0x00000100
#define ERROR_FILE_NOT_FOUND       2
#define ERROR_BAD_EXE_FORMAT       193
#define MAXP 400            /* > MAX_PATH; several per frame must stay under 4 KiB (no ___chkstk_ms) */

DWORD GetFullPathNameW(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
DWORD GetCurrentDirectoryW(DWORD, LPWSTR);
UINT  GetSystemDirectoryW(LPWSTR, UINT);
UINT  GetWindowsDirectoryW(LPWSTR, UINT);
DWORD GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
LPWSTR GetEnvironmentStringsW(void);
BOOL  FreeEnvironmentStringsW(LPWSTR);

static int is_file(const WCHAR *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != 0xFFFFFFFFu && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int has_ext(const WCHAR *name)
{
    const WCHAR *dot = NULL;
    for (const WCHAR *p = name; *p; p++) {
        if (*p == '.') dot = p;
        if (*p == '\\' || *p == '/') dot = NULL;
    }
    return dot != NULL;
}

/* try dir\name[ext] */
static int try_in(const WCHAR *dir, size_t dlen, const WCHAR *name, const WCHAR *ext, WCHAR *out)
{
    size_t nlen = wcslen(name), elen = ext ? wcslen(ext) : 0;
    if (dlen + nlen + elen + 2 >= MAXP) return 0;
    size_t o = 0;
    if (dlen) {
        memcpy(out, dir, dlen * 2);
        o = dlen;
        if (out[o - 1] != '\\' && out[o - 1] != '/') out[o++] = '\\';
    }
    memcpy(out + o, name, nlen * 2);
    o += nlen;
    if (elen) { memcpy(out + o, ext, elen * 2); o += elen; }
    out[o] = 0;
    WCHAR full[MAXP];
    DWORD n = GetFullPathNameW(out, MAXP, full, NULL);
    if (!n || n >= MAXP || !is_file(full)) return 0;
    memcpy(out, full, (n + 1) * 2);
    return 1;
}

K32 DWORD SearchPathW(LPCWSTR path, LPCWSTR file, LPCWSTR ext, DWORD size, LPWSTR buf, LPWSTR *file_part)
{
    WCHAR found[MAXP];
    const WCHAR *e = (ext && !has_ext(file)) ? ext : NULL;
    int ok = 0;
    int has_dir = 0;
    for (const WCHAR *p = file; *p; p++) if (*p == '\\' || *p == '/' || *p == ':') has_dir = 1;

    if (has_dir) {
        ok = try_in(NULL, 0, file, e, found) || (e && try_in(NULL, 0, file, NULL, found));
    } else if (path) {
        for (const WCHAR *p = path; *p && !ok; ) {
            const WCHAR *s = p;
            while (*p && *p != ';') p++;
            if (p > s) ok = try_in(s, (size_t)(p - s), file, e, found);
            if (*p) p++;
        }
    } else {
        /* default order: the program's directory, current directory, system32, windows, PATH */
        WCHAR dir[MAXP];
        DWORD n = GetModuleFileNameW(NULL, dir, MAXP);
        while (n && dir[n - 1] != '\\') n--;
        if (n) ok = try_in(dir, n, file, e, found);
        if (!ok && (n = GetCurrentDirectoryW(MAXP, dir)) && n < MAXP) ok = try_in(dir, n, file, e, found);
        if (!ok && (n = GetSystemDirectoryW(dir, MAXP)) && n < MAXP) ok = try_in(dir, n, file, e, found);
        if (!ok && (n = GetWindowsDirectoryW(dir, MAXP)) && n < MAXP) ok = try_in(dir, n, file, e, found);
        if (!ok) {
            WCHAR *pathvar = k32_alloc(32767 * 2);
            if (pathvar && GetEnvironmentVariableW(u"PATH", pathvar, 32767))
                ok = SearchPathW(pathvar, file, ext, MAXP, found, NULL) != 0;
            k32_free(pathvar);
        }
    }
    if (!ok) { SetLastError(ERROR_FILE_NOT_FOUND); return 0; }
    DWORD len = (DWORD)wcslen(found);
    if (len + 1 > size) return len + 1;
    memcpy(buf, found, (len + 1) * 2);
    if (file_part) {
        WCHAR *s = buf + len;
        while (s > buf && s[-1] != '\\') s--;
        *file_part = s;
    }
    return len;
}

K32 DWORD SearchPathA(LPCSTR path, LPCSTR file, LPCSTR ext, DWORD size, LPSTR buf, LPSTR *file_part)
{
    WCHAR *wp = path ? k32_a_to_w(path) : NULL, *wf = k32_a_to_w(file), *we = ext ? k32_a_to_w(ext) : NULL;
    WCHAR out[MAXP];
    DWORD n = wf ? SearchPathW(wp, wf, we, MAXP, out, NULL) : 0;
    k32_free(wp); k32_free(wf); k32_free(we);
    if (!n || n >= MAXP) return n;
    int bytes = WideCharToMultiByte(CP_UTF8, 0, out, -1, NULL, 0, NULL, NULL);
    if ((DWORD)bytes > size) return (DWORD)bytes;
    WideCharToMultiByte(CP_UTF8, 0, out, -1, buf, bytes, NULL, NULL);
    if (file_part) { char *s = buf + bytes - 1; while (s > buf && s[-1] != '\\') s--; *file_part = s; }
    return (DWORD)bytes - 1;
}

/* ---------------- CreateProcess ---------------- */

typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } PROCESS_INFORMATION;

static size_t block_bytes_w(const WCHAR *b)
{
    const WCHAR *p = b;
    while (*p) p += wcslen(p) + 1;
    return ((size_t)(p - b) + 1) * 2;
}

static int ends_with_i(const WCHAR *s, const char *ext)
{
    size_t n = wcslen(s), m = 0;
    while (ext[m]) m++;
    if (n < m) return 0;
    for (size_t i = 0; i < m; i++) {
        WCHAR c = s[n - m + i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != (WCHAR)ext[i]) return 0;
    }
    return 1;
}

/* ---------------- process/thread attribute lists ---------------- */

#define HANDLE_FLAG_INHERIT              0x1
#define HANDLE_FLAG_PROTECT_FROM_CLOSE   0x2
#ifndef ERROR_GEN_FAILURE
#define ERROR_GEN_FAILURE                31
#endif
#define EXTENDED_STARTUPINFO_PRESENT     0x00080000
#define PROC_THREAD_ATTRIBUTE_HANDLE_LIST 0x00020002
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016

typedef struct {
    DWORD max, count;
    struct { DWORD_PTR attr; PVOID value; SIZE_T size; } e[1];
} attr_list;

K32 BOOL InitializeProcThreadAttributeList(void *list, DWORD count, DWORD flags, SIZE_T *size)
{
    if (flags || !size) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    SIZE_T need = sizeof(attr_list) + (count ? count - 1 : 0) * sizeof(((attr_list *)0)->e[0]);
    if (!list || *size < need) { *size = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    attr_list *al = list;
    al->max = count;
    al->count = 0;
    return TRUE;
}

K32 BOOL UpdateProcThreadAttribute(void *list, DWORD flags, DWORD_PTR attr, PVOID value, SIZE_T size,
                                   PVOID prev, SIZE_T *retsize)
{
    (void)prev; (void)retsize;
    attr_list *al = list;
    if (!al || flags) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD i;
    for (i = 0; i < al->count && al->e[i].attr != attr; i++) {}
    if (i == al->count) {
        if (al->count == al->max) { SetLastError(ERROR_GEN_FAILURE); return FALSE; }
        al->count++;
    }
    al->e[i].attr = attr;           /* attributes we do not act on are kept and ignored */
    al->e[i].value = value;
    al->e[i].size = size;
    return TRUE;
}

K32 void DeleteProcThreadAttributeList(void *list) { (void)list; }

K32 BOOL CreateProcessW(LPCWSTR app, LPWSTR cmdline, LPSECURITY_ATTRIBUTES psa, LPSECURITY_ATTRIBUTES tsa,
                        BOOL inherit, DWORD flags, LPVOID env, LPCWSTR cwd, LPVOID si, PROCESS_INFORMATION *pi)
{
    (void)psa; (void)tsa;
    WCHAR name[MAXP], exe[MAXP];
    const WCHAR *args = NULL;                         /* command line after the program name */

    if (app) {
        size_t n = wcslen(app);
        if (n >= MAXP) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(name, app, (n + 1) * 2);
    } else {
        if (!cmdline) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        const WCHAR *p = cmdline;
        while (*p == ' ' || *p == '\t') p++;
        size_t n = 0;
        if (*p == '"') { p++; while (*p && *p != '"' && n < MAXP - 1) name[n++] = *p++; if (*p == '"') p++; }
        else while (*p && *p != ' ' && *p != '\t' && n < MAXP - 1) name[n++] = *p++;
        name[n] = 0;
        args = p;
    }
    if (!SearchPathW(NULL, name, u".exe", MAXP, exe, NULL)) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }

    /* the command line the child sees */
    WCHAR *line = k32_alloc(32768 * 2);
    if (!line) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t lo = 0;
#define LINE_ADD(s) do { const WCHAR *_s = (s); while (*_s && lo < 32766) line[lo++] = *_s++; } while (0)
    if (ends_with_i(exe, ".bat") || ends_with_i(exe, ".cmd")) {
        /* batch files run in cmd.exe, as on Windows */
        WCHAR comspec[MAXP];
        DWORD cn = GetEnvironmentVariableW(u"ComSpec", comspec, MAXP);
        if (!cn || cn >= MAXP) { GetSystemDirectoryW(comspec, MAXP); lstrcatW(comspec, u"\\cmd.exe"); }
        LINE_ADD(u"cmd.exe /c \""); LINE_ADD(exe); LINE_ADD(u"\"");
        if (args) LINE_ADD(args);
        else if (cmdline) LINE_ADD(cmdline);
        memcpy(exe, comspec, (wcslen(comspec) + 1) * 2);
    } else if (cmdline) {
        LINE_ADD(cmdline);
    } else {
        LINE_ADD(u"\""); LINE_ADD(exe); LINE_ADD(u"\"");
    }
    line[lo] = 0;
#undef LINE_ADD

    WB_PROCESS_PARAMS pp;
    memset(&pp, 0, sizeof pp);
    if (!k32_nt_path(exe, &pp.ImagePath)) { k32_free(line); return FALSE; }
    RtlInitUnicodeString(&pp.CommandLine, line);

    WCHAR dir[MAXP];
    DWORD dn = cwd ? GetFullPathNameW(cwd, MAXP, dir, NULL) : GetCurrentDirectoryW(MAXP, dir);
    if (!dn || dn >= MAXP) dir[0] = 0;
    RtlInitUnicodeString(&pp.CurrentDirectory, dir);

    WCHAR *own_env = NULL;
    if (!env) {
        own_env = GetEnvironmentStringsW();
        pp.Environment = own_env;
        pp.EnvironmentSize = own_env ? block_bytes_w(own_env) : 0;
    } else if (flags & CREATE_UNICODE_ENVIRONMENT) {
        pp.Environment = env;
        pp.EnvironmentSize = block_bytes_w(env);
    } else {                                          /* ANSI block -> UTF-16 */
        const char *a = env, *p = a;
        while (*p) p += strlen(p) + 1;
        int n = MultiByteToWideChar(CP_UTF8, 0, a, (int)(p - a) + 1, NULL, 0);
        own_env = k32_alloc((SIZE_T)n * 2);
        if (own_env) MultiByteToWideChar(CP_UTF8, 0, a, (int)(p - a) + 1, own_env, n);
        pp.Environment = own_env;
        pp.EnvironmentSize = (SIZE_T)n * 2;
    }

    if (si && (*(DWORD *)((uint8_t *)si + 0x3C) & STARTF_USESTDHANDLES)) {
        pp.StdInput  = *(HANDLE *)((uint8_t *)si + 0x50);
        pp.StdOutput = *(HANDLE *)((uint8_t *)si + 0x58);
        pp.StdError  = *(HANDLE *)((uint8_t *)si + 0x60);
    }
    if (si && *(WORD *)((uint8_t *)si + 0x42) && *(void **)((uint8_t *)si + 0x48)) {   /* cbReserved2, lpReserved2 */
        pp.RuntimeData = *(void **)((uint8_t *)si + 0x48);
        pp.RuntimeDataSize = *(WORD *)((uint8_t *)si + 0x42);
    }
    if (flags & CREATE_SUSPENDED) pp.Flags |= WB_PROCESS_SUSPENDED;
    /* STARTUPINFOEX: PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE puts the child on that console */
    if (si && (flags & EXTENDED_STARTUPINFO_PRESENT) && *(DWORD *)si >= 0x70) {
        const attr_list *al = *(attr_list *const *)((uint8_t *)si + 0x68);
        for (DWORD i = 0; al && i < al->count; i++)
            if (al->e[i].attr == PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE) pp.PseudoConsole = al->e[i].value;
    }
    if (inherit) {
        pp.Flags |= WB_PROCESS_INHERIT;
        /* STARTUPINFOEX: PROC_THREAD_ATTRIBUTE_HANDLE_LIST limits what is inherited */
        if (si && (flags & EXTENDED_STARTUPINFO_PRESENT) && *(DWORD *)si >= 0x70) {
            const attr_list *al = *(attr_list *const *)((uint8_t *)si + 0x68);
            for (DWORD i = 0; al && i < al->count; i++)
                if (al->e[i].attr == PROC_THREAD_ATTRIBUTE_HANDLE_LIST) {
                    pp.HandleList = al->e[i].value;
                    pp.HandleCount = al->e[i].size / sizeof(HANDLE);
                }
        }
    }

    HANDLE hp = NULL, ht = NULL;
    CLIENT_ID cid;
    NTSTATUS st = NtWbCreateProcess(&pp, &hp, &ht, &cid);
    RtlFreeUnicodeString(&pp.ImagePath);
    k32_free(line);
    if (own_env) { if (!env) FreeEnvironmentStringsW(own_env); else k32_free(own_env); }
    if (!NT_SUCCESS(st)) {
        if (st == STATUS_INVALID_IMAGE_FORMAT) SetLastError(ERROR_BAD_EXE_FORMAT);
        else k32_fail(st);
        return FALSE;
    }
    if (pi) {
        pi->hProcess = hp;
        pi->hThread = ht;
        pi->dwProcessId = (DWORD)(uintptr_t)cid.UniqueProcess;
        pi->dwThreadId = (DWORD)(uintptr_t)cid.UniqueThread;
    } else {
        NtClose(hp);
        NtClose(ht);
    }
    return TRUE;
}

K32 BOOL CreateProcessA(LPCSTR app, LPSTR cmdline, LPSECURITY_ATTRIBUTES psa, LPSECURITY_ATTRIBUTES tsa,
                        BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd, LPVOID si, PROCESS_INFORMATION *pi)
{
    WCHAR *wa = app ? k32_a_to_w(app) : NULL, *wc = cmdline ? k32_a_to_w(cmdline) : NULL, *wd = cwd ? k32_a_to_w(cwd) : NULL;
    BOOL r = CreateProcessW(wa, wc, psa, tsa, inherit, flags, env, wd, si, pi);   /* STARTUPINFOA has the same layout for what we read */
    k32_free(wa); k32_free(wc); k32_free(wd);
    return r;
}

K32 BOOL GetExitCodeProcess(HANDLE h, LPDWORD code)
{
    PROCESS_BASIC_INFORMATION pbi;
    NTSTATUS st = NtQueryInformationProcess(h, ProcessBasicInformation, &pbi, sizeof pbi, NULL);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    if (code) *code = (DWORD)pbi.ExitStatus;
    return TRUE;
}

K32 DWORD GetProcessId(HANDLE h)
{
    PROCESS_BASIC_INFORMATION pbi;
    NTSTATUS st = NtQueryInformationProcess(h, ProcessBasicInformation, &pbi, sizeof pbi, NULL);
    if (!NT_SUCCESS(st)) { k32_fail(st); return 0; }
    return (DWORD)pbi.UniqueProcessId;
}

/* ---------------- pipes / handles ---------------- */

K32 BOOL SetHandleInformation(HANDLE h, DWORD mask, DWORD flags);

K32 BOOL CreatePipe(PHANDLE rd, PHANDLE wr, LPSECURITY_ATTRIBUTES sa, DWORD size)
{
    (void)size;
    NTSTATUS st = NtWbCreatePipe(rd, wr, 0);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    if (sa && sa->bInheritHandle) {
        SetHandleInformation(*rd, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        SetHandleInformation(*wr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    }
    return TRUE;
}

K32 BOOL DuplicateHandle(HANDLE src_proc, HANDLE src, HANDLE dst_proc, PHANDLE dst, DWORD access, BOOL inherit, DWORD options)
{
    NTSTATUS st = NtDuplicateObject(src_proc, src, dst_proc, dst, access, inherit ? 2 : 0, options);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

/* ObjectHandleFlagInformation: { BOOLEAN Inherit, ProtectFromClose } */
K32 BOOL GetHandleInformation(HANDLE h, LPDWORD flags)
{
    BOOLEAN f[2];
    NTSTATUS st = NtQueryObject(h, 4, f, sizeof f, NULL);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    if (flags) *flags = (f[0] ? HANDLE_FLAG_INHERIT : 0) | (f[1] ? HANDLE_FLAG_PROTECT_FROM_CLOSE : 0);
    return TRUE;
}

K32 BOOL SetHandleInformation(HANDLE h, DWORD mask, DWORD flags)
{
    BOOLEAN f[2];
    NTSTATUS st = NtQueryObject(h, 4, f, sizeof f, NULL);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    if (mask & HANDLE_FLAG_INHERIT) f[0] = (flags & HANDLE_FLAG_INHERIT) != 0;
    if (mask & HANDLE_FLAG_PROTECT_FROM_CLOSE) f[1] = (flags & HANDLE_FLAG_PROTECT_FROM_CLOSE) != 0;
    st = NtSetInformationObject(h, 4, f, sizeof f);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

/* ---------------- pseudo consoles (wbcore conpty.c: a Linux pty) ---------------- */

typedef void *HPCON;
#ifndef S_OK
#define S_OK         ((HRESULT)0)
#endif
#ifndef E_FAIL
#define E_FAIL       ((HRESULT)0x80004005)
#endif
#ifndef E_INVALIDARG
#define E_INVALIDARG ((HRESULT)0x80070057)
#endif

static HRESULT pcon_hr(NTSTATUS st)
{
    if (NT_SUCCESS(st)) return S_OK;
    DWORD e = RtlNtStatusToDosError(st);
    return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : E_FAIL;
}

/* COORD is passed by value: X (columns) in the low word, Y (rows) in the high one */
K32 HRESULT CreatePseudoConsole(DWORD size, HANDLE in, HANDLE out, DWORD flags, HPCON *pc)
{
    if (!pc) return E_INVALIDARG;
    *pc = NULL;
    if ((int16_t)(size & 0xFFFF) < 1 || (int16_t)(size >> 16) < 1) return E_INVALIDARG;
    HANDLE h = NULL;
    HRESULT hr = pcon_hr(NtWbCreatePseudoConsole(in, out, size, flags, &h));
    if (hr >= 0) *pc = h;
    return hr;
}

K32 HRESULT ResizePseudoConsole(HPCON pc, DWORD size)
{
    if (!pc || (int16_t)(size & 0xFFFF) < 1 || (int16_t)(size >> 16) < 1) return E_INVALIDARG;
    return pcon_hr(NtWbResizePseudoConsole(pc, size));
}

K32 void ClosePseudoConsole(HPCON pc)
{
    if (pc) NtClose(pc);
}

