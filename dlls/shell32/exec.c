/* exec.c - ShellExecute.
 *
 *   http:, https:, mailto:  the host's browser or mail program
 *                           (NtWbUnixCall(WB_UNIX_SHELL), src/wbcore/shellopen.c),
 *                           unless the prefix registers its own handler
 *   other "scheme:" URLs    HKEY_CLASSES_ROOT\<scheme>\shell\open\command when
 *                           the key has "URL Protocol" (roblox-studio:, ...)
 *   .exe, .com, .bat, .cmd  CreateProcess
 *   other files             HKEY_CLASSES_ROOT\.<ext> -> ProgID -> shell\<verb>\command
 *
 * In a command template %1 and %L are the file or URL, %* the
 * parameters; a template without %1 gets the file appended, quoted.
 * Classes are looked up in HKCU\Software\Classes before HKEY_CLASSES_ROOT.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wb/minidll.h"
#include "wb/shellinfo.h"

typedef void *HKEY;
#define HKEY_CLASSES_ROOT ((HKEY)(ULONG_PTR)0x80000000)
#define HKEY_CURRENT_USER ((HKEY)(ULONG_PTR)0x80000001)
#define KEY_READ          0x20019
#define REG_SZ            1
#define REG_EXPAND_SZ     2

typedef struct {
    DWORD cb; LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2; BYTE *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;
typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } PROCESS_INFORMATION;

IMPORT LONG  RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
IMPORT LONG  RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
IMPORT LONG  RegCloseKey(HKEY);
IMPORT DWORD ExpandEnvironmentStringsW(LPCWSTR, LPWSTR, DWORD);
IMPORT BOOL  CreateProcessW(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, STARTUPINFOW *,
                            PROCESS_INFORMATION *);
IMPORT BOOL  CloseHandle(HANDLE);
IMPORT DWORD GetFileAttributesW(LPCWSTR);
IMPORT HANDLE GetProcessHeap(void);
IMPORT LPVOID HeapAlloc(HANDLE, DWORD, SIZE_T);
IMPORT BOOL  HeapFree(HANDLE, DWORD, LPVOID);
IMPORT LPWSTR lstrcpyW(LPWSTR, LPCWSTR);
IMPORT LPWSTR lstrcatW(LPWSTR, LPCWSTR);
IMPORT int   lstrcmpiW(LPCWSTR, LPCWSTR);

#define ERROR_FILE_NOT_FOUND    2
#define ERROR_ACCESS_DENIED     5
#define ERROR_NOT_ENOUGH_MEMORY 8
#define ERROR_INVALID_PARAMETER 87
#define ERROR_NO_ASSOCIATION    1155
#define SE_ERR_FNF              2
#define SE_ERR_ACCESSDENIED     5
#define SE_ERR_OOM              8
#define SE_ERR_NOASSOC          31
#define SEE_MASK_NOCLOSEPROCESS 0x40
#define STARTF_USESHOWWINDOW    0x1

typedef struct {
    DWORD cbSize;
    ULONG fMask;
    HWND hwnd;
    LPCWSTR lpVerb, lpFile, lpParameters, lpDirectory;
    int nShow;
    HANDLE hInstApp;
    void *lpIDList;
    LPCWSTR lpClass;
    HKEY hkeyClass;
    DWORD dwHotKey;
    HANDLE hIcon;
    HANDLE hProcess;
} SHELLEXECUTEINFOW;

static WCHAR *walloc(SIZE_T chars) { return HeapAlloc(GetProcessHeap(), 0, chars * sizeof(WCHAR)); }
static void wfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static int ieq(WCHAR a, WCHAR b)
{
    if (a >= 'A' && a <= 'Z') a += 32;
    if (b >= 'A' && b <= 'Z') b += 32;
    return a == b;
}

static int istarts(LPCWSTR s, const char *p)
{
    for (; *p; s++, p++) if (!*s || !ieq(*s, (WCHAR)*p)) return 0;
    return 1;
}

/* length of "scheme" when s is "scheme:..." (2+ chars, so "C:\x" is a path) */
static int scheme_len(LPCWSTR s)
{
    int i = 0;
    while ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
           (i && ((s[i] >= '0' && s[i] <= '9') || s[i] == '+' || s[i] == '-' || s[i] == '.'))) i++;
    return i >= 2 && s[i] == ':' ? i : 0;
}

/* HKCR\<key> the way Windows merges it: HKCU\Software\Classes first (per-user
 * installers such as Roblox's register there), then the machine classes */
static LONG open_class(LPCWSTR key, HKEY *k)
{
    static const WCHAR user[] = L"Software\\Classes\\";
    SIZE_T n = wcslen(user) + wcslen(key) + 1;
    WCHAR *full = walloc(n);
    if (full) {
        lstrcpyW(full, user);
        lstrcatW(full, key);
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, full, 0, KEY_READ, k);
        wfree(full);
        if (!r) return 0;
    }
    return RegOpenKeyExW(HKEY_CLASSES_ROOT, key, 0, KEY_READ, k);
}

/* a string value of HKCR\<key>, expanded; caller frees */
static WCHAR *reg_string(LPCWSTR key, LPCWSTR value)
{
    HKEY k;
    if (open_class(key, &k)) return NULL;
    DWORD type = 0, bytes = 0;
    WCHAR *out = NULL;
    if (!RegQueryValueExW(k, value, NULL, &type, NULL, &bytes) && (type == REG_SZ || type == REG_EXPAND_SZ) &&
        bytes && bytes < 65536) {
        WCHAR *raw = walloc(bytes / 2 + 1);
        if (raw && !RegQueryValueExW(k, value, NULL, &type, (BYTE *)raw, &bytes)) {
            raw[bytes / 2] = 0;
            if (type == REG_EXPAND_SZ) {
                DWORD n = ExpandEnvironmentStringsW(raw, NULL, 0);
                if (n && (out = walloc(n))) ExpandEnvironmentStringsW(raw, out, n);
                wfree(raw);
            } else out = raw;
        } else wfree(raw);
    }
    RegCloseKey(k);
    return out;
}

static int reg_has(LPCWSTR key, LPCWSTR value)
{
    HKEY k;
    if (open_class(key, &k)) return 0;
    DWORD type, bytes = 0;
    int ok = !RegQueryValueExW(k, value, NULL, &type, NULL, &bytes);
    RegCloseKey(k);
    return ok;
}

/* "<cls>\shell\<verb>\command" default value */
static WCHAR *class_command(LPCWSTR cls, LPCWSTR verb)
{
    static const WCHAR sh[] = L"\\shell\\", cmd[] = L"\\command";
    if (!verb || !*verb) verb = L"open";
    SIZE_T n = wcslen(cls) + wcslen(verb) + 32;
    WCHAR *key = walloc(n);
    if (!key) return NULL;
    lstrcpyW(key, cls);
    lstrcatW(key, sh);
    lstrcatW(key, verb);
    lstrcatW(key, cmd);
    WCHAR *c = reg_string(key, NULL);
    wfree(key);
    return c;
}

/* the command template with %1/%L/%* filled in */
static WCHAR *fill(LPCWSTR tmpl, LPCWSTR file, LPCWSTR params)
{
    SIZE_T fl = wcslen(file), pl = params ? wcslen(params) : 0, n = wcslen(tmpl) + 4;
    for (LPCWSTR t = tmpl; *t; t++) if (*t == '%') n += fl + pl;
    WCHAR *out = walloc(n + fl + 4);
    if (!out) return NULL;
    WCHAR *o = out;
    int used = 0;
    for (LPCWSTR t = tmpl; *t; t++) {
        if (t[0] == '%' && (t[1] == '1' || t[1] == 'l' || t[1] == 'L')) {
            memcpy(o, file, fl * sizeof(WCHAR)); o += fl; t++; used = 1;
        } else if (t[0] == '%' && t[1] == '*') {
            if (pl) { memcpy(o, params, pl * sizeof(WCHAR)); o += pl; }
            t++;
        } else if (t[0] == '%' && t[1] >= '2' && t[1] <= '9') {
            t++;
        } else *o++ = *t;
    }
    if (!used) { *o++ = ' '; *o++ = '"'; memcpy(o, file, fl * sizeof(WCHAR)); o += fl; *o++ = '"'; }
    *o = 0;
    return out;
}

static DWORD run(LPWSTR cmdline, LPCWSTR dir, int show, HANDLE *proc)
{
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = (WORD)show;
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, dir && *dir ? dir : NULL, &si, &pi))
        return GetLastError();
    CloseHandle(pi.hThread);
    if (proc) *proc = pi.hProcess;
    else CloseHandle(pi.hProcess);
    return 0;
}

static DWORD host_url(LPCWSTR url)
{
    int n = WideCharToMultiByte(65001, 0, url, -1, NULL, 0, NULL, NULL);
    if (n <= 1 || n > WB_SHELL_URL_MAX) return ERROR_INVALID_PARAMETER;
    char *u = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)n);
    if (!u) return ERROR_NOT_ENOUGH_MEMORY;
    WideCharToMultiByte(65001, 0, url, -1, u, n, NULL, NULL);
    wb_shell_url p = { (uint64_t)(ULONG_PTR)u, (uint32_t)(n - 1), 0 };
    NTSTATUS st = NtWbUnixCall(WB_UNIX_SHELL, WB_SHELL_OPEN_URL, &p);
    HeapFree(GetProcessHeap(), 0, u);
    return st ? ERROR_NO_ASSOCIATION : p.error;
}

static DWORD execute(LPCWSTR verb, LPCWSTR file, LPCWSTR params, LPCWSTR dir, int show, HANDLE *proc)
{
    if (proc) *proc = NULL;
    if (!file || !*file) return ERROR_FILE_NOT_FOUND;
    WCHAR *tmpl = NULL, *cmd = NULL, *unq = NULL;
    DWORD err;

    /* a quoted file or URL loses its quotes, as on Windows: Chromium's
     * shell.openExternal passes "\"https://...\"" */
    SIZE_T flen = wcslen(file);
    if (flen >= 2 && file[0] == '"' && file[flen - 1] == '"') {
        if (!(unq = walloc(flen - 1))) return ERROR_NOT_ENOUGH_MEMORY;
        memcpy(unq, file + 1, (flen - 2) * sizeof(WCHAR));
        unq[flen - 2] = 0;
        err = execute(verb, unq, params, dir, show, proc);
        wfree(unq);
        return err;
    }

    int sl = scheme_len(file);
    if (sl) {                                            /* a URL */
        WCHAR scheme[64];
        if (sl >= 64) return ERROR_NO_ASSOCIATION;
        memcpy(scheme, file, sl * sizeof(WCHAR));
        scheme[sl] = 0;
        if (reg_has(scheme, L"URL Protocol")) tmpl = class_command(scheme, verb);
        if (!tmpl) {
            if (istarts(file, "http:") || istarts(file, "https:") || istarts(file, "mailto:")) return host_url(file);
            return ERROR_NO_ASSOCIATION;
        }
        cmd = fill(tmpl, file, params);
    } else {
        LPCWSTR dot = NULL;
        for (LPCWSTR p = file; *p; p++) {
            if (*p == '.') dot = p;
            else if (*p == '\\' || *p == '/') dot = NULL;
        }
        int program = !dot || !lstrcmpiW(dot, L".exe") || !lstrcmpiW(dot, L".com") ||
                      !lstrcmpiW(dot, L".bat") || !lstrcmpiW(dot, L".cmd");
        if (program && (!verb || !*verb || !lstrcmpiW(verb, L"open") || !lstrcmpiW(verb, L"runas"))) {
            SIZE_T n = wcslen(file) + (params ? wcslen(params) : 0) + 4;
            if (!(cmd = walloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
            lstrcpyW(cmd, L"\"");
            lstrcatW(cmd, file);
            lstrcatW(cmd, L"\"");
            if (params && *params) { lstrcatW(cmd, L" "); lstrcatW(cmd, params); }
        } else {
            if (GetFileAttributesW(file) == INVALID_FILE_ATTRIBUTES) return ERROR_FILE_NOT_FOUND;
            WCHAR *progid = dot ? reg_string(dot, NULL) : NULL;
            if (progid) { tmpl = class_command(progid, verb); wfree(progid); }
            if (!tmpl) return ERROR_NO_ASSOCIATION;
            cmd = fill(tmpl, file, params);
        }
    }
    wfree(tmpl);
    if (!cmd) return ERROR_NOT_ENOUGH_MEMORY;
    err = run(cmd, dir, show, proc);
    wfree(cmd);
    return err;
}

static HANDLE se_code(DWORD err)
{
    switch (err) {
    case 0: return (HANDLE)(ULONG_PTR)42;
    case ERROR_FILE_NOT_FOUND: return (HANDLE)(ULONG_PTR)SE_ERR_FNF;
    case ERROR_ACCESS_DENIED: return (HANDLE)(ULONG_PTR)SE_ERR_ACCESSDENIED;
    case ERROR_NOT_ENOUGH_MEMORY: return (HANDLE)(ULONG_PTR)SE_ERR_OOM;
    default: return (HANDLE)(ULONG_PTR)SE_ERR_NOASSOC;
    }
}

EXPORT HANDLE ShellExecuteW(HWND hwnd, LPCWSTR verb, LPCWSTR file, LPCWSTR params, LPCWSTR dir, int show)
{
    (void)hwnd;
    DWORD err = execute(verb, file, params, dir, show, NULL);
    SetLastError(err);
    return se_code(err);
}

EXPORT HANDLE ShellExecuteA(HWND hwnd, LPCSTR verb, LPCSTR file, LPCSTR params, LPCSTR dir, int show)
{
    WCHAR *w[4] = { NULL, NULL, NULL, NULL };
    LPCSTR a[4] = { verb, file, params, dir };
    for (int i = 0; i < 4; i++)
        if (a[i]) {
            int n = MultiByteToWideChar(0, 0, a[i], -1, NULL, 0);
            if ((w[i] = walloc((SIZE_T)n))) MultiByteToWideChar(0, 0, a[i], -1, w[i], n);
        }
    HANDLE r = ShellExecuteW(hwnd, w[0], w[1], w[2], w[3], show);
    DWORD e = GetLastError();
    for (int i = 0; i < 4; i++) wfree(w[i]);
    SetLastError(e);
    return r;
}

EXPORT BOOL ShellExecuteExW(SHELLEXECUTEINFOW *info)
{
    if (!info || info->cbSize < sizeof *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    HANDLE proc = NULL;
    DWORD err = execute(info->lpVerb, info->lpFile, info->lpParameters, info->lpDirectory, info->nShow,
                        (info->fMask & SEE_MASK_NOCLOSEPROCESS) ? &proc : NULL);
    info->hInstApp = se_code(err);
    if (info->fMask & SEE_MASK_NOCLOSEPROCESS) info->hProcess = proc;
    SetLastError(err);
    return err == 0;
}
