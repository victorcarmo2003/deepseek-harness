/* shell32.c - the shell pieces applications use without a shell: the
 * command line splitter, known folders (from the environment the prefix
 * sets up), a minimal path-only ITEMIDLIST, and refusals for what needs
 * a desktop shell (icons, the old dialogs). ShellExecute is exec.c; the
 * file dialogs and shell items are filedialog.c.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define WB_MINIDLL_MAIN
#include "wb/minidll.h"

IMPORT DWORD GetModuleFileNameW(HANDLE, LPWSTR, DWORD);
IMPORT BOOL  CreateDirectoryW(LPCWSTR, LPVOID);
IMPORT DWORD GetFileAttributesW(LPCWSTR);
IMPORT LPVOID CoTaskMemAlloc(SIZE_T);
IMPORT void   CoTaskMemFree(LPVOID);
IMPORT HRESULT CoGetMalloc(DWORD, void **);

#define ERROR_FILE_NOT_FOUND    2
#define ERROR_INVALID_PARAMETER 87
#define FILE_ATTRIBUTE_DIRECTORY 0x10

typedef struct { USHORT cb; BYTE abID[1]; } SHITEMID;
typedef struct { SHITEMID mkid; } ITEMIDLIST;
typedef ITEMIDLIST *PIDLIST_ABSOLUTE;
typedef const ITEMIDLIST *PCIDLIST_ABSOLUTE;

/* ---------------- CommandLineToArgvW ---------------- */

/* Splits like the Microsoft C runtime: argv[0] ends at the closing quote
 * or the first blank, untouched; later arguments honour quotes, 2n
 * backslashes + quote = n backslashes + toggle, 2n+1 = n + a literal
 * quote, and "" inside quotes = a literal quote. Pass 1 counts, pass 2
 * fills one LocalAlloc block: the pointer array, then the strings. */
static int split(LPCWSTR s, WCHAR **argv, WCHAR *out)
{
    int argc = 0;
    /* argv[0] */
    if (argv) argv[0] = out;
    if (*s == '"') {
        s++;
        while (*s && *s != '"') { if (out) *out++ = *s; s++; }
        if (*s == '"') s++;
    } else {
        while (*s && *s != ' ' && *s != '\t') { if (out) *out++ = *s; s++; }
    }
    if (out) *out++ = 0;
    argc = 1;

    for (;;) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) break;
        if (argv) argv[argc] = out;
        argc++;
        int quoted = 0;
        while (*s && (quoted || (*s != ' ' && *s != '\t'))) {
            if (*s == '\\') {
                int n = 0;
                while (*s == '\\') { n++; s++; }
                if (*s == '"') {
                    for (int i = 0; i < n / 2; i++) if (out) *out++ = '\\';
                    if (n & 1) { if (out) *out++ = '"'; s++; }
                } else {
                    for (int i = 0; i < n; i++) if (out) *out++ = '\\';
                }
            } else if (*s == '"') {
                s++;
                if (quoted && *s == '"') { if (out) *out++ = '"'; s++; }
                else quoted = !quoted;
            } else {
                if (out) *out++ = *s;
                s++;
            }
        }
        if (out) *out++ = 0;
    }
    return argc;
}

/* length in WCHARs of all the strings pass 2 writes (an upper bound) */
static SIZE_T split_chars(LPCWSTR s, int argc) { return wcslen(s) + (SIZE_T)argc + 1; }

EXPORT LPWSTR *CommandLineToArgvW(LPCWSTR cmd, int *count)
{
    if (!count) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    WCHAR exe[260];
    if (!cmd || !*cmd) {
        DWORD n = GetModuleFileNameW(NULL, exe, 260);
        if (n >= 260) n = 259;
        exe[n] = 0;
        LPWSTR *argv = LocalAlloc(0, 2 * sizeof(LPWSTR) + (n + 1) * sizeof(WCHAR));
        if (!argv) return NULL;
        argv[0] = (LPWSTR)(argv + 2);
        argv[1] = NULL;
        memcpy(argv[0], exe, (n + 1) * sizeof(WCHAR));
        *count = 1;
        return argv;
    }
    int argc = split(cmd, NULL, NULL);
    SIZE_T chars = split_chars(cmd, argc);
    LPWSTR *argv = LocalAlloc(0, (SIZE_T)(argc + 1) * sizeof(LPWSTR) + chars * sizeof(WCHAR));
    if (!argv) return NULL;
    split(cmd, argv, (WCHAR *)(argv + argc + 1));
    argv[argc] = NULL;
    *count = argc;
    return argv;
}

/* ---------------- known folders ---------------- */

struct folder {
    GUID id;
    int csidl;
    const WCHAR *env;           /* base directory */
    const WCHAR *sub;           /* appended to it, or NULL */
};

static const struct folder folders[] = {
    { { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } }, 0x1A, L"APPDATA", NULL },
    { { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } }, 0x1C, L"LOCALAPPDATA", NULL },
    { { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } }, -1, L"USERPROFILE", L"\\AppData\\LocalLow" },
    { { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } }, 0x28, L"USERPROFILE", NULL },
    { { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } }, 0x05, L"USERPROFILE", L"\\Documents" },
    { { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } }, 0x10, L"USERPROFILE", L"\\Desktop" },
    { { 0x374DE290, 0x123F, 0x4565, { 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B } }, -1, L"USERPROFILE", L"\\Downloads" },
    { { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } }, 0x27, L"USERPROFILE", L"\\Pictures" },
    { { 0x4BD8D571, 0x6D19, 0x48D3, { 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43 } }, 0x0D, L"USERPROFILE", L"\\Music" },
    { { 0x18989B1D, 0x99B5, 0x455B, { 0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC } }, 0x0E, L"USERPROFILE", L"\\Videos" },
    { { 0x4C5C32FF, 0xBB9D, 0x43B0, { 0xB5, 0xB4, 0x2D, 0x72, 0xE5, 0x4E, 0xAA, 0xA4 } }, -1, L"USERPROFILE", L"\\Saved Games" },
    { { 0x5CD7AEE2, 0x2219, 0x4A67, { 0xB8, 0x5D, 0x6C, 0x9C, 0xE1, 0x56, 0x60, 0xCB } }, -1, L"LOCALAPPDATA", L"\\Programs" },
    { { 0x352481E8, 0x33BE, 0x4251, { 0xBA, 0x85, 0x60, 0x07, 0xCA, 0xED, 0xCF, 0x9D } }, 0x20, L"LOCALAPPDATA", L"\\Microsoft\\Windows\\INetCache" },
    { { 0xA63293E8, 0x664E, 0x48DB, { 0xA0, 0x79, 0xDF, 0x75, 0x9E, 0x05, 0x09, 0xF7 } }, 0x15, L"APPDATA", L"\\Microsoft\\Windows\\Templates" },
    { { 0xAE50C081, 0xEBD2, 0x438A, { 0x86, 0x55, 0x8A, 0x09, 0x2E, 0x34, 0x98, 0x7A } }, 0x08, L"APPDATA", L"\\Microsoft\\Windows\\Recent" },
    { { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } }, 0x0B, L"APPDATA", L"\\Microsoft\\Windows\\Start Menu" },
    { { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xAB, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } }, 0x02, L"APPDATA", L"\\Microsoft\\Windows\\Start Menu\\Programs" },
    { { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } }, 0x07, L"APPDATA", L"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },
    { { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } }, 0x23, L"ProgramData", NULL },
    { { 0xDFDF76A2, 0xC82A, 0x4D63, { 0x90, 0x6A, 0x56, 0x44, 0xAC, 0x45, 0x73, 0x85 } }, -1, L"PUBLIC", NULL },
    { { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } }, 0x26, L"ProgramFiles", NULL },
    { { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } }, 0x2A, L"ProgramFiles(x86)", NULL },
    { { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } }, 0x24, L"windir", NULL },
    { { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } }, 0x25, L"windir", L"\\system32" },
    { { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } }, 0x14, L"windir", L"\\Fonts" },
};

#define KF_FLAG_CREATE    0x00008000
#define CSIDL_FLAG_CREATE 0x8000
#define CSIDL_DESKTOP     0x0000

static const struct folder *folder_by_id(const GUID *id)
{
    for (unsigned i = 0; i < sizeof folders / sizeof folders[0]; i++)
        if (guid_eq(&folders[i].id, id)) return &folders[i];
    return NULL;
}

static const struct folder *folder_by_csidl(int csidl)
{
    if (csidl == CSIDL_DESKTOP) csidl = 0x10;   /* the desktop folder on disk */
    for (unsigned i = 0; i < sizeof folders / sizeof folders[0]; i++)
        if (folders[i].csidl == csidl) return &folders[i];
    return NULL;
}

/* the folder path into buf[260]; 0 or an HRESULT */
static HRESULT folder_path(const struct folder *f, int create, WCHAR *buf)
{
    DWORD n = GetEnvironmentVariableW(f->env, buf, 260);
    if (!n || n >= 260) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    if (f->sub) {
        SIZE_T k = wcslen(f->sub);
        if (n + k >= 260) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        memcpy(buf + n, f->sub, (k + 1) * sizeof(WCHAR));
        n += (DWORD)k;
    }
    if (create) {
        /* make every missing component, from the first one after "C:\" */
        for (DWORD i = 3; i <= n; i++) {
            if (buf[i] != '\\' && buf[i] != 0) continue;
            WCHAR c = buf[i];
            buf[i] = 0;
            DWORD a = GetFileAttributesW(buf);
            if (a == INVALID_FILE_ATTRIBUTES) CreateDirectoryW(buf, NULL);
            buf[i] = c;
        }
        DWORD a = GetFileAttributesW(buf);
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
            DWORD err = GetLastError();
            if (!err) err = ERROR_FILE_NOT_FOUND;
            return HRESULT_FROM_WIN32(err);
        }
    }
    return S_OK;
}

EXPORT HRESULT SHGetKnownFolderPath(REFGUID id, DWORD flags, HANDLE token, LPWSTR *out)
{
    (void)token;
    if (!out) return E_INVALIDARG;
    *out = NULL;
    const struct folder *f = id ? folder_by_id(id) : NULL;
    if (!f) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    WCHAR buf[260];
    HRESULT hr = folder_path(f, (flags & KF_FLAG_CREATE) != 0, buf);
    if (hr) return hr;
    SIZE_T bytes = (wcslen(buf) + 1) * sizeof(WCHAR);
    if (!(*out = CoTaskMemAlloc(bytes))) return E_OUTOFMEMORY;
    memcpy(*out, buf, bytes);
    return S_OK;
}

EXPORT HRESULT SHGetFolderPathW(HWND hwnd, int csidl, HANDLE token, DWORD flags, LPWSTR path)
{
    (void)hwnd; (void)token; (void)flags;
    if (!path) return E_INVALIDARG;
    path[0] = 0;
    const struct folder *f = folder_by_csidl(csidl & 0xFF);
    if (!f) return E_INVALIDARG;
    return folder_path(f, (csidl & CSIDL_FLAG_CREATE) != 0, path);
}

/* ---------------- ITEMIDLIST: one item holding a path ---------------- */

/* abID = "WBPATH\0\0" + the NUL-terminated WCHAR path; the list ends with cb = 0 */
static const BYTE pidl_magic[8] = { 'W', 'B', 'P', 'A', 'T', 'H', 0, 0 };

static PIDLIST_ABSOLUTE pidl_from_path(const WCHAR *path)
{
    SIZE_T bytes = (wcslen(path) + 1) * sizeof(WCHAR);
    USHORT cb = (USHORT)(2 + sizeof pidl_magic + bytes);
    BYTE *p = CoTaskMemAlloc(cb + 2);
    if (!p) return NULL;
    memcpy(p, &cb, 2);
    memcpy(p + 2, pidl_magic, sizeof pidl_magic);
    memcpy(p + 2 + sizeof pidl_magic, path, bytes);
    p[cb] = p[cb + 1] = 0;
    return (PIDLIST_ABSOLUTE)p;
}

EXPORT HRESULT SHGetKnownFolderIDList(REFGUID id, DWORD flags, HANDLE token, PIDLIST_ABSOLUTE *out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    LPWSTR path;
    HRESULT hr = SHGetKnownFolderPath(id, flags, token, &path);
    if (hr) return hr;
    *out = pidl_from_path(path);
    CoTaskMemFree(path);
    return *out ? S_OK : E_OUTOFMEMORY;
}

EXPORT BOOL SHGetPathFromIDListW(PCIDLIST_ABSOLUTE pidl, LPWSTR path)
{
    if (!path) return FALSE;
    path[0] = 0;
    if (!pidl) return FALSE;
    const BYTE *p = (const BYTE *)pidl;
    USHORT cb;
    memcpy(&cb, p, 2);
    if (cb < 2 + sizeof pidl_magic + 2 || memcmp(p + 2, pidl_magic, sizeof pidl_magic)) return FALSE;
    SIZE_T bytes = cb - 2 - sizeof pidl_magic;
    if (bytes > 260 * sizeof(WCHAR)) return FALSE;
    memcpy(path, p + 2 + sizeof pidl_magic, bytes);
    path[bytes / sizeof(WCHAR) - 1] = 0;
    return TRUE;
}

EXPORT void ILFree(PIDLIST_ABSOLUTE pidl) { CoTaskMemFree(pidl); }

EXPORT HRESULT SHGetMalloc(void **out) { return CoGetMalloc(1, out); }

/* ---------------- what needs a desktop shell ---------------- */

EXPORT HRESULT SHCreateItemFromIDList(PCIDLIST_ABSOLUTE pidl, REFIID iid, void **out)
{
    (void)pidl; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

/* the old folder browser stays refused; IFileOpenDialog with FOS_PICKFOLDERS
 * (filedialog.c) is what current programs use, and it shows the host's chooser */
EXPORT PIDLIST_ABSOLUTE SHBrowseForFolderW(void *info) { (void)info; return NULL; }

/* 0x7C = DE_INVALIDFILES-style failure: nothing was done */
EXPORT int SHFileOperationW(void *op) { (void)op; return 0x7C; }

EXPORT DWORD_PTR SHGetFileInfoW(LPCWSTR path, DWORD attrs, void *info, UINT size, UINT flags)
{
    (void)path; (void)attrs; (void)flags;
    if (info && size) memset(info, 0, size);
    return 0;
}

EXPORT HRESULT SHGetStockIconInfo(int id, UINT flags, void *info) { (void)id; (void)flags; (void)info; return E_INVALIDARG; }

EXPORT HRESULT SHGetImageList(int list, REFIID iid, void **out)
{
    (void)list; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

/* the notification area: icons are accepted, there is no tray to show them */
EXPORT BOOL Shell_NotifyIconW(DWORD msg, void *data) { (void)msg; (void)data; return TRUE; }
EXPORT HRESULT Shell_NotifyIconGetRect(const void *id, RECT *rect) { (void)id; (void)rect; return E_FAIL; }

/* the folder plus a relative subdirectory; CSIDL_FLAG_CREATE creates each level */
EXPORT HRESULT SHGetFolderPathAndSubDirW(HWND hwnd, int csidl, HANDLE token, DWORD flags, LPCWSTR sub, LPWSTR path)
{
    HRESULT hr = SHGetFolderPathW(hwnd, csidl, token, flags, path);
    if (hr || !sub || !sub[0]) return hr;
    size_t n = wcslen(path), m = wcslen(sub);
    if (sub[0] == '\\' || (m > 1 && sub[1] == ':')) { path[0] = 0; return E_INVALIDARG; }
    if (n + 1 + m >= MAX_PATH) { path[0] = 0; return HRESULT_FROM_WIN32(206); }   /* ERROR_FILENAME_EXCED_RANGE */
    if (n && path[n - 1] != '\\') path[n++] = '\\';
    for (size_t i = 0; i <= m; i++) {
        WCHAR c = sub[i] == '/' ? '\\' : sub[i];
        if ((c == '\\' || c == 0) && (csidl & CSIDL_FLAG_CREATE)) {
            path[n] = 0;
            if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && !CreateDirectoryW(path, NULL)) {
                DWORD e = GetLastError();
                path[0] = 0;
                return HRESULT_FROM_WIN32(e);
            }
        }
        path[n++] = c;
    }
    return S_OK;
}
