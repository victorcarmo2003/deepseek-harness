/* host_exec.c - Linux programs started from Windows ones: an image that is
 * an ELF file (here a symbolic link to Z:\usr\bin\printf, the way
 * C:\windows\system32\git.exe points at the host's git) runs as itself,
 * with the std handles, the command line split as MSVC does, Windows paths
 * in arguments and the directory turned into Unix ones, and its exit
 * status as the exit code. Output must match tests/expected/host_exec.out.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "testlib.h"

TESTLIB_CRT

static WCHAR dir[300];

static int t_streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int t_ends(const char *s, const char *tail)
{
    size_t n = t_strlen(s), m = t_strlen(tail);
    return n >= m && t_streq(s + n - m, tail);
}

static BOOL link_to(const WCHAR *name, const WCHAR *target)
{
    WCHAR p[400];
    lstrcpyW(p, dir);
    lstrcatW(p, name);
    DeleteFileW(p);
    return CreateSymbolicLinkW(p, target, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
}

/* runs dir\<exe> <args> in cwd with stdout on a pipe; the exit code, or ~0 when it did not start */
static DWORD run(const WCHAR *exe, const WCHAR *args, const WCHAR *cwd, char *out, DWORD cap)
{
    WCHAR line[800];
    lstrcpyW(line, L"\"");
    lstrcatW(line, dir);
    lstrcatW(line, exe);
    lstrcatW(line, L"\" ");
    lstrcatW(line, args);
    HANDLE r, w;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    CreatePipe(&r, &w, &sa, 0);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    out[0] = 0;
    if (!CreateProcessW(NULL, line, NULL, NULL, TRUE, 0, NULL, cwd, &si, &pi)) {
        CloseHandle(r);
        CloseHandle(w);
        return ~0u;
    }
    CloseHandle(w);
    DWORD total = 0, got;
    while (total < cap - 1 && ReadFile(r, out + total, cap - 1 - total, &got, NULL) && got) total += got;
    out[total] = 0;
    CloseHandle(r);
    DWORD code = 0xDEAD;
    WaitForSingleObject(pi.hProcess, 10000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

int start(void)
{
    t_out("host_exec: Linux programs from Windows ones\n");
    GetTempPathW(300, dir);
    lstrcatW(dir, L"wbhost");
    CreateDirectoryW(dir, NULL);
    lstrcatW(dir, L"\\");

    t_check(link_to(L"printf.exe", L"Z:\\usr\\bin\\printf"), "link printf.exe -> Z:\\usr\\bin\\printf", GetLastError());
    t_check(link_to(L"pwd.exe", L"Z:\\usr\\bin\\pwd"), "link pwd.exe -> Z:\\usr\\bin\\pwd", GetLastError());
    t_check(link_to(L"false.exe", L"Z:\\usr\\bin\\false"), "link false.exe -> Z:\\usr\\bin\\false", GetLastError());

    char out[1024];
    DWORD c = run(L"printf.exe", L"[%s][%s][%s][%s] one \"two words\" \"say \\\"hi\\\"\" a\\\\b", NULL, out, sizeof out);
    t_out("  printf said: "); t_out(out); t_out("\n");
    t_check(c == 0 && t_streq(out, "[one][two words][say \"hi\"][a\\\\b]"), "arguments split as MSVC does, output on the pipe", c);

    WCHAR args[400];
    lstrcpyW(args, L"%s ");
    lstrcatW(args, dir);
    c = run(L"printf.exe", args, NULL, out, sizeof out);
    t_check(c == 0 && out[0] == '/' && t_ends(out, "/wbhost/"), "a C:\\ argument arrives as a Unix path", c);
    c = run(L"printf.exe", L"%s --dir=C:\\windows\\temp", NULL, out, sizeof out);
    t_check(c == 0 && out[6] == '/' && t_ends(out, "/windows/temp"), "the value of --opt=C:\\... too", c);
    c = run(L"printf.exe", L"%s https://example.com/x", NULL, out, sizeof out);
    t_check(c == 0 && t_streq(out, "https://example.com/x"), "other arguments unchanged", c);

    c = run(L"pwd.exe", L"", dir, out, sizeof out);
    t_check(c == 0 && t_ends(out, "/wbhost\n"), "current directory given to CreateProcess", c);

    c = run(L"false.exe", L"", NULL, out, sizeof out);
    t_check(c == 1, "exit status is the exit code", c);

    WCHAR missing[400];
    lstrcpyW(missing, dir);
    lstrcatW(missing, L"missing");
    SetLastError(0);
    c = run(L"pwd.exe", L"", missing, out, sizeof out);
    DWORD e = GetLastError();
    if (c != ~0u) { t_out("  pwd said: "); t_out(out); }
    t_check(c == ~0u && e == ERROR_DIRECTORY, "missing directory -> ERROR_DIRECTORY", e);

    WCHAR p[400];
    static const WCHAR *const names[] = { L"printf.exe", L"pwd.exe", L"false.exe" };
    for (int i = 0; i < 3; i++) { lstrcpyW(p, dir); lstrcatW(p, names[i]); DeleteFileW(p); }
    dir[lstrlenW(dir) - 1] = 0;
    t_check(RemoveDirectoryW(dir), "cleanup", GetLastError());
    t_out(t_failures ? "host_exec: FAILED\n" : "host_exec: all checks passed\n");
    ExitProcess((UINT)t_failures);
}
