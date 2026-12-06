/* conpty.c - pseudo consoles (CreatePseudoConsole) as node-pty uses them:
 * two pipes, a console on them, a Linux shell started on it with
 * PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE. The shell finds a terminal of the
 * console's size, ResizePseudoConsole changes it, what is written into the
 * input pipe is typed (and echoed), and ClosePseudoConsole ends the output
 * pipe. conpty.dll, loaded from any path, is WinBridge's own.
 * Output must match tests/expected/conpty.out.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "testlib.h"

TESTLIB_CRT

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

typedef HRESULT (WINAPI *create_fn)(DWORD, HANDLE, HANDLE, DWORD, void **);
typedef HRESULT (WINAPI *resize_fn)(void *, DWORD);
typedef void (WINAPI *close_fn)(void *);

static WCHAR dir[300];
static HANDLE in_w, out_r;     /* our ends: typing into the console, reading what it shows */

static int t_streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

/* what the console showed until it holds `want` (or 5 s passed) */
static int read_until(char *buf, DWORD cap, const char *want)
{
    DWORD total = 0, m = (DWORD)t_strlen(want);
    buf[0] = 0;
    for (int tries = 0; tries < 500; tries++) {
        DWORD avail = 0, got = 0;
        if (!PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL)) break;
        if (!avail) { Sleep(10); continue; }
        if (avail > cap - 1 - total) avail = cap - 1 - total;
        if (!avail || !ReadFile(out_r, buf + total, avail, &got, NULL)) break;
        total += got;
        buf[total] = 0;
        for (DWORD i = 0; i + m <= total; i++) {
            DWORD k = 0;
            while (k < m && buf[i + k] == want[k]) k++;
            if (k == m) return 1;
        }
    }
    return 0;
}

static void show(const char *what, const char *s)
{
    char v[600];
    size_t n = 0;
    for (; *s && n < sizeof v - 4; s++) {
        if (*s == '\r') { v[n++] = '\\'; v[n++] = 'r'; }
        else if (*s == '\n') { v[n++] = '\\'; v[n++] = 'n'; }
        else v[n++] = *s;
    }
    v[n] = 0;
    t_out("  "); t_out(what); t_out(": "); t_out(v); t_out("\n");
}

/* dir\sh.exe -c <script> on the console; the process handle */
static HANDLE run(void *pc, const WCHAR *script)
{
    WCHAR line[600];
    lstrcpyW(line, L"\"");
    lstrcatW(line, dir);
    lstrcatW(line, L"sh.exe\" -c \"");
    lstrcatW(line, script);
    lstrcatW(line, L"\"");
    STARTUPINFOEXW si;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;     /* NULL handles: the console's */
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    static char attrs[256];
    si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs;
    if (size > sizeof attrs || !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size) ||
        !UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, sizeof pc, NULL, NULL))
        return NULL;
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(NULL, line, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                             NULL, dir, &si.StartupInfo, &pi);
    DeleteProcThreadAttributeList(si.lpAttributeList);
    if (!ok) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static DWORD finish(HANDLE p)
{
    DWORD code = 0xDEAD;
    if (!p) return code;
    WaitForSingleObject(p, 10000);
    GetExitCodeProcess(p, &code);
    CloseHandle(p);
    return code;
}

int start(void)
{
    t_out("conpty: pseudo consoles on a Linux terminal\n");
    GetTempPathW(300, dir);
    lstrcatW(dir, L"wbconpty");
    CreateDirectoryW(dir, NULL);
    lstrcatW(dir, L"\\");
    WCHAR sh[400];
    lstrcpyW(sh, dir);
    lstrcatW(sh, L"sh.exe");
    DeleteFileW(sh);
    t_check(CreateSymbolicLinkW(sh, L"Z:\\usr\\bin\\sh", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "link sh.exe -> Z:\\usr\\bin\\sh", GetLastError());

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    create_fn create = (create_fn)GetProcAddress(k32, "CreatePseudoConsole");
    resize_fn resize = (resize_fn)GetProcAddress(k32, "ResizePseudoConsole");
    close_fn close = (close_fn)GetProcAddress(k32, "ClosePseudoConsole");
    t_check(create && resize && close, "kernel32 exports the pseudo console functions", 0);
    if (!create || !resize || !close) ExitProcess(1);

    HANDLE in_r, out_w;
    CreatePipe(&in_r, &in_w, NULL, 0);
    CreatePipe(&out_r, &out_w, NULL, 0);
    void *pc = NULL;
    HRESULT hr = create(100 | (30 << 16), in_r, out_w, 0, &pc);
    t_check(hr == 0 && pc, "CreatePseudoConsole 100x30", (unsigned long)hr);
    void *bad = NULL;
    t_check(create(0, in_r, out_w, 0, &bad) == (HRESULT)0x80070057 && !bad, "a 0x0 console is E_INVALIDARG", 0);
    CloseHandle(in_r);                        /* the console keeps its own */
    CloseHandle(out_w);

    char buf[2048];
    DWORD c = finish(run(pc, L"stty size; test -t 0 && test -t 1 && echo terminal"));
    int ok = read_until(buf, sizeof buf, "terminal\r\n");
    show("shell said", buf);
    t_check(c == 0 && ok && t_streq(buf, "30 100\r\nterminal\r\n"),
            "the shell's std streams are a terminal of the console's size", c);

    hr = resize(pc, 120 | (40 << 16));
    t_check(hr == 0, "ResizePseudoConsole 120x40", (unsigned long)hr);
    c = finish(run(pc, L"stty size"));
    ok = read_until(buf, sizeof buf, "40 120\r\n");
    t_check(c == 0 && ok, "the terminal has the new size", c);

    HANDLE p = run(pc, L"read x; echo got:$x");
    DWORD w;
    WriteFile(in_w, "hello\r", 6, &w, NULL);
    ok = read_until(buf, sizeof buf, "got:hello\r\n");
    c = finish(p);
    show("typed", buf);
    t_check(c == 0 && ok && t_streq(buf, "hello\r\ngot:hello\r\n"), "input is typed and echoed, Enter is a newline", c);

    p = run(pc, L"echo ready; sleep 30");
    read_until(buf, sizeof buf, "ready\r\n");
    WriteFile(in_w, "\x03", 1, &w, NULL);
    c = finish(p);
    t_check(c != 0 && c != 0xDEAD && c != 259, "Ctrl+C in the input interrupts the program", c);

    close(pc);
    DWORD got = 0;
    BOOL r = ReadFile(out_r, buf, sizeof buf, &got, NULL);
    while (r && got) r = ReadFile(out_r, buf, sizeof buf, &got, NULL);
    t_check(!r || !got, "ClosePseudoConsole ends the output pipe", GetLastError());
    CloseHandle(in_w);
    CloseHandle(out_r);

    HMODULE cp = LoadLibraryW(L"C:\\nowhere\\conpty\\conpty.dll");
    t_check(cp && GetProcAddress(cp, "ConptyCreatePseudoConsole"), "conpty.dll from any path is WinBridge's", GetLastError());

    DeleteFileW(sh);
    dir[lstrlenW(dir) - 1] = 0;
    t_check(RemoveDirectoryW(dir), "cleanup", GetLastError());
    t_out(t_failures ? "conpty: FAILED\n" : "conpty: all checks passed\n");
    ExitProcess((UINT)t_failures);
}
