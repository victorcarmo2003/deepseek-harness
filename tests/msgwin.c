/* msgwin.c - message-only windows across processes, the way Chromium and
 * Electron keep one instance per profile: a child makes a window under
 * HWND_MESSAGE titled with a folder; the parent finds it with
 * FindWindowEx(HWND_MESSAGE, ...), learns its owner with
 * GetWindowThreadProcessId and sends it WM_COPYDATA, whose data reaches the
 * child's window procedure and whose result comes back.
 * Output must match tests/expected/msgwin.out.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "testlib.h"

TESTLIB_CRT

static const WCHAR cls[] = L"WB_MsgWinTest";
static const WCHAR title[] = L"C:\\users\\test\\profile";
static char got[64];

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COPYDATA) {
        const COPYDATASTRUCT *cd = (const COPYDATASTRUCT *)lp;
        DWORD n = cd->cbData < sizeof got - 1 ? cd->cbData : sizeof got - 1;
        memcpy(got, cd->lpData, n);
        got[n] = 0;
        PostQuitMessage(0);
        return cd->dwData == 7 && n == 5 && got[0] == 'h' && got[4] == 'o' ? 42 : 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int owner(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, cls, title, 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\WBMsgWinReady");
    if (!h || !ready) return 2;
    t_check(FindWindowExW(HWND_MESSAGE, NULL, cls, title) == h, "owner: FindWindowEx finds its own message window", 0);
    SetEvent(ready);
    MSG m;
    DWORD start = GetTickCount();
    while (GetMessageW(&m, NULL, 0, 0) > 0 && GetTickCount() - start < 20000) DispatchMessageW(&m);
    return t_failures;
}

int start(void)
{
    const WCHAR *cl = GetCommandLineW();
    for (const WCHAR *p = cl; *p; p++)
        if (p[0] == ' ' && p[1] == '-' && p[2] == '-' && p[3] == 'o') ExitProcess((UINT)owner());

    t_out("msgwin: message-only windows across processes\n");
    t_check(FindWindowExW(HWND_MESSAGE, NULL, cls, title) == NULL, "nothing found before the owner exists", 0);

    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"Local\\WBMsgWinReady");
    WCHAR line[400];
    GetModuleFileNameW(NULL, line + 1, 300);
    line[0] = '"';
    lstrcatW(line, L"\" --owner");
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    t_check(ok, "start the owner", GetLastError());
    if (!ok) ExitProcess(1);
    t_check(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0, "the owner made its window", 0);

    HWND h = FindWindowExW(HWND_MESSAGE, NULL, cls, title);
    t_check(h != NULL, "FindWindowEx(HWND_MESSAGE) finds the other process's window", GetLastError());
    t_check(FindWindowExW(HWND_MESSAGE, NULL, L"wb_msgwintest", title) == h, "the class name does not care about case", 0);
    t_check(FindWindowExW(HWND_MESSAGE, NULL, cls, L"C:\\other") == NULL, "another title is not found", 0);
    DWORD pid = 0, tid = GetWindowThreadProcessId(h, &pid);
    t_check(tid != 0 && pid == pi.dwProcessId, "GetWindowThreadProcessId names the owner", pid);

    COPYDATASTRUCT cd = { 7, 5, (PVOID)"hello" };
    DWORD_PTR r = 0;
    LRESULT sent = SendMessageTimeoutW(h, WM_COPYDATA, 0, (LPARAM)&cd, SMTO_ABORTIFHUNG, 10000, &r);
    t_check(sent && r == 42, "WM_COPYDATA reaches the owner and its result comes back", r);

    DWORD code = 0xDEAD;
    WaitForSingleObject(pi.hProcess, 10000);
    GetExitCodeProcess(pi.hProcess, &code);
    t_check(code == 0, "the owner saw the data and quit", code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    t_check(FindWindowExW(HWND_MESSAGE, NULL, cls, title) == NULL, "gone with its process", 0);

    t_out(t_failures ? "msgwin: FAILED\n" : "msgwin: all checks passed\n");
    ExitProcess((UINT)t_failures);
}
