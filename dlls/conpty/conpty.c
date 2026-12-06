/* conpty.c - conpty.dll, the pseudo console library apps bring along
 * (node-pty ships Windows Terminal's, which starts OpenConsole.exe). The
 * loader always takes this one (ntdll ldr.c is_builtin_only): the same
 * pseudo consoles as kernel32's CreatePseudoConsole, a Linux pty in wbcore
 * (conpty.c there). Showing, hiding and reparenting the console window do
 * nothing: there is no window.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wb/ntdllapi.h"
#include "wb/wintypes.h"

#define CPTY __attribute__((used))
typedef LONG HRESULT;
typedef void *HPCON;
#define S_OK          0
#define E_INVALIDARG  ((HRESULT)0x80070057)

__declspec(dllimport) HRESULT CreatePseudoConsole(DWORD size, HANDLE in, HANDLE out, DWORD flags, HPCON *pc);
__declspec(dllimport) HRESULT ResizePseudoConsole(HPCON pc, DWORD size);
__declspec(dllimport) void ClosePseudoConsole(HPCON pc);

int __stdcall DllMainCRTStartup(void *module, DWORD reason, void *reserved) { (void)module; (void)reason; (void)reserved; return 1; }

CPTY HRESULT ConptyCreatePseudoConsole(DWORD size, HANDLE in, HANDLE out, DWORD flags, HPCON *pc)
{
    return CreatePseudoConsole(size, in, out, flags, pc);
}

CPTY HRESULT ConptyCreatePseudoConsoleAsUser(HANDLE token, DWORD size, HANDLE in, HANDLE out, DWORD flags, HPCON *pc)
{
    (void)token;
    return CreatePseudoConsole(size, in, out, flags, pc);
}

CPTY HRESULT ConptyResizePseudoConsole(HPCON pc, DWORD size) { return ResizePseudoConsole(pc, size); }
CPTY void ConptyClosePseudoConsole(HPCON pc) { ClosePseudoConsole(pc); }
CPTY void ConptyClosePseudoConsoleTimeout(HPCON pc, DWORD ms) { (void)ms; ClosePseudoConsole(pc); }

/* the screen is the reader's: nothing kept here to clear */
CPTY HRESULT ConptyClearPseudoConsole(HPCON pc) { return pc ? S_OK : E_INVALIDARG; }
CPTY HRESULT ConptyShowHidePseudoConsole(HPCON pc, BOOL show) { (void)show; return pc ? S_OK : E_INVALIDARG; }
CPTY HRESULT ConptyReparentPseudoConsole(HPCON pc, HANDLE wnd) { (void)wnd; return pc ? S_OK : E_INVALIDARG; }
/* from now on the console ends (its output pipe closes) with its last program */
CPTY HRESULT ConptyReleasePseudoConsole(HPCON pc)
{
    if (!pc) return E_INVALIDARG;
    return NtWbReleasePseudoConsole(pc) >= 0 ? S_OK : E_INVALIDARG;
}
