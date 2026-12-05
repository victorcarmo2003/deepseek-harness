/* except.c - kernel32 exception API on top of ntdll SEH.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "k32.h"
#include "wb/context.h"

__declspec(dllimport) void RtlRaiseException(PEXCEPTION_RECORD rec);
__declspec(dllimport) void RtlSetUnhandledExceptionFilter(PVOID filter);
__declspec(dllimport) void WbReportException(PEXCEPTION_RECORD rec, PCONTEXT ctx);

typedef LONG (*top_filter_fn)(PEXCEPTION_POINTERS);
static volatile top_filter_fn top_filter;

K32 void RaiseException(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args)
{
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = code;
    rec.ExceptionFlags = flags & EXCEPTION_NONCONTINUABLE;
    if (args) {
        if (nargs > EXCEPTION_MAXIMUM_PARAMETERS) nargs = EXCEPTION_MAXIMUM_PARAMETERS;
        rec.NumberParameters = nargs;
        for (DWORD i = 0; i < nargs; i++) rec.ExceptionInformation[i] = args[i];
    }
    RtlRaiseException(&rec);
}

K32 PVOID SetUnhandledExceptionFilter(PVOID filter)
{
    top_filter_fn prev = __atomic_exchange_n(&top_filter, (top_filter_fn)filter, __ATOMIC_ACQ_REL);
    RtlSetUnhandledExceptionFilter(filter);
    return (PVOID)prev;
}

/* Windows shows the crash dialog here; we let ntdll print and terminate. */
K32 LONG UnhandledExceptionFilter(PEXCEPTION_POINTERS ptrs)
{
    top_filter_fn f = top_filter;
    WbReportException(ptrs->ExceptionRecord, ptrs->ContextRecord);   /* WB_DEBUG only */
    if (f) {
        LONG r = f(ptrs);
        if (r != EXCEPTION_CONTINUE_SEARCH) return r;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

K32 BOOL IsDebuggerPresent(void) { return k32_peb()[2] != 0; }   /* PEB.BeingDebugged */

/* UTF-8 has no DBCS lead bytes */
K32 BOOL IsDBCSLeadByteEx(UINT cp, BYTE c) { (void)cp; (void)c; return FALSE; }
K32 BOOL IsDBCSLeadByte(BYTE c)            { (void)c; return FALSE; }

typedef struct {
    DWORD  cb;
    LPSTR  lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOA;

K32 void GetStartupInfoA(STARTUPINFOA *si)
{
    memset(si, 0, sizeof *si);
    si->cb = sizeof *si;
    si->hStdInput  = *(HANDLE *)(k32_params() + PARAMS_STANDARD_INPUT);
    si->hStdOutput = *(HANDLE *)(k32_params() + PARAMS_STANDARD_OUTPUT);
    si->hStdError  = *(HANDLE *)(k32_params() + PARAMS_STANDARD_ERROR);
    const UNICODE_STRING *rd = (const UNICODE_STRING *)(k32_params() + PARAMS_RUNTIME_DATA);
    if (rd->Length && rd->Buffer) {                   /* the creator's lpReserved2 */
        si->cbReserved2 = rd->Length;
        si->lpReserved2 = (BYTE *)rd->Buffer;
    }
}

K32 void GetStartupInfoW(STARTUPINFOA *si) { GetStartupInfoA(si); }   /* same layout, no strings filled */
