/* procinfo.h - process creation parameters (WinBridge private service
 * NtWbCreateProcess) and process information structures.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef WB_PROCINFO_H
#define WB_PROCINFO_H

#include "wb/nttypes.h"

typedef struct {
    UNICODE_STRING ImagePath;        /* NT path of the exe: \??\C:\... */
    UNICODE_STRING CommandLine;
    UNICODE_STRING CurrentDirectory; /* DOS path */
    PVOID          Environment;      /* UTF-16 block, NULL = parent's */
    SIZE_T         EnvironmentSize;  /* bytes */
    HANDLE         StdInput;         /* NULL = inherit the parent's std stream */
    HANDLE         StdOutput;
    HANDLE         StdError;
    ULONG          Flags;            /* WB_PROCESS_* */
    const HANDLE  *HandleList;       /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST, NULL = every inheritable handle */
    SIZE_T         HandleCount;
    const void    *RuntimeData;      /* STARTUPINFO lpReserved2 (the CRT's inherited fd table), NULL = none */
    SIZE_T         RuntimeDataSize;  /* cbReserved2 */
    HANDLE         PseudoConsole;    /* PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: its terminal is the std streams, NULL = none */
} WB_PROCESS_PARAMS;

#define WB_PROCESS_SUSPENDED 0x1
#define WB_PROCESS_INHERIT   0x2         /* bInheritHandles */

#define ProcessBasicInformation 0

typedef struct {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

_Static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48, "PROCESS_BASIC_INFORMATION");

#define DUPLICATE_CLOSE_SOURCE 0x1
#define DUPLICATE_SAME_ACCESS  0x2

#endif
