/* nttypes.h - NT native types shared by both sides of the service gate.
 *
 * Included by the Linux host (LP64, System V) AND by PE code built with
 * mingw (LLP64, Microsoft x64). Only fixed-width types are used, never
 * `long`, so every struct has the same layout on both sides.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef WB_NTTYPES_H
#define WB_NTTYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t   NTSTATUS;
typedef void     *HANDLE, **PHANDLE;
typedef void     *PVOID,  **PPVOID;
typedef uint8_t   BOOLEAN, *PBOOLEAN;
typedef uint16_t  USHORT;
typedef int32_t   LONG,  *PLONG;
typedef uint32_t  ULONG, *PULONG;
typedef uint32_t  ACCESS_MASK;
typedef uint64_t  ULONG_PTR, SIZE_T, *PSIZE_T, *PULONG_PTR;
typedef int64_t   LONGLONG;
typedef uint16_t  WCHAR;

typedef union {
    struct { uint32_t LowPart; int32_t HighPart; } u;
    int64_t QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef struct {
    union { NTSTATUS Status; PVOID Pointer; } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef struct {
    USHORT Length;          /* bytes, without terminator */
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct {
    ULONG           Length;
    HANDLE          RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    ULONG  AllocationProtect;
    USHORT PartitionId;
    SIZE_T RegionSize;
    ULONG  State;
    ULONG  Protect;
    ULONG  Type;
} MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;

typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char  *Buffer;
} ANSI_STRING, *PANSI_STRING;

typedef struct LIST_ENTRY {
    struct LIST_ENTRY *Flink;
    struct LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct {
    NTSTATUS  ExitStatus;
    PVOID     TebBaseAddress;
    CLIENT_ID ClientId;
    ULONG_PTR AffinityMask;
    LONG      Priority;
    LONG      BasePriority;
} THREAD_BASIC_INFORMATION;

/* x64 layout, 40 bytes; same algorithm family as Windows (LockCount starts at -1) */
typedef struct {
    PVOID     DebugInfo;
    LONG      LockCount;
    LONG      RecursionCount;
    HANDLE    OwningThread;     /* thread id */
    HANDLE    LockSemaphore;    /* auto-reset event, created on first contention */
    ULONG_PTR SpinCount;
} RTL_CRITICAL_SECTION, *PRTL_CRITICAL_SECTION;

typedef enum { NotificationEvent = 0, SynchronizationEvent = 1 } EVENT_TYPE;
typedef enum { WaitAll = 0, WaitAny = 1 } WAIT_TYPE;

_Static_assert(sizeof(IO_STATUS_BLOCK) == 16, "IO_STATUS_BLOCK");
_Static_assert(sizeof(OBJECT_ATTRIBUTES) == 48, "OBJECT_ATTRIBUTES");
_Static_assert(sizeof(MEMORY_BASIC_INFORMATION) == 48, "MEMORY_BASIC_INFORMATION");
_Static_assert(sizeof(THREAD_BASIC_INFORMATION) == 48, "THREAD_BASIC_INFORMATION");
_Static_assert(sizeof(RTL_CRITICAL_SECTION) == 40, "RTL_CRITICAL_SECTION");

/* pseudo handles */
#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)
#define NtCurrentThread()  ((HANDLE)(intptr_t)-2)

/* ---- NTSTATUS values ---- */
#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000)
#define STATUS_WAIT_0                   ((NTSTATUS)0x00000000)
#define STATUS_ABANDONED_WAIT_0         ((NTSTATUS)0x00000080)
#define STATUS_TIMEOUT                  ((NTSTATUS)0x00000102)
#define STATUS_USER_APC                 ((NTSTATUS)0x000000C0)
#define STATUS_PENDING                  ((NTSTATUS)0x00000103)
#define STATUS_IMAGE_NOT_AT_BASE        ((NTSTATUS)0x40000003)
#define STATUS_BUFFER_OVERFLOW          ((NTSTATUS)0x80000005)
#define STATUS_NOT_MAPPED_VIEW          ((NTSTATUS)0xC0000019)
#define STATUS_ACCESS_DENIED            ((NTSTATUS)0xC0000022)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023)
#define STATUS_OBJECT_NAME_INVALID      ((NTSTATUS)0xC0000033)
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034)
#define STATUS_OBJECT_PATH_NOT_FOUND    ((NTSTATUS)0xC000003A)
#define STATUS_PROCEDURE_NOT_FOUND      ((NTSTATUS)0xC000007A)
#define STATUS_INVALID_IMAGE_FORMAT     ((NTSTATUS)0xC000007B)
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BB)
#define STATUS_DLL_NOT_FOUND            ((NTSTATUS)0xC0000135)
#define STATUS_ENTRYPOINT_NOT_FOUND     ((NTSTATUS)0xC0000139)
#define STATUS_DLL_INIT_FAILED          ((NTSTATUS)0xC0000142)
#define STATUS_UNSUCCESSFUL             ((NTSTATUS)0xC0000001)
#define STATUS_OBJECT_NAME_COLLISION   ((NTSTATUS)0xC0000035)
#define STATUS_NOT_IMPLEMENTED          ((NTSTATUS)0xC0000002)
#define STATUS_PARTIAL_COPY             ((NTSTATUS)0x8000000D)
#define STATUS_PROCESS_IS_TERMINATING   ((NTSTATUS)0xC000010A)
#define STATUS_HANDLE_NOT_CLOSABLE      ((NTSTATUS)0xC0000235)
#define STATUS_INFO_LENGTH_MISMATCH     ((NTSTATUS)0xC0000004)
#define STATUS_ACCESS_VIOLATION         ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_HANDLE           ((NTSTATUS)0xC0000008)
#define STATUS_INVALID_PARAMETER        ((NTSTATUS)0xC000000D)
#define STATUS_END_OF_FILE              ((NTSTATUS)0xC0000011)
#define STATUS_NO_MEMORY                ((NTSTATUS)0xC0000017)
#define STATUS_CONFLICTING_ADDRESSES    ((NTSTATUS)0xC0000018)
#define STATUS_INVALID_SYSTEM_SERVICE   ((NTSTATUS)0xC000001C)
#define STATUS_OBJECT_TYPE_MISMATCH     ((NTSTATUS)0xC0000024)
#define STATUS_NOT_COMMITTED            ((NTSTATUS)0xC000002D)
#define STATUS_INVALID_PAGE_PROTECTION  ((NTSTATUS)0xC0000045)
#define STATUS_MUTANT_NOT_OWNED         ((NTSTATUS)0xC0000046)
#define STATUS_SEMAPHORE_LIMIT_EXCEEDED ((NTSTATUS)0xC0000047)
#define STATUS_DISK_FULL                ((NTSTATUS)0xC000007F)
#define STATUS_MEMORY_NOT_ALLOCATED     ((NTSTATUS)0xC00000A0)
#define STATUS_INVALID_PARAMETER_1      ((NTSTATUS)0xC00000EF)
#define STATUS_PIPE_BROKEN              ((NTSTATUS)0xC000014B)
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009A)
#define STATUS_OBJECT_NAME_EXISTS       ((NTSTATUS)0x40000000)
#define STATUS_INVALID_VIEW_SIZE        ((NTSTATUS)0xC000001F)
#define STATUS_SECTION_TOO_BIG          ((NTSTATUS)0xC0000040)
#define STATUS_MAPPED_FILE_SIZE_ZERO    ((NTSTATUS)0xC000011E)
#define STATUS_MAPPED_ALIGNMENT         ((NTSTATUS)0xC0000220)

#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)

/* ---- memory ---- */
#define MEM_COMMIT      0x00001000
#define MEM_RESERVE     0x00002000
#define MEM_DECOMMIT    0x00004000
#define MEM_RELEASE     0x00008000
#define MEM_FREE        0x00010000
#define MEM_PRIVATE     0x00020000
#define MEM_MAPPED      0x00040000
#define MEM_TOP_DOWN    0x00100000
#define MEM_IMAGE       0x01000000

#define PAGE_NOACCESS          0x01
#define PAGE_READONLY          0x02
#define PAGE_READWRITE         0x04
#define PAGE_WRITECOPY         0x08
#define PAGE_EXECUTE           0x10
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_EXECUTE_WRITECOPY 0x80
#define PAGE_GUARD             0x100
#define PAGE_NOCACHE           0x200
#define PAGE_WRITECOMBINE      0x400

#define MemoryBasicInformation 0

/* ---- threads ---- */
#define THREAD_CREATE_FLAGS_CREATE_SUSPENDED 0x00000001

#define ThreadBasicInformation 0

/* ---- files and sections ---- */
#define FILE_READ_DATA        0x0001
#define FILE_WRITE_DATA       0x0002
#define FILE_APPEND_DATA      0x0004
#define GENERIC_READ          0x80000000
#define GENERIC_WRITE         0x40000000
#define GENERIC_EXECUTE       0x20000000
#define FILE_SHARE_READ       0x1
#define FILE_OPEN             1
#define FILE_OPENED           1
#define FILE_SYNCHRONOUS_IO_ALERT    0x10
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define FILE_NON_DIRECTORY_FILE      0x40
#define SECTION_ALL_ACCESS    0x000F001F
#define SEC_IMAGE             0x01000000
#define SEC_RESERVE           0x04000000
#define SEC_COMMIT            0x08000000
#define OBJ_INHERIT           0x02
#define OBJ_OPENIF            0x80
#define ViewShare             1
#define OBJ_CASE_INSENSITIVE  0x40

/* ---- PEB / TEB / process parameters (x64 offsets) ---- */
#define PEB_LDR                  0x18
#define PEB_PROCESS_PARAMETERS   0x20
#define PEB_PROCESS_HEAP_OFF     0x30
#define PEB_LOADER_LOCK          0x110
#define TEB_TLS_SLOTS            0x1480   /* PVOID[64] */
#define TEB_TLS_EXPANSION_SLOTS  0x1780   /* PVOID*, 1024 entries */

#define PARAMS_STANDARD_INPUT    0x20
#define PARAMS_STANDARD_OUTPUT   0x28
#define PARAMS_STANDARD_ERROR    0x30
#define PARAMS_CURRENT_DIRECTORY 0x38     /* UNICODE_STRING DosPath; HANDLE Handle */
#define PARAMS_DLL_PATH          0x50
#define PARAMS_IMAGE_PATH_NAME   0x60
#define PARAMS_COMMAND_LINE      0x70
#define PARAMS_ENVIRONMENT       0x80
#define PARAMS_RUNTIME_DATA      0xE0     /* UNICODE_STRING-shaped: Length = cbReserved2, Buffer = lpReserved2 */

#ifdef __cplusplus
}
#endif

#endif
