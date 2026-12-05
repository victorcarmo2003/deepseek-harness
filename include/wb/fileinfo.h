/* fileinfo.h - NT file information classes and structures (x64 layouts),
 * shared by the host file system code and the PE DLLs.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef WB_FILEINFO_H
#define WB_FILEINFO_H

#include "wb/nttypes.h"

/* ---- statuses ---- */
#define STATUS_NO_MORE_FILES           ((NTSTATUS)0x80000006)
#define STATUS_INVALID_DEVICE_REQUEST  ((NTSTATUS)0xC0000010)
#define STATUS_NO_SUCH_FILE            ((NTSTATUS)0xC000000F)
#define STATUS_OBJECT_NAME_COLLISION   ((NTSTATUS)0xC0000035)
#define STATUS_SHARING_VIOLATION       ((NTSTATUS)0xC0000043)
#define STATUS_DELETE_PENDING          ((NTSTATUS)0xC0000056)
#define STATUS_INVALID_INFO_CLASS      ((NTSTATUS)0xC0000003)
#define STATUS_MEDIA_WRITE_PROTECTED   ((NTSTATUS)0xC00000A2)
#define STATUS_FILE_IS_A_DIRECTORY     ((NTSTATUS)0xC00000BA)
#define STATUS_NOT_SAME_DEVICE         ((NTSTATUS)0xC00000D4)
#define STATUS_DIRECTORY_NOT_EMPTY     ((NTSTATUS)0xC0000101)
#define STATUS_NOT_A_DIRECTORY         ((NTSTATUS)0xC0000103)
#define STATUS_TOO_MANY_OPENED_FILES   ((NTSTATUS)0xC000011F)
#define STATUS_CANNOT_DELETE           ((NTSTATUS)0xC0000121)

/* ---- NtCreateFile ---- */
#define FILE_SUPERSEDE     0
#define FILE_OPEN          1
#define FILE_CREATE        2
#define FILE_OPEN_IF       3
#define FILE_OVERWRITE     4
#define FILE_OVERWRITE_IF  5

#define FILE_SUPERSEDED    0
#define FILE_OPENED        1
#define FILE_CREATED       2
#define FILE_OVERWRITTEN   3
#define FILE_EXISTS        4
#define FILE_DOES_NOT_EXIST 5

#define FILE_DIRECTORY_FILE      0x00000001
#define FILE_DELETE_ON_CLOSE     0x00001000   /* FILE_NON_DIRECTORY_FILE: nttypes.h */
#define FILE_OPEN_REPARSE_POINT  0x00200000   /* open a symlink itself, not what it points to */

#define FILE_EXECUTE             0x0020
#define FILE_READ_ATTRIBUTES     0x0080
#define FILE_WRITE_ATTRIBUTES    0x0100
#define DELETE                   0x00010000
#define SYNCHRONIZE              0x00100000
#define GENERIC_ALL              0x10000000

#define FILE_ATTRIBUTE_READONLY  0x00000001
#define FILE_ATTRIBUTE_HIDDEN    0x00000002
#define FILE_ATTRIBUTE_SYSTEM    0x00000004
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010
#define FILE_ATTRIBUTE_ARCHIVE   0x00000020
#define FILE_ATTRIBUTE_NORMAL    0x00000080
#define FILE_ATTRIBUTE_REPARSE_POINT 0x00000400

/* ---- reparse points: Linux symlinks (docs/filesystem.md) ---- */
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003u   /* junction */
#define IO_REPARSE_TAG_SYMLINK     0xA000000Cu
#define SYMLINK_FLAG_RELATIVE      1
#define FSCTL_SET_REPARSE_POINT    0x000900A4
#define FSCTL_GET_REPARSE_POINT    0x000900A8
#define FSCTL_DELETE_REPARSE_POINT 0x000900AC
#define STATUS_NOT_A_REPARSE_POINT    ((NTSTATUS)0xC0000275)
#define STATUS_IO_REPARSE_DATA_INVALID ((NTSTATUS)0xC0000278)

/* ---- information classes ---- */
enum {
    FileDirectoryInformation = 1, FileFullDirectoryInformation = 2, FileBothDirectoryInformation = 3,
    FileBasicInformation = 4, FileStandardInformation = 5, FileInternalInformation = 6,
    FileAccessInformation = 8, FileNameInformation = 9, FileRenameInformation = 10, FileLinkInformation = 11,
    FileNamesInformation = 12, FileDispositionInformation = 13, FilePositionInformation = 14,
    FileModeInformation = 16, FileAllInformation = 18, FileAllocationInformation = 19,
    FileEndOfFileInformation = 20, FileNetworkOpenInformation = 34, FileAttributeTagInformation = 35,
    FileIdBothDirectoryInformation = 37, FileIdFullDirectoryInformation = 38,
    FileNormalizedNameInformation = 48, FileDispositionInformationEx = 64,
    /* private: the full DOS path with its drive letter (GetFinalPathNameByHandleW) */
    FileWbDosPathInformation = 0x5742,
};

enum {
    FileFsVolumeInformation = 1, FileFsSizeInformation = 3, FileFsDeviceInformation = 4,
    FileFsAttributeInformation = 5, FileFsFullSizeInformation = 7,
};

typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    ULONG FileAttributes;
    ULONG _pad;
} FILE_BASIC_INFORMATION;

typedef struct {
    LARGE_INTEGER AllocationSize, EndOfFile;
    ULONG   NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
    uint16_t _pad;
} FILE_STANDARD_INFORMATION;

typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER AllocationSize, EndOfFile;
    ULONG FileAttributes;
    ULONG _pad;
} FILE_NETWORK_OPEN_INFORMATION;

typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE  RootDirectory;
    ULONG   FileNameLength;          /* bytes */
    WCHAR   FileName[1];
} FILE_RENAME_INFORMATION;

typedef struct {
    ULONG NextEntryOffset, FileIndex;
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER EndOfFile, AllocationSize;
    ULONG FileAttributes, FileNameLength;
    WCHAR FileName[1];
} FILE_DIRECTORY_INFORMATION;           /* FileName at 0x40 */

typedef struct {
    ULONG DeviceType;
    ULONG Characteristics;
} FILE_FS_DEVICE_INFORMATION;

#define FILE_DEVICE_DISK        0x00000007
#define FILE_DEVICE_NAMED_PIPE  0x00000011
#define FILE_DEVICE_NULL        0x00000015
#define FILE_DEVICE_CONSOLE     0x00000050

_Static_assert(sizeof(FILE_BASIC_INFORMATION) == 40, "FILE_BASIC_INFORMATION");
_Static_assert(sizeof(FILE_STANDARD_INFORMATION) == 24, "FILE_STANDARD_INFORMATION");
_Static_assert(sizeof(FILE_NETWORK_OPEN_INFORMATION) == 56, "FILE_NETWORK_OPEN_INFORMATION");
_Static_assert(__builtin_offsetof(FILE_DIRECTORY_INFORMATION, FileName) == 0x40, "FILE_DIRECTORY_INFORMATION");
_Static_assert(__builtin_offsetof(FILE_RENAME_INFORMATION, FileName) == 20, "FILE_RENAME_INFORMATION");

/* ---- system information ---- */
#define SystemBasicInformation 0

typedef struct {
    ULONG     Reserved;
    ULONG     TimerResolution;
    ULONG     PageSize;
    ULONG     NumberOfPhysicalPages;
    ULONG     LowestPhysicalPageNumber;
    ULONG     HighestPhysicalPageNumber;
    ULONG     AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress;
    ULONG_PTR MaximumUserModeAddress;
    ULONG_PTR ActiveProcessorsAffinityMask;
    uint8_t   NumberOfProcessors;
} SYSTEM_BASIC_INFORMATION;

#define SystemProcessInformation               5
#define SystemProcessorPerformanceInformation  8
#define SystemLogicalProcessorInformation      73
/* private class (outside the range Windows uses): physical memory and commit
 * for GlobalMemoryStatusEx, read from the host's /proc/meminfo */
#define SystemWbMemoryInformation              0x57420001

typedef struct {
    uint64_t TotalPhys, AvailPhys, TotalCommit, AvailCommit;
} WB_MEMORY_INFORMATION;

/* ---- KUSER_SHARED_DATA (fixed at 0x7FFE0000 in every process) ---- */
#define KUSER_SHARED_DATA_ADDR   0x7FFE0000ULL
#define KUSD_INTERRUPT_TIME      0x008     /* KSYSTEM_TIME, 100 ns since boot */
#define KUSD_SYSTEM_TIME         0x014     /* KSYSTEM_TIME, 100 ns since 1601 UTC */
#define KUSD_TIME_ZONE_BIAS      0x020     /* KSYSTEM_TIME, UTC - local, 100 ns */
#define KUSD_NT_SYSTEM_ROOT      0x030     /* WCHAR[260] */
#define KUSD_NT_BUILD_NUMBER     0x260
#define KUSD_NT_PRODUCT_TYPE     0x264
#define KUSD_PRODUCT_TYPE_VALID  0x268
#define KUSD_NT_MAJOR_VERSION    0x26C
#define KUSD_NT_MINOR_VERSION    0x270
#define KUSD_ACTIVE_PROCESSORS   0x3C0
#define KUSD_TICK_COUNT          0x320     /* KSYSTEM_TIME, ms-based tick count */
#define KUSD_TICK_COUNT_MULT     0x004

#define WIN_EPOCH_DIFF 116444736000000000LL  /* 1601 -> 1970 in 100 ns */

#endif
