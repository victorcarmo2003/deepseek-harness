/* file.c - Win32 file API: CreateFile, sizes and pointers, attributes,
 * times, delete/move/copy, directories, FindFirstFile.
 * Every call converts the DOS path in ntdll and goes through Nt* services.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "k32.h"

#define CREATE_NEW         1
#define CREATE_ALWAYS      2
#define OPEN_EXISTING      3
#define OPEN_ALWAYS        4
#define TRUNCATE_EXISTING  5

#define FILE_FLAG_BACKUP_SEMANTICS   0x02000000
#define FILE_FLAG_OVERLAPPED         0x40000000
#define FILE_FLAG_DELETE_ON_CLOSE    0x04000000
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000
#define FILE_LIST_DIRECTORY          0x0001

#define INVALID_FILE_SIZE        0xFFFFFFFFu
#define INVALID_SET_FILE_POINTER 0xFFFFFFFFu
#define INVALID_FILE_ATTRIBUTES  0xFFFFFFFFu
#define ERROR_FILE_NOT_FOUND     2
#define ERROR_PATH_NOT_FOUND     3
#define ERROR_ACCESS_DENIED      5
#define ERROR_NO_MORE_FILES      18
#define ERROR_FILE_EXISTS        80
#define ERROR_NEGATIVE_SEEK      131
#define ERROR_ALREADY_EXISTS     183
#define MOVEFILE_REPLACE_EXISTING 0x1
#define MOVEFILE_COPY_ALLOWED     0x2

BOOL k32_nt_path(LPCWSTR dos, UNICODE_STRING *nt)
{
    if (!dos || !*dos) { SetLastError(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (!RtlDosPathNameToNtPathName_U(dos, nt, NULL, NULL)) { SetLastError(ERROR_PATH_NOT_FOUND); return FALSE; }
    return TRUE;
}

NTSTATUS k32_open(LPCWSTR dos, ACCESS_MASK access, ULONG options, HANDLE *out)
{
    UNICODE_STRING nt;
    if (!k32_nt_path(dos, &nt)) return STATUS_OBJECT_PATH_NOT_FOUND;
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &nt, OBJ_CASE_INSENSITIVE, NULL, NULL };
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtOpenFile(out, access | SYNCHRONIZE, &oa, &iosb, 7, options | FILE_SYNCHRONOUS_IO_NONALERT);
    RtlFreeUnicodeString(&nt);
    return st;
}

/* A -> W helpers: run `expr` with w = converted name */
#define WITH_W(name, expr_fail, body) do { \
    WCHAR *w = (name) ? k32_a_to_w(name) : NULL; \
    if ((name) && !w) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return expr_fail; } \
    body; \
    k32_free(w); \
} while (0)

/* ---------------- CreateFile ---------------- */

K32 HANDLE CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                       DWORD creation, DWORD flags, HANDLE templ)
{
    (void)share; (void)templ;
    static const ULONG disp[6] = { 0, FILE_CREATE, FILE_OVERWRITE_IF, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE };
    if (creation < CREATE_NEW || creation > TRUNCATE_EXISTING) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }

    UNICODE_STRING nt;
    if (!k32_nt_path(name, &nt)) return INVALID_HANDLE_VALUE;
    /* bInheritHandle: libuv passes a child's IPC pipe this way */
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &nt, OBJ_CASE_INSENSITIVE | ((sa && sa->bInheritHandle) ? OBJ_INHERIT : 0),
                             NULL, NULL };
    IO_STATUS_BLOCK iosb = { { 0 }, 0 };
    ULONG options = (flags & FILE_FLAG_OVERLAPPED) ? 0 : FILE_SYNCHRONOUS_IO_NONALERT;
    if (!(flags & FILE_FLAG_BACKUP_SEMANTICS)) options |= FILE_NON_DIRECTORY_FILE;
    if (flags & FILE_FLAG_DELETE_ON_CLOSE) options |= FILE_DELETE_ON_CLOSE;
    if (flags & FILE_FLAG_OPEN_REPARSE_POINT) options |= FILE_OPEN_REPARSE_POINT;
    HANDLE h;
    NTSTATUS st = NtCreateFile(&h, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &iosb, NULL,
                               flags & 0xFFFF, 7, disp[creation], options, NULL, 0);
    RtlFreeUnicodeString(&nt);
    if (!NT_SUCCESS(st)) {
        if (st == STATUS_OBJECT_NAME_COLLISION && creation == CREATE_NEW) SetLastError(ERROR_FILE_EXISTS);
        else k32_fail(st);
        return INVALID_HANDLE_VALUE;
    }
    /* CREATE_ALWAYS / OPEN_ALWAYS report whether the file was already there */
    if ((creation == CREATE_ALWAYS || creation == OPEN_ALWAYS) && iosb.Information != FILE_CREATED)
        SetLastError(ERROR_ALREADY_EXISTS);
    else
        SetLastError(ERROR_SUCCESS);
    return h;
}

K32 HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                       DWORD creation, DWORD flags, HANDLE templ)
{
    HANDLE h;
    WITH_W(name, INVALID_HANDLE_VALUE, h = CreateFileW(w, access, share, sa, creation, flags, templ));
    return h;
}

/* ---------------- size / pointer ---------------- */

static BOOL std_info(HANDLE h, FILE_STANDARD_INFORMATION *si)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtQueryInformationFile(h, &iosb, si, sizeof *si, FileStandardInformation);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL GetFileSizeEx(HANDLE h, LARGE_INTEGER *size)
{
    FILE_STANDARD_INFORMATION si;
    if (!std_info(h, &si)) return FALSE;
    *size = si.EndOfFile;
    return TRUE;
}

K32 DWORD GetFileSize(HANDLE h, LPDWORD high)
{
    LARGE_INTEGER s;
    if (!GetFileSizeEx(h, &s)) return INVALID_FILE_SIZE;
    if (high) *high = (DWORD)s.u.HighPart;
    else if (s.u.HighPart) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_FILE_SIZE; }
    SetLastError(ERROR_SUCCESS);
    return s.u.LowPart;
}

K32 BOOL SetFilePointerEx(HANDLE h, LARGE_INTEGER dist, LARGE_INTEGER *newpos, DWORD method)
{
    IO_STATUS_BLOCK iosb;
    int64_t base = 0;
    if (method == 1) {
        if (!NT_SUCCESS(NtQueryInformationFile(h, &iosb, &base, 8, FilePositionInformation))) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    } else if (method == 2) {
        FILE_STANDARD_INFORMATION si;
        if (!std_info(h, &si)) return FALSE;
        base = si.EndOfFile.QuadPart;
    } else if (method != 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int64_t pos = base + dist.QuadPart;
    if (pos < 0) { SetLastError(ERROR_NEGATIVE_SEEK); return FALSE; }
    NTSTATUS st = NtSetInformationFile(h, &iosb, &pos, 8, FilePositionInformation);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    if (newpos) newpos->QuadPart = pos;
    return TRUE;
}

K32 DWORD SetFilePointer(HANDLE h, LONG low, PLONG high, DWORD method)
{
    LARGE_INTEGER d, n;
    d.QuadPart = high ? (int64_t)(((uint64_t)(uint32_t)*high << 32) | (uint32_t)low) : (int64_t)low;
    if (!SetFilePointerEx(h, d, &n, method)) return INVALID_SET_FILE_POINTER;
    if (high) *high = n.u.HighPart;
    SetLastError(ERROR_SUCCESS);
    return n.u.LowPart;
}

K32 BOOL SetEndOfFile(HANDLE h)
{
    IO_STATUS_BLOCK iosb;
    int64_t pos;
    NTSTATUS st = NtQueryInformationFile(h, &iosb, &pos, 8, FilePositionInformation);
    if (NT_SUCCESS(st)) st = NtSetInformationFile(h, &iosb, &pos, 8, FileEndOfFileInformation);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL FlushFileBuffers(HANDLE h)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtFlushBuffersFile(h, &iosb);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 DWORD GetFileType(HANDLE h)
{
    IO_STATUS_BLOCK iosb;
    FILE_FS_DEVICE_INFORMATION di;
    NTSTATUS st = NtQueryVolumeInformationFile(h, &iosb, &di, sizeof di, FileFsDeviceInformation);
    if (!NT_SUCCESS(st)) { k32_fail(st); return 0; }     /* FILE_TYPE_UNKNOWN */
    SetLastError(ERROR_SUCCESS);
    switch (di.DeviceType) {
    case FILE_DEVICE_NAMED_PIPE: return 3;               /* FILE_TYPE_PIPE */
    case FILE_DEVICE_CONSOLE:
    case FILE_DEVICE_NULL:       return 2;               /* FILE_TYPE_CHAR */
    default:                     return 1;               /* FILE_TYPE_DISK */
    }
}

/* ---------------- attributes / information / times ---------------- */

K32 DWORD GetFileAttributesW(LPCWSTR name)
{
    UNICODE_STRING nt;
    if (!k32_nt_path(name, &nt)) return INVALID_FILE_ATTRIBUTES;
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &nt, OBJ_CASE_INSENSITIVE, NULL, NULL };
    FILE_BASIC_INFORMATION bi;
    NTSTATUS st = NtQueryAttributesFile(&oa, &bi);
    RtlFreeUnicodeString(&nt);
    if (!NT_SUCCESS(st)) { k32_fail(st); return INVALID_FILE_ATTRIBUTES; }
    return bi.FileAttributes;
}

K32 DWORD GetFileAttributesA(LPCSTR name)
{
    DWORD r;
    WITH_W(name, INVALID_FILE_ATTRIBUTES, r = GetFileAttributesW(w));
    return r;
}

typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA;

K32 BOOL GetFileAttributesExW(LPCWSTR name, int level, LPVOID out)
{
    if (level != 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    UNICODE_STRING nt;
    if (!k32_nt_path(name, &nt)) return FALSE;
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &nt, OBJ_CASE_INSENSITIVE, NULL, NULL };
    FILE_NETWORK_OPEN_INFORMATION ni;
    NTSTATUS st = NtQueryFullAttributesFile(&oa, &ni);
    RtlFreeUnicodeString(&nt);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    WIN32_FILE_ATTRIBUTE_DATA *d = out;
    d->dwFileAttributes = ni.FileAttributes;
    d->ftCreationTime = k32_ft(ni.CreationTime);
    d->ftLastAccessTime = k32_ft(ni.LastAccessTime);
    d->ftLastWriteTime = k32_ft(ni.LastWriteTime);
    d->nFileSizeHigh = (DWORD)((uint64_t)ni.EndOfFile.QuadPart >> 32);
    d->nFileSizeLow = (DWORD)ni.EndOfFile.QuadPart;
    return TRUE;
}

K32 BOOL GetFileAttributesExA(LPCSTR name, int level, LPVOID out)
{
    BOOL r;
    WITH_W(name, FALSE, r = GetFileAttributesExW(w, level, out));
    return r;
}

static BOOL set_basic(HANDLE h, const FILE_BASIC_INFORMATION *bi)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtSetInformationFile(h, &iosb, (PVOID)bi, sizeof *bi, FileBasicInformation);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL SetFileAttributesW(LPCWSTR name, DWORD attrs)
{
    HANDLE h;
    NTSTATUS st = k32_open(name, FILE_WRITE_ATTRIBUTES, 0, &h);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    FILE_BASIC_INFORMATION bi;
    memset(&bi, 0, sizeof bi);
    bi.FileAttributes = attrs ? attrs : FILE_ATTRIBUTE_NORMAL;
    BOOL r = set_basic(h, &bi);
    NtClose(h);
    return r;
}

K32 BOOL SetFileAttributesA(LPCSTR name, DWORD attrs)
{
    BOOL r;
    WITH_W(name, FALSE, r = SetFileAttributesW(w, attrs));
    return r;
}

typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow;
} BY_HANDLE_FILE_INFORMATION;

K32 BOOL GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *info)
{
    IO_STATUS_BLOCK iosb;
    FILE_BASIC_INFORMATION bi;
    FILE_STANDARD_INFORMATION si;
    uint64_t idx = 0;
    uint8_t vol[64];
    NTSTATUS st = NtQueryInformationFile(h, &iosb, &bi, sizeof bi, FileBasicInformation);
    if (NT_SUCCESS(st)) st = NtQueryInformationFile(h, &iosb, &si, sizeof si, FileStandardInformation);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    NtQueryInformationFile(h, &iosb, &idx, 8, FileInternalInformation);
    memset(vol, 0, sizeof vol);
    NtQueryVolumeInformationFile(h, &iosb, vol, sizeof vol, FileFsVolumeInformation);
    info->dwFileAttributes = bi.FileAttributes;
    info->ftCreationTime = k32_ft(bi.CreationTime);
    info->ftLastAccessTime = k32_ft(bi.LastAccessTime);
    info->ftLastWriteTime = k32_ft(bi.LastWriteTime);
    info->dwVolumeSerialNumber = *(ULONG *)(vol + 8);
    info->nFileSizeHigh = (DWORD)((uint64_t)si.EndOfFile.QuadPart >> 32);
    info->nFileSizeLow = (DWORD)si.EndOfFile.QuadPart;
    info->nNumberOfLinks = si.NumberOfLinks;
    info->nFileIndexHigh = (DWORD)(idx >> 32);
    info->nFileIndexLow = (DWORD)idx;
    return TRUE;
}

K32 BOOL GetFileTime(HANDLE h, LPFILETIME create, LPFILETIME access, LPFILETIME write)
{
    IO_STATUS_BLOCK iosb;
    FILE_BASIC_INFORMATION bi;
    NTSTATUS st = NtQueryInformationFile(h, &iosb, &bi, sizeof bi, FileBasicInformation);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    if (create) *create = k32_ft(bi.CreationTime);
    if (access) *access = k32_ft(bi.LastAccessTime);
    if (write) *write = k32_ft(bi.LastWriteTime);
    return TRUE;
}

K32 BOOL SetFileTime(HANDLE h, const FILETIME *create, const FILETIME *access, const FILETIME *write)
{
    FILE_BASIC_INFORMATION bi;
    memset(&bi, 0, sizeof bi);
    if (create) bi.CreationTime.QuadPart = k32_ft64(create);
    if (access) bi.LastAccessTime.QuadPart = k32_ft64(access);
    if (write) bi.LastWriteTime.QuadPart = k32_ft64(write);
    return set_basic(h, &bi);
}

/* ---------------- delete / directories / move / copy ---------------- */

K32 BOOL DeleteFileW(LPCWSTR name)
{
    HANDLE h;
    /* a symbolic link goes, not what it points to */
    NTSTATUS st = k32_open(name, DELETE, FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_OPEN_REPARSE_POINT, &h);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    NtClose(h);                                       /* deleted on close */
    return TRUE;
}

K32 BOOL DeleteFileA(LPCSTR name)
{
    BOOL r;
    WITH_W(name, FALSE, r = DeleteFileW(w));
    return r;
}

K32 BOOL CreateDirectoryW(LPCWSTR name, LPSECURITY_ATTRIBUTES sa)
{
    (void)sa;
    UNICODE_STRING nt;
    if (!k32_nt_path(name, &nt)) return FALSE;
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &nt, OBJ_CASE_INSENSITIVE, NULL, NULL };
    IO_STATUS_BLOCK iosb;
    HANDLE h;
    NTSTATUS st = NtCreateFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL, 7,
                               FILE_CREATE, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    RtlFreeUnicodeString(&nt);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    NtClose(h);
    return TRUE;
}

K32 BOOL CreateDirectoryA(LPCSTR name, LPSECURITY_ATTRIBUTES sa)
{
    BOOL r;
    WITH_W(name, FALSE, r = CreateDirectoryW(w, sa));
    return r;
}

K32 BOOL RemoveDirectoryW(LPCWSTR name)
{
    HANDLE h;
    NTSTATUS st = k32_open(name, DELETE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT, &h);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    IO_STATUS_BLOCK iosb;
    BOOLEAN del = 1;
    st = NtSetInformationFile(h, &iosb, &del, 1, FileDispositionInformation);
    NtClose(h);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL RemoveDirectoryA(LPCSTR name)
{
    BOOL r;
    WITH_W(name, FALSE, r = RemoveDirectoryW(w));
    return r;
}

K32 BOOL CopyFileW(LPCWSTR src, LPCWSTR dst, BOOL fail_if_exists)
{
    HANDLE in = CreateFileW(src, GENERIC_READ, 1, NULL, OPEN_EXISTING, 0, NULL);
    if (in == INVALID_HANDLE_VALUE) return FALSE;
    HANDLE out = CreateFileW(dst, GENERIC_WRITE, 0, NULL, fail_if_exists ? CREATE_NEW : CREATE_ALWAYS, 0, NULL);
    if (out == INVALID_HANDLE_VALUE) { NtClose(in); return FALSE; }
    char *buf = k32_alloc(64 * 1024);
    BOOL ok = buf != NULL;
    DWORD got;
    while (ok && ReadFile(in, buf, 64 * 1024, &got, NULL) && got)
        ok = WriteFile(out, buf, got, NULL, NULL);
    FILETIME c, a, w;
    if (ok && GetFileTime(in, &c, &a, &w)) SetFileTime(out, &c, &a, &w);   /* CopyFile keeps the times */
    k32_free(buf);
    NtClose(in);
    NtClose(out);
    if (ok) SetLastError(ERROR_SUCCESS);
    return ok;
}

K32 BOOL CopyFileA(LPCSTR src, LPCSTR dst, BOOL fail_if_exists)
{
    WCHAR *ws = k32_a_to_w(src), *wd = k32_a_to_w(dst);
    BOOL r = ws && wd && CopyFileW(ws, wd, fail_if_exists);
    k32_free(ws);
    k32_free(wd);
    return r;
}

K32 BOOL MoveFileExW(LPCWSTR src, LPCWSTR dst, DWORD flags)
{
    if (!dst) return DeleteFileW(src);                /* MOVEFILE_DELAY_UNTIL_REBOOT style delete: now */
    HANDLE h;
    NTSTATUS st = k32_open(src, DELETE, 0, &h);
    if (!NT_SUCCESS(st)) return k32_fail(st);
    UNICODE_STRING nt;
    if (!k32_nt_path(dst, &nt)) { NtClose(h); return FALSE; }
    ULONG len = 20 + nt.Length;
    FILE_RENAME_INFORMATION *ri = k32_alloc(len + 2);
    ri->ReplaceIfExists = (flags & MOVEFILE_REPLACE_EXISTING) != 0;
    ri->RootDirectory = NULL;
    ri->FileNameLength = nt.Length;
    memcpy(ri->FileName, nt.Buffer, nt.Length);
    IO_STATUS_BLOCK iosb;
    st = NtSetInformationFile(h, &iosb, ri, len, FileRenameInformation);
    k32_free(ri);
    RtlFreeUnicodeString(&nt);
    NtClose(h);
    if (st == STATUS_NOT_SAME_DEVICE && (flags & MOVEFILE_COPY_ALLOWED)) {
        if (!CopyFileW(src, dst, !(flags & MOVEFILE_REPLACE_EXISTING))) return FALSE;
        return DeleteFileW(src);
    }
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL MoveFileW(LPCWSTR src, LPCWSTR dst) { return MoveFileExW(src, dst, MOVEFILE_COPY_ALLOWED); }

K32 BOOL MoveFileExA(LPCSTR src, LPCSTR dst, DWORD flags)
{
    WCHAR *ws = k32_a_to_w(src), *wd = dst ? k32_a_to_w(dst) : NULL;
    BOOL r = ws && (!dst || wd) && MoveFileExW(ws, wd, flags);
    k32_free(ws);
    k32_free(wd);
    return r;
}

K32 BOOL MoveFileA(LPCSTR src, LPCSTR dst) { return MoveFileExA(src, dst, MOVEFILE_COPY_ALLOWED); }

/* ---------------- FindFirstFile ---------------- */

typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR    cFileName[260];
    WCHAR    cAlternateFileName[14];
} WIN32_FIND_DATAW;

typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    char     cFileName[260];
    char     cAlternateFileName[14];
} WIN32_FIND_DATAA;

#define FIND_MAGIC 0x46494E44u
typedef struct {
    uint32_t magic;
    HANDLE   dir;
    UNICODE_STRING mask;
    WCHAR    mask_buf[260];
    uint8_t  buf[0x5E + 520 + 16];
} find_t;

static BOOL find_next_entry(find_t *f, WIN32_FIND_DATAW *fd, int first)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtQueryDirectoryFile(f->dir, NULL, NULL, NULL, &iosb, f->buf, sizeof f->buf,
                                       FileBothDirectoryInformation, 1, first ? &f->mask : NULL, (BOOLEAN)first);
    if (!NT_SUCCESS(st)) {
        if (st == STATUS_NO_MORE_FILES) SetLastError(ERROR_NO_MORE_FILES);
        else if (st == STATUS_NO_SUCH_FILE) SetLastError(ERROR_FILE_NOT_FOUND);
        else k32_fail(st);
        return FALSE;
    }
    FILE_DIRECTORY_INFORMATION *e = (FILE_DIRECTORY_INFORMATION *)f->buf;
    memset(fd, 0, sizeof *fd);
    fd->dwFileAttributes = e->FileAttributes;
    fd->ftCreationTime = k32_ft(e->CreationTime);
    fd->ftLastAccessTime = k32_ft(e->LastAccessTime);
    fd->ftLastWriteTime = k32_ft(e->LastWriteTime);
    fd->nFileSizeHigh = (DWORD)((uint64_t)e->EndOfFile.QuadPart >> 32);
    fd->nFileSizeLow = (DWORD)e->EndOfFile.QuadPart;
    /* the reparse tag (EaSize of the entry): std::filesystem and others tell
     * a symlink from a directory by it, and must not recurse into a link */
    if (e->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) fd->dwReserved0 = *(ULONG *)(f->buf + 0x40);
    ULONG n = e->FileNameLength / 2 < 259 ? e->FileNameLength / 2 : 259;
    memcpy(fd->cFileName, (WCHAR *)(f->buf + 0x5E), n * 2);
    fd->cFileName[n] = 0;
    return TRUE;
}

K32 HANDLE FindFirstFileExW(LPCWSTR pattern, int level, LPVOID data, int op, LPVOID filter, DWORD flags)
{
    (void)level; (void)op; (void)filter; (void)flags;
    WCHAR *full = k32_alloc(32768 * 2);
    if (!full) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    WCHAR *file_part = NULL;
    ULONG bytes = RtlGetFullPathName_U(pattern, 32768 * 2, full, &file_part);
    if (!bytes || !file_part || !*file_part) { k32_free(full); SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }

    find_t *f = k32_alloc(sizeof *f);
    f->magic = FIND_MAGIC;
    size_t mlen = wcslen(file_part);
    if (mlen > 259) mlen = 259;
    memcpy(f->mask_buf, file_part, mlen * 2);
    f->mask_buf[mlen] = 0;
    if (mlen == 3 && file_part[0] == '*' && file_part[1] == '.' && file_part[2] == '*') { f->mask_buf[1] = 0; mlen = 1; }  /* "*.*" = all */
    f->mask.Buffer = f->mask_buf;
    f->mask.Length = (USHORT)(mlen * 2);
    f->mask.MaximumLength = (USHORT)(mlen * 2 + 2);
    *file_part = 0;                                   /* full now holds the directory */

    NTSTATUS st = k32_open(full, FILE_LIST_DIRECTORY, FILE_DIRECTORY_FILE, &f->dir);
    k32_free(full);
    if (!NT_SUCCESS(st)) {
        k32_free(f);
        SetLastError(st == STATUS_OBJECT_NAME_NOT_FOUND ? ERROR_PATH_NOT_FOUND : RtlNtStatusToDosError(st));
        return INVALID_HANDLE_VALUE;
    }
    if (!find_next_entry(f, data, 1)) {
        DWORD e = GetLastError() == ERROR_NO_MORE_FILES ? ERROR_FILE_NOT_FOUND : GetLastError();
        NtClose(f->dir);
        k32_free(f);
        SetLastError(e);
        return INVALID_HANDLE_VALUE;
    }
    return f;
}

K32 HANDLE FindFirstFileW(LPCWSTR pattern, WIN32_FIND_DATAW *data) { return FindFirstFileExW(pattern, 0, data, 0, NULL, 0); }

K32 BOOL FindNextFileW(HANDLE h, WIN32_FIND_DATAW *data)
{
    find_t *f = h;
    if (!f || f == INVALID_HANDLE_VALUE || f->magic != FIND_MAGIC) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    return find_next_entry(f, data, 0);
}

K32 BOOL FindClose(HANDLE h)
{
    find_t *f = h;
    if (!f || f == INVALID_HANDLE_VALUE || f->magic != FIND_MAGIC) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    NtClose(f->dir);
    f->magic = 0;
    k32_free(f);
    return TRUE;
}

static void find_w_to_a(const WIN32_FIND_DATAW *w, WIN32_FIND_DATAA *a)
{
    memcpy(a, w, 44);                                 /* everything before the names */
    WideCharToMultiByte(CP_UTF8, 0, w->cFileName, -1, a->cFileName, 260, NULL, NULL);
    a->cAlternateFileName[0] = 0;
}

K32 HANDLE FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATAA *data)
{
    WIN32_FIND_DATAW wd;
    HANDLE h;
    WITH_W(pattern, INVALID_HANDLE_VALUE, h = FindFirstFileW(w, &wd));
    if (h != INVALID_HANDLE_VALUE) find_w_to_a(&wd, data);
    return h;
}

K32 HANDLE FindFirstFileExA(LPCSTR pattern, int level, LPVOID data, int op, LPVOID filter, DWORD flags)
{
    (void)level; (void)op; (void)filter; (void)flags;
    return FindFirstFileA(pattern, data);
}

K32 BOOL FindNextFileA(HANDLE h, WIN32_FIND_DATAA *data)
{
    WIN32_FIND_DATAW wd;
    if (!FindNextFileW(h, &wd)) return FALSE;
    find_w_to_a(&wd, data);
    return TRUE;
}

/* ---------------- final path, replace, change notifications ---------------- */

#define VOLUME_NAME_DOS  0x0
#define VOLUME_NAME_GUID 0x1
#define VOLUME_NAME_NT   0x2
#define VOLUME_NAME_NONE 0x4

DWORD k32_nt_device_path(const WCHAR *dos, WCHAR *out, DWORD cap);   /* thread_ext.c */

K32 DWORD GetFinalPathNameByHandleW(HANDLE h, LPWSTR buf, DWORD size, DWORD flags)
{
    if (flags & ~0xFu) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    uint8_t info[4 + 1024 * 2];
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtQueryInformationFile(h, &iosb, info, sizeof info - 2, FileWbDosPathInformation);
    if (!NT_SUCCESS(st)) { k32_fail(st); return 0; }
    ULONG chars = *(ULONG *)info / 2;
    WCHAR *dos = (WCHAR *)(info + 4);
    dos[chars] = 0;
    WCHAR *out = k32_alloc(1100 * sizeof(WCHAR));
    if (!out) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD n = 0;
    switch (flags & 0x7) {
    case VOLUME_NAME_DOS:
        out[0] = '\\'; out[1] = '\\'; out[2] = '?'; out[3] = '\\';
        memcpy(out + 4, dos, (chars + 1) * sizeof(WCHAR));
        n = chars + 4;
        break;
    case VOLUME_NAME_NT:
        n = k32_nt_device_path(dos, out, 1100);
        break;
    case VOLUME_NAME_NONE:
        n = chars > 2 ? chars - 2 : 0;
        memcpy(out, dos + 2, (n + 1) * sizeof(WCHAR));
        break;
    default:                                         /* volume GUIDs: no volume manager */
        break;
    }
    if (!n) SetLastError(ERROR_PATH_NOT_FOUND);
    else if (n + 1 > size) n = n + 1;                /* required size, terminator included */
    else memcpy(buf, out, (n + 1) * sizeof(WCHAR));
    k32_free(out);
    return n;
}

K32 DWORD GetFinalPathNameByHandleA(HANDLE h, LPSTR buf, DWORD size, DWORD flags)
{
    WCHAR w[1024];
    DWORD n = GetFinalPathNameByHandleW(h, w, 1024, flags);
    if (!n || n > 1024) return n;
    int need = WideCharToMultiByte(CP_UTF8, 0, w, (int)n, NULL, 0, NULL, NULL);
    if ((DWORD)need + 1 > size) return (DWORD)need + 1;
    WideCharToMultiByte(CP_UTF8, 0, w, (int)n, buf, need, NULL, NULL);
    buf[need] = 0;
    return (DWORD)need;
}

#define ERROR_UNABLE_TO_MOVE_REPLACEMENT 1176

/* ReplaceFile: the replaced file keeps its name and is backed up if asked;
 * attributes and ACLs are not merged (the replacement's are kept). */
K32 BOOL ReplaceFileW(LPCWSTR replaced, LPCWSTR replacement, LPCWSTR backup, DWORD flags, LPVOID excl, LPVOID res)
{
    (void)flags; (void)excl; (void)res;
    if (!replaced || !replacement) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (GetFileAttributesW(replaced) == INVALID_FILE_ATTRIBUTES) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (GetFileAttributesW(replacement) == INVALID_FILE_ATTRIBUTES) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (backup && !MoveFileExW(replaced, backup, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) return FALSE;
    if (!MoveFileExW(replacement, replaced, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        SetLastError(ERROR_UNABLE_TO_MOVE_REPLACEMENT);
        return FALSE;
    }
    return TRUE;
}

K32 BOOL ReplaceFileA(LPCSTR replaced, LPCSTR replacement, LPCSTR backup, DWORD flags, LPVOID excl, LPVOID res)
{
    WCHAR *a = replaced ? k32_a_to_w(replaced) : NULL, *b = replacement ? k32_a_to_w(replacement) : NULL;
    WCHAR *c = backup ? k32_a_to_w(backup) : NULL;
    BOOL r = ReplaceFileW(a, b, c, flags, excl, res);
    k32_free(a); k32_free(b); k32_free(c);
    return r;
}

/* Directory change notifications need a host watcher (inotify); until then
 * this answers like a file system without them, which callers handle by
 * polling. */
K32 BOOL ReadDirectoryChangesW(HANDLE h, LPVOID buf, DWORD len, BOOL subtree, DWORD filter, LPDWORD ret,
                               LPVOID overlapped, LPVOID completion)
{
    (void)h; (void)buf; (void)len; (void)subtree; (void)filter; (void)overlapped; (void)completion;
    if (ret) *ret = 0;
    SetLastError(ERROR_INVALID_FUNCTION);
    return FALSE;
}
