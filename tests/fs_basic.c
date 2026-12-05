/* fs_basic.c - phase 5a: files, directories, drives, environment, time
 * through kernel32 (no CRT). Runs inside the test prefix (WB_PREFIX).
 * Output must match tests/expected/fs_basic.out.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "testlib.h"

TESTLIB_CRT

static int t_streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

/* dst = a + b + c */
static void t_join(char *dst, const char *a, const char *b, const char *c)
{
    while (*a) *dst++ = *a++;
    while (*b) *dst++ = *b++;
    while (c && *c) *dst++ = *c++;
    *dst = 0;
}
static int t_ends(const char *s, const char *tail)
{
    size_t n = t_strlen(s), m = t_strlen(tail);
    return n >= m && t_streq(s + n - m, tail);
}

static void write_file(const char *name, const char *text)
{
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD w;
    WriteFile(h, text, (DWORD)t_strlen(text), &w, NULL);
    CloseHandle(h);
}

static void remove_tree(const char *dir)
{
    char pat[300], path[300];
    WIN32_FIND_DATAA fd;
    t_join(pat, dir, "\\*", NULL);
    HANDLE f = FindFirstFileA(pat, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (t_streq(fd.cFileName, ".") || t_streq(fd.cFileName, "..")) continue;
            t_join(path, dir, "\\", fd.cFileName);
            if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) RemoveDirectoryA(path);   /* a link: not into it */
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree(path);
            else { SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL); DeleteFileA(path); }
        } while (FindNextFileA(f, &fd));
        FindClose(f);
    }
    RemoveDirectoryA(dir);
}

static void list(const char *pattern)
{
    WIN32_FIND_DATAA fd;
    t_out("  ");
    t_out(pattern);
    t_out(":");
    HANDLE f = FindFirstFileA(pattern, &fd);
    if (f == INVALID_HANDLE_VALUE) { t_out(" (none)\n"); return; }
    do {
        t_out(" ");
        t_out(fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) t_out("/");
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    t_out("\n");
}

static char work[300];

static void test_files(void)
{
    char tmp[300], buf[64];
    DWORD n = GetTempPathA(sizeof tmp, tmp);
    t_check(n > 0 && t_ends(tmp, "\\AppData\\Local\\Temp\\") && tmp[0] == 'C', "GetTempPath = C:\\users\\<user>\\AppData\\Local\\Temp\\", n);

    t_join(work, tmp, "wbtest_fs", NULL);
    remove_tree(work);
    t_check(CreateDirectoryA(work, NULL), "CreateDirectory", GetLastError());
    t_check(!CreateDirectoryA(work, NULL) && GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectory again -> ERROR_ALREADY_EXISTS", GetLastError());
    t_check(SetCurrentDirectoryA(work), "SetCurrentDirectory", GetLastError());
    GetCurrentDirectoryA(sizeof buf, buf);
    char cd[300];
    GetCurrentDirectoryA(sizeof cd, cd);
    t_check(t_ends(cd, "\\wbtest_fs"), "GetCurrentDirectory follows", 0);

    HANDLE h = CreateFileA("Hello.TXT", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD w = 0;
    t_check(h != INVALID_HANDLE_VALUE && WriteFile(h, "hello world\n", 12, &w, NULL) && w == 12, "CREATE_NEW + WriteFile", GetLastError());
    CloseHandle(h);
    h = CreateFileA("Hello.TXT", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    t_check(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, "CREATE_NEW on existing -> ERROR_FILE_EXISTS", GetLastError());

    h = CreateFileA("hello.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    LARGE_INTEGER size;
    int ok = h != INVALID_HANDLE_VALUE && ReadFile(h, buf, sizeof buf, &got, NULL) && got == 12;
    buf[got] = 0;
    t_check(ok && t_streq(buf, "hello world\n"), "open with different case, read back", got);
    t_check(GetFileSizeEx(h, &size) && size.QuadPart == 12, "GetFileSizeEx = 12", (unsigned long long)size.QuadPart);
    SetFilePointer(h, 6, NULL, FILE_BEGIN);
    ReadFile(h, buf, 5, &got, NULL);
    buf[got] = 0;
    t_check(t_streq(buf, "world"), "SetFilePointer + ReadFile", got);
    LARGE_INTEGER d, np;
    d.QuadPart = -1;
    t_check(SetFilePointerEx(h, d, &np, FILE_END) && np.QuadPart == 11, "SetFilePointerEx FILE_END -1 = 11", (unsigned long long)np.QuadPart);
    ReadFile(h, buf, sizeof buf, &got, NULL);
    t_check(ReadFile(h, buf, sizeof buf, &got, NULL) && got == 0, "read at end of file returns 0 bytes", got);
    SetFilePointer(h, 5, NULL, FILE_BEGIN);
    t_check(SetEndOfFile(h) && GetFileSize(h, NULL) == 5, "SetEndOfFile truncates to 5", GetFileSize(h, NULL));
    CloseHandle(h);

    h = CreateFileA("hello.txt", GENERIC_READ, 0, NULL, OPEN_ALWAYS, 0, NULL);
    t_check(h != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS, "OPEN_ALWAYS on existing -> ERROR_ALREADY_EXISTS", GetLastError());
    t_check(GetFileType(h) == FILE_TYPE_DISK, "GetFileType(file) = DISK", GetFileType(h));
    BY_HANDLE_FILE_INFORMATION bhi;
    t_check(GetFileInformationByHandle(h, &bhi) && bhi.nFileSizeLow == 5 && bhi.nNumberOfLinks == 1, "GetFileInformationByHandle", bhi.nFileSizeLow);

    FILETIME ft, back;
    SYSTEMTIME st = { 2020, 1, 0, 2, 3, 4, 5, 0 };
    SystemTimeToFileTime(&st, &ft);
    CloseHandle(h);
    h = CreateFileA("hello.txt", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetFileTime(h, NULL, NULL, &ft);
    GetFileTime(h, NULL, NULL, &back);
    SYSTEMTIME st2;
    FileTimeToSystemTime(&back, &st2);
    t_check(CompareFileTime(&ft, &back) == 0 && st2.wYear == 2020 && st2.wDay == 2 && st2.wSecond == 5 && st2.wDayOfWeek == 4,
            "SetFileTime / GetFileTime (2020-01-02 03:04:05, a Thursday)", st2.wYear);
    CloseHandle(h);

    DWORD a = GetFileAttributesA("HELLO.txt");
    t_check(a == FILE_ATTRIBUTE_ARCHIVE, "GetFileAttributes(file) = ARCHIVE", a);
    SetFileAttributesA("hello.txt", FILE_ATTRIBUTE_READONLY);
    t_check(GetFileAttributesA("hello.txt") & FILE_ATTRIBUTE_READONLY, "SetFileAttributes READONLY", 0);
    SetFileAttributesA("hello.txt", FILE_ATTRIBUTE_NORMAL);
    t_check(GetFileAttributesA(".") == FILE_ATTRIBUTE_DIRECTORY, "GetFileAttributes(.) = DIRECTORY", GetFileAttributesA("."));
    t_check(GetFileAttributesA("missing.txt") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "missing file -> ERROR_FILE_NOT_FOUND", GetLastError());
    t_check(GetFileAttributesA("nodir\\x.txt") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND, "missing directory -> ERROR_PATH_NOT_FOUND", GetLastError());
}

static void test_dirs(void)
{
    CreateDirectoryA("Sub", NULL);
    write_file("b.dat", "bb");
    write_file("a.txt", "aaa");
    write_file("C.txt", "c");
    t_out("listing (sorted like NTFS):\n");
    list("*");
    list("*.txt");
    list("?.*");
    list("nomatch*");
    HANDLE f;
    WIN32_FIND_DATAA fd;
    f = FindFirstFileA("nomatch*", &fd);
    t_check(f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "FindFirstFile without match -> ERROR_FILE_NOT_FOUND", GetLastError());

    t_check(MoveFileA("a.txt", "Sub\\moved.txt") && GetFileAttributesA("sub\\MOVED.TXT") != INVALID_FILE_ATTRIBUTES, "MoveFile into a subdirectory", GetLastError());
    t_check(!MoveFileExA("b.dat", "C.txt", 0) && GetLastError() == ERROR_ALREADY_EXISTS, "MoveFileEx onto existing -> ERROR_ALREADY_EXISTS", GetLastError());
    t_check(MoveFileExA("b.dat", "C.txt", MOVEFILE_REPLACE_EXISTING), "MoveFileEx REPLACE_EXISTING", GetLastError());
    t_check(CopyFileA("hello.txt", "copy.txt", TRUE), "CopyFile", GetLastError());
    t_check(!CopyFileA("hello.txt", "copy.txt", TRUE) && GetLastError() == ERROR_FILE_EXISTS, "CopyFile fail-if-exists -> ERROR_FILE_EXISTS", GetLastError());
    t_check(!RemoveDirectoryA("Sub") && GetLastError() == ERROR_DIR_NOT_EMPTY, "RemoveDirectory(non-empty) -> ERROR_DIR_NOT_EMPTY", GetLastError());
    t_check(!DeleteFileA("Sub") && GetLastError() == ERROR_ACCESS_DENIED, "DeleteFile(directory) -> ERROR_ACCESS_DENIED", GetLastError());
    list("*");

    char full[300], *part;
    GetFullPathNameA("..\\x\\.\\y.txt", sizeof full, full, &part);
    t_check(t_ends(full, "\\Temp\\x\\y.txt") && part && t_streq(part, "y.txt"), "GetFullPathName(..\\x\\.\\y.txt)", 0);
    GetFullPathNameA("C:/a/b/../c/", sizeof full, full, NULL);
    t_check(t_streq(full, "C:\\a\\c\\"), "GetFullPathName(C:/a/b/../c/) = C:\\a\\c\\", 0);
}

static int read_text(const char *name, char *buf, DWORD cap)
{
    HANDLE h = CreateFileA(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, buf, cap - 1, &got, NULL);
    buf[got] = 0;
    CloseHandle(h);
    return 1;
}

/* symbolic links, junctions and hard links: Linux symlinks and links underneath */
static void test_links(void)
{
    char buf[64], target[300], *part;
    CreateDirectoryA("lk", NULL);
    CreateDirectoryA("lk\\target", NULL);
    write_file("lk\\target\\f.txt", "linked");
    GetFullPathNameA("lk\\target", sizeof target, target, &part);

    t_check(CreateSymbolicLinkA("lk\\dl", target, SYMBOLIC_LINK_FLAG_DIRECTORY), "CreateSymbolicLink to a directory", GetLastError());
    DWORD a = GetFileAttributesA("lk\\dl");
    t_check(a == (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT), "a directory link is DIRECTORY | REPARSE_POINT", a);
    t_check(read_text("lk\\dl\\f.txt", buf, sizeof buf) && t_streq(buf, "linked"), "read a file through the link", 0);
    t_check(CreateSymbolicLinkA("lk\\fl", "target\\f.txt", 0), "CreateSymbolicLink, relative, to a file", GetLastError());
    t_check(read_text("lk\\fl", buf, sizeof buf) && t_streq(buf, "linked"), "read through the relative link", 0);

    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA("lk\\dl", &fd);
    t_check(f != INVALID_HANDLE_VALUE && (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK,
            "FindFirstFile gives the reparse tag", fd.dwReserved0);
    if (f != INVALID_HANDLE_VALUE) FindClose(f);

    static BYTE rp[16384];
    DWORD got = 0;
    HANDLE h = CreateFileA("lk\\dl", 0, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, rp, sizeof rp, &got, NULL);
    USHORT po = *(USHORT *)(rp + 12), pl = *(USHORT *)(rp + 14);
    WCHAR *print = (WCHAR *)(rp + 20 + po);
    int tail = ok && pl >= 14 && print[pl / 2 - 7] == '\\' && print[pl / 2 - 1] == 't' && print[1] == ':';
    t_check(ok && *(DWORD *)rp == IO_REPARSE_TAG_SYMLINK && tail, "FSCTL_GET_REPARSE_POINT: X:\\...\\target", got);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    /* a junction the way libuv makes one: an empty directory, then the mount point */
    CreateDirectoryA("lk\\j", NULL);
    h = CreateFileA("lk\\j", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    WCHAR wt[300];
    int n = MultiByteToWideChar(CP_UTF8, 0, target, -1, wt, 300) - 1;
    BYTE *b = rp;
    memset(b, 0, 64);
    *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT;
    USHORT sl = (USHORT)((n + 4) * 2), pln = (USHORT)(n * 2);
    *(USHORT *)(b + 4) = (USHORT)(8 + sl + 2 + pln + 2);
    *(USHORT *)(b + 8) = 0;  *(USHORT *)(b + 10) = sl;
    *(USHORT *)(b + 12) = (USHORT)(sl + 2); *(USHORT *)(b + 14) = pln;
    WCHAR *names = (WCHAR *)(b + 16);
    names[0] = '\\'; names[1] = '?'; names[2] = '?'; names[3] = '\\';
    memcpy(names + 4, wt, (size_t)n * 2);
    names[4 + n] = 0;
    memcpy(names + 5 + n, wt, (size_t)n * 2);
    names[5 + 2 * n] = 0;
    ok = h != INVALID_HANDLE_VALUE && DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, 8 + *(USHORT *)(b + 4), NULL, 0, &got, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    t_check(ok && read_text("lk\\j\\f.txt", buf, sizeof buf) && t_streq(buf, "linked"), "junction with FSCTL_SET_REPARSE_POINT", GetLastError());

    t_check(CreateHardLinkA("lk\\h.txt", "lk\\target\\f.txt", NULL) && read_text("lk\\h.txt", buf, sizeof buf) && t_streq(buf, "linked"),
            "CreateHardLink", GetLastError());
    h = CreateFileA("lk\\h.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    BY_HANDLE_FILE_INFORMATION bhi;
    t_check(GetFileInformationByHandle(h, &bhi) && bhi.nNumberOfLinks == 2, "two names for one file", bhi.nNumberOfLinks);
    CloseHandle(h);

    /* removing a link leaves the target alone */
    t_check(RemoveDirectoryA("lk\\dl") && RemoveDirectoryA("lk\\j") && DeleteFileA("lk\\fl") && DeleteFileA("lk\\h.txt"),
            "RemoveDirectory / DeleteFile on the links", GetLastError());
    t_check(read_text("lk\\target\\f.txt", buf, sizeof buf) && t_streq(buf, "linked"), "the target is still there", 0);

    /* FileDispositionInfoEx refuses a full directory, as remove_all expects */
    h = CreateFileA("lk", DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD disp = 3;                                   /* FILE_DISPOSITION_DELETE | POSIX_SEMANTICS */
    ok = SetFileInformationByHandle(h, 21 /* FileDispositionInfoEx */, &disp, sizeof disp);
    t_check(!ok && GetLastError() == ERROR_DIR_NOT_EMPTY, "deleting a full directory -> ERROR_DIR_NOT_EMPTY", GetLastError());
    CloseHandle(h);
    remove_tree("lk");
    t_check(GetFileAttributesA("lk") == INVALID_FILE_ATTRIBUTES, "links removed", 0);
}

static void test_drives_devices(void)
{
    DWORD drives = GetLogicalDrives();
    t_check((drives & (1 << 2)) && (drives & (1 << 25)), "GetLogicalDrives has C: and Z:", drives);
    t_check(GetDriveTypeA("C:\\") == DRIVE_FIXED && GetDriveTypeA("Q:\\") == DRIVE_NO_ROOT_DIR, "GetDriveType", 0);
    t_check(GetFileAttributesA("C:\\") == FILE_ATTRIBUTE_DIRECTORY, "C:\\ is a directory", 0);
    t_check(GetFileAttributesA("C:\\WINDOWS\\SYSTEM32") == FILE_ATTRIBUTE_DIRECTORY, "C:\\windows\\system32 exists (case-insensitive)", 0);
    t_check(GetFileAttributesA("Z:\\tmp") & FILE_ATTRIBUTE_DIRECTORY, "Z:\\tmp maps to the Linux /tmp", 0);
    WCHAR fsname[16] = { 0 };
    DWORD maxcomp = 0;
    t_check(GetVolumeInformationW(L"C:\\", NULL, 0, NULL, &maxcomp, NULL, fsname, 16) && maxcomp == 255 &&
            fsname[0] == 'N' && fsname[3] == 'S', "GetVolumeInformation(C:\\) = NTFS, 255", maxcomp);

    HANDLE nul = CreateFileA("NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD w = 0;
    t_check(nul != INVALID_HANDLE_VALUE && WriteFile(nul, "abc", 3, &w, NULL) && w == 3 && GetFileType(nul) == FILE_TYPE_CHAR,
            "NUL device accepts writes, type CHAR", GetLastError());
    CloseHandle(nul);
}

static void test_environment(void)
{
    char v[300];
    t_check(GetEnvironmentVariableA("SystemRoot", v, sizeof v) == 10 && t_streq(v, "C:\\windows"), "SystemRoot = C:\\windows", 0);
    t_check(GetEnvironmentVariableA("SYSTEMROOT", v, sizeof v) == 10, "names are case-insensitive", 0);
    t_check(GetEnvironmentVariableA("SystemRoot", v, 4) == 11, "small buffer returns the required size", 0);
    t_check(SetEnvironmentVariableA("WB_TEST", "42"), "SetEnvironmentVariable", 0);
    ExpandEnvironmentStringsA("%WB_TEST%-%SystemRoot%-%NOPE%", v, sizeof v);
    t_check(t_streq(v, "42-C:\\windows-%NOPE%"), "ExpandEnvironmentStrings", 0);
    SetEnvironmentVariableA("WB_TEST", NULL);
    t_check(GetEnvironmentVariableA("WB_TEST", v, sizeof v) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "deleted variable -> ERROR_ENVVAR_NOT_FOUND", GetLastError());
    SetEnvironmentVariableA("USER_X", "1");           /* '_' sorts after letters (upper-case order) */
    char *block = GetEnvironmentStringsA();
    int sorted = 1, count = 0;
    const char *prev = NULL;
    for (char *p = block; *p; p += t_strlen(p) + 1, count++) {
        if (prev) {                                    /* compare names only, upper-cased, like Windows */
            const char *x = prev, *y = p;
            for (;; x++, y++) {
                int cx = *x == '=' ? 0 : (*x >= 'a' && *x <= 'z' ? *x - 32 : *x);
                int cy = *y == '=' ? 0 : (*y >= 'a' && *y <= 'z' ? *y - 32 : *y);
                if (cx != cy) { if (cx > cy) sorted = 0; break; }
                if (!cx) break;
            }
        }
        prev = p;
    }
    SetEnvironmentVariableA("USER_X", NULL);
    FreeEnvironmentStringsA(block);
    t_check(count > 10 && sorted, "environment block is sorted", count);
}

static void test_time_system(void)
{
    SYSTEMTIME st;
    GetSystemTime(&st);
    t_check(st.wYear >= 2024 && st.wMonth >= 1 && st.wMonth <= 12, "GetSystemTime is a sane date", st.wYear);
    ULONGLONG t0 = GetTickCount64();
    Sleep(60);
    ULONGLONG t1 = GetTickCount64();
    t_check(t1 - t0 >= 40 && t1 - t0 < 2000, "GetTickCount64 advances with Sleep", t1 - t0);
    t_check(*(volatile ULONG *)0x7FFE026C == 10 && *(volatile ULONG *)0x7FFE0260 == 19045,
            "KUSER_SHARED_DATA: Windows 10 build 19045", *(volatile ULONG *)0x7FFE026C);
    FILETIME zero = { 0, 0 };
    FileTimeToSystemTime(&zero, &st);
    t_check(st.wYear == 1601 && st.wMonth == 1 && st.wDay == 1 && st.wDayOfWeek == 1, "FILETIME 0 = Monday 1601-01-01", st.wYear);
    SYSTEMTIME leap = { 2000, 2, 0, 29, 23, 59, 59, 999 }, back;
    FILETIME ft;
    SystemTimeToFileTime(&leap, &ft);
    FileTimeToSystemTime(&ft, &back);
    t_check(back.wYear == 2000 && back.wMonth == 2 && back.wDay == 29 && back.wMilliseconds == 999 && back.wDayOfWeek == 2,
            "SYSTEMTIME round trip on 2000-02-29 (Tuesday)", back.wDay);
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    t_check(si.dwPageSize == 4096 && si.dwAllocationGranularity == 65536 && si.wProcessorArchitecture == 9 && si.dwNumberOfProcessors >= 1,
            "GetSystemInfo", si.dwPageSize);
}

int start(void)
{
    t_out("fs_basic: files, directories, environment, time\n");
    test_files();
    test_dirs();
    test_links();
    test_drives_devices();
    test_environment();
    test_time_system();
    SetCurrentDirectoryA("..");
    remove_tree(work);
    t_check(GetFileAttributesA(work) == INVALID_FILE_ATTRIBUTES, "work directory removed", 0);
    t_out(t_failures ? "fs_basic: FAILED\n" : "fs_basic: all checks passed\n");
    ExitProcess((UINT)t_failures);
}
