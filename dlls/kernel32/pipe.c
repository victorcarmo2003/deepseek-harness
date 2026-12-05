/* pipe.c - named pipes (\\.\pipe\name). The host side is src/wbcore/pipe.c;
 * clients open the name with an ordinary CreateFile.
 * ConnectNamedPipe honors an OVERLAPPED; reads and writes still block.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "k32.h"

#define PIPE_ACCESS_INBOUND            0x1
#define PIPE_ACCESS_OUTBOUND           0x2
#define FILE_FLAG_FIRST_PIPE_INSTANCE  0x00080000
#define FILE_FLAG_OVERLAPPED           0x40000000
#define PIPE_NOWAIT                    0x1
#define PIPE_READMODE_MESSAGE          0x2
#define PIPE_TYPE_MESSAGE              0x4
#define PIPE_UNLIMITED_INSTANCES       255
#define NMPWAIT_USE_DEFAULT_WAIT       0
#define NMPWAIT_WAIT_FOREVER           0xFFFFFFFF

#define FSCTL_PIPE_DISCONNECT 0x00110004
#define FSCTL_PIPE_LISTEN     0x00110008
#define FSCTL_PIPE_PEEK       0x0011400C
#define FSCTL_PIPE_WAIT       0x00110018

#define STATUS_PIPE_CONNECTED ((NTSTATUS)0xC00000B2)
#define FilePipeInformation   23
#define ERROR_INVALID_NAME    123

/* "\\.\pipe\" or "\\?\pipe\" prefix (any case)? returns the length of the
 * prefix or 0. libuv (Node, Electron) names its stdio pipes "\\?\pipe\uv\..." */
static int pipe_prefix(LPCWSTR name)
{
    static const char p[] = "\\\\.\\pipe\\";
    int i = 0;
    for (; p[i]; i++) {
        WCHAR c = name[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != (WCHAR)p[i] && !(i == 2 && c == '?')) return 0;
    }
    return i;
}

K32 HANDLE CreateNamedPipeW(LPCWSTR name, DWORD open_mode, DWORD pipe_mode, DWORD max_inst,
                            DWORD out_size, DWORD in_size, DWORD timeout_ms, LPSECURITY_ATTRIBUTES sa)
{
    if (!name || !pipe_prefix(name) || !name[pipe_prefix(name)]) { SetLastError(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    if (max_inst == 0 || max_inst > PIPE_UNLIMITED_INSTANCES) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    UNICODE_STRING nt;
    if (!k32_nt_path(name, &nt)) return INVALID_HANDLE_VALUE;

    ACCESS_MASK access = 0x00100000 /* SYNCHRONIZE */;
    if (open_mode & PIPE_ACCESS_INBOUND)  access |= GENERIC_READ;
    if (open_mode & PIPE_ACCESS_OUTBOUND) access |= GENERIC_WRITE;
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &nt, OBJ_CASE_INSENSITIVE | ((sa && sa->bInheritHandle) ? OBJ_INHERIT : 0), NULL, NULL };
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER timeout;
    timeout.QuadPart = -(int64_t)(timeout_ms ? timeout_ms : 50) * 10000;
    HANDLE h = NULL;
    NTSTATUS st = NtCreateNamedPipeFile(&h, access, &oa, &iosb, FILE_SHARE_READ | 0x2 /* FILE_SHARE_WRITE */,
                                        (open_mode & FILE_FLAG_FIRST_PIPE_INSTANCE) ? 2 /* FILE_CREATE */ : 3 /* FILE_OPEN_IF */,
                                        (open_mode & FILE_FLAG_OVERLAPPED) ? 0 : FILE_SYNCHRONOUS_IO_NONALERT,
                                        (pipe_mode & PIPE_TYPE_MESSAGE) ? 1 : 0,
                                        (pipe_mode & PIPE_READMODE_MESSAGE) ? 1 : 0,
                                        (pipe_mode & PIPE_NOWAIT) ? 1 : 0,
                                        max_inst == PIPE_UNLIMITED_INSTANCES ? 0xFFFFFFFF : max_inst,
                                        in_size, out_size, &timeout);
    RtlFreeUnicodeString(&nt);
    if (!NT_SUCCESS(st)) { k32_fail(st); return INVALID_HANDLE_VALUE; }
    SetLastError(ERROR_SUCCESS);
    return h;
}

K32 HANDLE CreateNamedPipeA(LPCSTR name, DWORD open_mode, DWORD pipe_mode, DWORD max_inst,
                            DWORD out_size, DWORD in_size, DWORD timeout_ms, LPSECURITY_ATTRIBUTES sa)
{
    WCHAR *w = name ? k32_a_to_w(name) : NULL;
    HANDLE h = CreateNamedPipeW(w, open_mode, pipe_mode, max_inst, out_size, in_size, timeout_ms, sa);
    DWORD e = GetLastError();
    if (w) k32_free(w);
    SetLastError(e);
    return h;
}

static NTSTATUS fsctl(HANDLE h, ULONG code, PVOID in, ULONG inlen, PVOID out, ULONG outlen, ULONG_PTR *info)
{
    IO_STATUS_BLOCK iosb = { { 0 }, 0 };
    NTSTATUS st = NtFsControlFile(h, NULL, NULL, NULL, &iosb, code, in, inlen, out, outlen);
    if (info) *info = iosb.Information;
    return st;
}

K32 BOOL ConnectNamedPipe(HANDLE h, LPVOID overlapped)
{
    NTSTATUS st;
    if (overlapped) {           /* pends until a client connects; event and port signal it */
        st = k32_overlapped_fsctl(h, FSCTL_PIPE_LISTEN, overlapped);
        if (st == STATUS_PENDING) { SetLastError(997 /* ERROR_IO_PENDING */); return FALSE; }
    } else
        st = fsctl(h, FSCTL_PIPE_LISTEN, NULL, 0, NULL, 0, NULL);   /* returns when a client connects */
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);   /* PIPE_CONNECTED -> ERROR_PIPE_CONNECTED */
}

K32 BOOL DisconnectNamedPipe(HANDLE h)
{
    NTSTATUS st = fsctl(h, FSCTL_PIPE_DISCONNECT, NULL, 0, NULL, 0, NULL);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL WaitNamedPipeW(LPCWSTR name, DWORD timeout_ms)
{
    int pre = name ? pipe_prefix(name) : 0;
    if (!pre || !name[pre]) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    size_t n = wcslen(name + pre);
    if (n > 260) { SetLastError(ERROR_INVALID_NAME); return FALSE; }

    HANDLE root;
    NTSTATUS st = k32_open(L"\\\\.\\pipe\\", 0x00100000, FILE_SYNCHRONOUS_IO_NONALERT, &root);
    if (!NT_SUCCESS(st)) return k32_fail(st);

    /* FILE_PIPE_WAIT_FOR_BUFFER { LARGE_INTEGER Timeout; ULONG NameLength; BOOLEAN TimeoutSpecified; WCHAR Name[]; } */
    uint64_t buf[2 + 66];
    uint8_t *b = (uint8_t *)buf;
    memset(buf, 0, 16);
    int64_t t = timeout_ms == NMPWAIT_WAIT_FOREVER ? -((int64_t)1 << 60) : -(int64_t)timeout_ms * 10000;
    ULONG nl = (ULONG)(n * sizeof(WCHAR));
    memcpy(b, &t, 8);
    memcpy(b + 8, &nl, 4);
    b[12] = timeout_ms != NMPWAIT_USE_DEFAULT_WAIT;
    memcpy(b + 16, name + pre, nl);
    st = fsctl(root, FSCTL_PIPE_WAIT, b, 16 + nl, NULL, 0, NULL);
    NtClose(root);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL WaitNamedPipeA(LPCSTR name, DWORD timeout_ms)
{
    WCHAR *w = name ? k32_a_to_w(name) : NULL;
    BOOL r = WaitNamedPipeW(w, timeout_ms);
    DWORD e = GetLastError();
    if (w) k32_free(w);
    SetLastError(e);
    return r;
}

K32 BOOL PeekNamedPipe(HANDLE h, LPVOID buf, DWORD size, LPDWORD read, LPDWORD avail, LPDWORD left)
{
    ULONG cap = 16 + (buf ? size : 0);
    uint8_t *tmp = k32_alloc(cap);
    if (!tmp) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ULONG_PTR info = 0;
    NTSTATUS st = fsctl(h, FSCTL_PIPE_PEEK, NULL, 0, tmp, cap, &info);
    if (!NT_SUCCESS(st) && st != STATUS_BUFFER_OVERFLOW) { k32_free(tmp); return k32_fail(st); }
    ULONG hdr[4];
    memcpy(hdr, tmp, 16);
    DWORD copied = info > 16 ? (DWORD)(info - 16) : 0;
    if (buf && copied) memcpy(buf, tmp + 16, copied);
    if (read) *read = copied;
    if (avail) *avail = hdr[1];
    if (left) *left = hdr[3] > copied ? hdr[3] - copied : 0;
    k32_free(tmp);
    return TRUE;
}

K32 BOOL SetNamedPipeHandleState(HANDLE h, LPDWORD mode, LPDWORD max_collect, LPDWORD collect_timeout)
{
    (void)max_collect; (void)collect_timeout;   /* only meaningful for remote pipes */
    if (!mode) return TRUE;
    ULONG info[2] = { (*mode & PIPE_READMODE_MESSAGE) ? 1u : 0u, (*mode & PIPE_NOWAIT) ? 1u : 0u };
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtSetInformationFile(h, &iosb, info, sizeof info, FilePipeInformation);
    return NT_SUCCESS(st) ? TRUE : k32_fail(st);
}

K32 BOOL TransactNamedPipe(HANDLE h, LPVOID in, DWORD in_size, LPVOID out, DWORD out_size, LPDWORD read, LPVOID overlapped)
{
    (void)overlapped;
    DWORD w;
    if (read) *read = 0;
    if (!WriteFile(h, in, in_size, &w, NULL)) return FALSE;
    return ReadFile(h, out, out_size, read, NULL);   /* ERROR_MORE_DATA when the reply is longer */
}

K32 BOOL CallNamedPipeW(LPCWSTR name, LPVOID in, DWORD in_size, LPVOID out, DWORD out_size, LPDWORD read, DWORD timeout_ms)
{
    HANDLE CreateFileW(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    if (!WaitNamedPipeW(name, timeout_ms)) return FALSE;
    HANDLE h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD mode = PIPE_READMODE_MESSAGE;
    BOOL ok = SetNamedPipeHandleState(h, &mode, NULL, NULL) && TransactNamedPipe(h, in, in_size, out, out_size, read, NULL);
    DWORD e = GetLastError();
    NtClose(h);
    SetLastError(e);
    return ok;
}

K32 BOOL CallNamedPipeA(LPCSTR name, LPVOID in, DWORD in_size, LPVOID out, DWORD out_size, LPDWORD read, DWORD timeout_ms)
{
    WCHAR *w = name ? k32_a_to_w(name) : NULL;
    BOOL r = CallNamedPipeW(w, in, in_size, out, out_size, read, timeout_ms);
    DWORD e = GetLastError();
    if (w) k32_free(w);
    SetLastError(e);
    return r;
}

#define FILE_TYPE_PIPE 3

K32 BOOL GetNamedPipeHandleStateW(HANDLE h, LPDWORD state, LPDWORD instances, LPDWORD max_collect,
                                  LPDWORD collect_timeout, LPWSTR user, DWORD user_size)
{
    if (GetFileType(h) != FILE_TYPE_PIPE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (state) *state = 0;                         /* PIPE_WAIT | PIPE_READMODE_BYTE */
    if (instances) *instances = 1;
    if (max_collect) *max_collect = 0;
    if (collect_timeout) *collect_timeout = 0;
    if (user && user_size) user[0] = 0;
    return TRUE;
}

K32 BOOL GetNamedPipeHandleStateA(HANDLE h, LPDWORD state, LPDWORD instances, LPDWORD max_collect,
                                  LPDWORD collect_timeout, LPSTR user, DWORD user_size)
{
    if (!GetNamedPipeHandleStateW(h, state, instances, max_collect, collect_timeout, NULL, 0)) return FALSE;
    if (user && user_size) user[0] = 0;
    return TRUE;
}
