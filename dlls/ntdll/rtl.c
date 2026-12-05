/* rtl.c - runtime basics: memory/string routines, Unicode, error codes,
 * debug output. Built with -fno-tree-loop-distribute-patterns so GCC does
 * not turn these loops back into calls to themselves.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "ntdll.h"

#include <stdarg.h>

/* ---------------- memory / strings (also exported, like real ntdll) ---------------- */

void *memcpy(void *d, const void *s, size_t n)
{
    uint8_t *p = d;
    const uint8_t *q = s;
    while (n--) *p++ = *q++;
    return d;
}

void *memmove(void *d, const void *s, size_t n)
{
    uint8_t *p = d;
    const uint8_t *q = s;
    if (p < q) while (n--) *p++ = *q++;
    else { p += n; q += n; while (n--) *--p = *--q; }
    return d;
}

void *memset(void *d, int c, size_t n)
{
    uint8_t *p = d;
    while (n--) *p++ = (uint8_t)c;
    return d;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *p = a, *q = b;
    for (; n; n--, p++, q++) if (*p != *q) return *p - *q;
    return 0;
}

size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (uint8_t)*a - (uint8_t)*b;
}

size_t wcslen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }

/* ---------------- case mapping (simple, one char to one char) ---------------- */
#include "casemap.h"

static WCHAR map_case(const case_run *r, int n, WCHAR c)
{
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (c < r[mid].first) hi = mid - 1;
        else if (c > r[mid].last) lo = mid + 1;
        else return ((c - r[mid].first) % r[mid].step) ? c : (WCHAR)(c + r[mid].delta);
    }
    return c;
}

WCHAR RtlUpcaseUnicodeChar(WCHAR c)
{
    if (c < 128) return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c;
    return map_case(upper_runs, sizeof(upper_runs) / sizeof(upper_runs[0]), c);
}

WCHAR RtlDowncaseUnicodeChar(WCHAR c)
{
    if (c < 128) return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c;
    return map_case(lower_runs, sizeof(lower_runs) / sizeof(lower_runs[0]), c);
}

WCHAR wb_towlower(WCHAR c) { return RtlDowncaseUnicodeChar(c); }

int wb_wcsicmp(const WCHAR *a, const WCHAR *b)
{
    while (*a && wb_towlower(*a) == wb_towlower(*b)) { a++; b++; }
    return wb_towlower(*a) - wb_towlower(*b);
}

/* ---------------- counted strings ---------------- */

void RtlInitUnicodeString(PUNICODE_STRING dst, const WCHAR *src)
{
    size_t n = src ? wcslen(src) * 2 : 0;
    if (n > 0xFFFC) n = 0xFFFC;
    dst->Length = (USHORT)n;
    dst->MaximumLength = (USHORT)(src ? n + 2 : 0);
    dst->Buffer = (WCHAR *)src;
}

void RtlInitAnsiString(PANSI_STRING dst, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    if (n > 0xFFFE) n = 0xFFFE;
    dst->Length = (USHORT)n;
    dst->MaximumLength = (USHORT)(src ? n + 1 : 0);
    dst->Buffer = (char *)src;
}

/* UTF-8 <-> UTF-16. Windows semantics: dst NULL = only compute size;
 * truncation returns STATUS_BUFFER_TOO_SMALL with the partial result. */
NTSTATUS RtlUTF8ToUnicodeN(WCHAR *dst, ULONG dst_bytes, PULONG result_bytes, const char *src, ULONG src_bytes)
{
    const uint8_t *p = (const uint8_t *)src, *end = p + src_bytes;
    ULONG o = 0, cap = dst_bytes / 2;
    NTSTATUS st = STATUS_SUCCESS;
    while (p < end) {
        uint32_t c;
        if (*p < 0x80) c = *p++;
        else if ((*p & 0xE0) == 0xC0 && p + 1 < end) { c = (uint32_t)(*p & 0x1F) << 6 | (p[1] & 0x3F); p += 2; }
        else if ((*p & 0xF0) == 0xE0 && p + 2 < end) { c = (uint32_t)(*p & 0x0F) << 12 | (uint32_t)(p[1] & 0x3F) << 6 | (p[2] & 0x3F); p += 3; }
        else if ((*p & 0xF8) == 0xF0 && p + 3 < end) {
            c = (uint32_t)(*p & 0x07) << 18 | (uint32_t)(p[1] & 0x3F) << 12 | (uint32_t)(p[2] & 0x3F) << 6 | (p[3] & 0x3F);
            p += 4;
        } else { c = 0xFFFD; p++; }
        ULONG need = c >= 0x10000 ? 2 : 1;
        if (dst && o + need > cap) { st = STATUS_BUFFER_TOO_SMALL; break; }
        if (dst) {
            if (need == 2) { c -= 0x10000; dst[o] = (WCHAR)(0xD800 + (c >> 10)); dst[o + 1] = (WCHAR)(0xDC00 + (c & 0x3FF)); }
            else dst[o] = (WCHAR)c;
        }
        o += need;
    }
    if (result_bytes) *result_bytes = o * 2;
    return st;
}

NTSTATUS RtlUnicodeToUTF8N(char *dst, ULONG dst_bytes, PULONG result_bytes, const WCHAR *src, ULONG src_bytes)
{
    ULONG n = src_bytes / 2, o = 0;
    NTSTATUS st = STATUS_SUCCESS;
    for (ULONG i = 0; i < n; i++) {
        uint32_t c = src[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && src[i + 1] >= 0xDC00 && src[i + 1] < 0xE000)
            c = 0x10000 + ((c - 0xD800) << 10) + (src[++i] - 0xDC00);
        uint8_t b[4];
        ULONG k;
        if (c < 0x80)         { b[0] = (uint8_t)c; k = 1; }
        else if (c < 0x800)   { b[0] = (uint8_t)(0xC0 | c >> 6); b[1] = (uint8_t)(0x80 | (c & 63)); k = 2; }
        else if (c < 0x10000) { b[0] = (uint8_t)(0xE0 | c >> 12); b[1] = (uint8_t)(0x80 | ((c >> 6) & 63)); b[2] = (uint8_t)(0x80 | (c & 63)); k = 3; }
        else { b[0] = (uint8_t)(0xF0 | c >> 18); b[1] = (uint8_t)(0x80 | ((c >> 12) & 63)); b[2] = (uint8_t)(0x80 | ((c >> 6) & 63)); b[3] = (uint8_t)(0x80 | (c & 63)); k = 4; }
        if (dst && o + k > dst_bytes) { st = STATUS_BUFFER_TOO_SMALL; break; }
        if (dst) memcpy(dst + o, b, k);
        o += k;
    }
    if (result_bytes) *result_bytes = o;
    return st;
}

/* ---------------- errors ---------------- */

ULONG RtlGetLastWin32Error(void)       { return *(volatile uint32_t *)(nt_teb() + 0x68); }
void  RtlSetLastWin32Error(ULONG err)  { *(volatile uint32_t *)(nt_teb() + 0x68) = err; }

/* TEB->LastStatusValue (x64 0x1250): RtlNtStatusToDosError keeps the last
 * status it translated there, as on Windows; Chromium reads it back. */
NTSTATUS RtlGetLastNtStatus(void) { return *(volatile int32_t *)(nt_teb() + 0x1250); }

ULONG RtlNtStatusToDosError(NTSTATUS st)
{
    *(volatile int32_t *)(nt_teb() + 0x1250) = st;
    static const struct { uint32_t status; uint16_t err; } map[] = {
        { 0x00000000, 0 },    /* SUCCESS */
        { 0x00000102, 1460 }, /* TIMEOUT -> ERROR_TIMEOUT */
        { 0x80000005, 234 },  /* BUFFER_OVERFLOW -> ERROR_MORE_DATA */
        { 0x80000006, 18 },   /* NO_MORE_FILES */
        { 0x8000001A, 259 },  /* NO_MORE_ENTRIES -> ERROR_NO_MORE_ITEMS */
        { 0xC0000059, 1150 }, /* REVISION_MISMATCH -> ERROR_OLD_WIN_VERSION */
        { 0xC000017C, 1018 }, /* KEY_DELETED */
        { 0xC0000003, 87 },   /* INVALID_INFO_CLASS */
        { 0xC000000B, 87 },   /* INVALID_CID -> ERROR_INVALID_PARAMETER */
        { 0xC000004A, 156 },  /* SUSPEND_COUNT_EXCEEDED -> ERROR_SIGNAL_REFUSED */
        { 0xC000004B, 5 },    /* THREAD_IS_TERMINATING -> ERROR_ACCESS_DENIED */
        { 0xC000000F, 2 },    /* NO_SUCH_FILE -> ERROR_FILE_NOT_FOUND */
        { 0xC0000010, 1 },    /* INVALID_DEVICE_REQUEST -> ERROR_INVALID_FUNCTION */
        { 0xC0000035, 183 },  /* OBJECT_NAME_COLLISION -> ERROR_ALREADY_EXISTS */
        { 0xC0000043, 32 },   /* SHARING_VIOLATION */
        { 0xC0000056, 5 },    /* DELETE_PENDING -> ERROR_ACCESS_DENIED */
        { 0xC0000100, 203 },  /* VARIABLE_NOT_FOUND -> ERROR_ENVVAR_NOT_FOUND */
        { 0xC0000101, 145 },  /* DIRECTORY_NOT_EMPTY -> ERROR_DIR_NOT_EMPTY */
        { 0xC0000103, 267 },  /* NOT_A_DIRECTORY -> ERROR_DIRECTORY */
        { 0xC00000A2, 19 },   /* MEDIA_WRITE_PROTECTED */
        { 0xC00000BA, 5 },    /* FILE_IS_A_DIRECTORY -> ERROR_ACCESS_DENIED */
        { 0xC00000D4, 17 },   /* NOT_SAME_DEVICE */
        { 0xC000011F, 4 },    /* TOO_MANY_OPENED_FILES */
        { 0xC0000121, 5 },    /* CANNOT_DELETE */
        { 0xC0000001, 31 },   /* UNSUCCESSFUL -> ERROR_GEN_FAILURE */
        { 0xC0000002, 120 },  /* NOT_IMPLEMENTED -> ERROR_CALL_NOT_IMPLEMENTED */
        { 0xC0000004, 24 },   /* INFO_LENGTH_MISMATCH -> ERROR_BAD_LENGTH */
        { 0xC0000005, 998 },  /* ACCESS_VIOLATION -> ERROR_NOACCESS */
        { 0x8000000D, 299 },  /* PARTIAL_COPY -> ERROR_PARTIAL_COPY */
        { 0xC000010A, 5 },    /* PROCESS_IS_TERMINATING -> ERROR_ACCESS_DENIED */
        { 0xC0000235, 6 },    /* HANDLE_NOT_CLOSABLE -> ERROR_INVALID_HANDLE */
        { 0xC0000008, 6 },    /* INVALID_HANDLE */
        { 0xC000000D, 87 },   /* INVALID_PARAMETER */
        { 0xC0000011, 38 },   /* END_OF_FILE -> ERROR_HANDLE_EOF */
        { 0xC0000017, 8 },    /* NO_MEMORY -> ERROR_NOT_ENOUGH_MEMORY */
        { 0xC0000018, 487 },  /* CONFLICTING_ADDRESSES -> ERROR_INVALID_ADDRESS */
        { 0xC0000019, 487 },  /* NOT_MAPPED_VIEW */
        { 0xC0000022, 5 },    /* ACCESS_DENIED */
        { 0xC0000023, 122 },  /* BUFFER_TOO_SMALL -> ERROR_INSUFFICIENT_BUFFER */
        { 0xC0000024, 6 },    /* OBJECT_TYPE_MISMATCH -> ERROR_INVALID_HANDLE */
        { 0xC000002D, 487 },  /* NOT_COMMITTED */
        { 0xC0000033, 123 },  /* OBJECT_NAME_INVALID -> ERROR_INVALID_NAME */
        { 0xC0000034, 2 },    /* OBJECT_NAME_NOT_FOUND -> ERROR_FILE_NOT_FOUND */
        { 0xC0000275, 4390 }, /* NOT_A_REPARSE_POINT */
        { 0xC0000276, 4393 }, /* IO_REPARSE_TAG_INVALID */
        { 0xC0000278, 4392 }, /* IO_REPARSE_DATA_INVALID -> ERROR_INVALID_REPARSE_DATA */
        { 0xC000003A, 3 },    /* OBJECT_PATH_NOT_FOUND -> ERROR_PATH_NOT_FOUND */
        { 0xC0000045, 1004 }, /* INVALID_PAGE_PROTECTION -> ERROR_INVALID_FLAGS */
        { 0xC0000046, 288 },  /* MUTANT_NOT_OWNED -> ERROR_NOT_OWNER */
        { 0xC0000047, 298 },  /* SEMAPHORE_LIMIT_EXCEEDED -> ERROR_TOO_MANY_POSTS */
        { 0xC000007A, 127 },  /* PROCEDURE_NOT_FOUND -> ERROR_PROC_NOT_FOUND */
        { 0xC000007B, 193 },  /* INVALID_IMAGE_FORMAT -> ERROR_BAD_EXE_FORMAT */
        { 0xC000007F, 112 },  /* DISK_FULL */
        { 0xC00000A0, 487 },  /* MEMORY_NOT_ALLOCATED */
        { 0xC00000BB, 50 },   /* NOT_SUPPORTED */
        { 0xC00000EF, 87 },   /* INVALID_PARAMETER_1 */
        { 0xC0000135, 126 },  /* DLL_NOT_FOUND -> ERROR_MOD_NOT_FOUND */
        { 0xC0000089, 1812 }, /* RESOURCE_DATA_NOT_FOUND -> ERROR_RESOURCE_DATA_NOT_FOUND */
        { 0xC000008A, 1813 }, /* RESOURCE_TYPE_NOT_FOUND */
        { 0xC000008B, 1814 }, /* RESOURCE_NAME_NOT_FOUND */
        { 0xC0000204, 1815 }, /* RESOURCE_LANG_NOT_FOUND */
        { 0xC0000139, 127 },  /* ENTRYPOINT_NOT_FOUND -> ERROR_PROC_NOT_FOUND */
        { 0xC0000142, 1114 }, /* DLL_INIT_FAILED */
        { 0xC000014B, 109 },  /* PIPE_BROKEN -> ERROR_BROKEN_PIPE */
        { 0xC000001F, 5 },    /* INVALID_VIEW_SIZE -> ERROR_ACCESS_DENIED */
        { 0xC0000040, 8 },    /* SECTION_TOO_BIG -> ERROR_NOT_ENOUGH_MEMORY */
        { 0xC000011E, 1006 }, /* MAPPED_FILE_SIZE_ZERO -> ERROR_FILE_INVALID */
        { 0xC0000220, 1132 }, /* MAPPED_ALIGNMENT -> ERROR_MAPPED_ALIGNMENT */
        { 0xC00000F2, 87 },   /* INVALID_PARAMETER_4 */
        { 0xC000009A, 1450 }, /* INSUFFICIENT_RESOURCES -> ERROR_NO_SYSTEM_RESOURCES */
        { 0xC00000AB, 231 },  /* INSTANCE_NOT_AVAILABLE -> ERROR_PIPE_BUSY */
        { 0xC00000AC, 231 },  /* PIPE_NOT_AVAILABLE -> ERROR_PIPE_BUSY */
        { 0xC00000AF, 1 },    /* ILLEGAL_FUNCTION -> ERROR_INVALID_FUNCTION */
        { 0xC00000B2, 535 },  /* PIPE_CONNECTED -> ERROR_PIPE_CONNECTED */
        { 0xC00000B3, 536 },  /* PIPE_LISTENING -> ERROR_PIPE_LISTENING */
        { 0xC00000B5, 121 },  /* IO_TIMEOUT -> ERROR_SEM_TIMEOUT */
        { 0x00000103, 997 },  /* PENDING -> ERROR_IO_PENDING */
        { 0xC0000120, 995 },  /* CANCELLED -> ERROR_OPERATION_ABORTED */
        { 0xC0000225, 1168 }, /* NOT_FOUND -> ERROR_NOT_FOUND */
        { 0xC00000D8, 554 },  /* CANT_WAIT -> ERROR_CANT_WAIT */
        { 0xC00000A3, 21 },   /* DEVICE_NOT_READY -> ERROR_NOT_READY (a non-blocking socket would block) */
        { 0xC0000236, 1225 }, /* CONNECTION_REFUSED -> ERROR_CONNECTION_REFUSED */
        { 0xC000020D, 64 },   /* CONNECTION_RESET -> ERROR_NETNAME_DELETED */
        { 0xC000020C, 64 },   /* CONNECTION_DISCONNECTED -> ERROR_NETNAME_DELETED */
        { 0xC000013B, 64 },   /* LOCAL_DISCONNECT -> ERROR_NETNAME_DELETED */
        { 0xC000013C, 64 },   /* REMOTE_DISCONNECT -> ERROR_NETNAME_DELETED */
        { 0xC0000241, 1236 }, /* CONNECTION_ABORTED -> ERROR_CONNECTION_ABORTED */
        { 0xC000023C, 1231 }, /* NETWORK_UNREACHABLE -> ERROR_NETWORK_UNREACHABLE */
        { 0xC000023D, 1232 }, /* HOST_UNREACHABLE -> ERROR_HOST_UNREACHABLE */
        { 0xC000023F, 1234 }, /* PORT_UNREACHABLE -> ERROR_PORT_UNREACHABLE */
        { 0xC000020A, 52 },   /* ADDRESS_ALREADY_EXISTS -> ERROR_DUP_NAME */
        { 0xC0000207, 4317 }, /* INVALID_ADDRESS_COMPONENT -> ERROR_INVALID_OPERATION */
        { 0xC0000140, 1229 }, /* INVALID_CONNECTION -> ERROR_CONNECTION_INVALID */
        { 0xC000023B, 1230 }, /* CONNECTION_ACTIVE -> ERROR_CONNECTION_ACTIVE */
        { 0xC0000184, 5023 }, /* INVALID_DEVICE_STATE -> ERROR_INVALID_STATE */
    };
    for (size_t i = 0; i < sizeof map / sizeof *map; i++)
        if (map[i].status == (uint32_t)st) return map[i].err;
    /* FACILITY_NTWIN32 (any severity): a Win32 error carried as a status;
     * libuv stores its errors this way (NTSTATUS_FROM_WIN32, 0x8007xxxx) */
    if (((uint32_t)st & 0x0FFF0000u) == 0x00070000u) return (ULONG)st & 0xFFFF;
    if (((uint32_t)st & 0xFFFF0000u) == 0xE0570000u) return (ULONG)st & 0xFFFF;  /* WB_STATUS_WSA: a Winsock error as is */
    return 317; /* ERROR_MR_MID_NOT_FOUND, what Windows returns for unknown codes */
}

/* ---------------- debug output ---------------- */

typedef struct { char buf[1024]; size_t n; } dbgbuf;

static void put(dbgbuf *b, char c) { if (b->n < sizeof b->buf - 1) b->buf[b->n++] = c; }
static void puts_(dbgbuf *b, const char *s) { while (s && *s) put(b, *s++); }
static void putw(dbgbuf *b, const WCHAR *s, size_t n) { for (size_t i = 0; i < n && s[i]; i++) put(b, s[i] < 0x80 ? (char)s[i] : '?'); }
static void putu(dbgbuf *b, uint64_t v, unsigned base)
{
    char tmp[24];
    int i = 0;
    do { tmp[i++] = "0123456789abcdef"[v % base]; v /= base; } while (v);
    while (i) put(b, tmp[--i]);
}

/* %s char*, %S WCHAR*, %U UNICODE_STRING*, %d int, %u uint, %x uint32 hex, %p pointer */
void wb_dbg(const char *fmt, ...)
{
    dbgbuf b;
    b.n = 0;
    va_list ap;
    va_start(ap, fmt);
    for (const char *f = fmt; *f; f++) {
        if (*f != '%') { put(&b, *f); continue; }
        switch (*++f) {
        case 's': puts_(&b, va_arg(ap, const char *)); break;
        case 'S': { const WCHAR *w = va_arg(ap, const WCHAR *); putw(&b, w, w ? wcslen(w) : 0); break; }
        case 'U': { const UNICODE_STRING *u = va_arg(ap, const UNICODE_STRING *); if (u) putw(&b, u->Buffer, u->Length / 2); break; }
        case 'd': { int v = va_arg(ap, int); if (v < 0) { put(&b, '-'); v = -v; } putu(&b, (uint64_t)v, 10); break; }
        case 'u': putu(&b, va_arg(ap, unsigned), 10); break;
        case 'x': putu(&b, va_arg(ap, unsigned), 16); break;
        case 'p': puts_(&b, "0x"); putu(&b, (uint64_t)(uintptr_t)va_arg(ap, void *), 16); break;
        case '%': put(&b, '%'); break;
        default:  put(&b, '%'); if (*f) put(&b, *f); else f--; break;
        }
    }
    va_end(ap);

    HANDLE err = *(HANDLE *)(nt_params() + PARAMS_STANDARD_ERROR);
    IO_STATUS_BLOCK iosb;
    NtWriteFile(err, NULL, NULL, NULL, &iosb, b.buf, (ULONG)b.n, NULL, NULL);
}
PVOID RtlGetCurrentPeb(void)          { return nt_peb(); }
