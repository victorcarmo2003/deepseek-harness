/* ucrt.c - what ucrtbase.dll exports and msvcrt.dll does not.
 *
 * WinBridge's ucrtbase is msvcrt with a UCRT face: the .def forwards the
 * shared functions to msvcrt, so both CRTs use the same FILE table, heap,
 * errno and locks. This file adds the UCRT-only entry points; first the ones
 * DXVK (built by mingw against the UCRT) needs, for apps that, unlike Roblox
 * Studio, do not bring their own ucrtbase.dll (DeepSeek Harness).
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "../msvcrt/crt.h"

/* msvcrt (imported through libmsvcrt.a) */
FILE    *__iob_func(void);
int      vfprintf(FILE *f, const char *fmt, va_list ap);
int      _vsnprintf(char *buf, size_t n, const char *fmt, va_list ap);
int      _vscprintf(const char *fmt, va_list ap);
uint64_t _strtoui64(const char *s, char **end, int base);
void     _lock(int n);
void     _unlock(int n);

/* kernel32, advapi32 */
__declspec(dllimport) HANDLE CreateThread(LPVOID, size_t, LPVOID, LPVOID, DWORD, LPDWORD);
__declspec(dllimport) __attribute__((noreturn)) void ExitThread(DWORD);
__declspec(dllimport) BOOLEAN SystemFunction036(PVOID, ULONG);   /* RtlGenRandom */

#define EILSEQ 42
#define ERANGE_ 34
#define EDOM 33
#define CP_UTF8 65001

BOOL WINAPI DllMainCRTStartup(HANDLE h, DWORD reason, LPVOID res)
{
    (void)h; (void)reason; (void)res;
    return TRUE;
}

/* ---------------- stdio ---------------- */

CRT FILE *__acrt_iob_func(unsigned i) { return &__iob_func()[i]; }

/* options: bit 0 _CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION,
 * bit 1 _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR (C99 snprintf). The
 * locale argument is ignored: msvcrt only has the "C" locale. */
CRT int __stdio_common_vfprintf(uint64_t opt, FILE *f, const char *fmt, void *loc, va_list ap)
{
    (void)opt; (void)loc;
    return vfprintf(f, fmt, ap);
}

CRT int __stdio_common_vsprintf(uint64_t opt, char *buf, size_t n, const char *fmt, void *loc, va_list ap)
{
    (void)loc;
    va_list cp;
    __builtin_va_copy(cp, ap);
    int len = _vscprintf(fmt, cp);
    va_end(cp);
    if (len < 0) return -1;
    if (!buf && !n) return len;
    if (!buf) { *_errno() = EINVAL; return -1; }
    if (!n) return (opt & 2) ? len : -1;
    _vsnprintf(buf, n, fmt, ap);
    if ((size_t)len < n) return len;
    /* truncated */
    if (opt & 2) { buf[n - 1] = 0; return len; }
    if (!(opt & 1)) buf[n - 1] = 0;
    return -1;
}

/* the format as UTF-8, as msvcrt's fwprintf does */
CRT int __stdio_common_vfwprintf(uint64_t opt, FILE *f, const WCHAR *fmt, void *loc, va_list ap)
{
    (void)opt; (void)loc;
    int n = WideCharToMultiByte(CP_UTF8, 0, fmt, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return -1;
    char *s = malloc(n);
    if (!s) return -1;
    WideCharToMultiByte(CP_UTF8, 0, fmt, -1, s, n, NULL, NULL);
    int r = vfprintf(f, s, ap);
    free(s);
    return r;
}

/* msvcrt's stream lock is one recursive critical section for all streams */
CRT void _lock_file(FILE *f)   { (void)f; _lock(LOCK_STREAMS); }
CRT void _unlock_file(FILE *f) { (void)f; _unlock(LOCK_STREAMS); }

/* ---------------- threads ---------------- */

CRT uintptr_t _beginthreadex(void *sec, unsigned stack, void *start, void *arg,
                             unsigned flags, unsigned *tid)
{
    if (!start) { *_errno() = EINVAL; return 0; }
    HANDLE h = CreateThread(sec, stack, start, arg, flags, (LPDWORD)tid);
    if (!h) *_errno() = GetLastError() == 8 ? ENOMEM : 11;   /* ERROR_NOT_ENOUGH_MEMORY, else EAGAIN */
    return (uintptr_t)h;
}

CRT void _endthreadex(unsigned code) { ExitThread(code); }

/* ---------------- onexit tables (DLL atexit) ---------------- */

typedef void (*crt_pvfv)(void);
typedef struct { crt_pvfv *first, *last, *end; } onexit_table;

CRT int _initialize_onexit_table(onexit_table *t)
{
    if (!t) return -1;
    if (!t->first) t->first = t->last = t->end = NULL;
    return 0;
}

CRT int _register_onexit_function(onexit_table *t, crt_pvfv fn)
{
    if (!t) return -1;
    int r = 0;
    _lock(LOCK_EXIT);
    if (t->last == t->end) {
        size_t n = t->first ? (size_t)(t->end - t->first) : 0;
        size_t m = n ? n * 2 : 32;
        crt_pvfv *p = realloc(t->first, m * sizeof *p);
        if (!p) r = -1;
        else { t->first = p; t->last = p + n; t->end = p + m; }
    }
    if (!r) *t->last++ = fn;
    _unlock(LOCK_EXIT);
    return r;
}

CRT int _execute_onexit_table(onexit_table *t)
{
    if (!t) return -1;
    _lock(LOCK_EXIT);
    crt_pvfv *first = t->first, *last = t->last;
    t->first = t->last = t->end = NULL;
    _unlock(LOCK_EXIT);
    while (last > first) {
        crt_pvfv fn = *--last;
        if (fn) fn();
    }
    free(first);
    return 0;
}

/* ---------------- math (float) ---------------- */

static double x87_cos(double x)   { double r; __asm__("fcos" : "=t"(r) : "0"(x)); return r; }
static double x87_rint(double x)  { double r; __asm__("frndint" : "=t"(r) : "0"(x)); return r; }
static double x87_f2xm1(double x) { double r; __asm__("f2xm1" : "=t"(r) : "0"(x)); return r; }
static double x87_scale(double m, double e) { double r; __asm__("fscale" : "=t"(r) : "0"(m), "u"(e)); return r; }
static double x87_ylog2x(double x, double y) { double r; __asm__("fyl2x" : "=t"(r) : "0"(x), "u"(y) : "st(1)"); return r; }

static int is_nan(double x) { return x != x; }

CRT float cosf(float x)
{
    if (is_nan(x)) return x;
    if (__builtin_fabs(x) == __builtin_inf()) { *_errno() = EDOM; return __builtin_nanf(""); }
    return (float)x87_cos(x);
}

static double pow_pos(double x, double y)   /* x > 0 */
{
    double t = x87_ylog2x(x, y);
    if (t > 1100) return __builtin_inf();
    if (t < -1100) return 0;
    double n = x87_rint(t);
    return x87_scale(x87_f2xm1(t - n) + 1.0, n);
}

CRT float powf(float xf, float yf)
{
    double x = xf, y = yf;
    if (y == 0 || x == 1) return 1;
    if (is_nan(x) || is_nan(y)) return (float)(x + y);
    int y_int = x87_rint(y) == y;
    int y_odd = y_int && __builtin_fabs(y) < 9007199254740992.0 &&
                ((int64_t)y & 1);
    if (x == 0) {
        if (y > 0) return y_odd ? xf : 0.0f;
        *_errno() = ERANGE_;
        return y_odd ? (float)__builtin_copysign(__builtin_inf(), x) : __builtin_inff();
    }
    if (x < 0) {
        if (!y_int) { *_errno() = EDOM; return __builtin_nanf(""); }
        double r = pow_pos(-x, y);
        return (float)(y_odd ? -r : r);
    }
    return (float)pow_pos(x, y);
}

CRT float roundf(float x)
{
    if (!(__builtin_fabsf(x) < 8388608.0f)) return x;   /* NaN, inf, already integral */
    float t = (float)(int32_t)x;
    if (__builtin_fabsf(x - t) >= 0.5f) t += x > 0 ? 1.0f : -1.0f;
    return __builtin_copysignf(t, x);
}

CRT float fmaxf(float a, float b)
{
    if (a != a) return b;
    if (b != b) return a;
    if (a == 0 && b == 0) return __builtin_signbit(a) ? b : a;
    return a > b ? a : b;
}

CRT float fminf(float a, float b)
{
    if (a != a) return b;
    if (b != b) return a;
    if (a == 0 && b == 0) return __builtin_signbit(a) ? a : b;
    return a < b ? a : b;
}

/* ---------------- multibyte ("C" locale: one byte per character) ---------------- */

typedef struct { unsigned long wchar; unsigned short byte, state; } mbstate;

CRT size_t mbrtowc(WCHAR *pwc, const char *s, size_t n, mbstate *st)
{
    (void)st;
    if (!s) return 0;
    if (!n) return (size_t)-2;
    WCHAR c = (unsigned char)*s;
    if (pwc) *pwc = c;
    return c ? 1 : 0;
}

CRT size_t wcrtomb(char *s, WCHAR wc, mbstate *st)
{
    (void)st;
    if (!s) return 1;
    if (wc > 0xFF) { *_errno() = EILSEQ; return (size_t)-1; }
    *s = (char)wc;
    return 1;
}

CRT size_t mbsrtowcs(WCHAR *dst, const char **src, size_t len, mbstate *st)
{
    (void)st;
    const unsigned char *s = (const unsigned char *)*src;
    size_t i = 0;
    if (!dst) { while (s[i]) i++; return i; }
    for (; i < len; i++) {
        dst[i] = s[i];
        if (!s[i]) { *src = NULL; return i; }
    }
    *src = (const char *)(s + i);
    return i;
}

/* ---------------- misc ---------------- */

CRT int rand_s(unsigned *out)
{
    if (!out) { *_errno() = EINVAL; return EINVAL; }
    if (!SystemFunction036(out, sizeof *out)) { *out = 0; *_errno() = ENOMEM; return ENOMEM; }
    return 0;
}

CRT uint64_t strtoull(const char *s, char **end, int base) { return _strtoui64(s, end, base); }

CRT size_t wcsnlen(const WCHAR *s, size_t max)
{
    size_t n = 0;
    while (n < max && s[n]) n++;
    return n;
}

/* the _ctype bits iswctype tests (_UPPER 1, _LOWER 2, _DIGIT 4, _SPACE 8,
 * _PUNCT 0x10, _CONTROL 0x20, _BLANK 0x40, _HEX 0x80, _ALPHA 0x103) */
CRT unsigned short wctype(const char *name)
{
    static const struct { const char *n; unsigned short m; } t[] = {
        { "alnum", 0x107 }, { "alpha", 0x103 }, { "blank", 0x40 }, { "cntrl", 0x20 },
        { "digit", 0x4 },   { "graph", 0x117 }, { "lower", 0x2 },  { "print", 0x157 },
        { "punct", 0x10 },  { "space", 0x8 },   { "upper", 0x1 },  { "xdigit", 0x80 },
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++)
        if (!strcmp(name, t[i].n)) return t[i].m;
    return 0;
}
