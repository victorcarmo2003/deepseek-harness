/* com.c - the rest of the in-process COM runtime programs call (phase 8e):
 * CLSID strings, apartment queries, the object context, the free-threaded
 * marshaler, interface streams between threads, server process counts and
 * PropVariantClear.
 *
 * Everything lives in one process and there are no proxies: a pointer
 * "marshalled" to another thread is the same pointer, which is what COM
 * itself hands back between MTA threads and for free-threaded objects.
 * IMarshal on the free-threaded marshaler exists so aggregating objects
 * find it; its methods are never reached without cross-process COM.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wb/minidll.h"

typedef uint32_t UINT32;
typedef int32_t INT32;
typedef uint64_t UINT64;
typedef union { struct { DWORD LowPart, HighPart; }; uint64_t QuadPart; } ULARGE_INTEGER;
#ifndef FAILED
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

IMPORT DWORD   GetCurrentThreadId(void);
IMPORT HMODULE LoadLibraryW(LPCWSTR);
IMPORT FARPROC GetProcAddress(HMODULE, const char *);

EXPORT LPVOID CoTaskMemAlloc(SIZE_T n);
EXPORT void   CoTaskMemFree(LPVOID p);
EXPORT int    StringFromGUID2(REFGUID g, LPWSTR buf, int cap);
ULONG_PTR ole32_apartment(void);
extern DWORD ole32_main_sta;

#define CO_E_NOTINITIALIZED ((HRESULT)0x800401F0)
#define CO_E_CLASSSTRING    ((HRESULT)0x800401F3)
#define CO_E_IIDSTRING      ((HRESULT)0x800401F4)
#define DISP_E_BADVARTYPE   ((HRESULT)0x80020008)
#define E_OUTOFMEMORY_      ((HRESULT)0x8007000E)

static const IID IID_IUnknown_  = OLE_IID(0x00000000);
static const IID IID_IMarshal   = OLE_IID(0x00000003);
static const IID IID_IStream    = OLE_IID(0x0000000C);
static const IID IID_IClientSecurity = OLE_IID(0x0000013D);
static const IID IID_IComThreadingInfo = OLE_IID(0x000001CE);

/* ---------------- CLSID strings ---------------- */

static int hexval(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int read_hex(const WCHAR *s, int digits, uint64_t *out)
{
    uint64_t v = 0;
    for (int i = 0; i < digits; i++) {
        int h = hexval(s[i]);
        if (h < 0) return 0;
        v = v << 4 | (uint64_t)h;
    }
    *out = v;
    return 1;
}

/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" */
static int parse_guid(const WCHAR *s, GUID *g)
{
    uint64_t v;
    if (s[0] != '{' || s[9] != '-' || s[14] != '-' || s[19] != '-' || s[24] != '-' || s[37] != '}' || s[38]) return 0;
    if (!read_hex(s + 1, 8, &v)) return 0;
    g->Data1 = (DWORD)v;
    if (!read_hex(s + 10, 4, &v)) return 0;
    g->Data2 = (WORD)v;
    if (!read_hex(s + 15, 4, &v)) return 0;
    g->Data3 = (WORD)v;
    for (int i = 0; i < 8; i++) {
        if (!read_hex(s + (i < 2 ? 20 + i * 2 : 25 + (i - 2) * 2), 2, &v)) return 0;
        g->Data4[i] = (BYTE)v;
    }
    return 1;
}

EXPORT HRESULT CLSIDFromString(LPCWSTR s, CLSID *out)
{
    if (!out) return E_INVALIDARG;
    memset(out, 0, sizeof *out);
    if (!s || !*s) return S_OK;                         /* GUID_NULL */
    if (s[0] != '{') return CO_E_CLASSSTRING;           /* ProgIDs: no class registry */
    return parse_guid(s, out) ? S_OK : CO_E_CLASSSTRING;
}

EXPORT HRESULT IIDFromString(LPCWSTR s, IID *out)
{
    if (!out) return E_INVALIDARG;
    memset(out, 0, sizeof *out);
    if (!s) return S_OK;
    return parse_guid(s, out) ? S_OK : E_INVALIDARG;
}

EXPORT HRESULT CLSIDFromProgID(LPCWSTR progid, CLSID *out)
{
    (void)progid;
    if (!out) return E_INVALIDARG;
    memset(out, 0, sizeof *out);
    return CO_E_CLASSSTRING;                            /* no class registry */
}

EXPORT HRESULT StringFromCLSID(REFCLSID g, LPWSTR *out)
{
    if (!out) return E_INVALIDARG;
    *out = CoTaskMemAlloc(39 * sizeof(WCHAR));
    if (!*out) return E_OUTOFMEMORY_;
    StringFromGUID2(g, *out, 39);
    return S_OK;
}

EXPORT HRESULT StringFromIID(REFIID g, LPWSTR *out) { return StringFromCLSID(g, out); }

EXPORT BOOL IsEqualGUID(REFGUID a, REFGUID b) { return guid_eq(a, b); }

/* ---------------- apartments ---------------- */

#define APTTYPE_CURRENT (-1)
#define APTTYPE_STA     0
#define APTTYPE_MTA     1
#define APTTYPE_MAINSTA 3

static int apartment_type(void)
{
    ULONG_PTR v = ole32_apartment();
    if (!(v & 0x7FFFFFFF)) return APTTYPE_CURRENT;
    if (!(v & 0x80000000u)) return APTTYPE_MTA;
    return __atomic_load_n(&ole32_main_sta, __ATOMIC_ACQUIRE) == GetCurrentThreadId() ? APTTYPE_MAINSTA : APTTYPE_STA;
}

EXPORT HRESULT CoGetApartmentType(int *type, int *qualifier)
{
    if (!type || !qualifier) return E_INVALIDARG;
    *type = apartment_type();
    *qualifier = 0;                                     /* APTTYPEQUALIFIER_NONE */
    if (*type == APTTYPE_CURRENT) return CO_E_NOTINITIALIZED;
    return S_OK;
}

static LONG mta_usage;

EXPORT HRESULT CoIncrementMTAUsage(void **cookie)
{
    if (!cookie) return E_INVALIDARG;
    __atomic_add_fetch(&mta_usage, 1, __ATOMIC_ACQ_REL);
    *cookie = (void *)(ULONG_PTR)0x4D544131;
    return S_OK;
}

EXPORT HRESULT CoDecrementMTAUsage(void *cookie)
{
    (void)cookie;
    __atomic_sub_fetch(&mta_usage, 1, __ATOMIC_ACQ_REL);
    return S_OK;
}

static LONG server_refs;
EXPORT ULONG CoAddRefServerProcess(void) { return (ULONG)__atomic_add_fetch(&server_refs, 1, __ATOMIC_ACQ_REL); }
EXPORT ULONG CoReleaseServerProcess(void)
{
    LONG v = __atomic_sub_fetch(&server_refs, 1, __ATOMIC_ACQ_REL);
    if (v < 0) { __atomic_store_n(&server_refs, 0, __ATOMIC_RELEASE); v = 0; }
    return (ULONG)v;
}

/* ---------------- the object context ---------------- */

typedef struct ctx_obj ctx_obj;
typedef struct {
    HRESULT (*QueryInterface)(ctx_obj *, REFIID, void **);
    ULONG   (*AddRef)(ctx_obj *);
    ULONG   (*Release)(ctx_obj *);
    HRESULT (*GetCurrentApartmentType)(ctx_obj *, int *);
    HRESULT (*GetCurrentThreadType)(ctx_obj *, int *);
    HRESULT (*GetCurrentLogicalThreadId)(ctx_obj *, GUID *);
    HRESULT (*SetCurrentLogicalThreadId)(ctx_obj *, REFGUID);
} threading_vtbl;
struct ctx_obj { const threading_vtbl *lpVtbl; };

static HRESULT ctx_qi(ctx_obj *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IComThreadingInfo)) { *out = self; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG ctx_ref(ctx_obj *self) { (void)self; return 1; }
static HRESULT ctx_apt(ctx_obj *self, int *t)
{
    (void)self;
    if (!t) return E_INVALIDARG;
    *t = apartment_type();
    return *t == APTTYPE_CURRENT ? CO_E_NOTINITIALIZED : S_OK;
}
static HRESULT ctx_thread(ctx_obj *self, int *t)
{
    (void)self;
    if (!t) return E_INVALIDARG;
    int a = apartment_type();
    *t = a == APTTYPE_MTA ? 1 : 0;                      /* THDTYPE_PROCESSMESSAGES for STAs */
    return a == APTTYPE_CURRENT ? CO_E_NOTINITIALIZED : S_OK;
}
static HRESULT ctx_getid(ctx_obj *self, GUID *g)
{
    (void)self;
    if (!g) return E_INVALIDARG;
    memset(g, 0, sizeof *g);
    g->Data1 = GetCurrentThreadId();
    return S_OK;
}
static HRESULT ctx_setid(ctx_obj *self, REFGUID g) { (void)self; (void)g; return S_OK; }

static const threading_vtbl ctx_vtbl = { ctx_qi, ctx_ref, ctx_ref, ctx_apt, ctx_thread, ctx_getid, ctx_setid };
static ctx_obj context_object = { &ctx_vtbl };

EXPORT HRESULT CoGetObjectContext(REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (apartment_type() == APTTYPE_CURRENT) return CO_E_NOTINITIALIZED;
    return ctx_qi(&context_object, iid, out);
}

EXPORT HRESULT CoGetContextToken(ULONG_PTR *token)
{
    if (!token) return E_POINTER;
    if (apartment_type() == APTTYPE_CURRENT) { *token = 0; return CO_E_NOTINITIALIZED; }
    *token = (ULONG_PTR)&context_object;
    return S_OK;
}

EXPORT HRESULT CoGetCallContext(REFIID iid, void **out)
{
    (void)iid;
    if (out) *out = NULL;
    return (HRESULT)0x8001010E;                         /* RPC_E_CALL_COMPLETE: not inside a call */
}

/* ---------------- security blankets ---------------- */

EXPORT HRESULT CoSetProxyBlanket(IUnknown *proxy, DWORD authn, DWORD authz, LPWSTR name, DWORD level, DWORD imp,
                                 void *identity, DWORD caps)
{
    (void)authn; (void)authz; (void)name; (void)level; (void)imp; (void)identity; (void)caps;
    if (!proxy) return E_INVALIDARG;
    IUnknown *cs = NULL;
    HRESULT hr = proxy->lpVtbl->QueryInterface(proxy, &IID_IClientSecurity, (void **)&cs);
    if (FAILED(hr)) return hr;                          /* not a proxy: E_NOINTERFACE, as on Windows */
    cs->lpVtbl->Release(cs);
    return S_OK;
}

EXPORT HRESULT CoInitializeSecurity(void *sd, LONG n, void *services, void *reserved, DWORD authn, DWORD imp,
                                    void *auth, DWORD caps, void *reserved3)
{
    (void)sd; (void)n; (void)services; (void)reserved; (void)authn; (void)imp; (void)auth; (void)caps; (void)reserved3;
    return S_OK;
}

/* ---------------- free-threaded marshaler ---------------- */

typedef struct ftm ftm;
typedef struct {
    HRESULT (*QueryInterface)(void *, REFIID, void **);
    ULONG   (*AddRef)(void *);
    ULONG   (*Release)(void *);
} unk_vtbl;
typedef struct {
    HRESULT (*QueryInterface)(void *, REFIID, void **);
    ULONG   (*AddRef)(void *);
    ULONG   (*Release)(void *);
    HRESULT (*GetUnmarshalClass)(void *, REFIID, void *, DWORD, void *, DWORD, CLSID *);
    HRESULT (*GetMarshalSizeMax)(void *, REFIID, void *, DWORD, void *, DWORD, DWORD *);
    HRESULT (*MarshalInterface)(void *, IUnknown *, REFIID, void *, DWORD, void *, DWORD);
    HRESULT (*UnmarshalInterface)(void *, IUnknown *, REFIID, void **);
    HRESULT (*ReleaseMarshalData)(void *, IUnknown *);
    HRESULT (*DisconnectObject)(void *, DWORD);
} marshal_vtbl;

struct ftm {
    const unk_vtbl     *inner;          /* the non-delegating IUnknown */
    const marshal_vtbl *marshal;
    IUnknown           *outer;
    LONG                refs;
};

static ftm *ftm_inner(void *p) { return p; }
static ftm *ftm_from_marshal(void *p) { return (ftm *)((BYTE *)p - __builtin_offsetof(ftm, marshal)); }

static HRESULT ftm_inner_qi(void *self, REFIID iid, void **out)
{
    ftm *f = ftm_inner(self);
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_)) *out = &f->inner;
    else if (guid_eq(iid, &IID_IMarshal)) *out = &f->marshal;
    else { *out = NULL; return E_NOINTERFACE; }
    ((IUnknown *)*out)->lpVtbl->AddRef(*out);
    return S_OK;
}
static ULONG ftm_inner_addref(void *self) { return (ULONG)__atomic_add_fetch(&ftm_inner(self)->refs, 1, __ATOMIC_ACQ_REL); }
static ULONG ftm_inner_release(void *self)
{
    ftm *f = ftm_inner(self);
    LONG r = __atomic_sub_fetch(&f->refs, 1, __ATOMIC_ACQ_REL);
    if (!r) heap_free(f);
    return (ULONG)r;
}
static const unk_vtbl ftm_inner_vtbl = { ftm_inner_qi, ftm_inner_addref, ftm_inner_release };

static HRESULT m_qi(void *self, REFIID iid, void **out)
{
    ftm *f = ftm_from_marshal(self);
    return f->outer->lpVtbl->QueryInterface(f->outer, iid, out);
}
static ULONG m_addref(void *self) { ftm *f = ftm_from_marshal(self); return f->outer->lpVtbl->AddRef(f->outer); }
static ULONG m_release(void *self) { ftm *f = ftm_from_marshal(self); return f->outer->lpVtbl->Release(f->outer); }
static HRESULT m_class(void *s, REFIID i, void *p, DWORD d, void *r, DWORD f, CLSID *c)
{ (void)s; (void)i; (void)p; (void)d; (void)r; (void)f; (void)c; return E_NOTIMPL; }
static HRESULT m_size(void *s, REFIID i, void *p, DWORD d, void *r, DWORD f, DWORD *n)
{ (void)s; (void)i; (void)p; (void)d; (void)r; (void)f; (void)n; return E_NOTIMPL; }
static HRESULT m_marshal(void *s, IUnknown *st, REFIID i, void *p, DWORD d, void *r, DWORD f)
{ (void)s; (void)st; (void)i; (void)p; (void)d; (void)r; (void)f; return E_NOTIMPL; }
static HRESULT m_unmarshal(void *s, IUnknown *st, REFIID i, void **o) { (void)s; (void)st; (void)i; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT m_releasedata(void *s, IUnknown *st) { (void)s; (void)st; return E_NOTIMPL; }
static HRESULT m_disconnect(void *s, DWORD r) { (void)s; (void)r; return S_OK; }
static const marshal_vtbl ftm_marshal_vtbl = { m_qi, m_addref, m_release, m_class, m_size, m_marshal, m_unmarshal,
                                               m_releasedata, m_disconnect };

EXPORT HRESULT CoCreateFreeThreadedMarshaler(IUnknown *outer, IUnknown **out)
{
    if (!out) return E_INVALIDARG;
    ftm *f = heap_zalloc(sizeof *f);
    if (!f) { *out = NULL; return E_OUTOFMEMORY_; }
    f->inner = &ftm_inner_vtbl;
    f->marshal = &ftm_marshal_vtbl;
    f->outer = outer ? outer : (IUnknown *)&f->inner;
    f->refs = 1;
    *out = (IUnknown *)&f->inner;
    return S_OK;
}

/* ---------------- interface streams ---------------- */

typedef struct istream istream;
typedef struct {
    HRESULT (*QueryInterface)(istream *, REFIID, void **);
    ULONG   (*AddRef)(istream *);
    ULONG   (*Release)(istream *);
    HRESULT (*Read)(istream *, void *, ULONG, ULONG *);
    HRESULT (*Write)(istream *, const void *, ULONG, ULONG *);
    HRESULT (*Seek)(istream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (*SetSize)(istream *, ULARGE_INTEGER);
    HRESULT (*CopyTo)(istream *, istream *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (*Commit)(istream *, DWORD);
    HRESULT (*Revert)(istream *);
    HRESULT (*LockRegion)(istream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (*UnlockRegion)(istream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (*Stat)(istream *, void *, DWORD);
    HRESULT (*Clone)(istream *, istream **);
} istream_vtbl;
struct istream { const istream_vtbl *lpVtbl; LONG refs; IUnknown *held; };

static HRESULT s_qi(istream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IStream)) {
        *out = s;
        __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG s_addref(istream *s) { return (ULONG)__atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL); }
static ULONG s_release(istream *s)
{
    LONG r = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        if (s->held) s->held->lpVtbl->Release(s->held);
        heap_free(s);
    }
    return (ULONG)r;
}
static HRESULT s_read(istream *s, void *p, ULONG n, ULONG *got) { (void)s; (void)p; (void)n; if (got) *got = 0; return E_NOTIMPL; }
static HRESULT s_write(istream *s, const void *p, ULONG n, ULONG *put) { (void)s; (void)p; (void)n; if (put) *put = 0; return E_NOTIMPL; }
static HRESULT s_seek(istream *s, LARGE_INTEGER o, DWORD w, ULARGE_INTEGER *pos)
{ (void)s; (void)o; (void)w; if (pos) pos->QuadPart = 0; return S_OK; }
static HRESULT s_setsize(istream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT s_copyto(istream *s, istream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT s_commit(istream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT s_revert(istream *s) { (void)s; return S_OK; }
static HRESULT s_lock(istream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT s_stat(istream *s, void *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT s_clone(istream *s, istream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static const istream_vtbl stream_vtbl = { s_qi, s_addref, s_release, s_read, s_write, s_seek, s_setsize, s_copyto,
                                          s_commit, s_revert, s_lock, s_lock, s_stat, s_clone };

EXPORT HRESULT CoMarshalInterThreadInterfaceInStream(REFIID iid, IUnknown *obj, istream **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!obj) return E_INVALIDARG;
    IUnknown *held = NULL;
    HRESULT hr = obj->lpVtbl->QueryInterface(obj, iid, (void **)&held);
    if (FAILED(hr)) return hr;
    istream *s = heap_zalloc(sizeof *s);
    if (!s) { held->lpVtbl->Release(held); return E_OUTOFMEMORY_; }
    s->lpVtbl = &stream_vtbl;
    s->refs = 1;
    s->held = held;
    *out = s;
    return S_OK;
}

static int is_ours(istream *s) { return s && s->lpVtbl == &stream_vtbl; }

EXPORT HRESULT CoGetInterfaceAndReleaseStream(istream *s, REFIID iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!s) return E_INVALIDARG;
    HRESULT hr = (HRESULT)0x80030001;                   /* STG_E_INVALIDFUNCTION: not one of ours */
    if (is_ours(s) && s->held) hr = s->held->lpVtbl->QueryInterface(s->held, iid, out);
    s->lpVtbl->Release(s);
    return hr;
}

EXPORT HRESULT CoMarshalInterface(istream *s, REFIID iid, IUnknown *obj, DWORD dest, void *reserved, DWORD flags)
{
    (void)s; (void)iid; (void)obj; (void)dest; (void)reserved; (void)flags;
    return E_NOTIMPL;
}

EXPORT HRESULT CoUnmarshalInterface(istream *s, REFIID iid, void **out)
{
    (void)s; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

EXPORT HRESULT CoReleaseMarshalData(istream *s) { (void)s; return E_NOTIMPL; }

/* ---------------- PROPVARIANT ---------------- */

typedef struct {
    WORD vt, r1, r2, r3;
    union {
        void *ptr;
        WCHAR *str;
        IUnknown *unk;
        struct { ULONG cb; BYTE *data; } blob;
        struct { ULONG n; void *elems; } ca;
        BYTE raw[16];
    };
} PROPVARIANT_;

enum {
    VT_EMPTY = 0, VT_NULL = 1, VT_I2 = 2, VT_I4 = 3, VT_R4 = 4, VT_R8 = 5, VT_CY = 6, VT_DATE = 7, VT_BSTR = 8,
    VT_DISPATCH = 9, VT_ERROR = 10, VT_BOOL = 11, VT_UNKNOWN = 13, VT_DECIMAL = 14, VT_I1 = 16, VT_UI1 = 17,
    VT_UI2 = 18, VT_UI4 = 19, VT_I8 = 20, VT_UI8 = 21, VT_INT = 22, VT_UINT = 23, VT_LPSTR = 30, VT_LPWSTR = 31,
    VT_FILETIME = 64, VT_BLOB = 65, VT_STREAM = 66, VT_STORAGE = 67, VT_STREAMED_OBJECT = 68,
    VT_STORED_OBJECT = 69, VT_BLOB_OBJECT = 70, VT_CF = 71, VT_CLSID = 72, VT_VECTOR = 0x1000,
};

static void free_bstr(void *b)
{
    static void (*sys_free)(void *);
    if (!b) return;
    if (!sys_free) {
        HMODULE m = LoadLibraryW(u"oleaut32.dll");
        sys_free = m ? (void (*)(void *))(void *)GetProcAddress(m, "SysFreeString") : NULL;
        if (!sys_free) return;
    }
    sys_free(b);
}

static int elem_size(WORD vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME:
    case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: return 8;
    case VT_CLSID: return 16;
    }
    return 0;
}

EXPORT HRESULT PropVariantClear(PROPVARIANT_ *pv)
{
    if (!pv) return S_OK;
    WORD vt = pv->vt;
    switch (vt) {
    case VT_EMPTY: case VT_NULL: case VT_I1: case VT_I2: case VT_I4: case VT_I8: case VT_UI1: case VT_UI2:
    case VT_UI4: case VT_UI8: case VT_INT: case VT_UINT: case VT_R4: case VT_R8: case VT_CY: case VT_DATE:
    case VT_ERROR: case VT_BOOL: case VT_DECIMAL: case VT_FILETIME:
        break;
    case VT_BSTR:
        free_bstr(pv->ptr);
        break;
    case VT_DISPATCH: case VT_UNKNOWN: case VT_STREAM: case VT_STREAMED_OBJECT: case VT_STORAGE: case VT_STORED_OBJECT:
        if (pv->unk) pv->unk->lpVtbl->Release(pv->unk);
        break;
    case VT_LPSTR: case VT_LPWSTR: case VT_CLSID:
        CoTaskMemFree(pv->ptr);
        break;
    case VT_BLOB: case VT_BLOB_OBJECT:
        CoTaskMemFree(pv->blob.data);
        break;
    case VT_CF:
        if (pv->ptr) { CoTaskMemFree(((void **)pv->ptr)[1]); CoTaskMemFree(pv->ptr); }
        break;
    default:
        if (vt & VT_VECTOR) {
            WORD base = vt & 0x0FFF;
            if (!elem_size(base)) return DISP_E_BADVARTYPE;
            if (base == VT_LPSTR || base == VT_LPWSTR || base == VT_BSTR) {
                void **e = pv->ca.elems;
                for (ULONG i = 0; e && i < pv->ca.n; i++) base == VT_BSTR ? free_bstr(e[i]) : CoTaskMemFree(e[i]);
            }
            CoTaskMemFree(pv->ca.elems);
            break;
        }
        return DISP_E_BADVARTYPE;
    }
    memset(pv, 0, sizeof *pv);
    return S_OK;
}


/* ---------------- class objects ----------------
 *
 * In-process servers only, found the way Windows finds them:
 * HKCR\CLSID\{clsid}\InprocServer32 names the DLL, whose DllGetClassObject
 * hands out the class factory. WinBridge's own system classes are also in a
 * built-in table, so prefixes made before a DLL existed still find them. */

typedef HRESULT (*get_class_object_fn)(REFCLSID, REFIID, void **);
typedef struct {
    HRESULT (*QueryInterface)(IUnknown *, REFIID, void **);
    ULONG   (*AddRef)(IUnknown *);
    ULONG   (*Release)(IUnknown *);
    HRESULT (*CreateInstance)(IUnknown *, IUnknown *outer, REFIID, void **);
    HRESULT (*LockServer)(IUnknown *, BOOL);
} class_factory_vtbl;

IMPORT LONG RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
IMPORT LONG RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
IMPORT LONG RegCloseKey(HANDLE);
IMPORT DWORD ExpandEnvironmentStringsW(LPCWSTR, LPWSTR, DWORD);

#define REGDB_E_CLASSNOTREG_   ((HRESULT)0x80040154)
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)
#define CLSCTX_INPROC          0x3
#define HKCR                   ((HANDLE)(ULONG_PTR)0x80000000)
#define KEY_READ_              0x20019

static const IID IID_IClassFactory = OLE_IID(0x00000001);

static const struct { CLSID clsid; const WCHAR *dll; } builtin_classes[] = {
    /* MMDeviceEnumerator */
    { { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } }, u"mmdevapi.dll" },
    /* FileOpenDialog, FileSaveDialog: the host's file chooser */
    { { 0xDC1C5A9C, 0xE88A, 0x4DDE, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 } }, u"shell32.dll" },
    { { 0xC0B4E2F3, 0xBA21, 0x4773, { 0x8D, 0xBA, 0x33, 0x5E, 0xC9, 0x46, 0xEB, 0x8B } }, u"shell32.dll" },
};

/* the server DLL for a class: the registry first, then the built-in table */
static int server_dll(REFCLSID clsid, WCHAR *out, DWORD cap)
{
    WCHAR key[64] = u"CLSID\\";
    StringFromGUID2(clsid, key + 6, 40);
    int n = 0;
    while (key[n]) n++;
    const WCHAR *tail = u"\\InprocServer32";
    for (int i = 0; tail[i] && n < 62; i++) key[n++] = tail[i];
    key[n] = 0;
    HANDLE h;
    if (!RegOpenKeyExW(HKCR, key, 0, KEY_READ_, &h)) {
        WCHAR raw[260];
        DWORD type = 0, size = sizeof raw - sizeof(WCHAR);
        LONG r = RegQueryValueExW(h, NULL, NULL, &type, (BYTE *)raw, &size);
        RegCloseKey(h);
        if (!r && (type == 1 || type == 2) && size >= 2 * sizeof(WCHAR)) {
            raw[size / sizeof(WCHAR)] = 0;
            if (type == 2) {
                DWORD m = ExpandEnvironmentStringsW(raw, out, cap);
                if (m && m <= cap) return 1;
            } else {
                DWORD i = 0;
                for (; raw[i] && i + 1 < cap; i++) out[i] = raw[i];
                out[i] = 0;
                return 1;
            }
        }
    }
    for (unsigned i = 0; i < sizeof builtin_classes / sizeof *builtin_classes; i++)
        if (guid_eq(clsid, &builtin_classes[i].clsid)) {
            DWORD j = 0;
            for (; builtin_classes[i].dll[j] && j + 1 < cap; j++) out[j] = builtin_classes[i].dll[j];
            out[j] = 0;
            return 1;
        }
    return 0;
}

EXPORT HRESULT CoGetClassObject(REFCLSID clsid, DWORD ctx, void *server_info, REFIID iid, void **out)
{
    (void)server_info;
    if (!out) return E_POINTER;
    *out = NULL;
    if (!clsid || !iid) return E_INVALIDARG;
    if (!ole32_apartment()) return CO_E_NOTINITIALIZED;
    if (!(ctx & CLSCTX_INPROC)) return REGDB_E_CLASSNOTREG_;
    WCHAR dll[260];
    if (!server_dll(clsid, dll, 260)) return REGDB_E_CLASSNOTREG_;
    HMODULE m = LoadLibraryW(dll);
    if (!m) return REGDB_E_CLASSNOTREG_;
    get_class_object_fn get = (get_class_object_fn)(void *)GetProcAddress(m, "DllGetClassObject");
    if (!get) return REGDB_E_CLASSNOTREG_;
    return get(clsid, iid, out);
}

EXPORT HRESULT CoCreateInstance(REFCLSID clsid, IUnknown *outer, DWORD ctx, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!iid) return E_INVALIDARG;
    IUnknown *cf = NULL;
    HRESULT hr = CoGetClassObject(clsid, ctx, NULL, &IID_IClassFactory, (void **)&cf);
    if (FAILED(hr)) return hr == CLASS_E_CLASSNOTAVAILABLE ? REGDB_E_CLASSNOTREG_ : hr;
    const class_factory_vtbl *v = (const class_factory_vtbl *)cf->lpVtbl;
    hr = v->CreateInstance(cf, outer, iid, out);
    v->Release(cf);
    return hr;
}

typedef struct { const IID *pIID; IUnknown *pItf; HRESULT hr; } MULTI_QI;

EXPORT HRESULT CoCreateInstanceEx(REFCLSID clsid, IUnknown *outer, DWORD ctx, void *server_info, DWORD n,
                                  MULTI_QI *res)
{
    (void)server_info;
    if (!n || !res) return E_INVALIDARG;
    for (DWORD i = 0; i < n; i++) { res[i].pItf = NULL; res[i].hr = E_NOINTERFACE; }
    IUnknown *obj = NULL;
    HRESULT hr = CoCreateInstance(clsid, outer, ctx, &IID_IUnknown_, (void **)&obj);
    if (FAILED(hr)) return hr;
    DWORD got = 0;
    for (DWORD i = 0; i < n; i++) {
        res[i].hr = obj->lpVtbl->QueryInterface(obj, res[i].pIID, (void **)&res[i].pItf);
        if (res[i].hr == S_OK) got++;
    }
    obj->lpVtbl->Release(obj);
    return !got ? E_NOINTERFACE : got < n ? (HRESULT)0x00040012 /* CO_S_NOTALLINTERFACES */ : S_OK;
}
