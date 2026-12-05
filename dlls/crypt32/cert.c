/* cert.c - certificate contexts and stores (phase 8d).
 *
 * A context is one heap block: the CERT_CONTEXT, its CERT_INFO, a copy of
 * the encoding and the decoded pieces (OIDs, reversed serial, extension
 * array). Stores are in-process lists. The system stores are one shared
 * store per name for the life of the process: ROOT and AuthRoot are
 * filled from the host's CA bundle (what OpenSSL, curl and the browsers on
 * the host trust), the others start empty and keep what the program adds
 * until it exits.
 *
 * Lifetimes: a store owns one reference on each context in its list; a
 * context in a store keeps the store's header alive (ctx_refs) so
 * hCertStore stays valid while the program holds the context. All list and
 * reference changes happen under one lock.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define WB_MINIDLL_MAIN
#include "c32.h"

static RTL_SRWLOCK lock;
void store_lock(void)   { RtlAcquireSRWLockExclusive(&lock); }
void store_unlock(void) { RtlReleaseSRWLockExclusive(&lock); }

/* ---- hashing through the host ---- */
int hash_buf(ULONG alg, const void *data, DWORD len, BYTE *out)
{
    wb_crypto_hash h = { 0 };
    h.alg = alg;
    if (!NT_SUCCESS(NtWbUnixCall(WB_UNIX_CRYPTO, WB_CRYPTO_HASH_NEW, &h))) return 0;
    h.data = data;
    h.len = len;
    NtWbUnixCall(WB_UNIX_CRYPTO, WB_CRYPTO_HASH_UPDATE, &h);
    h.out = out;
    NTSTATUS st = NtWbUnixCall(WB_UNIX_CRYPTO, WB_CRYPTO_HASH_FINISH, &h);
    NtWbUnixCall(WB_UNIX_CRYPTO, WB_CRYPTO_HASH_FREE, &h);
    return NT_SUCCESS(st) ? (int)h.out_len : 0;
}

/* ---- parsing ---- */
typedef struct { BYTE *p, *end; } arena;

static void *take(arena *a, DWORD n, DWORD align)
{
    BYTE *p = (BYTE *)(((ULONG_PTR)a->p + align - 1) & ~(ULONG_PTR)(align - 1));
    if (p + n > a->end) return NULL;
    a->p = p + n;
    return p;
}

static char *oid_dup(arena *a, der v)
{
    char tmp[128];
    int n = der_oid_str(v, tmp, sizeof tmp);
    if (n < 0) return NULL;
    char *s = take(a, (DWORD)n + 1, 1);
    if (s) memcpy(s, tmp, (DWORD)n + 1);
    return s;
}

static int alg_id(arena *a, der *in, CRYPT_ALGORITHM_IDENTIFIER *id)
{
    der_el seq, oid, par;
    if (!der_expect(in, 0x30, &seq)) return 0;
    der s = seq.val;
    if (!der_expect(&s, 0x06, &oid) || !(id->pszObjId = oid_dup(a, oid.val))) return 0;
    if (der_next(&s, &par)) { id->Parameters.pbData = (BYTE *)par.all.p; id->Parameters.cbData = par.all.n; }
    return 1;
}

c_ctx *ctx_parse(const BYTE *enc, DWORD len)
{
    der in = { enc, len };
    der_el cert, tbs;
    if (!der_expect(&in, 0x30, &cert)) return NULL;
    der c = cert.val;
    if (!der_expect(&c, 0x30, &tbs)) return NULL;
    /* count extensions for the size */
    DWORD n_ext = 0;
    {
        der t = tbs.val;
        der_el e;
        while (der_next(&t, &e)) if (e.tag == 0xA3) {
            der x = e.val;
            der_el seq, one;
            if (der_expect(&x, 0x30, &seq)) { der y = seq.val; while (der_next(&y, &one)) n_ext++; }
        }
    }
    DWORD size = sizeof(c_ctx) + len + 64 + 2 * 128 + n_ext * (sizeof(CERT_EXTENSION) + 128) + 64;
    c_ctx *ctx = heap_zalloc(size);
    if (!ctx) return NULL;
    arena a = { (BYTE *)(ctx + 1), (BYTE *)ctx + size };
    BYTE *copy = take(&a, len, 1);
    memcpy(copy, enc, len);
    /* re-walk the copy so every blob points into it */
    in.p = copy; in.n = len;
    der_expect(&in, 0x30, &cert);
    c = cert.val;
    der_expect(&c, 0x30, &tbs);
    der t = tbs.val;
    CERT_INFO *ci = &ctx->info;
    der_el e;
    if (der_expect(&t, 0xA0, &e)) {
        der v = e.val;
        der_el iv;
        if (der_expect(&v, 0x02, &iv) && iv.val.n == 1) ci->dwVersion = iv.val.p[0];
    }
    if (!der_expect(&t, 0x02, &e)) goto bad;
    BYTE *serial = take(&a, e.val.n, 1);
    if (!serial) goto bad;
    for (DWORD i = 0; i < e.val.n; i++) serial[i] = e.val.p[e.val.n - 1 - i];   /* little endian */
    ci->SerialNumber.pbData = serial;
    ci->SerialNumber.cbData = e.val.n;
    if (!alg_id(&a, &t, &ci->SignatureAlgorithm)) goto bad;
    if (!der_expect(&t, 0x30, &e)) goto bad;
    ci->Issuer.pbData = (BYTE *)e.all.p; ci->Issuer.cbData = e.all.n;
    if (!der_expect(&t, 0x30, &e)) goto bad;
    {
        der v = e.val;
        der_el nb, na;
        if (!der_next(&v, &nb) || !der_time(&nb, &ci->NotBefore) || !der_next(&v, &na) || !der_time(&na, &ci->NotAfter)) goto bad;
    }
    if (!der_expect(&t, 0x30, &e)) goto bad;
    ci->Subject.pbData = (BYTE *)e.all.p; ci->Subject.cbData = e.all.n;
    if (!der_expect(&t, 0x30, &e)) goto bad;
    {
        der v = e.val;
        der_el bits;
        if (!alg_id(&a, &v, &ci->SubjectPublicKeyInfo.Algorithm) || !der_expect(&v, 0x03, &bits) || !bits.val.n) goto bad;
        ci->SubjectPublicKeyInfo.PublicKey.cUnusedBits = bits.val.p[0];
        ci->SubjectPublicKeyInfo.PublicKey.pbData = (BYTE *)bits.val.p + 1;
        ci->SubjectPublicKeyInfo.PublicKey.cbData = bits.val.n - 1;
    }
    if (n_ext) ci->rgExtension = take(&a, n_ext * sizeof(CERT_EXTENSION), 8);
    while (der_next(&t, &e)) {
        if (e.tag != 0xA3 || !ci->rgExtension) continue;
        der x = e.val;
        der_el seq, one;
        if (!der_expect(&x, 0x30, &seq)) continue;
        der y = seq.val;
        while (der_next(&y, &one) && ci->cExtension < n_ext) {
            der z = one.val;
            der_el oid, crit, val;
            CERT_EXTENSION *ext = &ci->rgExtension[ci->cExtension];
            if (!der_expect(&z, 0x06, &oid) || !(ext->pszObjId = oid_dup(&a, oid.val))) goto bad;
            if (der_expect(&z, 0x01, &crit)) ext->fCritical = crit.val.n && crit.val.p[0];
            if (!der_expect(&z, 0x04, &val)) goto bad;
            ext->Value.pbData = (BYTE *)val.val.p;
            ext->Value.cbData = val.val.n;
            ci->cExtension++;
        }
    }
    ctx->pub.dwCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    ctx->pub.pbCertEncoded = copy;
    ctx->pub.cbCertEncoded = len;
    ctx->pub.pCertInfo = ci;
    ctx->refs = 1;
    return ctx;
bad:
    heap_free(ctx);
    return NULL;
}

c_ctx *ctx_from(const CERT_CONTEXT *c) { return (c_ctx *)c; }

static void store_free_header(store *s) { s->magic = 0; heap_free(s); }

/* under the lock */
static void ctx_release_locked(c_ctx *c)
{
    if (--c->refs > 0) return;
    for (prop *p = c->props, *n; p; p = n) { n = p->next; heap_free(p); }
    store *s = c->store;
    heap_free(c);
    if (s && --s->refs == 0) store_free_header(s);
}

void ctx_release(c_ctx *c)
{
    store_lock();
    ctx_release_locked(c);
    store_unlock();
}

store *store_new(DWORD kind)
{
    store *s = heap_zalloc(sizeof *s);
    if (!s) return NULL;
    s->magic = STORE_MAGIC;
    s->refs = 1;
    s->handles = 1;
    s->kind = kind;
    return s;
}

static store *get_store(void *h)
{
    store *s = h;
    return s && s->magic == STORE_MAGIC ? s : NULL;
}

static int same_cert(c_ctx *c, const BYTE *der_, DWORD len)
{
    return c->pub.cbCertEncoded == len && !memcmp(c->pub.pbCertEncoded, der_, len);
}

/* disposition: CERT_STORE_ADD_NEW 1, USE_EXISTING 2, REPLACE_EXISTING 3,
 * ALWAYS 4, REPLACE_EXISTING_INHERIT_PROPERTIES 5, NEWER 6, NEWER_INHERIT 7.
 * Returns the context in the store with one extra reference for the caller,
 * NULL with *added = -1 when it exists and ADD_NEW was asked. */
c_ctx *ctx_add(store *s, const BYTE *der_, DWORD len, DWORD disp, int *added)
{
    *added = 0;
    c_ctx *n = ctx_parse(der_, len);
    if (!n) return NULL;
    if (!s) return n;
    store_lock();
    c_ctx **pp = &s->head, *old = NULL;
    for (; *pp; pp = &(*pp)->next) if (!(*pp)->deleted && same_cert(*pp, der_, len)) { old = *pp; break; }
    if (old && disp != 4) {
        if (disp == 1) { store_unlock(); heap_free(n); *added = -1; return NULL; }
        if (disp == 2 || disp == 6 || disp == 7) { old->refs++; store_unlock(); heap_free(n); return old; }
        /* replace: properties of the old one move over for the INHERIT variant */
        if (disp == 5) { n->props = old->props; old->props = NULL; }
        n->next = old->next;
        *pp = n;
        old->deleted = 1;
        ctx_release_locked(old);
    } else {
        c_ctx **tail = &s->head;
        while (*tail) tail = &(*tail)->next;
        *tail = n;
    }
    n->store = s;
    n->pub.hCertStore = s;
    s->refs++;                       /* the context keeps the header */
    n->refs = 2;                     /* the store's and the caller's */
    *added = 1;
    store_unlock();
    return n;
}

/* the next live context of a memory store after prev (NULL: the first) */
static c_ctx *next_in(store *s, c_ctx *prev)
{
    c_ctx *c = prev ? prev->next : s->head;
    while (c && c->deleted) c = c->next;
    return c;
}

/* A collection may hold one store several times: system stores of the same
 * name are one object here, and Chromium adds "ROOT" from every location
 * (local machine, current user, group policy...). Enumerate each store once,
 * at its first position, or going from the end of one copy to the start of
 * the next would cycle forever. */
static int first_member(store *s, DWORD i)
{
    for (DWORD k = 0; k < i; k++) if (s->members[k] == s->members[i]) return 0;
    return 1;
}

c_ctx *store_enum(store *s, c_ctx *prev)
{
    store_lock();
    c_ctx *c = NULL;
    if (s->kind == 0) {
        c = next_in(s, prev && prev->store == s ? prev : NULL);
        if (prev && prev->store != s) c = NULL;
    } else {
        DWORD i = 0;
        if (prev) {
            while (i < s->n_members && s->members[i] != prev->store) i++;
            if (i < s->n_members) c = next_in(s->members[i], prev);
            if (!c) i++;
        }
        for (; !c && i < s->n_members; i++)
            if (s->members[i]->kind == 0 && first_member(s, i)) c = next_in(s->members[i], NULL);
    }
    if (c) c->refs++;
    if (prev) ctx_release_locked(prev);
    store_unlock();
    return c;
}

/* ---- system stores ---- */
static struct { const WCHAR *name; store *s; } sys_stores[16];

static int wcsieq(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        if (c32_up(*a) != c32_up(*b)) return 0;
        if (!*a) return 1;
    }
}

static store *system_store(const WCHAR *name)
{
    if (!name) return NULL;
    static const WCHAR *const known[] = { u"ROOT", u"AuthRoot", u"MY", u"CA", u"TrustedPeople",
                                          u"Trust", u"Disallowed", u"TrustedPublisher", u"SmartCardRoot", u"Remote Desktop" };
    const WCHAR *key = NULL;
    for (unsigned i = 0; i < sizeof known / sizeof *known; i++) if (wcsieq(name, known[i])) key = known[i];
    if (!key) key = name;
    store_lock();
    unsigned i = 0;
    for (; i < 16 && sys_stores[i].s; i++)
        if (wcsieq(sys_stores[i].name, key)) { store *s = sys_stores[i].s; s->refs++; s->handles++; store_unlock(); return s; }
    store_unlock();
    if (i == 16) return store_new(0);                        /* unusual name: a private empty store */
    store *s = store_new(0);
    if (!s) return NULL;
    WCHAR *copy = heap_alloc((wcslen(key) + 1) * 2);
    if (!copy) { store_free_header(s); return NULL; }
    memcpy(copy, key, (wcslen(key) + 1) * 2);
    if (wcsieq(key, u"ROOT") || wcsieq(key, u"AuthRoot")) load_host_roots(s);
    store_lock();
    for (i = 0; i < 16 && sys_stores[i].s; i++)              /* another thread was faster */
        if (wcsieq(sys_stores[i].name, key)) {
            store *o = sys_stores[i].s;
            o->refs++;
            o->handles++;
            store_unlock();
            heap_free(copy);
            CertCloseStore(s, 0);
            return o;
        }
    if (i < 16) { sys_stores[i].name = copy; sys_stores[i].s = s; s->refs++; s->handles++; }   /* the table's reference */
    else heap_free(copy);
    store_unlock();
    return s;
}

/* ---- exported: stores ---- */
#define CERT_STORE_PROV_MEMORY          2
#define CERT_STORE_PROV_SYSTEM_A        9
#define CERT_STORE_PROV_SYSTEM_W        10
#define CERT_STORE_PROV_COLLECTION      11
#define CERT_STORE_PROV_SYSTEM_REGISTRY_A 12
#define CERT_STORE_PROV_SYSTEM_REGISTRY_W 13

static WCHAR *a_to_w(const char *s)
{
    if (!s) return NULL;
    int n = MultiByteToWideChar(0, 0, s, -1, NULL, 0);
    WCHAR *w = n > 0 ? heap_alloc((SIZE_T)n * 2) : NULL;
    if (w) MultiByteToWideChar(0, 0, s, -1, w, n);
    return w;
}

EXPORT void *CertOpenStore(const char *prov, DWORD enc, ULONG_PTR hprov, DWORD flags, const void *para)
{
    (void)enc; (void)hprov; (void)flags;
    ULONG_PTR id = (ULONG_PTR)prov;
    if (id > 0xFFFF) {
        if (!c32_strcmp(prov, "Memory")) id = CERT_STORE_PROV_MEMORY;
        else if (!c32_strcmp(prov, "System")) id = CERT_STORE_PROV_SYSTEM_W;
        else if (!c32_strcmp(prov, "Collection")) id = CERT_STORE_PROV_COLLECTION;
        else { SetLastError(ERROR_FILE_NOT_FOUND); return NULL; }
    }
    store *s = NULL;
    switch (id) {
    case CERT_STORE_PROV_MEMORY:     s = store_new(0); break;
    case CERT_STORE_PROV_COLLECTION: s = store_new(1); break;
    case CERT_STORE_PROV_SYSTEM_W:
    case CERT_STORE_PROV_SYSTEM_REGISTRY_W:
        s = system_store(para);
        break;
    case CERT_STORE_PROV_SYSTEM_A:
    case CERT_STORE_PROV_SYSTEM_REGISTRY_A: {
        WCHAR *w = a_to_w(para);
        s = system_store(w);
        heap_free(w);
        break;
    }
    default:
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return NULL;
    }
    if (!s) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return s;
}

EXPORT void *CertOpenSystemStoreW(ULONG_PTR hprov, const WCHAR *name)
{
    return CertOpenStore((const char *)CERT_STORE_PROV_SYSTEM_W, 0, hprov, 0x10000 /* CURRENT_USER */, name);
}

EXPORT void *CertOpenSystemStoreA(ULONG_PTR hprov, const char *name)
{
    return CertOpenStore((const char *)CERT_STORE_PROV_SYSTEM_A, 0, hprov, 0x10000, name);
}

EXPORT void *CertDuplicateStore(void *h)
{
    store *s = get_store(h);
    if (!s) return h;
    store_lock();
    s->refs++;
    s->handles++;
    store_unlock();
    return s;
}

/* the handle reference; when the last one goes, the store lets go of its
 * contexts (the header stays while some of them are alive) */
EXPORT BOOL CertCloseStore(void *h, DWORD flags)
{
    (void)flags;
    store *s = get_store(h);
    if (!s) return TRUE;
    store_lock();
    LONG handles_left = --s->handles;
    if (handles_left == 0 && s->kind == 0) {
        /* no other handle: drop the store's own references on its contexts */
        c_ctx *c = s->head;
        s->head = NULL;
        while (c) {
            c_ctx *n = c->next;
            if (!c->deleted) { c->deleted = 1; ctx_release_locked(c); }
            c = n;
        }
    }
    if (s->kind == 1 && handles_left == 0) {
        DWORD n = s->n_members;
        s->n_members = 0;
        store_unlock();
        for (DWORD i = 0; i < n; i++) CertCloseStore(s->members[i], 0);
        store_lock();
    }
    if (--s->refs == 0) store_free_header(s);
    store_unlock();
    return TRUE;
}

EXPORT BOOL CertControlStore(void *h, DWORD flags, DWORD ctrl, const void *para)
{
    (void)h; (void)flags; (void)ctrl; (void)para;
    return TRUE;
}

EXPORT BOOL CertAddStoreToCollection(void *coll, void *sib, DWORD flags, DWORD prio)
{
    (void)flags; (void)prio;
    store *c = get_store(coll), *s = get_store(sib);
    if (!c || !s || c->kind != 1) { SetLastError(E_INVALIDARG_); return FALSE; }
    store_lock();
    if (c->n_members == 16) { store_unlock(); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    c->members[c->n_members++] = s;
    s->refs++;
    s->handles++;
    store_unlock();
    return TRUE;
}

EXPORT void CertRemoveStoreFromCollection(void *coll, void *sib)
{
    store *c = get_store(coll);
    if (!c) return;
    store_lock();
    for (DWORD i = 0; i < c->n_members; i++)
        if (c->members[i] == sib) {
            memmove(&c->members[i], &c->members[i + 1], (c->n_members - i - 1) * sizeof *c->members);
            c->n_members--;
            store_unlock();
            CertCloseStore(sib, 0);
            return;
        }
    store_unlock();
}

/* ---- exported: contexts ---- */
EXPORT const CERT_CONTEXT *CertCreateCertificateContext(DWORD enc, const BYTE *der_, DWORD len)
{
    (void)enc;
    c_ctx *c = der_ && len ? ctx_parse(der_, len) : NULL;
    if (!c) { SetLastError(CRYPT_E_ASN1_BADTAG); return NULL; }
    return &c->pub;
}

const CERT_CONTEXT *CertDuplicateCertificateContext(const CERT_CONTEXT *c)
{
    if (!c) return NULL;
    store_lock();
    ctx_from(c)->refs++;
    store_unlock();
    return c;
}

BOOL CertFreeCertificateContext(const CERT_CONTEXT *c)
{
    if (c) ctx_release(ctx_from(c));
    return TRUE;
}

EXPORT BOOL CertAddEncodedCertificateToStore(void *h, DWORD enc, const BYTE *der_, DWORD len, DWORD disp,
                                             const CERT_CONTEXT **out)
{
    (void)enc;
    if (out) *out = NULL;
    if (!der_ || !len) { SetLastError(CRYPT_E_ASN1_EOD); return FALSE; }
    store *s = h ? get_store(h) : NULL;
    if (h && !s) { SetLastError(E_INVALIDARG_); return FALSE; }
    int added;
    c_ctx *c = ctx_add(s, der_, len, disp, &added);
    if (!c) { SetLastError(added < 0 ? CRYPT_E_EXISTS : CRYPT_E_ASN1_BADTAG); return FALSE; }
    if (out) *out = &c->pub;
    else ctx_release(c);
    return TRUE;
}

EXPORT BOOL CertAddCertificateContextToStore(void *h, const CERT_CONTEXT *src, DWORD disp, const CERT_CONTEXT **out)
{
    if (out) *out = NULL;
    if (!src) { SetLastError(E_INVALIDARG_); return FALSE; }
    store *s = h ? get_store(h) : NULL;
    int added;
    c_ctx *c = ctx_add(s, src->pbCertEncoded, src->cbCertEncoded, disp, &added);
    if (!c) { SetLastError(added < 0 ? CRYPT_E_EXISTS : CRYPT_E_ASN1_BADTAG); return FALSE; }
    if (added) {                                             /* a new context gets the properties */
        store_lock();
        prop *list = NULL;
        for (prop *p = ctx_from(src)->props; p; p = p->next) {
            prop *q = heap_alloc(sizeof *q + p->len);
            if (!q) continue;
            memcpy(q, p, sizeof *q + p->len);
            q->next = list;
            list = q;
        }
        store_unlock();
        for (prop *p = list, *n; p; p = n) { n = p->next; prop_set(c, p->id, p->data, p->len); heap_free(p); }
    }
    if (out) *out = &c->pub;
    else ctx_release(c);
    return TRUE;
}

EXPORT BOOL CertAddCertificateLinkToStore(void *h, const CERT_CONTEXT *src, DWORD disp, const CERT_CONTEXT **out)
{
    return CertAddCertificateContextToStore(h, src, disp, out);
}

EXPORT BOOL CertDeleteCertificateFromStore(const CERT_CONTEXT *cc)
{
    if (!cc) { SetLastError(E_INVALIDARG_); return FALSE; }
    c_ctx *c = ctx_from(cc);
    store_lock();
    store *s = c->store;
    if (s && !c->deleted) {
        for (c_ctx **pp = &s->head; *pp; pp = &(*pp)->next)
            if (*pp == c) { *pp = c->next; break; }
        c->deleted = 1;
        c->refs--;                                           /* the store's reference */
    }
    ctx_release_locked(c);                                   /* and the caller's */
    store_unlock();
    return TRUE;
}

EXPORT const CERT_CONTEXT *CertEnumCertificatesInStore(void *h, const CERT_CONTEXT *prev)
{
    store *s = get_store(h);
    if (!s) { SetLastError(E_INVALIDARG_); return NULL; }
    c_ctx *c = store_enum(s, prev ? ctx_from(prev) : NULL);
    if (!c) { SetLastError(CRYPT_E_NOT_FOUND); return NULL; }
    return &c->pub;
}

/* ---- properties ---- */
prop *prop_get(c_ctx *c, DWORD id)
{
    for (prop *p = c->props; p; p = p->next) if (p->id == id) return p;
    return NULL;
}

int prop_set(c_ctx *c, DWORD id, const void *data, DWORD len)
{
    prop *n = NULL;
    if (data) {
        n = heap_alloc(sizeof *n + len);
        if (!n) return 0;
        n->id = id;
        n->len = len;
        memcpy(n->data, data, len);
    }
    store_lock();
    for (prop **pp = &c->props; *pp; pp = &(*pp)->next)
        if ((*pp)->id == id) { prop *o = *pp; *pp = o->next; heap_free(o); break; }
    if (n) { n->next = c->props; c->props = n; }
    store_unlock();
    return 1;
}

static BOOL give(const void *src, DWORD n, void *data, DWORD *len)
{
    if (!data) { *len = n; return TRUE; }
    if (*len < n) { *len = n; SetLastError(ERROR_MORE_DATA); return FALSE; }
    memcpy(data, src, n);
    *len = n;
    return TRUE;
}

/* KEY_PROV_INFO is kept flat: the struct with string offsets, then the strings */
static BOOL give_key_prov(prop *p, void *data, DWORD *len)
{
    DWORD n = p->len;
    if (!data) { *len = n; return TRUE; }
    if (*len < n) { *len = n; SetLastError(ERROR_MORE_DATA); return FALSE; }
    memcpy(data, p->data, n);
    CRYPT_KEY_PROV_INFO *k = data;
    if (k->pwszContainerName) k->pwszContainerName = (WCHAR *)((BYTE *)data + (ULONG_PTR)k->pwszContainerName);
    if (k->pwszProvName) k->pwszProvName = (WCHAR *)((BYTE *)data + (ULONG_PTR)k->pwszProvName);
    k->rgProvParam = NULL;
    k->cProvParam = 0;
    *len = n;
    return TRUE;
}

BOOL CertGetCertificateContextProperty(const CERT_CONTEXT *cc, DWORD id, void *data, DWORD *len)
{
    if (!cc || !len) { SetLastError(E_INVALIDARG_); return FALSE; }
    c_ctx *c = ctx_from(cc);
    BYTE h[64];
    int n;
    switch (id) {
    case CERT_SHA1_HASH_PROP_ID:
    case CERT_MD5_HASH_PROP_ID:
    case CERT_SHA256_HASH_PROP_ID: {
        /* computed once and kept as a property, as Windows does: finding a
         * certificate by hash compares every certificate of the store */
        store_lock();
        prop *p = prop_get(c, id);
        n = p && p->len <= sizeof h ? (int)p->len : 0;
        if (n) memcpy(h, p->data, (size_t)n);
        store_unlock();
        if (n) return give(h, (DWORD)n, data, len);
        ULONG alg = id == CERT_SHA1_HASH_PROP_ID ? WB_HASH_SHA1 : id == CERT_MD5_HASH_PROP_ID ? WB_HASH_MD5 : WB_HASH_SHA256;
        if (!(n = hash_buf(alg, cc->pbCertEncoded, cc->cbCertEncoded, h))) { SetLastError(NTE_BAD_DATA); return FALSE; }
        prop_set(c, id, h, (DWORD)n);
        return give(h, (DWORD)n, data, len);
    }
    case CERT_SIGNATURE_HASH_PROP_ID:
        break;
    case CERT_KEY_IDENTIFIER_PROP_ID: {
        CERT_EXTENSION *e = CertFindExtension("2.5.29.14", cc->pCertInfo->cExtension, cc->pCertInfo->rgExtension);
        if (e) {
            der in = { e->Value.pbData, e->Value.cbData };
            der_el os;
            if (der_expect(&in, 0x04, &os)) return give(os.val.p, os.val.n, data, len);
        }
        const CRYPT_BIT_BLOB *k = &cc->pCertInfo->SubjectPublicKeyInfo.PublicKey;
        if (!(n = hash_buf(WB_HASH_SHA1, k->pbData, k->cbData, h))) break;
        return give(h, (DWORD)n, data, len);
    }
    case CERT_ACCESS_STATE_PROP_ID: {
        DWORD v = 0;
        return give(&v, 4, data, len);
    }
    }
    store_lock();
    prop *p = prop_get(c, id);
    BOOL r = FALSE;
    if (!p) SetLastError(CRYPT_E_NOT_FOUND);
    else if (id == CERT_KEY_PROV_INFO_PROP_ID) r = give_key_prov(p, data, len);
    else r = give(p->data, p->len, data, len);
    store_unlock();
    return r;
}

BOOL CertSetCertificateContextProperty(const CERT_CONTEXT *cc, DWORD id, DWORD flags, const void *para)
{
    (void)flags;
    if (!cc) { SetLastError(E_INVALIDARG_); return FALSE; }
    c_ctx *c = ctx_from(cc);
    if (!para) return prop_set(c, id, NULL, 0);
    switch (id) {
    case CERT_KEY_PROV_INFO_PROP_ID: {
        const CRYPT_KEY_PROV_INFO *k = para;
        DWORD cn = k->pwszContainerName ? (DWORD)(wcslen(k->pwszContainerName) + 1) * 2 : 0;
        DWORD pn = k->pwszProvName ? (DWORD)(wcslen(k->pwszProvName) + 1) * 2 : 0;
        DWORD n = sizeof *k + cn + pn;
        BYTE *flat = heap_zalloc(n);
        if (!flat) return FALSE;
        CRYPT_KEY_PROV_INFO *f = (CRYPT_KEY_PROV_INFO *)flat;
        *f = *k;
        f->cProvParam = 0;
        f->rgProvParam = NULL;
        f->pwszContainerName = cn ? (WCHAR *)(ULONG_PTR)sizeof *k : NULL;
        f->pwszProvName = pn ? (WCHAR *)(ULONG_PTR)(sizeof *k + cn) : NULL;
        if (cn) memcpy(flat + sizeof *k, k->pwszContainerName, cn);
        if (pn) memcpy(flat + sizeof *k + cn, k->pwszProvName, pn);
        int ok = prop_set(c, id, flat, n);
        heap_free(flat);
        return ok;
    }
    case CERT_KEY_SPEC_PROP_ID:
    case CERT_ACCESS_STATE_PROP_ID:
        return prop_set(c, id, para, 4);
    default: {
        const CRYPT_DATA_BLOB *b = para;
        return prop_set(c, id, b->pbData, b->cbData);
    }
    }
}

EXPORT DWORD CertEnumCertificateContextProperties(const CERT_CONTEXT *cc, DWORD prev)
{
    if (!cc) return 0;
    c_ctx *c = ctx_from(cc);
    DWORD best = 0;
    store_lock();
    for (prop *p = c->props; p; p = p->next) if (p->id > prev && (!best || p->id < best)) best = p->id;
    store_unlock();
    return best;
}

/* ---- inspection ---- */
CERT_EXTENSION *CertFindExtension(const char *oid, DWORD n, CERT_EXTENSION *ext)
{
    if (!oid || (!ext && n)) { SetLastError(E_INVALIDARG_); return NULL; }
    for (DWORD i = 0; i < n; i++) if (ext[i].pszObjId && !c32_strcmp(ext[i].pszObjId, oid)) return &ext[i];
    SetLastError(CRYPT_E_NOT_FOUND);
    return NULL;
}

EXPORT LONG CertVerifyTimeValidity(const FILETIME *when, const CERT_INFO *ci)
{
    FILETIME now;
    if (!when) { GetSystemTimeAsFileTime(&now); when = &now; }
    uint64_t t = (uint64_t)when->dwHighDateTime << 32 | when->dwLowDateTime;
    uint64_t nb = (uint64_t)ci->NotBefore.dwHighDateTime << 32 | ci->NotBefore.dwLowDateTime;
    uint64_t na = (uint64_t)ci->NotAfter.dwHighDateTime << 32 | ci->NotAfter.dwLowDateTime;
    return t < nb ? -1 : t > na ? 1 : 0;
}

EXPORT BOOL CertCompareCertificateName(DWORD enc, const CERT_NAME_BLOB *a, const CERT_NAME_BLOB *b)
{
    (void)enc;
    return a->cbData == b->cbData && !memcmp(a->pbData, b->pbData, a->cbData);
}

static int int_eq(const CRYPT_INTEGER_BLOB *a, const CRYPT_INTEGER_BLOB *b)
{
    DWORD la = a->cbData, lb = b->cbData;                    /* little endian: strip high zero bytes */
    while (la > 1 && !a->pbData[la - 1]) la--;
    while (lb > 1 && !b->pbData[lb - 1]) lb--;
    return la == lb && !memcmp(a->pbData, b->pbData, la);
}

EXPORT BOOL CertCompareIntegerBlob(const CRYPT_INTEGER_BLOB *a, const CRYPT_INTEGER_BLOB *b) { return int_eq(a, b); }

EXPORT BOOL CertCompareCertificate(DWORD enc, const CERT_INFO *a, const CERT_INFO *b)
{
    return CertCompareCertificateName(enc, &a->Issuer, &b->Issuer) && int_eq(&a->SerialNumber, &b->SerialNumber);
}

EXPORT BOOL CertComparePublicKeyInfo(DWORD enc, const CERT_PUBLIC_KEY_INFO *a, const CERT_PUBLIC_KEY_INFO *b)
{
    (void)enc;
    return a->PublicKey.cbData == b->PublicKey.cbData && !memcmp(a->PublicKey.pbData, b->PublicKey.pbData, a->PublicKey.cbData);
}

/* EKU OIDs from the extension or the property (DER SEQUENCE OF OID) */
static int eku_der(c_ctx *c, DWORD flags, BYTE **out, DWORD *len, int *from_prop)
{
    *from_prop = 0;
    if (!(flags & 0x4)) {                                    /* not PROP_ONLY */
        CERT_EXTENSION *e = CertFindExtension("2.5.29.37", c->info.cExtension, c->info.rgExtension);
        if (e) { *out = e->Value.pbData; *len = e->Value.cbData; return 1; }
    }
    if (!(flags & 0x2)) {                                    /* not EXT_ONLY */
        prop *p = prop_get(c, CERT_ENHKEY_USAGE_PROP_ID);
        if (p) { *out = p->data; *len = p->len; *from_prop = 1; return 1; }
    }
    return 0;
}

EXPORT BOOL CertGetEnhancedKeyUsage(const CERT_CONTEXT *cc, DWORD flags, CERT_ENHKEY_USAGE *u, DWORD *len)
{
    if (!cc || !len) { SetLastError(E_INVALIDARG_); return FALSE; }
    BYTE *d;
    DWORD dl;
    int fp;
    store_lock();
    int have = eku_der(ctx_from(cc), flags, &d, &dl, &fp);
    BYTE *copy = NULL;
    if (have) {
        copy = heap_alloc(dl ? dl : 1);
        if (copy) memcpy(copy, d, dl);
    }
    store_unlock();
    char oids[32][64];
    DWORD n = 0, strbytes = 0;
    if (have && copy) {
        der in = { copy, dl };
        der_el seq, o;
        if (der_expect(&in, 0x30, &seq)) {
            der s = seq.val;
            while (n < 32 && der_expect(&s, 0x06, &o)) {
                int k = der_oid_str(o.val, oids[n], 64);
                if (k >= 0) { strbytes += (DWORD)k + 1; n++; }
            }
        }
    }
    heap_free(copy);
    DWORD need = sizeof *u + n * sizeof(char *) + strbytes;
    if (!u) { *len = need; return TRUE; }
    if (*len < need) { *len = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    *len = need;
    u->cUsageIdentifier = n;
    u->rgpszUsageIdentifier = n ? (char **)(u + 1) : NULL;
    char *w = (char *)(u + 1) + n * sizeof(char *);
    for (DWORD i = 0; i < n; i++) {
        DWORD k = (DWORD)strlen(oids[i]) + 1;
        memcpy(w, oids[i], k);
        u->rgpszUsageIdentifier[i] = w;
        w += k;
    }
    if (!have) SetLastError(CRYPT_E_NOT_FOUND);              /* valid for every usage */
    return TRUE;
}

EXPORT BOOL CertGetIntendedKeyUsage(DWORD enc, const CERT_INFO *ci, BYTE *out, DWORD cb)
{
    (void)enc;
    if (!ci) { SetLastError(E_INVALIDARG_); return FALSE; }
    CERT_EXTENSION *e = CertFindExtension("2.5.29.15", ci->cExtension, ci->rgExtension);
    if (!e) { SetLastError(0); return FALSE; }
    der in = { e->Value.pbData, e->Value.cbData };
    der_el bits;
    if (!der_expect(&in, 0x03, &bits) || !bits.val.n) { SetLastError(CRYPT_E_ASN1_BADTAG); return FALSE; }
    memset(out, 0, cb);
    DWORD n = bits.val.n - 1 < cb ? bits.val.n - 1 : cb;
    memcpy(out, bits.val.p + 1, n);
    return TRUE;
}

/* ---- names ---- */
static DWORD w_to_a_out(const WCHAR *w, DWORD wn, char *out, DWORD cap)
{
    int n = WideCharToMultiByte(0, 0, w, (int)wn, NULL, 0, NULL, NULL);
    if (!out || !cap) return (DWORD)n;
    if ((DWORD)n > cap) { WideCharToMultiByte(0, 0, w, (int)wn, out, (int)cap, NULL, NULL); out[cap - 1] = 0; return cap; }
    WideCharToMultiByte(0, 0, w, (int)wn, out, n, NULL, NULL);
    return (DWORD)n;
}

EXPORT DWORD CertNameToStrW(DWORD enc, const CERT_NAME_BLOB *name, DWORD type, WCHAR *out, DWORD cap)
{
    (void)enc;
    DWORD n = name_to_str(name, type, out, cap);
    return out && cap ? (n < cap ? n : cap) : n;
}

EXPORT DWORD CertNameToStrA(DWORD enc, const CERT_NAME_BLOB *name, DWORD type, char *out, DWORD cap)
{
    (void)enc;
    DWORD n = name_to_str(name, type, NULL, 0);
    WCHAR *w = heap_alloc(n * 2);
    if (!w) return 0;
    name_to_str(name, type, w, n);
    DWORD r = w_to_a_out(w, n, out, cap);
    heap_free(w);
    return r;
}

/* the first general name of one kind in a SubjectAltName/IssuerAltName */
static int alt_name(const CERT_INFO *ci, int issuer, BYTE choice, WCHAR *out, DWORD cap)
{
    CERT_EXTENSION *e = CertFindExtension(issuer ? "2.5.29.18" : "2.5.29.17", ci->cExtension, ci->rgExtension);
    if (!e) e = CertFindExtension(issuer ? "2.5.29.8" : "2.5.29.7", ci->cExtension, ci->rgExtension);
    if (!e) return -1;
    der in = { e->Value.pbData, e->Value.cbData };
    der_el seq, g;
    if (!der_expect(&in, 0x30, &seq)) return -1;
    der s = seq.val;
    while (der_next(&s, &g)) {
        if ((g.tag & 0x1F) != choice) continue;
        der_el as = g;
        as.tag = 0x16;                                      /* IA5String contents */
        return der_string(&as, out, cap);
    }
    return -1;
}

static int copy_w(const WCHAR *s, int n, WCHAR *out, DWORD cap)
{
    if (out && cap) {
        DWORD k = (DWORD)n < cap - 1 ? (DWORD)n : cap - 1;
        memcpy(out, s, k * 2);
        out[k] = 0;
    }
    return n;
}

static int simple_display(const CERT_INFO *ci, int issuer, WCHAR *out, DWORD cap)
{
    const CERT_NAME_BLOB *nm = issuer ? &ci->Issuer : &ci->Subject;
    static const char *const order[] = { "2.5.4.3", "2.5.4.11", "2.5.4.10", "1.2.840.113549.1.9.1" };
    for (unsigned i = 0; i < 4; i++) {
        int n = name_attr(nm, order[i], out, cap);
        if (n >= 0) return n;
    }
    int n = alt_name(ci, issuer, 1, out, cap);               /* rfc822Name */
    if (n >= 0) return n;
    /* the first attribute of all */
    WCHAR tmp[512];
    DWORD k = name_to_str(nm, 1 /* SIMPLE */, tmp, 512);
    DWORD end = 0;
    while (end + 1 < k && !(tmp[end] == ',' && tmp[end + 1] == ' ')) end++;
    if (k <= 1) return 0;
    return copy_w(tmp, (int)(end < k - 1 ? end : k - 1), out, cap);
}

#define CERT_NAME_EMAIL_TYPE          1
#define CERT_NAME_RDN_TYPE            2
#define CERT_NAME_ATTR_TYPE           3
#define CERT_NAME_SIMPLE_DISPLAY_TYPE 4
#define CERT_NAME_FRIENDLY_DISPLAY_TYPE 5
#define CERT_NAME_DNS_TYPE            6
#define CERT_NAME_URL_TYPE            7
#define CERT_NAME_UPN_TYPE            8

EXPORT DWORD CertGetNameStringW(const CERT_CONTEXT *cc, DWORD type, DWORD flags, void *para, WCHAR *out, DWORD cap)
{
    if (!cc) return 0;
    const CERT_INFO *ci = cc->pCertInfo;
    int issuer = flags & 1;
    const CERT_NAME_BLOB *nm = issuer ? &ci->Issuer : &ci->Subject;
    WCHAR buf[1024];
    int n = -1;
    switch (type) {
    case CERT_NAME_EMAIL_TYPE:
        n = alt_name(ci, issuer, 1, buf, 1024);
        if (n < 0) n = name_attr(nm, "1.2.840.113549.1.9.1", buf, 1024);
        break;
    case CERT_NAME_RDN_TYPE:
        n = (int)name_to_str(nm, para ? *(DWORD *)para : 1, buf, 1024) - 1;
        break;
    case CERT_NAME_ATTR_TYPE:
        if (para) n = name_attr(nm, para, buf, 1024);
        break;
    case CERT_NAME_FRIENDLY_DISPLAY_TYPE: {
        DWORD len = sizeof buf;
        if (!issuer && CertGetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, buf, &len) && len >= 2) {
            n = (int)wcslen(buf);
            break;
        }
    }   /* fall through */
    case CERT_NAME_SIMPLE_DISPLAY_TYPE:
        n = simple_display(ci, issuer, buf, 1024);
        break;
    case CERT_NAME_DNS_TYPE:
        n = alt_name(ci, issuer, 2, buf, 1024);
        if (n < 0) n = name_attr(nm, "2.5.4.3", buf, 1024);
        break;
    case CERT_NAME_URL_TYPE:
        n = alt_name(ci, issuer, 6, buf, 1024);
        break;
    case CERT_NAME_UPN_TYPE:
        break;
    }
    if (n < 0) n = 0;
    if (n > 1023) n = 1023;
    buf[n] = 0;
    if (!out || !cap) return (DWORD)n + 1;
    DWORD k = (DWORD)n + 1 <= cap ? (DWORD)n + 1 : cap;
    memcpy(out, buf, (k - 1) * 2);
    out[k - 1] = 0;
    return k;
}

EXPORT DWORD CertGetNameStringA(const CERT_CONTEXT *cc, DWORD type, DWORD flags, void *para, char *out, DWORD cap)
{
    WCHAR buf[1024];
    DWORD n = CertGetNameStringW(cc, type, flags, para, buf, 1024);
    return w_to_a_out(buf, n, out, cap);
}

/* ---- finding ---- */
typedef struct { DWORD cbData; BYTE *pbData; } hash_blob;

static int wcs_isub(const WCHAR *hay, const WCHAR *needle)
{
    if (!*needle) return 1;
    for (; *hay; hay++) {
        const WCHAR *h = hay, *n = needle;
        while (*h && *n && c32_up(*h) == c32_up(*n)) { h++; n++; }
        if (!*n) return 1;
    }
    return 0;
}

static int matches(const CERT_CONTEXT *cc, DWORD type, const void *para)
{
    const CERT_INFO *ci = cc->pCertInfo;
    BYTE h[64];
    DWORD hl;
    switch (type) {
    case 0: return 1;                                        /* CERT_FIND_ANY */
    case 0x10000: case 0x40000: case 0xF0000: {              /* SHA1_HASH, MD5_HASH, KEY_IDENTIFIER */
        const hash_blob *b = para;
        DWORD id = type == 0x10000 ? CERT_SHA1_HASH_PROP_ID : type == 0x40000 ? CERT_MD5_HASH_PROP_ID : CERT_KEY_IDENTIFIER_PROP_ID;
        hl = sizeof h;
        return b && CertGetCertificateContextProperty(cc, id, h, &hl) && hl == b->cbData && !memcmp(h, b->pbData, hl);
    }
    case 0x20007: case 0x20004: {                            /* SUBJECT_NAME, ISSUER_NAME */
        const CERT_NAME_BLOB *n = para;
        return n && CertCompareCertificateName(0, type == 0x20007 ? &ci->Subject : &ci->Issuer, n);
    }
    case 0x70007: case 0x70004: case 0x80007: case 0x80004: { /* SUBJECT/ISSUER_STR_A/W */
        WCHAR want[512], have[1024];
        if (!para) return 0;
        if (type >> 16 == 7) MultiByteToWideChar(0, 0, para, -1, want, 512);
        else { DWORD k = (DWORD)wcslen(para); if (k > 511) k = 511; memcpy(want, para, k * 2); want[k] = 0; }
        const CERT_NAME_BLOB *n = (type & 0xFF) == 7 ? &ci->Subject : &ci->Issuer;
        name_to_str(n, 1, have, 1024);
        if (wcs_isub(have, want)) return 1;
        name_to_str(n, 3, have, 1024);
        return wcs_isub(have, want);
    }
    case 0x60000: {                                          /* PUBLIC_KEY */
        const CERT_PUBLIC_KEY_INFO *k = para;
        return k && CertComparePublicKeyInfo(0, &ci->SubjectPublicKeyInfo, k);
    }
    case 0xB0000: {                                          /* SUBJECT_CERT: issuer + serial */
        const CERT_INFO *o = para;
        return o && CertCompareCertificate(0, ci, o);
    }
    case 0xC0000: {                                          /* ISSUER_OF */
        const CERT_CONTEXT *o = para;
        return o && CertCompareCertificateName(0, &ci->Subject, &o->pCertInfo->Issuer);
    }
    case 0xD0000: {                                          /* EXISTING */
        const CERT_CONTEXT *o = para;
        return o && o->cbCertEncoded == cc->cbCertEncoded && !memcmp(o->pbCertEncoded, cc->pbCertEncoded, cc->cbCertEncoded);
    }
    case 0x50000: {                                          /* PROPERTY */
        DWORD len = 0;
        return para && CertGetCertificateContextProperty(cc, *(const DWORD *)para, NULL, &len);
    }
    case 0x150000: {                                         /* HAS_PRIVATE_KEY */
        DWORD len = 0;
        return CertGetCertificateContextProperty(cc, CERT_KEY_PROV_INFO_PROP_ID, NULL, &len);
    }
    case 0xA0000: {                                          /* ENHKEY_USAGE: every OID asked */
        const CERT_ENHKEY_USAGE *want = para;
        DWORD len = 0;
        if (!want || !want->cUsageIdentifier) return 1;
        if (!CertGetEnhancedKeyUsage(cc, 0, NULL, &len)) return 0;
        CERT_ENHKEY_USAGE *u = heap_alloc(len);
        if (!u) return 0;
        int ok = CertGetEnhancedKeyUsage(cc, 0, u, &len);
        if (ok && u->cUsageIdentifier)
            for (DWORD i = 0; ok && i < want->cUsageIdentifier; i++) {
                int f = 0;
                for (DWORD j = 0; j < u->cUsageIdentifier; j++) if (!c32_strcmp(u->rgpszUsageIdentifier[j], want->rgpszUsageIdentifier[i])) f = 1;
                ok = f;
            }
        heap_free(u);
        return ok;
    }
    }
    return 0;
}

EXPORT const CERT_CONTEXT *CertFindCertificateInStore(void *h, DWORD enc, DWORD flags, DWORD type, const void *para,
                                                      const CERT_CONTEXT *prev)
{
    (void)enc; (void)flags;
    store *s = get_store(h);
    if (!s) { SetLastError(E_INVALIDARG_); return NULL; }
    c_ctx *c = prev ? ctx_from(prev) : NULL;
    while ((c = store_enum(s, c))) if (matches(&c->pub, type, para)) return &c->pub;
    SetLastError(CRYPT_E_NOT_FOUND);
    return NULL;
}

EXPORT const CERT_CONTEXT *CertGetSubjectCertificateFromStore(void *h, DWORD enc, const CERT_INFO *id)
{
    return CertFindCertificateInStore(h, enc, 0, 0xB0000, id, NULL);
}

EXPORT const CERT_CONTEXT *CertGetIssuerCertificateFromStore(void *h, const CERT_CONTEXT *subject,
                                                             const CERT_CONTEXT *prev, DWORD *flags)
{
    if (flags) *flags = 0;
    return CertFindCertificateInStore(h, 0, 0, 0xC0000, subject, prev);
}

/* ---- the host's trusted roots ---- */
static BYTE  *roots_der;
static DWORD *roots_len;
static DWORD  roots_n;
static LONG   roots_state;                                    /* 0 not loaded, 1 loading, 2 done */

static char *read_file(const WCHAR *path, DWORD *len)
{
    HANDLE f = CreateFileW(path, 0x80000000 /* GENERIC_READ */, 1, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
    if (f == (HANDLE)(LONG_PTR)-1) return NULL;
    DWORD n = GetFileSize(f, NULL), got = 0;
    char *b = n && n < 64 * 1024 * 1024 ? heap_alloc(n + 1) : NULL;
    if (b && (!ReadFile(f, b, n, &got, NULL) || got != n)) { heap_free(b); b = NULL; }
    CloseHandle(f);
    if (b) { b[n] = 0; *len = n; }
    return b;
}

static void parse_roots(void)
{
    static const WCHAR *const bundles[] = {
        u"Z:\\etc\\ssl\\certs\\ca-certificates.crt",        /* Debian, Ubuntu, Arch, CachyOS */
        u"Z:\\etc\\pki\\tls\\certs\\ca-bundle.crt",          /* Fedora, RHEL */
        u"Z:\\etc\\ssl\\ca-bundle.pem",                      /* openSUSE */
        u"Z:\\etc\\ssl\\cert.pem",                           /* Alpine, Void */
    };
    char *pem = NULL;
    DWORD len = 0;
    for (unsigned i = 0; !pem && i < sizeof bundles / sizeof *bundles; i++) pem = read_file(bundles[i], &len);
    if (!pem) return;
    static const char begin[] = "-----BEGIN CERTIFICATE-----", end[] = "-----END CERTIFICATE-----";
    DWORD count = 0;
    for (char *p = pem; (p = strstr_(p, begin)); p += sizeof begin - 1) count++;
    roots_der = heap_alloc(len);
    roots_len = heap_alloc((count ? count : 1) * sizeof *roots_len);
    if (!roots_der || !roots_len) { heap_free(pem); return; }
    DWORD at = 0;
    for (char *p = pem; (p = strstr_(p, begin)) && roots_n < count;) {
        p += sizeof begin - 1;
        char *e = strstr_(p, end);
        if (!e) break;
        int n = b64_decode(p, (DWORD)(e - p), roots_der + at, NULL);
        if (n > 0) { roots_len[roots_n++] = (DWORD)n; at += (DWORD)n; }
        p = e + sizeof end - 1;
    }
    heap_free(pem);
}

void load_host_roots(store *s)
{
    if (__atomic_load_n(&roots_state, __ATOMIC_ACQUIRE) != 2) {
        LONG z = 0;
        if (__atomic_compare_exchange_n(&roots_state, &z, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            parse_roots();
            __atomic_store_n(&roots_state, 2, __ATOMIC_RELEASE);
        } else while (__atomic_load_n(&roots_state, __ATOMIC_ACQUIRE) != 2) NtYieldExecution();
    }
    DWORD at = 0;
    for (DWORD i = 0; i < roots_n; i++) {
        int added;
        c_ctx *c = ctx_add(s, roots_der + at, roots_len[i], 2 /* USE_EXISTING */, &added);
        if (c) ctx_release(c);
        at += roots_len[i];
    }
}
