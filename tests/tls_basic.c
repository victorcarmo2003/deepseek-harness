/* tls_basic.c - phase 8d: CNG hashes and random numbers, the legacy
 * CryptoAPI provider, base64, DPAPI, the credential manager, the ROOT
 * store, PKCS#12 import and a Schannel TLS 1.2 handshake between a client
 * and a server context in this process, with messages both ways.
 * Output must match tests/expected/tls_basic.out.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define SECURITY_WIN32
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wincred.h>
#include <security.h>
#include <schannel.h>
#include "testlib.h"
#include "tls_basic_pfx.h"

TESTLIB_CRT

#ifndef BCRYPT_SHA256_ALG_HANDLE                  /* Windows 10 pseudo-handle, not in older mingw headers */
#define BCRYPT_SHA256_ALG_HANDLE ((BCRYPT_ALG_HANDLE)(ULONG_PTR)0x00000041)
#endif

static const BYTE cert_sha1[20] = {
    0x62,0x3c,0x72,0x79,0x01,0x82,0x0c,0xa7,0xa8,0x17,0x6a,0x64,0xd1,0x06,0x6c,0x37,0x61,0x6f,0x2b,0x22 };

static int t_memeq(const void *a, const void *b, DWORD n)
{
    const BYTE *p = a, *q = b;
    while (n--) if (*p++ != *q++) return 0;
    return 1;
}

static int t_streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

static int hex_eq(const BYTE *p, DWORD n, const char *hex)
{
    static const char hx[] = "0123456789abcdef";
    for (DWORD i = 0; i < n; i++)
        if (hex[2 * i] != hx[p[i] >> 4] || hex[2 * i + 1] != hx[p[i] & 15]) return 0;
    return hex[2 * n] == 0;
}

static void test_cng(void)
{
    BYTE out[32];
    NTSTATUS st = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (BYTE *)"abc", 3, out, 32);
    t_check(st == 0 && hex_eq(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "BCryptHash SHA256(abc)", (ULONG)st);

    BCRYPT_ALG_HANDLE alg;
    st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    t_check(st == 0, "BCryptOpenAlgorithmProvider HMAC SHA256", (ULONG)st);
    DWORD len = 0, got = 0;
    st = BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (BYTE *)&len, 4, &got, 0);
    t_check(st == 0 && len == 32 && got == 4, "BCRYPT_HASH_LENGTH 32", len);
    BCRYPT_HASH_HANDLE h;
    st = BCryptCreateHash(alg, &h, NULL, 0, (BYTE *)"Jefe", 4, 0);
    t_check(st == 0, "BCryptCreateHash with key", (ULONG)st);
    BCryptHashData(h, (BYTE *)"what do ya ", 11, 0);
    BCRYPT_HASH_HANDLE h2;
    st = BCryptDuplicateHash(h, &h2, NULL, 0, 0);
    t_check(st == 0, "BCryptDuplicateHash", (ULONG)st);
    BCryptHashData(h, (BYTE *)"want for nothing?", 17, 0);
    BCryptHashData(h2, (BYTE *)"want for nothing?", 17, 0);
    BCryptFinishHash(h, out, 32, 0);
    t_check(hex_eq(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), "HMAC-SHA256 RFC 4231 case 2", 0);
    BYTE out2[32];
    st = BCryptFinishHash(h2, out2, 20, 0);
    t_check(st == (NTSTATUS)0xC000000D, "BCryptFinishHash with a short buffer fails", (ULONG)st);
    BCryptFinishHash(h2, out2, 32, 0);
    t_check(t_memeq(out, out2, 32), "duplicate hash gives the same value", 0);
    BCryptDestroyHash(h);
    BCryptDestroyHash(h2);
    BCryptCloseAlgorithmProvider(alg, 0);

    BYTE r1[32] = { 0 }, r2[32] = { 0 };
    st = BCryptGenRandom(NULL, r1, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    BCryptGenRandom(NULL, r2, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    t_check(st == 0 && !t_memeq(r1, r2, 32), "BCryptGenRandom gives fresh bytes", (ULONG)st);
    st = BCryptOpenAlgorithmProvider(&alg, L"NOT-AN-ALGORITHM", NULL, 0);
    t_check(st == (NTSTATUS)0xC0000225, "unknown algorithm is STATUS_NOT_FOUND", (ULONG)st);
}

static void test_capi(void)
{
    HCRYPTPROV prov;
    BOOL ok = CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    t_check(ok, "CryptAcquireContext VERIFYCONTEXT", GetLastError());
    HCRYPTHASH h;
    ok = CryptCreateHash(prov, CALG_MD5, 0, 0, &h);
    t_check(ok, "CryptCreateHash MD5", GetLastError());
    CryptHashData(h, (BYTE *)"abc", 3, 0);
    BYTE v[16];
    DWORD n = sizeof v;
    ok = CryptGetHashParam(h, HP_HASHVAL, v, &n, 0);
    t_check(ok && n == 16 && hex_eq(v, 16, "900150983cd24fb0d6963f7d28e17f72"), "MD5(abc)", n);
    ok = CryptHashData(h, (BYTE *)"x", 1, 0);
    t_check(!ok && GetLastError() == (DWORD)NTE_BAD_HASH_STATE, "hashing after the value is read fails", GetLastError());
    CryptDestroyHash(h);
    BYTE r[16] = { 0 }, z[16] = { 0 };
    ok = CryptGenRandom(prov, 16, r);
    t_check(ok && !t_memeq(r, z, 16), "CryptGenRandom", GetLastError());
    CryptReleaseContext(prov, 0);
}

static void test_base64(void)
{
    char buf[64];
    DWORD n = sizeof buf;
    BOOL ok = CryptBinaryToStringA((const BYTE *)"hello", 5, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, buf, &n);
    t_check(ok && n == 8 && t_streq(buf, "aGVsbG8="), "CryptBinaryToStringA base64", n);
    BYTE bin[16];
    DWORD bn = sizeof bin;
    ok = CryptStringToBinaryA("aGVsbG8=", 0, CRYPT_STRING_BASE64, bin, &bn, NULL, NULL);
    t_check(ok && bn == 5 && t_memeq(bin, "hello", 5), "CryptStringToBinaryA base64", bn);
    bn = sizeof bin;
    ok = CryptStringToBinaryA("68 65 6c 6c 6f", 0, CRYPT_STRING_HEX, bin, &bn, NULL, NULL);
    t_check(ok && bn == 5 && t_memeq(bin, "hello", 5), "CryptStringToBinaryA hex", bn);
}

static void test_dpapi(void)
{
    DATA_BLOB in = { 11, (BYTE *)"secret data" }, ent = { 4, (BYTE *)"salt" }, bad = { 4, (BYTE *)"SALT" }, out, back;
    BOOL ok = CryptProtectData(&in, L"desc", &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out);
    t_check(ok && out.cbData > in.cbData, "CryptProtectData", GetLastError());
    LPWSTR desc = NULL;
    ok = CryptUnprotectData(&out, &desc, &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back);
    t_check(ok && back.cbData == 11 && t_memeq(back.pbData, "secret data", 11), "CryptUnprotectData round trip", GetLastError());
    t_check(desc && desc[0] == 'd' && desc[3] == 'c' && !desc[4], "description comes back", 0);
    if (ok) LocalFree(back.pbData);
    LocalFree(desc);
    ok = CryptUnprotectData(&out, NULL, &bad, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back);
    t_check(!ok, "wrong entropy is refused", 0);
    LocalFree(out.pbData);

    BYTE mem[32];
    for (int i = 0; i < 32; i++) mem[i] = (BYTE)i;
    ok = CryptProtectMemory(mem, 32, CRYPTPROTECTMEMORY_SAME_PROCESS);
    int changed = mem[5] != 5 || mem[20] != 20;
    ok = ok && CryptUnprotectMemory(mem, 32, CRYPTPROTECTMEMORY_SAME_PROCESS);
    int same = 1;
    for (int i = 0; i < 32; i++) same &= mem[i] == i;
    t_check(ok && changed && same, "CryptProtectMemory round trip", 0);
}

static void test_cred(void)
{
    static WCHAR target[] = L"WinBridgeTest/tls_basic";
    CREDENTIALW c = { 0 };
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = target;
    c.CredentialBlob = (BYTE *)"token-123";
    c.CredentialBlobSize = 9;
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.UserName = (WCHAR *)L"someone";
    BOOL ok = CredWriteW(&c, 0);
    t_check(ok, "CredWriteW", GetLastError());
    PCREDENTIALW r = NULL;
    ok = CredReadW(L"winbridgetest/TLS_BASIC", CRED_TYPE_GENERIC, 0, &r);
    t_check(ok && r->CredentialBlobSize == 9 && t_memeq(r->CredentialBlob, "token-123", 9) && r->UserName && r->UserName[0] == 's',
            "CredReadW, target case-insensitive", GetLastError());
    if (ok) CredFree(r);
    DWORD count = 0;
    PCREDENTIALW *all = NULL;
    ok = CredEnumerateW(L"WinBridgeTest/*", 0, &count, &all);
    t_check(ok && count == 1, "CredEnumerateW with a filter", count);
    if (ok) CredFree(all);
    ok = CredDeleteW(target, CRED_TYPE_GENERIC, 0);
    t_check(ok, "CredDeleteW", GetLastError());
    ok = CredReadW(target, CRED_TYPE_GENERIC, 0, &r);
    t_check(!ok && GetLastError() == ERROR_NOT_FOUND, "deleted credential is gone", GetLastError());
}

static void test_root(void)
{
    HCERTSTORE s = CertOpenSystemStoreW(0, L"ROOT");
    t_check(s != NULL, "CertOpenSystemStore ROOT", GetLastError());
    DWORD n = 0;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(s, c))) n++;
    t_check(n >= 10, "ROOT store has trusted roots", n);

    /* Chromium puts "ROOT" from several locations in one collection: the same
     * store twice must still enumerate each certificate once, and end */
    HCERTSTORE col = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE r2 = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
    BOOL added = col && r2 && CertAddStoreToCollection(col, s, 0, 0) && CertAddStoreToCollection(col, r2, 0, 0);
    t_check(added, "collection with ROOT twice", GetLastError());
    DWORD m = 0;
    c = NULL;
    while (added && m <= 2 * n && (c = CertEnumCertificatesInStore(col, c))) m++;
    if (c) CertFreeCertificateContext(c);
    t_check(m == n, "collection enumerates a repeated store once", m);
    if (r2) CertCloseStore(r2, 0);
    if (col) CertCloseStore(col, 0);
    CertCloseStore(s, 0);
}

/* ---- Schannel ---- */
typedef struct { BYTE buf[32768]; DWORD len; } queue;

static void q_push(queue *q, const void *p, DWORD n)
{
    if (q->len + n > sizeof q->buf) return;
    memcpy(q->buf + q->len, p, n);
    q->len += n;
}

static void q_take(queue *q, DWORD n)          /* drop the first n bytes */
{
    for (DWORD i = n; i < q->len; i++) q->buf[i - n] = q->buf[i];
    q->len -= n;
}

static queue to_server, to_client;
static CtxtHandle cctx, sctx;
static int chave, shave;

/* one call of ISC or ASC on the bytes waiting for that side */
static SECURITY_STATUS hs_step(CredHandle *cred, int server, queue *in, queue *out)
{
    SecBuffer ib[2] = { { in->len, SECBUFFER_TOKEN, in->buf }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBuffer ob[1] = { { 0, SECBUFFER_TOKEN, NULL } };
    SecBufferDesc id = { SECBUFFER_VERSION, 2, ib }, od = { SECBUFFER_VERSION, 1, ob };
    ULONG attrs;
    SECURITY_STATUS st;
    int first = server ? !shave : !chave;
    if (server)
        st = AcceptSecurityContext(cred, shave ? &sctx : NULL, &id,
                                   ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                                   ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM, 0, &sctx, &od, &attrs, NULL);
    else
        st = InitializeSecurityContextW(cred, chave ? &cctx : NULL, (SEC_WCHAR *)L"localhost",
                                        ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                        ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM, 0, 0, chave ? &id : NULL, 0,
                                        &cctx, &od, &attrs, NULL);
    if (st == SEC_E_INCOMPLETE_MESSAGE) return st;
    if (server) shave = 1; else chave = 1;
    if (ob[0].cbBuffer && ob[0].pvBuffer) q_push(out, ob[0].pvBuffer, ob[0].cbBuffer);
    if (ob[0].pvBuffer) FreeContextBuffer(ob[0].pvBuffer);
    if ((st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) && !(first && !server)) {
        DWORD extra = ib[1].BufferType == SECBUFFER_EXTRA ? ib[1].cbBuffer : 0;
        q_take(in, in->len - extra);
    }
    return st;
}

static int seal(CtxtHandle *ctx, const char *msg, DWORD n, queue *out)
{
    SecPkgContext_StreamSizes sz;
    if (QueryContextAttributesW(ctx, SECPKG_ATTR_STREAM_SIZES, &sz) != SEC_E_OK) return 0;
    static BYTE rec[1024];
    memcpy(rec + sz.cbHeader, msg, n);
    SecBuffer b[4] = { { sz.cbHeader, SECBUFFER_STREAM_HEADER, rec }, { n, SECBUFFER_DATA, rec + sz.cbHeader },
                       { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + sz.cbHeader + n }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    if (EncryptMessage(ctx, 0, &d, 0) != SEC_E_OK) return 0;
    q_push(out, rec, b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer);
    return 1;
}

static int unseal(CtxtHandle *ctx, queue *in, char *msg, DWORD *n)
{
    SecBuffer b[4] = { { in->len, SECBUFFER_DATA, in->buf }, { 0, SECBUFFER_EMPTY, NULL },
                       { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    SECURITY_STATUS st = DecryptMessage(ctx, &d, 0, NULL);
    if (st != SEC_E_OK) return 0;
    *n = 0;
    DWORD extra = 0;
    for (int i = 0; i < 4; i++) {
        if (b[i].BufferType == SECBUFFER_DATA) { memcpy(msg, b[i].pvBuffer, b[i].cbBuffer); *n = b[i].cbBuffer; }
        if (b[i].BufferType == SECBUFFER_EXTRA) extra = b[i].cbBuffer;
    }
    q_take(in, in->len - extra);
    return 1;
}

static void test_schannel(void)
{
    CRYPT_DATA_BLOB pfx = { sizeof pfx_data, (BYTE *)pfx_data };
    t_check(PFXIsPFXBlob(&pfx), "PFXIsPFXBlob", 0);
    t_check(!PFXVerifyPassword(&pfx, L"nope", 0), "PFXVerifyPassword refuses a wrong password", 0);
    HCERTSTORE bad = PFXImportCertStore(&pfx, L"nope", 0);
    t_check(!bad, "PFXImportCertStore with a wrong password fails", 0);
    HCERTSTORE st = PFXImportCertStore(&pfx, L"wbtest", 0);
    t_check(st != NULL, "PFXImportCertStore", GetLastError());
    if (!st) return;
    PCCERT_CONTEXT cert = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL);
    t_check(cert != NULL, "imported certificate has a private key", GetLastError());
    if (!cert) { CertCloseStore(st, 0); return; }
    BYTE h[20];
    DWORD hl = 20;
    BOOL ok = CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, h, &hl);
    t_check(ok && hl == 20 && t_memeq(h, cert_sha1, 20), "certificate SHA1 hash", hl);
    WCHAR cn[64];
    DWORD cl = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, cn, 64);
    t_check(cl == 10 && cn[0] == 'l' && cn[7] == 's', "CertGetNameString is localhost", cl);

    SCHANNEL_CRED sc = { 0 }, cc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    cc.dwVersion = SCHANNEL_CRED_VERSION;
    cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    CredHandle scred, ccred;
    SECURITY_STATUS s = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, NULL);
    t_check(s == SEC_E_OK, "AcquireCredentialsHandle server", (ULONG)s);
    s = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, NULL);
    t_check(s == SEC_E_OK, "AcquireCredentialsHandle client", (ULONG)s);

    SECURITY_STATUS cs = hs_step(&ccred, 0, &to_client, &to_server), ss = SEC_I_CONTINUE_NEEDED;
    int rounds = 0;
    while ((cs == SEC_I_CONTINUE_NEEDED || ss == SEC_I_CONTINUE_NEEDED) && rounds++ < 20) {
        if (to_server.len && ss != SEC_E_OK) ss = hs_step(&scred, 1, &to_server, &to_client);
        if (ss != SEC_E_OK && ss != SEC_I_CONTINUE_NEEDED && ss != SEC_E_INCOMPLETE_MESSAGE) break;
        if (to_client.len && cs != SEC_E_OK) cs = hs_step(&ccred, 0, &to_client, &to_server);
        if (cs != SEC_E_OK && cs != SEC_I_CONTINUE_NEEDED && cs != SEC_E_INCOMPLETE_MESSAGE) break;
    }
    t_check(cs == SEC_E_OK && ss == SEC_E_OK, "TLS handshake completes", (ULONG)(cs != SEC_E_OK ? cs : ss));
    if (cs == SEC_E_OK && ss == SEC_E_OK) {
        SecPkgContext_ConnectionInfo ci;
        s = QueryContextAttributesW(&cctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
        t_check(s == SEC_E_OK && ci.dwProtocol == SP_PROT_TLS1_2_CLIENT, "negotiated TLS 1.2", ci.dwProtocol);
        SecPkgContext_StreamSizes sz;
        s = QueryContextAttributesW(&cctx, SECPKG_ATTR_STREAM_SIZES, &sz);
        t_check(s == SEC_E_OK && sz.cbHeader >= 5 && sz.cbMaximumMessage == 16384 && sz.cBuffers == 4, "stream sizes", sz.cbHeader);
        PCCERT_CONTEXT remote = NULL;
        s = QueryContextAttributesW(&cctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote);
        hl = 20;
        t_check(s == SEC_E_OK && remote && CertGetCertificateContextProperty(remote, CERT_SHA1_HASH_PROP_ID, h, &hl)
                && t_memeq(h, cert_sha1, 20), "client sees the server certificate", (ULONG)s);
        if (remote) CertFreeCertificateContext(remote);

        char msg[64];
        DWORD n = 0;
        ok = seal(&cctx, "ping from client", 16, &to_server) && unseal(&sctx, &to_server, msg, &n);
        t_check(ok && n == 16 && t_memeq(msg, "ping from client", 16), "client to server message", n);
        ok = seal(&sctx, "pong", 4, &to_client) && seal(&sctx, "pong again", 10, &to_client) && unseal(&cctx, &to_client, msg, &n);
        t_check(ok && n == 4 && t_memeq(msg, "pong", 4) && to_client.len > 0, "first of two records, the second left over", n);
        ok = unseal(&cctx, &to_client, msg, &n);
        t_check(ok && n == 10 && t_memeq(msg, "pong again", 10) && to_client.len == 0, "second record", n);

        /* half a record: SEC_E_INCOMPLETE_MESSAGE */
        seal(&cctx, "split", 5, &to_server);
        DWORD full = to_server.len;
        SecBuffer b[4] = { { 3, SECBUFFER_DATA, to_server.buf }, { 0, SECBUFFER_EMPTY, NULL },
                           { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        s = DecryptMessage(&sctx, &d, 0, NULL);
        t_check(s == SEC_E_INCOMPLETE_MESSAGE, "partial record is incomplete", (ULONG)s);
        ok = unseal(&sctx, &to_server, msg, &n);
        t_check(ok && full > 5 && n == 5 && t_memeq(msg, "split", 5), "whole record decrypts", n);
    }
    DeleteSecurityContext(&cctx);
    DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&ccred);
    FreeCredentialsHandle(&scred);

    /* Windows persists the imported key in a CSP container: remove it */
    DWORD kl = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &kl) && kl) {
        static BYTE kb[1024];
        CRYPT_KEY_PROV_INFO *ki = (CRYPT_KEY_PROV_INFO *)kb;
        if (kl <= sizeof kb && CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kb, &kl) && ki->dwProvType) {
            HCRYPTPROV p;
            CryptAcquireContextW(&p, ki->pwszContainerName, ki->pwszProvName, ki->dwProvType, CRYPT_DELETEKEYSET);
        }
    }
    CertFreeCertificateContext(cert);
    CertCloseStore(st, 0);
}

void start(void)
{
    test_cng();
    test_capi();
    test_base64();
    test_dpapi();
    test_cred();
    test_root();
    test_schannel();
    t_out(t_failures ? "tls_basic: FAILED\n" : "tls_basic: all passed\n");
    ExitProcess(t_failures != 0);
}
