/* acl.c - security descriptors, ACLs and SDDL (phase 9a).
 *
 * Descriptors and ACLs are built in the real Windows formats, so programs
 * can create, inspect and pass them around (to CreateFile, named pipes,
 * RegSetKeySecurity...). Nothing enforces them: see security.c for the
 * single-user model. SDDL covers what programs write by hand: owner,
 * group, DACL/SACL flags, allow/deny/audit/mandatory-label ACEs, the
 * two-letter SID aliases and rights, hex masks and S-1-... SIDs.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wb/ntdllapi.h"
#include "wb/wintypes.h"

#define ADV __attribute__((used))

#define ERROR_ALLOTTED_SPACE_EXCEEDED 1344
#define ERROR_INVALID_SID             1337
#define ERROR_INVALID_ACL             1336
#define ERROR_INVALID_SECURITY_DESCR  1338
#define ERROR_UNKNOWN_REVISION        1305
#define ERROR_NONE_MAPPED             1332

#define SE_OWNER_DEFAULTED 0x0001
#define SE_GROUP_DEFAULTED 0x0002
#define SE_DACL_PRESENT    0x0004
#define SE_DACL_DEFAULTED  0x0008
#define SE_SACL_PRESENT    0x0010
#define SE_SACL_DEFAULTED  0x0020
#define SE_DACL_AUTO_INHERIT_REQ 0x0100
#define SE_SACL_AUTO_INHERIT_REQ 0x0200
#define SE_DACL_AUTO_INHERITED 0x0400
#define SE_SACL_AUTO_INHERITED 0x0800
#define SE_DACL_PROTECTED  0x1000
#define SE_SACL_PROTECTED  0x2000
#define SE_SELF_RELATIVE   0x8000

__declspec(dllimport) void   SetLastError(DWORD);
__declspec(dllimport) HLOCAL LocalAlloc(UINT, SIZE_T);
__declspec(dllimport) HLOCAL LocalFree(HLOCAL);

void  *memcpy(void *d, const void *s, size_t n);
void  *memset(void *d, int c, size_t n);

typedef struct { BYTE Revision, SubAuthorityCount, IdentifierAuthority[6]; DWORD SubAuthority[1]; } SID;
typedef struct { BYTE AclRevision, Sbz1; WORD AclSize, AceCount, Sbz2; } ACL;
typedef struct { BYTE AceType, AceFlags; WORD AceSize; } ACE_HEADER;
typedef struct { BYTE Revision, Sbz1; WORD Control; SID *Owner, *Group; ACL *Sacl, *Dacl; } SD_ABS;
typedef struct { BYTE Revision, Sbz1; WORD Control; DWORD Owner, Group, Sacl, Dacl; } SD_REL;

static DWORD sid_len(const SID *s) { return 8 + 4u * s->SubAuthorityCount; }

ADV BOOL IsValidSid(SID *s)
{
    return s && s->Revision == 1 && s->SubAuthorityCount <= 15;
}

ADV BOOL EqualSid(SID *a, SID *b)
{
    if (!IsValidSid(a) || !IsValidSid(b)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    SetLastError(ERROR_SUCCESS);
    DWORD n = sid_len(a);
    if (n != sid_len(b)) return FALSE;
    const BYTE *p = (const BYTE *)a, *q = (const BYTE *)b;
    for (DWORD i = 0; i < n; i++) if (p[i] != q[i]) return FALSE;
    return TRUE;
}

/* ---------------- ACLs ---------------- */

ADV BOOL InitializeAcl(ACL *acl, DWORD len, DWORD rev)
{
    if (rev < 2 || rev > 4) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (len < sizeof(ACL)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (len > 0xFFFF) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    acl->AclRevision = (BYTE)rev;
    acl->Sbz1 = 0;
    acl->AclSize = (WORD)(len & ~3u);
    acl->AceCount = 0;
    acl->Sbz2 = 0;
    return TRUE;
}

/* first free byte after the ACEs, or NULL if the ACL is malformed */
static BYTE *acl_end(ACL *acl)
{
    BYTE *p = (BYTE *)(acl + 1), *lim = (BYTE *)acl + acl->AclSize;
    for (WORD i = 0; i < acl->AceCount; i++) {
        ACE_HEADER *h = (ACE_HEADER *)p;
        if (p + sizeof *h > lim || h->AceSize < sizeof *h || p + h->AceSize > lim) return NULL;
        p += h->AceSize;
    }
    return p;
}

static BOOL add_ace(ACL *acl, DWORD rev, BYTE type, BYTE flags, DWORD mask, SID *sid)
{
    if (!acl || acl->AclRevision < 2 || acl->AclRevision > 4) { SetLastError(ERROR_INVALID_ACL); return FALSE; }
    if (!IsValidSid(sid)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    BYTE *p = acl_end(acl);
    if (!p) { SetLastError(ERROR_INVALID_ACL); return FALSE; }
    DWORD size = 8 + sid_len(sid);
    if (p + size > (BYTE *)acl + acl->AclSize) { SetLastError(ERROR_ALLOTTED_SPACE_EXCEEDED); return FALSE; }
    ACE_HEADER *h = (ACE_HEADER *)p;
    h->AceType = type;
    h->AceFlags = flags;
    h->AceSize = (WORD)size;
    *(DWORD *)(p + 4) = mask;
    memcpy(p + 8, sid, sid_len(sid));
    acl->AceCount++;
    if (rev > acl->AclRevision) acl->AclRevision = (BYTE)rev;
    return TRUE;
}

ADV BOOL AddAccessAllowedAce(ACL *acl, DWORD rev, DWORD mask, SID *sid)
{
    return add_ace(acl, rev, 0, 0, mask, sid);
}

ADV BOOL AddAccessAllowedAceEx(ACL *acl, DWORD rev, DWORD flags, DWORD mask, SID *sid)
{
    return add_ace(acl, rev, 0, (BYTE)flags, mask, sid);
}

ADV BOOL AddAccessDeniedAce(ACL *acl, DWORD rev, DWORD mask, SID *sid)
{
    return add_ace(acl, rev, 1, 0, mask, sid);
}

ADV BOOL AddAccessDeniedAceEx(ACL *acl, DWORD rev, DWORD flags, DWORD mask, SID *sid)
{
    return add_ace(acl, rev, 1, (BYTE)flags, mask, sid);
}

ADV BOOL IsValidAcl(ACL *acl)
{
    return acl && acl->AclRevision >= 2 && acl->AclRevision <= 4 && acl_end(acl) != NULL;
}

ADV BOOL GetAce(ACL *acl, DWORD index, LPVOID *ace)
{
    if (!acl || index >= acl->AceCount) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *p = (BYTE *)(acl + 1);
    for (DWORD i = 0; i < index; i++) p += ((ACE_HEADER *)p)->AceSize;
    *ace = p;
    return TRUE;
}

/* ---------------- absolute security descriptors ---------------- */

ADV BOOL InitializeSecurityDescriptor(SD_ABS *sd, DWORD rev)
{
    if (rev != 1) { SetLastError(ERROR_UNKNOWN_REVISION); return FALSE; }
    memset(sd, 0, sizeof *sd);
    sd->Revision = 1;
    return TRUE;
}

static BOOL sd_absolute(SD_ABS *sd)
{
    if (!sd || sd->Revision != 1) { SetLastError(ERROR_UNKNOWN_REVISION); return FALSE; }
    if (sd->Control & SE_SELF_RELATIVE) { SetLastError(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    return TRUE;
}

ADV BOOL SetSecurityDescriptorDacl(SD_ABS *sd, BOOL present, ACL *dacl, BOOL defaulted)
{
    if (!sd_absolute(sd)) return FALSE;
    sd->Control &= (WORD)~(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
    if (present) {
        sd->Control |= SE_DACL_PRESENT;
        if (defaulted) sd->Control |= SE_DACL_DEFAULTED;
        sd->Dacl = dacl;
    } else {
        sd->Dacl = NULL;
    }
    return TRUE;
}

ADV BOOL SetSecurityDescriptorSacl(SD_ABS *sd, BOOL present, ACL *sacl, BOOL defaulted)
{
    if (!sd_absolute(sd)) return FALSE;
    sd->Control &= (WORD)~(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
    if (present) {
        sd->Control |= SE_SACL_PRESENT;
        if (defaulted) sd->Control |= SE_SACL_DEFAULTED;
        sd->Sacl = sacl;
    } else {
        sd->Sacl = NULL;
    }
    return TRUE;
}

ADV BOOL SetSecurityDescriptorOwner(SD_ABS *sd, SID *owner, BOOL defaulted)
{
    if (!sd_absolute(sd)) return FALSE;
    sd->Owner = owner;
    sd->Control = (WORD)((sd->Control & ~SE_OWNER_DEFAULTED) | (defaulted ? SE_OWNER_DEFAULTED : 0));
    return TRUE;
}

ADV BOOL SetSecurityDescriptorGroup(SD_ABS *sd, SID *group, BOOL defaulted)
{
    if (!sd_absolute(sd)) return FALSE;
    sd->Group = group;
    sd->Control = (WORD)((sd->Control & ~SE_GROUP_DEFAULTED) | (defaulted ? SE_GROUP_DEFAULTED : 0));
    return TRUE;
}

/* fields of either form */
static void sd_parts(const void *p, WORD *control, SID **owner, SID **group, ACL **sacl, ACL **dacl)
{
    const SD_ABS *a = p;
    if (a->Control & SE_SELF_RELATIVE) {
        const SD_REL *r = p;
        BYTE *b = (BYTE *)p;
        *owner = r->Owner ? (SID *)(b + r->Owner) : NULL;
        *group = r->Group ? (SID *)(b + r->Group) : NULL;
        *sacl = r->Sacl ? (ACL *)(b + r->Sacl) : NULL;
        *dacl = r->Dacl ? (ACL *)(b + r->Dacl) : NULL;
    } else {
        *owner = a->Owner; *group = a->Group; *sacl = a->Sacl; *dacl = a->Dacl;
    }
    *control = a->Control;
}

ADV BOOL IsValidSecurityDescriptor(void *sd)
{
    if (!sd || ((SD_ABS *)sd)->Revision != 1) { SetLastError(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    return TRUE;
}

ADV BOOL GetSecurityDescriptorDacl(void *sd, BOOL *present, ACL **dacl, BOOL *defaulted)
{
    WORD c; SID *o, *g; ACL *s, *d;
    if (!IsValidSecurityDescriptor(sd)) return FALSE;
    sd_parts(sd, &c, &o, &g, &s, &d);
    *present = (c & SE_DACL_PRESENT) != 0;
    if (*present) { *dacl = d; *defaulted = (c & SE_DACL_DEFAULTED) != 0; }
    return TRUE;
}

ADV BOOL GetSecurityDescriptorOwner(void *sd, SID **owner, BOOL *defaulted)
{
    WORD c; SID *o, *g; ACL *s, *d;
    if (!IsValidSecurityDescriptor(sd)) return FALSE;
    sd_parts(sd, &c, &o, &g, &s, &d);
    *owner = o;
    *defaulted = (c & SE_OWNER_DEFAULTED) != 0;
    return TRUE;
}

ADV BOOL GetSecurityDescriptorGroup(void *sd, SID **group, BOOL *defaulted)
{
    WORD c; SID *o, *g; ACL *s, *d;
    if (!IsValidSecurityDescriptor(sd)) return FALSE;
    sd_parts(sd, &c, &o, &g, &s, &d);
    *group = g;
    *defaulted = (c & SE_GROUP_DEFAULTED) != 0;
    return TRUE;
}

ADV DWORD GetSecurityDescriptorLength(void *sd)
{
    WORD c; SID *o, *g; ACL *s, *d;
    sd_parts(sd, &c, &o, &g, &s, &d);
    DWORD n = (c & SE_SELF_RELATIVE) ? sizeof(SD_REL) : sizeof(SD_ABS);
    if (o) n += sid_len(o);
    if (g) n += sid_len(g);
    if (s && (c & SE_SACL_PRESENT)) n += s->AclSize;
    if (d && (c & SE_DACL_PRESENT)) n += d->AclSize;
    return n;
}

/* self-relative copy in LocalAlloc memory */
static SD_REL *make_relative(WORD control, SID *owner, SID *group, ACL *sacl, ACL *dacl, ULONG *size)
{
    DWORD n = sizeof(SD_REL);
    if (sacl) n += sacl->AclSize;
    if (dacl) n += dacl->AclSize;
    if (owner) n += sid_len(owner);
    if (group) n += sid_len(group);
    BYTE *b = LocalAlloc(0x40, n);
    if (!b) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    SD_REL *r = (SD_REL *)b;
    r->Revision = 1;
    r->Control = (WORD)(control | SE_SELF_RELATIVE);
    DWORD off = sizeof(SD_REL);
    if (sacl) { memcpy(b + off, sacl, sacl->AclSize); r->Sacl = off; off += sacl->AclSize; }
    if (dacl) { memcpy(b + off, dacl, dacl->AclSize); r->Dacl = off; off += dacl->AclSize; }
    if (owner) { memcpy(b + off, owner, sid_len(owner)); r->Owner = off; off += sid_len(owner); }
    if (group) { memcpy(b + off, group, sid_len(group)); r->Group = off; off += sid_len(group); }
    if (size) *size = n;
    return r;
}

ADV BOOL MakeSelfRelativeSD(void *abs, void *rel, DWORD *len)
{
    WORD c; SID *o, *g; ACL *s, *d;
    if (!IsValidSecurityDescriptor(abs)) return FALSE;
    sd_parts(abs, &c, &o, &g, &s, &d);
    ULONG n;
    SD_REL *tmp = make_relative(c, o, g, (c & SE_SACL_PRESENT) ? s : NULL, (c & SE_DACL_PRESENT) ? d : NULL, &n);
    if (!tmp) return FALSE;
    BOOL ok = *len >= n;
    if (ok) memcpy(rel, tmp, n);
    else SetLastError(ERROR_INSUFFICIENT_BUFFER);
    *len = n;
    LocalFree(tmp);
    return ok;
}

/* ---------------- SDDL ---------------- */

typedef struct { char code[3]; BYTE auth; BYTE count; DWORD sub[2]; } sid_alias;
static const sid_alias aliases[] = {
    { "WD", 1, 1, { 0 } },          { "CO", 3, 1, { 0 } },          { "CG", 3, 1, { 1 } },
    { "OW", 3, 1, { 4 } },          { "NU", 5, 1, { 2 } },          { "IU", 5, 1, { 4 } },
    { "SU", 5, 1, { 6 } },          { "AN", 5, 1, { 7 } },          { "PS", 5, 1, { 10 } },
    { "AU", 5, 1, { 11 } },         { "RC", 5, 1, { 12 } },         { "SY", 5, 1, { 18 } },
    { "LS", 5, 1, { 19 } },         { "NS", 5, 1, { 20 } },         { "WR", 5, 1, { 33 } },
    { "BA", 5, 2, { 32, 544 } },    { "BU", 5, 2, { 32, 545 } },    { "BG", 5, 2, { 32, 546 } },
    { "PU", 5, 2, { 32, 547 } },    { "AO", 5, 2, { 32, 548 } },    { "SO", 5, 2, { 32, 549 } },
    { "PO", 5, 2, { 32, 550 } },    { "BO", 5, 2, { 32, 551 } },    { "RE", 5, 2, { 32, 552 } },
    { "RU", 5, 2, { 32, 554 } },    { "RD", 5, 2, { 32, 555 } },    { "NO", 5, 2, { 32, 556 } },
    { "MU", 5, 2, { 32, 558 } },    { "LU", 5, 2, { 32, 559 } },    { "IS", 5, 2, { 32, 568 } },
    { "AC", 15, 2, { 2, 1 } },      { "LW", 16, 1, { 0x1000 } },    { "ME", 16, 1, { 0x2000 } },
    { "MP", 16, 1, { 0x2100 } },    { "HI", 16, 1, { 0x3000 } },    { "SI", 16, 1, { 0x4000 } },
};

static const struct { char code[3]; DWORD mask; } rights[] = {
    { "GA", 0x10000000 }, { "GR", 0x80000000 }, { "GW", 0x40000000 }, { "GX", 0x20000000 },
    { "RC", 0x00020000 }, { "SD", 0x00010000 }, { "WD", 0x00040000 }, { "WO", 0x00080000 },
    { "RP", 0x00000010 }, { "WP", 0x00000020 }, { "CC", 0x00000001 }, { "DC", 0x00000002 },
    { "LC", 0x00000004 }, { "SW", 0x00000008 }, { "LO", 0x00000080 }, { "DT", 0x00000040 },
    { "CR", 0x00000100 }, { "FA", 0x001F01FF }, { "FR", 0x00120089 }, { "FW", 0x00120116 },
    { "FX", 0x001200A0 }, { "KA", 0x000F003F }, { "KR", 0x00020019 }, { "KW", 0x00020006 },
    { "KX", 0x00020019 }, { "NR", 0x00000001 }, { "NW", 0x00000002 }, { "NX", 0x00000004 },
};

static const struct { char code[3]; BYTE flag; } ace_flags[] = {
    { "OI", 0x01 }, { "CI", 0x02 }, { "NP", 0x04 }, { "IO", 0x08 }, { "ID", 0x10 }, { "SA", 0x40 }, { "FA", 0x80 },
};

static WCHAR up(WCHAR c) { return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c; }
static int is2(const WCHAR *s, const char *code) { return up(s[0]) == (WCHAR)code[0] && up(s[1]) == (WCHAR)code[1]; }

/* a SID at *s into out (room for 15 subauthorities); advances *s */
static BOOL parse_sid(const WCHAR **s, BYTE *out)
{
    const WCHAR *p = *s;
    SID *sid = (SID *)out;
    if (up(p[0]) == 'S' && p[1] == '-') {
        p += 2;
        uint64_t v[17];
        int n = 0;
        while (n < 17) {
            if (*p < '0' || *p > '9') return FALSE;
            uint64_t x = 0;
            while (*p >= '0' && *p <= '9') x = x * 10 + (uint64_t)(*p++ - '0');
            v[n++] = x;
            if (*p != '-') break;
            p++;
        }
        if (n < 3 || v[0] != 1) return FALSE;
        sid->Revision = 1;
        sid->SubAuthorityCount = (BYTE)(n - 2);
        for (int i = 0; i < 6; i++) sid->IdentifierAuthority[i] = (BYTE)(v[1] >> (8 * (5 - i)));
        for (int i = 2; i < n; i++) sid->SubAuthority[i - 2] = (DWORD)v[i];
        *s = p;
        return TRUE;
    }
    for (unsigned i = 0; i < sizeof aliases / sizeof aliases[0]; i++) {
        if (!is2(p, aliases[i].code)) continue;
        sid->Revision = 1;
        sid->SubAuthorityCount = aliases[i].count;
        memset(sid->IdentifierAuthority, 0, 6);
        sid->IdentifierAuthority[5] = aliases[i].auth;
        for (int k = 0; k < aliases[i].count; k++) sid->SubAuthority[k] = aliases[i].sub[k];
        *s = p + 2;
        return TRUE;
    }
    return FALSE;
}

static BOOL parse_hex(const WCHAR **s, DWORD *out)
{
    const WCHAR *p = *s;
    DWORD v = 0;
    int digits = 0;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        for (;; p++, digits++) {
            WCHAR c = up(*p);
            if (c >= '0' && c <= '9') v = v * 16 + (DWORD)(c - '0');
            else if (c >= 'A' && c <= 'F') v = v * 16 + (DWORD)(c - 'A' + 10);
            else break;
        }
    } else {
        for (; *p >= '0' && *p <= '9'; p++, digits++) v = v * 10 + (DWORD)(*p - '0');
    }
    if (!digits) return FALSE;
    *s = p;
    *out = v;
    return TRUE;
}

/* builds an ACL from "(...)(...)" into acl (cap bytes); *s points at the first '(' */
static BOOL parse_aces(const WCHAR **s, ACL *acl, DWORD cap)
{
    const WCHAR *p = *s;
    if (!InitializeAcl(acl, cap, 2)) return FALSE;
    while (*p == '(') {
        p++;
        BYTE type;
        if (is2(p, "AU")) { type = 2; p += 2; }
        else if (is2(p, "AL")) { type = 3; p += 2; }
        else if (is2(p, "ML")) { type = 0x11; p += 2; }
        else if (up(*p) == 'A' && p[1] == ';') { type = 0; p++; }
        else if (up(*p) == 'D' && p[1] == ';') { type = 1; p++; }
        else return FALSE;
        if (*p++ != ';') return FALSE;
        BYTE flags = 0;
        while (*p && *p != ';') {
            unsigned i;
            for (i = 0; i < sizeof ace_flags / sizeof ace_flags[0]; i++)
                if (is2(p, ace_flags[i].code)) { flags |= ace_flags[i].flag; p += 2; break; }
            if (i == sizeof ace_flags / sizeof ace_flags[0]) return FALSE;
        }
        if (*p++ != ';') return FALSE;
        DWORD mask = 0;
        if (*p >= '0' && *p <= '9') {
            if (!parse_hex(&p, &mask)) return FALSE;
        } else {
            while (*p && *p != ';') {
                unsigned i;
                for (i = 0; i < sizeof rights / sizeof rights[0]; i++)
                    if (is2(p, rights[i].code)) { mask |= rights[i].mask; p += 2; break; }
                if (i == sizeof rights / sizeof rights[0]) return FALSE;
            }
        }
        if (*p++ != ';') return FALSE;
        if (*p != ';') return FALSE;                 /* object GUIDs: object ACEs are not supported */
        p++;
        if (*p != ';') return FALSE;
        p++;
        BYTE sid[8 + 4 * 15];
        if (!parse_sid(&p, sid)) return FALSE;
        while (*p && *p != ')') p++;                 /* resource attributes, if any */
        if (*p++ != ')') return FALSE;
        if (!add_ace(acl, 2, type, flags, mask, (SID *)sid)) return FALSE;
    }
    acl->AclSize = (WORD)((BYTE *)acl_end(acl) - (BYTE *)acl);
    *s = p;
    return TRUE;
}

#define SDDL_ACL_MAX 4096

static BOOL sddl_to_sd(const WCHAR *str, SD_REL **out, ULONG *size)
{
    BYTE owner[8 + 4 * 15], group[8 + 4 * 15];
    BOOL has_owner = FALSE, has_group = FALSE;
    ACL *dacl = NULL, *sacl = NULL;
    WORD control = 0;
    BOOL ok = TRUE;
    const WCHAR *p = str;
    while (ok && *p) {
        while (*p == ' ') p++;
        if (!*p) break;
        WCHAR k = up(*p);
        if (p[1] != ':') { ok = FALSE; break; }
        p += 2;
        if (k == 'O') ok = has_owner = parse_sid(&p, owner);
        else if (k == 'G') ok = has_group = parse_sid(&p, group);
        else if (k == 'D' || k == 'S') {
            BOOL is_d = k == 'D';
            WORD present = is_d ? SE_DACL_PRESENT : SE_SACL_PRESENT;
            control |= present;
            BOOL null_acl = FALSE;
            while (*p && *p != '(' && p[1] != ':') {
                if (up(*p) == 'P') { control |= is_d ? SE_DACL_PROTECTED : SE_SACL_PROTECTED; p++; }
                else if (is2(p, "AI")) { control |= is_d ? SE_DACL_AUTO_INHERITED : SE_SACL_AUTO_INHERITED; p += 2; }
                else if (is2(p, "AR")) { control |= is_d ? SE_DACL_AUTO_INHERIT_REQ : SE_SACL_AUTO_INHERIT_REQ; p += 2; }
                else if (is2(p, "NO")) {
                    static const char na[] = "NO_ACCESS_CONTROL";
                    for (unsigned i = 0; i < sizeof na - 1; i++) if (up(p[i]) != (WCHAR)na[i]) { ok = FALSE; break; }
                    if (!ok) break;
                    p += sizeof na - 1;
                    null_acl = TRUE;
                } else { ok = FALSE; break; }
            }
            if (!ok) break;
            if (null_acl) continue;                  /* present, NULL: everyone may do anything */
            ACL *acl = LocalAlloc(0, SDDL_ACL_MAX);
            if (!acl) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (is_d) dacl = acl; else sacl = acl;
            ok = parse_aces(&p, acl, SDDL_ACL_MAX);
        } else ok = FALSE;
    }
    if (ok) {
        *out = make_relative(control, has_owner ? (SID *)owner : NULL, has_group ? (SID *)group : NULL, sacl, dacl, size);
        ok = *out != NULL;
    } else {
        SetLastError(ERROR_INVALID_PARAMETER);
    }
    if (dacl) LocalFree(dacl);
    if (sacl) LocalFree(sacl);
    return ok;
}

ADV BOOL ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR str, DWORD rev, void **sd, ULONG *size)
{
    if (!str || !sd) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rev != 1) { SetLastError(ERROR_UNKNOWN_REVISION); return FALSE; }
    SD_REL *r;
    if (!sddl_to_sd(str, &r, size)) return FALSE;
    *sd = r;
    return TRUE;
}

ADV BOOL ConvertStringSecurityDescriptorToSecurityDescriptorA(LPCSTR str, DWORD rev, void **sd, ULONG *size)
{
    if (!str) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n = 0;
    while (str[n]) n++;
    WCHAR *w = LocalAlloc(0, (n + 1) * sizeof(WCHAR));
    if (!w) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (DWORD i = 0; i <= n; i++) w[i] = (WCHAR)(unsigned char)str[i];   /* SDDL is ASCII */
    BOOL r = ConvertStringSecurityDescriptorToSecurityDescriptorW(w, rev, sd, size);
    LocalFree(w);
    return r;
}

ADV BOOL ConvertStringSidToSidW(LPCWSTR str, void **sid)
{
    BYTE tmp[8 + 4 * 15];
    const WCHAR *p = str;
    if (!str || !sid || !parse_sid(&p, tmp) || *p) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    DWORD n = sid_len((SID *)tmp);
    void *out = LocalAlloc(0, n);
    if (!out) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(out, tmp, n);
    *sid = out;
    return TRUE;
}

/* ---------------- explicit access (aclapi) ---------------- */

typedef struct {
    LPVOID pMultipleTrustee;
    int    MultipleTrusteeOperation, TrusteeForm, TrusteeType;
    LPWSTR ptstrName;
} TRUSTEE_W;

typedef struct {
    DWORD     grfAccessPermissions;
    int       grfAccessMode;
    DWORD     grfInheritance;
    TRUSTEE_W Trustee;
} EXPLICIT_ACCESS_W;

enum { TRUSTEE_IS_SID = 0, TRUSTEE_IS_NAME = 1 };
enum { GRANT_ACCESS = 1, SET_ACCESS = 2, DENY_ACCESS = 3, REVOKE_ACCESS = 4 };

ADV void BuildExplicitAccessWithNameW(EXPLICIT_ACCESS_W *ea, LPWSTR name, DWORD perms, int mode, DWORD inherit)
{
    ea->grfAccessPermissions = perms;
    ea->grfAccessMode = mode;
    ea->grfInheritance = inherit;
    ea->Trustee.pMultipleTrustee = NULL;
    ea->Trustee.MultipleTrusteeOperation = 0;
    ea->Trustee.TrusteeForm = TRUSTEE_IS_NAME;
    ea->Trustee.TrusteeType = 0;
    ea->Trustee.ptstrName = name;
}

static int name_is(const WCHAR *a, const char *b)
{
    for (;; a++, b++) {
        if (up(*a) != up((WCHAR)(unsigned char)*b)) return 0;
        if (!*a) return 1;
    }
}

/* the SID of a trustee, into out */
static BOOL trustee_sid(const TRUSTEE_W *t, BYTE *out)
{
    if (t->TrusteeForm == TRUSTEE_IS_SID) {
        SID *s = (SID *)t->ptstrName;
        if (!IsValidSid(s)) return FALSE;
        memcpy(out, s, sid_len(s));
        return TRUE;
    }
    if (t->TrusteeForm != TRUSTEE_IS_NAME || !t->ptstrName) return FALSE;
    const WCHAR *n = t->ptstrName;
    static const WCHAR user[] = u"S-1-5-21-1000-1000-1000-1001";       /* security.c's only user */
    static const WCHAR everyone[] = u"WD", system[] = u"SY", admins[] = u"BA", users[] = u"BU";
    const WCHAR *sddl = NULL;
    if (name_is(n, "CURRENT_USER")) sddl = user;
    else if (name_is(n, "Everyone")) sddl = everyone;
    else if (name_is(n, "SYSTEM") || name_is(n, "NT AUTHORITY\\SYSTEM")) sddl = system;
    else if (name_is(n, "Administrators") || name_is(n, "BUILTIN\\Administrators")) sddl = admins;
    else if (name_is(n, "Users") || name_is(n, "BUILTIN\\Users")) sddl = users;
    else return FALSE;
    return parse_sid(&sddl, out);
}

ADV DWORD BuildSecurityDescriptorW(TRUSTEE_W *owner, TRUSTEE_W *group, ULONG naccess, EXPLICIT_ACCESS_W *access,
                                   ULONG naudit, EXPLICIT_ACCESS_W *audit, void *old, ULONG *size, void **out)
{
    (void)naudit; (void)audit;
    if (old) return ERROR_CALL_NOT_IMPLEMENTED;
    if (!size || !out) return ERROR_INVALID_PARAMETER;
    BYTE o[8 + 4 * 15], g[8 + 4 * 15], sid[8 + 4 * 15];
    if (owner && !trustee_sid(owner, o)) return ERROR_NONE_MAPPED;
    if (group && !trustee_sid(group, g)) return ERROR_NONE_MAPPED;
    ACL *dacl = LocalAlloc(0, SDDL_ACL_MAX);
    if (!dacl) return ERROR_NOT_ENOUGH_MEMORY;
    InitializeAcl(dacl, SDDL_ACL_MAX, 2);
    DWORD err = ERROR_SUCCESS;
    for (ULONG pass = 0; pass < 2 && !err; pass++) {          /* denies first, like the ACL editor */
        for (ULONG i = 0; i < naccess && !err; i++) {
            int mode = access[i].grfAccessMode;
            if (mode == REVOKE_ACCESS || (mode == DENY_ACCESS) != (pass == 0)) continue;
            if (!trustee_sid(&access[i].Trustee, sid)) { err = ERROR_NONE_MAPPED; break; }
            if (!add_ace(dacl, 2, mode == DENY_ACCESS ? 1 : 0, (BYTE)(access[i].grfInheritance & 0x1F),
                         access[i].grfAccessPermissions, (SID *)sid))
                err = ERROR_ALLOTTED_SPACE_EXCEEDED;
        }
    }
    if (!err) {
        dacl->AclSize = (WORD)((BYTE *)acl_end(dacl) - (BYTE *)dacl);
        void *r = make_relative(SE_DACL_PRESENT, owner ? (SID *)o : NULL, group ? (SID *)g : NULL, NULL, dacl, size);
        if (!r) err = ERROR_NOT_ENOUGH_MEMORY;
        else *out = r;
    }
    LocalFree(dacl);
    return err;
}

/* a new ACL: the ACEs of old, then the entries (denies first) */
ADV DWORD SetEntriesInAclW(ULONG n, EXPLICIT_ACCESS_W *entries, ACL *old, ACL **out)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    ACL *acl = LocalAlloc(0, SDDL_ACL_MAX);
    if (!acl) return ERROR_NOT_ENOUGH_MEMORY;
    InitializeAcl(acl, SDDL_ACL_MAX, 2);
    BYTE sid[8 + 4 * 15];
    DWORD err = ERROR_SUCCESS;
    for (ULONG pass = 0; pass < 2 && !err; pass++)
        for (ULONG i = 0; i < n && !err; i++) {
            int mode = entries[i].grfAccessMode;
            if (mode == REVOKE_ACCESS || (mode == DENY_ACCESS) != (pass == 0)) continue;
            if (!trustee_sid(&entries[i].Trustee, sid)) { err = ERROR_NONE_MAPPED; break; }
            if (!add_ace(acl, 2, mode == DENY_ACCESS ? 1 : 0, (BYTE)(entries[i].grfInheritance & 0x1F),
                         entries[i].grfAccessPermissions, (SID *)sid))
                err = ERROR_ALLOTTED_SPACE_EXCEEDED;
        }
    if (!err && old) {
        BYTE *src = (BYTE *)(old + 1), *dst = acl_end(acl);
        for (WORD i = 0; i < old->AceCount; i++) {
            WORD sz = *(WORD *)(src + 2);
            if ((DWORD)(dst - (BYTE *)acl) + sz > SDDL_ACL_MAX) { err = ERROR_ALLOTTED_SPACE_EXCEEDED; break; }
            memcpy(dst, src, sz);
            dst += sz; src += sz;
            acl->AceCount++;
        }
    }
    if (err) { LocalFree(acl); return err; }
    acl->AclSize = (WORD)((BYTE *)acl_end(acl) - (BYTE *)acl);
    *out = acl;
    return ERROR_SUCCESS;
}

ADV BOOL GetSecurityDescriptorControl(void *sd, WORD *control, DWORD *rev)
{
    if (!sd || !control || !rev) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *rev = ((BYTE *)sd)[0];
    *control = *(WORD *)((BYTE *)sd + 2);
    return TRUE;
}

ADV BOOL GetSecurityDescriptorSacl(void *sd, BOOL *present, ACL **sacl, BOOL *defaulted)
{
    WORD control;
    SID *o, *g;
    ACL *s, *d;
    sd_parts(sd, &control, &o, &g, &s, &d);
    *present = (control & SE_SACL_PRESENT) != 0;
    *sacl = *present ? s : NULL;
    *defaulted = (control & SE_SACL_DEFAULTED) != 0;
    return TRUE;
}

/* mandatory label ACE (type 0x11) */
ADV BOOL AddMandatoryAce(ACL *acl, DWORD rev, DWORD flags, DWORD policy, SID *label)
{
    return add_ace(acl, rev, 0x11, (BYTE)flags, policy, label);
}

ADV BOOL ConvertSidToStringSidW(SID *sid, LPWSTR *out)
{
    if (!sid || !out || !IsValidSid(sid)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    WCHAR buf[8 + 16 * 11], *p = buf;
    uint64_t auth = 0;
    for (int i = 0; i < 6; i++) auth = auth << 8 | sid->IdentifierAuthority[i];
    *p++ = 'S'; *p++ = '-'; *p++ = '1';
    uint64_t vals[16];
    int nv = 0;
    vals[nv++] = auth;
    for (int i = 0; i < sid->SubAuthorityCount; i++) vals[nv++] = sid->SubAuthority[i];
    for (int i = 0; i < nv; i++) {
        WCHAR d[24];
        int k = 0;
        uint64_t v = vals[i];
        do { d[k++] = (WCHAR)('0' + v % 10); v /= 10; } while (v);
        *p++ = '-';
        while (k) *p++ = d[--k];
    }
    *p++ = 0;
    WCHAR *r = LocalAlloc(0, (SIZE_T)(p - buf) * sizeof(WCHAR));
    if (!r) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(r, buf, (SIZE_T)(p - buf) * sizeof(WCHAR));
    *out = r;
    return TRUE;
}

/* ---------------- ANSI wrappers ---------------- */

__declspec(dllimport) int MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) int WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
DWORD GetNamedSecurityInfoW(LPCWSTR, int, DWORD, void **, void **, LPVOID *, LPVOID *, LPVOID *);
BOOL  LookupAccountSidW(LPCWSTR, void *, LPWSTR, LPDWORD, LPWSTR, LPDWORD, int *);

ADV DWORD GetNamedSecurityInfoA(LPCSTR name, int type, DWORD info, void **owner, void **group,
                                LPVOID *dacl, LPVOID *sacl, LPVOID *sd)
{
    if (!name) return ERROR_INVALID_PARAMETER;
    int n = MultiByteToWideChar(0, 0, name, -1, NULL, 0);
    WCHAR *w = LocalAlloc(0, (SIZE_T)n * sizeof(WCHAR));
    if (!w) return ERROR_NOT_ENOUGH_MEMORY;
    MultiByteToWideChar(0, 0, name, -1, w, n);
    DWORD r = GetNamedSecurityInfoW(w, type, info, owner, group, dacl, sacl, sd);
    LocalFree(w);
    return r;
}

ADV BOOL LookupAccountSidA(LPCSTR system, void *sid, LPSTR name, LPDWORD name_len,
                           LPSTR domain, LPDWORD domain_len, int *use)
{
    (void)system;
    WCHAR nw[256], dw[256];
    DWORD nl = 256, dl = 256;
    if (!LookupAccountSidW(NULL, sid, nw, &nl, dw, &dl, use)) return FALSE;
    int na = WideCharToMultiByte(0, 0, nw, -1, NULL, 0, NULL, NULL);
    int da = WideCharToMultiByte(0, 0, dw, -1, NULL, 0, NULL, NULL);
    if (*name_len < (DWORD)na || *domain_len < (DWORD)da) {
        *name_len = (DWORD)na;
        *domain_len = (DWORD)da;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    WideCharToMultiByte(0, 0, nw, -1, name, na, NULL, NULL);
    WideCharToMultiByte(0, 0, dw, -1, domain, da, NULL, NULL);
    *name_len = (DWORD)na - 1;
    *domain_len = (DWORD)da - 1;
    return TRUE;
}

/* deepseek-harness fork: the ANSI form (Node's libuv uses it for pipe ACLs).
 * The structs differ only in ptstrName's type; names become UTF-16 copies. */
ADV DWORD SetEntriesInAclA(ULONG n, EXPLICIT_ACCESS_W *entries, ACL *old, ACL **out)
{
    if (n && !entries) return ERROR_INVALID_PARAMETER;
    EXPLICIT_ACCESS_W *w = n ? LocalAlloc(0, n * sizeof *w) : NULL;
    if (n && !w) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD err = ERROR_SUCCESS;
    for (ULONG i = 0; i < n; i++) {
        w[i] = entries[i];
        if (entries[i].Trustee.TrusteeForm == TRUSTEE_IS_NAME && entries[i].Trustee.ptstrName) {
            const char *a = (const char *)entries[i].Trustee.ptstrName;
            int len = MultiByteToWideChar(0, 0, a, -1, NULL, 0);
            WCHAR *name = len > 0 ? LocalAlloc(0, len * sizeof(WCHAR)) : NULL;
            if (!name) { err = ERROR_NOT_ENOUGH_MEMORY; n = i; break; }
            MultiByteToWideChar(0, 0, a, -1, name, len);
            w[i].Trustee.ptstrName = name;
        }
    }
    if (!err) err = SetEntriesInAclW(n, w, old, out);
    for (ULONG i = 0; i < n; i++)
        if (w[i].Trustee.ptstrName != entries[i].Trustee.ptstrName) LocalFree(w[i].Trustee.ptstrName);
    LocalFree(w);
    return err;
}
