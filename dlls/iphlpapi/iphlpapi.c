/* iphlpapi.c - the IP helper: adapters, addresses, routes, interface
 * LUIDs and ICMP echo, from the host's view of its interfaces
 * (NtWbNetInfo, src/wbcore/netinfo.c). Interface identity on Windows is a
 * LUID (type + index) and a GUID; here both derive from the Linux index
 * and name, so they stay stable across runs.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define WB_MINIDLL_MAIN
#include "wb/minidll.h"
#include "wb/afd.h"

#define NO_ERROR                  0
#define ERROR_NOT_SUPPORTED       50
#define ERROR_INVALID_PARAMETER   87
#define ERROR_BUFFER_OVERFLOW     111
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_NO_DATA             232
#define ERROR_IO_PENDING          997
#define ERROR_NOT_FOUND           1168
#define ERROR_OUTOFMEMORY         14
#define ERROR_INVALID_HANDLE      6
#define AF_UNSPEC 0
#define AF_INET   2
#define AF_INET6  23
#define CP_UTF8   65001

typedef struct { void *lpSockaddr; int iSockaddrLength; } SOCKET_ADDRESS;

/* ---- the host's interfaces ---- */

static BYTE *get_ifs(ULONG *count, wb_net_if **ifs)
{
    ULONG need = 0;
    NtWbNetInfo(WB_NET_INTERFACES, NULL, 0, NULL, 0, &need);
    for (int tries = 0; tries < 4 && need; tries++) {
        BYTE *buf = heap_alloc(need);
        if (!buf) return NULL;
        NTSTATUS st = NtWbNetInfo(WB_NET_INTERFACES, NULL, 0, buf, need, &need);
        if (NT_SUCCESS(st)) { *count = *(ULONG *)buf; *ifs = (wb_net_if *)(buf + 8); return buf; }
        heap_free(buf);
        if (st != STATUS_BUFFER_TOO_SMALL) break;
    }
    return NULL;
}

static uint64_t if_luid(const wb_net_if *i) { return ((uint64_t)i->type << 48) | ((uint64_t)(i->index & 0xFFFFFF) << 24); }

/* a stable GUID from the interface name (FNV-1a) */
static void if_guid(const wb_net_if *i, GUID *g)
{
    uint64_t h = 0xcbf29ce484222325ull, h2;
    for (const char *p = i->name; *p; p++) { h ^= (BYTE)*p; h *= 0x100000001b3ull; }
    h2 = h * 0x9E3779B97F4A7C15ull ^ i->index;
    g->Data1 = (DWORD)(h >> 32);
    g->Data2 = (WORD)(h >> 16);
    g->Data3 = (WORD)((h & 0x0FFF) | 0x4000);
    for (int k = 0; k < 8; k++) g->Data4[k] = (BYTE)(h2 >> (k * 8));
    g->Data4[0] = (BYTE)((g->Data4[0] & 0x3F) | 0x80);
}

static int guid_text(const GUID *g, char *out)
{
    static const char hex[] = "0123456789ABCDEF";
    int n = 0;
    out[n++] = '{';
    for (int s = 28; s >= 0; s -= 4) out[n++] = hex[(g->Data1 >> s) & 15];
    out[n++] = '-';
    for (int s = 12; s >= 0; s -= 4) out[n++] = hex[(g->Data2 >> s) & 15];
    out[n++] = '-';
    for (int s = 12; s >= 0; s -= 4) out[n++] = hex[(g->Data3 >> s) & 15];
    out[n++] = '-';
    for (int k = 0; k < 8; k++) {
        if (k == 2) out[n++] = '-';
        out[n++] = hex[g->Data4[k] >> 4];
        out[n++] = hex[g->Data4[k] & 15];
    }
    out[n++] = '}';
    out[n] = 0;
    return n;
}

/* Windows-like friendly names: Ethernet, Wi-Fi, Loopback Pseudo-Interface 1 */
static void friendly(const wb_net_if *i, const wb_net_if *all, ULONG n, char *out)
{
    const char *base = i->type == 24 ? "Loopback Pseudo-Interface" : i->type == 71 ? "Wi-Fi" :
                       i->type == 6 ? "Ethernet" : "Tunnel";
    int k = 0, nth = 1;
    while (base[k]) { out[k] = base[k]; k++; }
    for (ULONG j = 0; j < n && &all[j] != i; j++) if (all[j].type == i->type) nth++;
    if (i->type == 24 || nth > 1) {
        out[k++] = ' ';
        if (nth >= 10) out[k++] = (char)('0' + nth / 10);
        out[k++] = (char)('0' + nth % 10);
    }
    out[k] = 0;
}

static int addr_family(const BYTE *a) { return *(const USHORT *)a; }
static int addr_size(const BYTE *a) { return addr_family(a) == AF_INET6 ? 28 : 16; }

static void widen(WCHAR *d, const char *s) { while ((*d++ = (WCHAR)(BYTE)*s++)) {} }
static int  slen(const char *s) { int n = 0; while (s[n]) n++; return n; }

/* ---- GetAdaptersAddresses ---- */

typedef struct ip_unicast {
    ULONG Length; DWORD Flags;
    struct ip_unicast *Next;
    SOCKET_ADDRESS Address;
    int   PrefixOrigin, SuffixOrigin, DadState;
    ULONG ValidLifetime, PreferredLifetime, LeaseLifetime;
    BYTE  OnLinkPrefixLength;
} IP_ADAPTER_UNICAST_ADDRESS;

typedef struct ip_simple {                            /* DNS server, gateway, anycast, multicast */
    ULONG Length; DWORD Reserved;
    struct ip_simple *Next;
    SOCKET_ADDRESS Address;
} IP_ADAPTER_SIMPLE_ADDRESS;

typedef struct ip_prefix {
    ULONG Length; DWORD Flags;
    struct ip_prefix *Next;
    SOCKET_ADDRESS Address;
    ULONG PrefixLength;
} IP_ADAPTER_PREFIX;

typedef struct ip_adapter {
    ULONG Length; DWORD IfIndex;
    struct ip_adapter *Next;
    char  *AdapterName;
    IP_ADAPTER_UNICAST_ADDRESS *FirstUnicastAddress;
    void  *FirstAnycastAddress, *FirstMulticastAddress;
    IP_ADAPTER_SIMPLE_ADDRESS *FirstDnsServerAddress;
    WCHAR *DnsSuffix, *Description, *FriendlyName;
    BYTE   PhysicalAddress[8];
    ULONG  PhysicalAddressLength;
    ULONG  Flags;
    ULONG  Mtu;
    ULONG  IfType;
    int    OperStatus;
    DWORD  Ipv6IfIndex;
    ULONG  ZoneIndices[16];
    IP_ADAPTER_PREFIX *FirstPrefix;
    uint64_t TransmitLinkSpeed, ReceiveLinkSpeed;
    void  *FirstWinsServerAddress;
    IP_ADAPTER_SIMPLE_ADDRESS *FirstGatewayAddress;
    ULONG  Ipv4Metric, Ipv6Metric;
    uint64_t Luid;
    SOCKET_ADDRESS Dhcpv4Server;
    DWORD  CompartmentId;
    GUID   NetworkGuid;
    int    ConnectionType, TunnelType;
    SOCKET_ADDRESS Dhcpv6Server;
    BYTE   Dhcpv6ClientDuid[130];
    ULONG  Dhcpv6ClientDuidLength, Dhcpv6Iaid;
    void  *FirstDnsSuffix;
} IP_ADAPTER_ADDRESSES;
_Static_assert(sizeof(IP_ADAPTER_ADDRESSES) == 448, "IP_ADAPTER_ADDRESSES_LH");
_Static_assert(sizeof(IP_ADAPTER_UNICAST_ADDRESS) == 64, "IP_ADAPTER_UNICAST_ADDRESS_LH");

#define GAA_FLAG_SKIP_UNICAST      0x0001
#define GAA_FLAG_SKIP_DNS_SERVER   0x0008
#define GAA_FLAG_INCLUDE_PREFIX    0x0010
#define GAA_FLAG_SKIP_FRIENDLY_NAME 0x0020

#define ALIGN8(x) (((x) + 7) & ~(ULONG)7)

typedef struct { BYTE *p, *end; ULONG used; } arena;
static void *take(arena *a, ULONG n)
{
    n = ALIGN8(n);
    a->used += n;
    if (!a->p || a->p + n > a->end) { a->p = NULL; return NULL; }
    void *r = a->p;
    memset(r, 0, n);
    a->p += n;
    return r;
}

static int want_family(int family, const BYTE *addr)
{
    return family == AF_UNSPEC || addr_family(addr) == family;
}

/* two passes: count with a NULL arena, then fill */
static ULONG build_adapters(ULONG family, ULONG flags, const wb_net_if *ifs, ULONG n, const wb_net_dns *dns,
                            BYTE *out, ULONG cap)
{
    arena a = { out, out ? out + cap : NULL, 0 };
    IP_ADAPTER_ADDRESSES *prev = NULL;
    for (ULONG i = 0; i < n; i++) {
        const wb_net_if *f = &ifs[i];
        IP_ADAPTER_ADDRESSES *ad = take(&a, sizeof *ad);
        char guid[40], fname[48];
        GUID g;
        if_guid(f, &g);
        guid_text(&g, guid);
        friendly(f, ifs, n, fname);
        char *name = take(&a, (ULONG)slen(guid) + 1);
        WCHAR *suffix = take(&a, (ULONG)(slen(dns->domain) + 1) * 2);
        WCHAR *desc = take(&a, (ULONG)(slen(f->name) + 1) * 2);
        WCHAR *fr = take(&a, (ULONG)(slen(fname) + 1) * 2);
        if (ad) {
            if (prev) prev->Next = ad;
            prev = ad;
            ad->Length = sizeof *ad;
            ad->IfIndex = f->index;
            ad->Ipv6IfIndex = f->index;
            memcpy(name, guid, (size_t)slen(guid) + 1);
            ad->AdapterName = name;
            widen(suffix, dns->domain);
            ad->DnsSuffix = suffix;
            widen(desc, f->name);
            ad->Description = desc;
            widen(fr, (flags & GAA_FLAG_SKIP_FRIENDLY_NAME) ? "" : fname);
            ad->FriendlyName = fr;
            memcpy(ad->PhysicalAddress, f->mac, 8);
            ad->PhysicalAddressLength = f->mac_len;
            ad->Flags = 0x01 | 0x80 | 0x100 | 0x40;    /* DdnsEnabled, Ipv4Enabled, Ipv6Enabled, NetbiosOverTcpip */
            if (!(f->flags & WB_NET_IF_MULTICAST)) ad->Flags |= 0x10;
            ad->Mtu = f->type == 24 ? 0xFFFFFFFF : f->mtu;
            ad->IfType = f->type;
            ad->OperStatus = (f->flags & (WB_NET_IF_UP | WB_NET_IF_RUNNING)) == (WB_NET_IF_UP | WB_NET_IF_RUNNING) ||
                             (f->flags & WB_NET_IF_LOOPBACK) ? 1 /* Up */ : 2 /* Down */;
            for (int z = 0; z < 16; z++) ad->ZoneIndices[z] = z < 2 ? f->index : 0;
            ad->TransmitLinkSpeed = ad->ReceiveLinkSpeed = f->speed ? f->speed :
                                    f->type == 24 ? 1073741824ull : 1000000000ull;
            ad->Ipv4Metric = ad->Ipv6Metric = f->type == 24 ? 75 : 25;
            ad->Luid = if_luid(f);
            ad->CompartmentId = 1;
            ad->NetworkGuid = g;
            ad->ConnectionType = 1;                   /* NET_IF_CONNECTION_DEDICATED */
            ad->TunnelType = 0;
        }
        if (!(flags & GAA_FLAG_SKIP_UNICAST)) {
            IP_ADAPTER_UNICAST_ADDRESS *last = NULL;
            for (ULONG k = 0; k < f->naddr; k++) {
                if (!want_family((int)family, f->addr[k].addr)) continue;
                IP_ADAPTER_UNICAST_ADDRESS *u = take(&a, sizeof *u);
                BYTE *sa = take(&a, (ULONG)addr_size(f->addr[k].addr));
                if (!u || !ad) continue;
                memcpy(sa, f->addr[k].addr, (size_t)addr_size(f->addr[k].addr));
                u->Length = sizeof *u;
                u->Address.lpSockaddr = sa;
                u->Address.iSockaddrLength = addr_size(sa);
                int v6ll = addr_family(sa) == AF_INET6 && sa[8] == 0xfe && (sa[9] & 0xc0) == 0x80;
                u->PrefixOrigin = f->type == 24 ? 2 /* WellKnown */ : v6ll ? 2 : 3 /* Dhcp */;
                u->SuffixOrigin = f->type == 24 ? 2 : v6ll ? 4 /* LinkLayerAddress */ : 3;
                u->DadState = 4;                      /* IpDadStatePreferred */
                u->ValidLifetime = u->PreferredLifetime = u->LeaseLifetime = 0xFFFFFFFF;
                u->OnLinkPrefixLength = (BYTE)f->addr[k].prefix;
                if (last) last->Next = u; else ad->FirstUnicastAddress = u;
                last = u;
            }
        }
        if (!(flags & GAA_FLAG_SKIP_DNS_SERVER) && f->type != 24) {
            IP_ADAPTER_SIMPLE_ADDRESS *last = NULL;
            for (ULONG k = 0; k < dns->count; k++) {
                if (!want_family((int)family, dns->addr[k])) continue;
                IP_ADAPTER_SIMPLE_ADDRESS *d = take(&a, sizeof *d);
                BYTE *sa = take(&a, (ULONG)addr_size(dns->addr[k]));
                if (!d || !ad) continue;
                memcpy(sa, dns->addr[k], (size_t)addr_size(dns->addr[k]));
                d->Length = sizeof *d;
                d->Address.lpSockaddr = sa;
                d->Address.iSockaddrLength = addr_size(sa);
                if (last) last->Next = d; else ad->FirstDnsServerAddress = d;
                last = d;
            }
        }
        if (flags & GAA_FLAG_INCLUDE_PREFIX) {
            IP_ADAPTER_PREFIX *last = NULL;
            for (ULONG k = 0; k < f->naddr; k++) {
                if (!want_family((int)family, f->addr[k].addr)) continue;
                IP_ADAPTER_PREFIX *p = take(&a, sizeof *p);
                BYTE *sa = take(&a, (ULONG)addr_size(f->addr[k].addr));
                if (!p || !ad) continue;
                int sz = addr_size(f->addr[k].addr);
                memcpy(sa, f->addr[k].addr, (size_t)sz);
                /* the network: keep prefix bits of the address */
                BYTE *ip = sa + (sz == 16 ? 4 : 8);
                int bytes = sz == 16 ? 4 : 16;
                ULONG pl = f->addr[k].prefix;
                for (int b = 0; b < bytes; b++) {
                    int keep = (int)pl - b * 8;
                    ip[b] &= keep >= 8 ? 0xFF : keep <= 0 ? 0 : (BYTE)(0xFF << (8 - keep));
                }
                if (sz == 16) *(USHORT *)(sa + 2) = 0; else { *(USHORT *)(sa + 2) = 0; *(ULONG *)(sa + 24) = 0; }
                p->Length = sizeof *p;
                p->Address.lpSockaddr = sa;
                p->Address.iSockaddrLength = sz;
                p->PrefixLength = pl;
                if (last) last->Next = p; else ad->FirstPrefix = p;
                last = p;
            }
        }
    }
    return a.used;
}

EXPORT ULONG GetAdaptersAddresses(ULONG family, ULONG flags, void *reserved, IP_ADAPTER_ADDRESSES *out, ULONG *size)
{
    (void)reserved;
    if (!size) return ERROR_INVALID_PARAMETER;
    if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    if (!buf) return ERROR_NO_DATA;
    wb_net_dns dns;
    ULONG got;
    if (!NT_SUCCESS(NtWbNetInfo(WB_NET_DNS_SERVERS, NULL, 0, &dns, sizeof dns, &got))) memset(&dns, 0, sizeof dns);
    ULONG need = build_adapters(family, flags, ifs, n, &dns, NULL, 0);
    if (!n) { heap_free(buf); return ERROR_NO_DATA; }
    if (!out || *size < need) { *size = need; heap_free(buf); return ERROR_BUFFER_OVERFLOW; }
    build_adapters(family, flags, ifs, n, &dns, (BYTE *)out, *size);
    heap_free(buf);
    return NO_ERROR;
}

/* ---- GetNetworkParams ---- */

typedef struct ip_addr_string {
    struct ip_addr_string *Next;
    char  IpAddress[16], IpMask[16];
    DWORD Context;
} IP_ADDR_STRING;

typedef struct {
    char HostName[132], DomainName[132];
    IP_ADDR_STRING *CurrentDnsServer;
    IP_ADDR_STRING DnsServerList;
    UINT NodeType;
    char ScopeId[260];
    UINT EnableRouting, EnableProxy, EnableDns;
} FIXED_INFO;

IMPORT BOOL GetComputerNameA(LPSTR, LPDWORD);

static void ip4_text(const BYTE *a, char *out)
{
    int n = 0;
    for (int i = 0; i < 4; i++) {
        unsigned v = a[i];
        if (v >= 100) out[n++] = (char)('0' + v / 100);
        if (v >= 10) out[n++] = (char)('0' + v / 10 % 10);
        out[n++] = (char)('0' + v % 10);
        if (i < 3) out[n++] = '.';
    }
    out[n] = 0;
}

EXPORT DWORD GetNetworkParams(FIXED_INFO *info, ULONG *size)
{
    if (!size) return ERROR_INVALID_PARAMETER;
    wb_net_dns dns;
    ULONG got;
    if (!NT_SUCCESS(NtWbNetInfo(WB_NET_DNS_SERVERS, NULL, 0, &dns, sizeof dns, &got))) memset(&dns, 0, sizeof dns);
    ULONG v4 = 0;
    for (ULONG i = 0; i < dns.count; i++) if (addr_family(dns.addr[i]) == AF_INET) v4++;
    ULONG need = sizeof(FIXED_INFO) + (v4 > 1 ? v4 - 1 : 0) * sizeof(IP_ADDR_STRING);
    if (!info || *size < need) { *size = need; return ERROR_BUFFER_OVERFLOW; }
    memset(info, 0, need);
    DWORD hl = sizeof info->HostName;
    if (!GetComputerNameA(info->HostName, &hl)) memcpy(info->HostName, "localhost", 10);
    for (int i = 0; i < 131 && dns.domain[i]; i++) info->DomainName[i] = dns.domain[i];
    IP_ADDR_STRING *extra = (IP_ADDR_STRING *)(info + 1), *last = NULL;
    ULONG k = 0;
    for (ULONG i = 0; i < dns.count; i++) {
        if (addr_family(dns.addr[i]) != AF_INET) continue;
        IP_ADDR_STRING *s = k == 0 ? &info->DnsServerList : &extra[k - 1];
        ip4_text(dns.addr[i] + 4, s->IpAddress);
        if (last) last->Next = s;
        last = s;
        k++;
    }
    info->CurrentDnsServer = k ? &info->DnsServerList : NULL;
    info->NodeType = 8;                                /* HYBRID_NODETYPE */
    return NO_ERROR;
}

/* ---- routes ---- */

static DWORD best_route(const void *dest, ULONG len, wb_net_route *r)
{
    ULONG got;
    NTSTATUS st = NtWbNetInfo(WB_NET_BEST_ROUTE, (void *)dest, len, r, sizeof *r, &got);
    if (!NT_SUCCESS(st)) return (ULONG)st == 0xC000023C || ((ULONG)st & 0xFFFF) == 10051 ? 1231 /* NETWORK_UNREACHABLE */ : ERROR_NOT_FOUND;
    return NO_ERROR;
}

EXPORT DWORD GetBestInterface(ULONG dest, DWORD *index)
{
    if (!index) return ERROR_INVALID_PARAMETER;
    BYTE sa[16] = { 0 };
    *(USHORT *)sa = AF_INET;
    memcpy(sa + 4, &dest, 4);
    wb_net_route r;
    DWORD e = best_route(sa, 16, &r);
    if (!e) *index = r.if_index;
    return e;
}

EXPORT DWORD GetBestInterfaceEx(const void *dest, DWORD *index)
{
    if (!dest || !index) return ERROR_INVALID_PARAMETER;
    wb_net_route r;
    DWORD e = best_route(dest, (ULONG)addr_size(dest), &r);
    if (!e) *index = r.if_index;
    return e;
}

static const wb_net_if *find_index(const wb_net_if *ifs, ULONG n, ULONG index)
{
    for (ULONG i = 0; i < n; i++) if (ifs[i].index == index) return &ifs[i];
    return NULL;
}

/* MIB_IPFORWARD_ROW2 (104 bytes) by offset */
EXPORT DWORD GetBestRoute2(uint64_t *luid, DWORD index, const void *source, const void *dest, ULONG options,
                           BYTE *row, BYTE *best_source)
{
    (void)luid; (void)index; (void)source; (void)options;
    if (!dest || !row || !best_source) return ERROR_INVALID_PARAMETER;
    wb_net_route r;
    DWORD e = best_route(dest, (ULONG)addr_size(dest), &r);
    if (e) return e;
    memset(row, 0, 104);
    memset(best_source, 0, 28);
    memcpy(best_source, r.source, r.source_len);
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    const wb_net_if *f = buf ? find_index(ifs, n, r.if_index) : NULL;
    *(uint64_t *)(row + 0) = f ? if_luid(f) : 0;
    *(ULONG *)(row + 8) = r.if_index;
    *(USHORT *)(row + 12) = (USHORT)addr_family(dest);  /* DestinationPrefix: the default route */
    *(USHORT *)(row + 44) = (USHORT)addr_family(dest);  /* NextHop: on-link */
    *(ULONG *)(row + 76) = 0xFFFFFFFF;                  /* ValidLifetime */
    *(ULONG *)(row + 80) = 0xFFFFFFFF;                  /* PreferredLifetime */
    *(ULONG *)(row + 84) = 25;                          /* Metric */
    *(int *)(row + 88) = 3;                             /* MIB_IPPROTO_NETMGMT */
    row[92] = f && f->type == 24;                       /* Loopback */
    row[93] = 1;                                        /* AutoconfigureAddress */
    row[95] = 1;                                        /* Immortal */
    heap_free(buf);
    return NO_ERROR;
}

/* ---- unicast address table: MIB_UNICASTIPADDRESS_ROW (80 bytes) after a padded count ---- */

EXPORT DWORD GetUnicastIpAddressTable(USHORT family, void **table)
{
    if (!table || (family != AF_UNSPEC && family != AF_INET && family != AF_INET6)) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    if (!buf) return ERROR_NOT_FOUND;
    ULONG rows = 0;
    for (ULONG i = 0; i < n; i++)
        for (ULONG k = 0; k < ifs[i].naddr; k++) if (want_family(family, ifs[i].addr[k].addr)) rows++;
    BYTE *t = heap_zalloc(8 + rows * 80);
    if (!t) { heap_free(buf); return ERROR_OUTOFMEMORY; }
    *(ULONG *)t = rows;
    BYTE *row = t + 8;
    for (ULONG i = 0; i < n; i++)
        for (ULONG k = 0; k < ifs[i].naddr; k++) {
            const BYTE *sa = ifs[i].addr[k].addr;
            if (!want_family(family, sa)) continue;
            memcpy(row, sa, (size_t)addr_size(sa));
            *(uint64_t *)(row + 32) = if_luid(&ifs[i]);
            *(ULONG *)(row + 40) = ifs[i].index;
            *(int *)(row + 44) = ifs[i].type == 24 ? 2 : 3;
            *(int *)(row + 48) = ifs[i].type == 24 ? 2 : 3;
            *(ULONG *)(row + 52) = 0xFFFFFFFF;
            *(ULONG *)(row + 56) = 0xFFFFFFFF;
            row[60] = (BYTE)ifs[i].addr[k].prefix;
            *(int *)(row + 64) = 4;                     /* IpDadStatePreferred */
            row += 80;
        }
    heap_free(buf);
    *table = t;
    return NO_ERROR;
}

EXPORT void FreeMibTable(void *table) { heap_free(table); }

/* ---- interface identity ---- */

EXPORT DWORD ConvertInterfaceIndexToLuid(DWORD index, uint64_t *luid)
{
    if (!luid) return ERROR_INVALID_PARAMETER;
    *luid = 0;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    const wb_net_if *f = buf ? find_index(ifs, n, index) : NULL;
    if (f) *luid = if_luid(f);
    heap_free(buf);
    return f ? NO_ERROR : ERROR_NOT_FOUND;
}

static const wb_net_if *find_luid(const wb_net_if *ifs, ULONG n, uint64_t luid)
{
    for (ULONG i = 0; i < n; i++) if (if_luid(&ifs[i]) == luid) return &ifs[i];
    return NULL;
}

EXPORT DWORD ConvertInterfaceLuidToIndex(const uint64_t *luid, DWORD *index)
{
    if (!luid || !index) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    const wb_net_if *f = buf ? find_luid(ifs, n, *luid) : NULL;
    *index = f ? f->index : 0;
    heap_free(buf);
    return f ? NO_ERROR : ERROR_NOT_FOUND;
}

EXPORT DWORD ConvertInterfaceLuidToGuid(const uint64_t *luid, GUID *guid)
{
    if (!luid || !guid) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    const wb_net_if *f = buf ? find_luid(ifs, n, *luid) : NULL;
    if (f) if_guid(f, guid); else memset(guid, 0, sizeof *guid);
    heap_free(buf);
    return f ? NO_ERROR : ERROR_NOT_FOUND;
}

EXPORT DWORD ConvertInterfaceGuidToLuid(const GUID *guid, uint64_t *luid)
{
    if (!guid || !luid) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    DWORD e = ERROR_NOT_FOUND;
    for (ULONG i = 0; buf && i < n; i++) {
        GUID g;
        if_guid(&ifs[i], &g);
        if (guid_eq(&g, guid)) { *luid = if_luid(&ifs[i]); e = NO_ERROR; break; }
    }
    heap_free(buf);
    return e;
}

EXPORT DWORD ConvertInterfaceLuidToNameW(const uint64_t *luid, WCHAR *name, SIZE_T len)
{
    if (!luid || !name) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    const wb_net_if *f = buf ? find_luid(ifs, n, *luid) : NULL;
    DWORD e = ERROR_NOT_FOUND;
    if (f) {
        if ((SIZE_T)slen(f->name) + 1 > len) e = ERROR_INSUFFICIENT_BUFFER;
        else { widen(name, f->name); e = NO_ERROR; }
    }
    heap_free(buf);
    return e;
}

EXPORT DWORD ConvertInterfaceLuidToNameA(const uint64_t *luid, char *name, SIZE_T len)
{
    WCHAR w[64];
    DWORD e = ConvertInterfaceLuidToNameW(luid, w, 64);
    if (e) return e;
    SIZE_T i = 0;
    for (; w[i]; i++) if (i + 1 >= len) return ERROR_INSUFFICIENT_BUFFER;
    for (i = 0; ; i++) { name[i] = (char)w[i]; if (!w[i]) break; }
    return NO_ERROR;
}

EXPORT DWORD ConvertInterfaceNameToLuidW(const WCHAR *name, uint64_t *luid)
{
    if (!name || !luid) return ERROR_INVALID_PARAMETER;
    ULONG n = 0;
    wb_net_if *ifs;
    BYTE *buf = get_ifs(&n, &ifs);
    DWORD e = ERROR_INVALID_PARAMETER;
    for (ULONG i = 0; buf && i < n; i++) {
        int k = 0;
        while (ifs[i].name[k] && name[k] == (WCHAR)(BYTE)ifs[i].name[k]) k++;
        if (!ifs[i].name[k] && !name[k]) { *luid = if_luid(&ifs[i]); e = NO_ERROR; break; }
    }
    heap_free(buf);
    return e;
}

EXPORT DWORD ConvertInterfaceNameToLuidA(const char *name, uint64_t *luid)
{
    WCHAR w[64];
    if (!name) return ERROR_INVALID_PARAMETER;
    int i = 0;
    for (; name[i] && i < 63; i++) w[i] = (WCHAR)(BYTE)name[i];
    w[i] = 0;
    return ConvertInterfaceNameToLuidW(w, luid);
}

EXPORT ULONG if_nametoindex(const char *name)
{
    uint64_t luid;
    DWORD index = 0;
    if (ConvertInterfaceNameToLuidA(name, &luid) || ConvertInterfaceLuidToIndex(&luid, &index)) return 0;
    return index;
}

EXPORT char *if_indextoname(ULONG index, char *name)
{
    uint64_t luid;
    if (!name || ConvertInterfaceIndexToLuid(index, &luid) || ConvertInterfaceLuidToNameA(&luid, name, 256)) return NULL;
    return name;
}

/* ---- change notifications: nothing ever changes here ---- */

EXPORT DWORD NotifyIpInterfaceChange(USHORT family, void *cb, void *ctx, BOOLEAN initial, HANDLE *handle)
{
    (void)family; (void)cb; (void)ctx; (void)initial;
    if (!handle) return ERROR_INVALID_PARAMETER;
    *handle = (HANDLE)(ULONG_PTR)0x1000;
    return NO_ERROR;
}

EXPORT DWORD NotifyUnicastIpAddressChange(USHORT family, void *cb, void *ctx, BOOLEAN initial, HANDLE *handle)
{
    return NotifyIpInterfaceChange(family, cb, ctx, initial, handle);
}

EXPORT DWORD NotifyRouteChange2(USHORT family, void *cb, void *ctx, BOOLEAN initial, HANDLE *handle)
{
    return NotifyIpInterfaceChange(family, cb, ctx, initial, handle);
}

EXPORT DWORD CancelMibChangeNotify2(HANDLE handle) { (void)handle; return NO_ERROR; }

EXPORT DWORD NotifyAddrChange(HANDLE *handle, void *ov)
{
    if (!ov) return ERROR_NOT_SUPPORTED;               /* a blocking wait would never return */
    if (handle) *handle = NULL;
    return ERROR_IO_PENDING;
}

EXPORT DWORD NotifyRouteChange(HANDLE *handle, void *ov) { return NotifyAddrChange(handle, ov); }

/* deepseek-harness fork: Chromium calls it when the network service ends.
 * NotifyAddrChange never completes, so there is nothing to cancel. */
EXPORT BOOL CancelIPChangeNotify(void *ov) { return ov != NULL; }

/* ---- ICMP echo over a ping socket (ws2_32 maps raw ICMP to one) ---- */

typedef UINT_PTR SOCKET;
IMPORT SOCKET socket(int, int, int);
IMPORT int closesocket(SOCKET);
IMPORT int sendto(SOCKET, const char *, int, int, const void *, int);
IMPORT int recvfrom(SOCKET, char *, int, int, void *, int *);
IMPORT int setsockopt(SOCKET, int, int, const char *, int);
IMPORT int WSAPoll(void *, ULONG, int);
IMPORT int WSAStartup(WORD, void *);
IMPORT DWORD GetTickCount(void);
IMPORT BOOL SetEvent(HANDLE);

#define ICMP_MAGIC 0x49434D50u

typedef struct { DWORD magic; } icmp_handle;

typedef struct { BYTE Ttl, Tos, Flags, OptionsSize; BYTE *OptionsData; } IP_OPTION_INFORMATION;
typedef struct {
    ULONG  Address;
    ULONG  Status;
    ULONG  RoundTripTime;
    USHORT DataSize, Reserved;
    void  *Data;
    IP_OPTION_INFORMATION Options;
} ICMP_ECHO_REPLY;

#define IP_SUCCESS               0
#define IP_BUF_TOO_SMALL         11001
#define IP_DEST_NET_UNREACHABLE  11002
#define IP_DEST_HOST_UNREACHABLE 11003
#define IP_DEST_PORT_UNREACHABLE 11005
#define IP_REQ_TIMED_OUT         11010
#define IP_TTL_EXPIRED_TRANSIT   11013
#define IP_GENERAL_FAILURE       11050

EXPORT HANDLE IcmpCreateFile(void)
{
    BYTE wsa[512];
    WSAStartup(0x0202, wsa);
    icmp_handle *h = heap_alloc(sizeof *h);
    if (!h) { SetLastError(ERROR_OUTOFMEMORY); return (HANDLE)-1; }
    h->magic = ICMP_MAGIC;
    return h;
}

EXPORT BOOL IcmpCloseHandle(HANDLE h)
{
    icmp_handle *p = h;
    if (!p || p == (void *)-1 || p->magic != ICMP_MAGIC) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    p->magic = 0;
    heap_free(p);
    return TRUE;
}

static USHORT checksum(const BYTE *p, int n)
{
    ULONG s = 0;
    for (; n > 1; p += 2, n -= 2) s += (ULONG)(p[0] << 8 | p[1]);
    if (n) s += (ULONG)(p[0] << 8);
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (USHORT)~s;
}

static USHORT seq_counter;

EXPORT DWORD IcmpSendEcho(HANDLE h, ULONG dest, void *data, WORD size, IP_OPTION_INFORMATION *opt,
                          void *reply, DWORD reply_size, DWORD timeout)
{
    icmp_handle *p = h;
    if (!p || p == (void *)-1 || p->magic != ICMP_MAGIC) { SetLastError(ERROR_INVALID_HANDLE); return 0; }
    if (!reply || reply_size < sizeof(ICMP_ECHO_REPLY) + size + 8) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    ICMP_ECHO_REPLY *r = reply;
    memset(r, 0, sizeof *r);
    r->Address = dest;
    SOCKET s = socket(AF_INET, 3 /* SOCK_RAW */, 1 /* IPPROTO_ICMP */);
    if (s == (SOCKET)~(UINT_PTR)0) { r->Status = IP_GENERAL_FAILURE; SetLastError(IP_GENERAL_FAILURE); return 0; }
    if (opt && opt->Ttl) { int ttl = opt->Ttl; setsockopt(s, 0, 4 /* IP_TTL */, (const char *)&ttl, 4); }
    BYTE *pkt = heap_alloc(8u + size);
    BYTE *in = heap_alloc(65536);
    if (!pkt || !in) { heap_free(pkt); heap_free(in); closesocket(s); SetLastError(ERROR_OUTOFMEMORY); return 0; }
    USHORT seq = (USHORT)__atomic_add_fetch(&seq_counter, 1, __ATOMIC_RELAXED);
    USHORT id = (USHORT)((ULONG_PTR)h >> 4);
    memset(pkt, 0, 8);
    pkt[0] = 8;                                        /* echo request */
    pkt[4] = (BYTE)(id >> 8); pkt[5] = (BYTE)id;
    pkt[6] = (BYTE)(seq >> 8); pkt[7] = (BYTE)seq;
    if (size && data) memcpy(pkt + 8, data, size);
    USHORT ck = checksum(pkt, 8 + size);
    pkt[2] = (BYTE)(ck >> 8); pkt[3] = (BYTE)ck;
    BYTE sa[16] = { 0 };
    *(USHORT *)sa = AF_INET;
    memcpy(sa + 4, &dest, 4);
    DWORD start = GetTickCount();
    DWORD count = 0;
    if (sendto(s, (const char *)pkt, 8 + size, 0, sa, 16) < 0) {
        r->Status = IP_GENERAL_FAILURE;
    } else {
        r->Status = IP_REQ_TIMED_OUT;
        for (;;) {
            DWORD el = GetTickCount() - start;
            if (el >= timeout) break;
            struct { SOCKET fd; short ev, rev; } pf = { s, 0x0100 /* POLLRDNORM */, 0 };
            if (WSAPoll(&pf, 1, (int)(timeout - el)) <= 0) break;
            BYTE from[16];
            int fl = sizeof from;
            int n = recvfrom(s, (char *)in, 65536, 0, from, &fl);
            if (n <= 0) break;
            BYTE *icmp = in;
            int ttl = 0;
            if ((in[0] >> 4) == 4) {                   /* a raw socket hands over the IP header */
                int hl = (in[0] & 15) * 4;
                ttl = in[8];
                icmp += hl; n -= hl;
            }
            if (n < 8) continue;
            USHORT rseq = (USHORT)(icmp[6] << 8 | icmp[7]);
            if (icmp[0] == 0 && rseq == seq) {
                r->Status = IP_SUCCESS;
                memcpy(&r->Address, from + 4, 4);
                r->RoundTripTime = GetTickCount() - start;
                r->DataSize = (USHORT)(n - 8);
                r->Data = (BYTE *)reply + sizeof *r;
                memcpy(r->Data, icmp + 8, (size_t)(n - 8 < size ? n - 8 : size));
                r->Options.Ttl = (BYTE)(ttl ? ttl : 64);
                count = 1;
                break;
            }
            if (icmp[0] == 3 || icmp[0] == 11) {      /* unreachable / time exceeded about our probe */
                memcpy(&r->Address, from + 4, 4);
                r->Status = icmp[0] == 11 ? IP_TTL_EXPIRED_TRANSIT :
                            icmp[1] == 0 ? IP_DEST_NET_UNREACHABLE :
                            icmp[1] == 3 ? IP_DEST_PORT_UNREACHABLE : IP_DEST_HOST_UNREACHABLE;
                count = 1;
                break;
            }
        }
    }
    heap_free(pkt);
    heap_free(in);
    closesocket(s);
    if (!count) SetLastError(r->Status);
    return count;
}

EXPORT DWORD IcmpSendEcho2(HANDLE h, HANDLE event, void *apc, void *apc_ctx, ULONG dest, void *data, WORD size,
                           IP_OPTION_INFORMATION *opt, void *reply, DWORD reply_size, DWORD timeout)
{
    (void)apc; (void)apc_ctx;
    DWORD n = IcmpSendEcho(h, dest, data, size, opt, reply, reply_size, timeout);
    if (event) {                                       /* "asynchronous": already done */
        SetEvent(event);
        SetLastError(ERROR_IO_PENDING);
        return 0;
    }
    return n;
}

EXPORT DWORD IcmpParseReplies(void *reply, DWORD size)
{
    (void)size;
    ICMP_ECHO_REPLY *r = reply;
    if (!r) return 0;
    if (r->Status != IP_SUCCESS) { SetLastError(r->Status); return 0; }
    return 1;
}
