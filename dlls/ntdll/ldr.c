/* ldr.c - the user-mode DLL loader (Ldr*), as in Windows' ntdll.
 *
 * The kernel side (host) only maps images (NtMapViewOfSection). Here:
 *   - search: API sets -> already loaded -> the caller's DllPath list
 *     (LoadLibraryEx with LOAD_WITH_ALTERED_SEARCH_PATH, SetDllDirectory)
 *     -> exe directory -> system32
 *   - relocation when the view is not at ImageBase
 *   - import binding (recursive), export lookup with forwarders
 *   - PEB->Ldr lists with the real LDR_DATA_TABLE_ENTRY layout
 *   - static TLS (index, per-thread blocks, callbacks)
 *   - DllMain / TLS callbacks in dependency order, thread attach/detach,
 *     process detach
 *
 * Known gaps (tracked for later phases):
 *   - DLL with static TLS loaded at runtime only gets TLS blocks for the
 *     loading thread and threads created afterwards
 *   - unloading does not drop references held on dependencies
 *   - API set map is a two-rule approximation (crt -> ucrtbase, rest -> kernel32)
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "ntdll.h"
#include "wb/pe.h"

#define CONTAINING(ptr, type, field) ((type *)((uint8_t *)(ptr) - __builtin_offsetof(type, field)))
#define MAX_TLS      64
#define MAX_PENDING  512
#define STATE_LOADING 1
#define STATE_LOADED  2

typedef BOOLEAN (*dllmain_fn)(PVOID, ULONG, PVOID);
typedef void    (*tls_callback_fn)(PVOID, ULONG, PVOID);
typedef int     (*exe_entry_fn)(PVOID);

extern uint8_t __ImageBase[];          /* this DLL (ntdll) */

RTL_CRITICAL_SECTION wb_loader_lock;
static PEB_LDR_DATA ldr_data;
static LDR_DATA_TABLE_ENTRY *exe_entry;
static int process_initialized;
static int missing_imports;

static LDR_DATA_TABLE_ENTRY *tls_modules[MAX_TLS];
static ULONG tls_count;

static LDR_DATA_TABLE_ENTRY *pending[MAX_PENDING];   /* loaded, not yet initialized */
static size_t pending_n;

static const WCHAR SYSTEM32[] = u"C:\\windows\\system32\\";

/* ------------------------------------------------------------------ */
/* lists                                                               */

static void list_init(LIST_ENTRY *h) { h->Flink = h->Blink = h; }

static void list_append(LIST_ENTRY *h, LIST_ENTRY *e)
{
    e->Flink = h;
    e->Blink = h->Blink;
    h->Blink->Flink = e;
    h->Blink = e;
}

static void list_remove(LIST_ENTRY *e)
{
    if (!e->Flink) return;
    e->Blink->Flink = e->Flink;
    e->Flink->Blink = e->Blink;
    e->Flink = e->Blink = NULL;
}

#define FOR_EACH_LOADED(var) \
    for (LIST_ENTRY *_le = ldr_data.InLoadOrderModuleList.Flink; \
         _le != &ldr_data.InLoadOrderModuleList && ((var) = CONTAINING(_le, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks)); \
         _le = _le->Flink)

/* ------------------------------------------------------------------ */
/* PE helpers                                                          */

static const pe_nt_headers64 *nt_of(const void *base)
{
    const pe_dos_header *dos = base;
    return (const pe_nt_headers64 *)((const uint8_t *)base + dos->e_lfanew);
}

static const pe_data_dir *dir_of(const void *base, int idx)
{
    return &nt_of(base)->OptionalHeader.DataDirectory[idx];
}

static NTSTATUS set_prot(void *addr, SIZE_T len, ULONG prot, ULONG *old)
{
    PVOID b = addr;
    SIZE_T l = len;
    ULONG dummy;
    return NtProtectVirtualMemory(NtCurrentProcess(), &b, &l, prot, old ? old : &dummy);
}

/* Make [addr, addr+len) writable page by page, remembering each page's own
 * protection: a range can straddle sections (.rdata | .data), and restoring
 * one protection for all pages would break the second section. */
#define MAX_UNPROTECT_PAGES 64
typedef struct { uint8_t *first; size_t n; ULONG old[MAX_UNPROTECT_PAGES]; } unprotect_t;

static NTSTATUS unprotect(unprotect_t *u, void *addr, SIZE_T len)
{
    uint8_t *first = (uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF);
    uint8_t *last = (uint8_t *)(((uintptr_t)addr + len - 1) & ~(uintptr_t)0xFFF);
    u->first = first;
    u->n = 0;
    for (uint8_t *p = first; p <= last; p += 0x1000) {
        if (u->n == MAX_UNPROTECT_PAGES) return STATUS_NO_MEMORY;
        NTSTATUS st = set_prot(p, 0x1000, PAGE_EXECUTE_READWRITE, &u->old[u->n]);
        if (!NT_SUCCESS(st)) return st;
        u->n++;
    }
    return STATUS_SUCCESS;
}

static void reprotect(unprotect_t *u)
{
    for (size_t i = 0; i < u->n; i++) set_prot(u->first + i * 0x1000, 0x1000, u->old[i], NULL);
}

/* ------------------------------------------------------------------ */
/* names                                                               */

static int wstarts_i(const WCHAR *s, const char *prefix)
{
    for (; *prefix; s++, prefix++)
        if (wb_towlower(*s) != (WCHAR)*prefix) return 0;
    return 1;
}

static void wcopy(WCHAR *d, const WCHAR *s, size_t cap)
{
    size_t i = 0;
    for (; s[i] && i + 1 < cap; i++) d[i] = s[i];
    d[i] = 0;
}

static void wcat(WCHAR *d, const WCHAR *s, size_t cap)
{
    size_t n = wcslen(d);
    wcopy(d + n, s, cap - n);
}

/* "C:\x\KERNEL32" -> "KERNEL32.dll"; applies the API set map.
 * Returns 1 when the name was an API set (then any path given is ignored). */
static int normalize(const WCHAR *in, size_t n, WCHAR *out, size_t cap)
{
    size_t start = 0;
    for (size_t i = 0; i < n; i++) if (in[i] == '\\' || in[i] == '/') start = i + 1;
    size_t len = n - start, i;
    for (i = 0; i < len && i + 5 < cap; i++) out[i] = in[start + i];
    out[i] = 0;
    int has_dot = 0;
    for (size_t k = 0; k < i; k++) if (out[k] == '.') has_dot = 1;
    if (!has_dot) wcat(out, u".dll", cap);

    /* API sets outside kernel32 first, then everything else api-ms-win-* there */
    static const struct { const char *prefix; const WCHAR *dll; } sets[] = {
        { "api-ms-win-crt-",                  u"ucrtbase.dll" },
        { "kernelbase.dll",                   u"kernel32.dll" },   /* our kernel32 is also kernelbase */
        { "api-ms-win-core-winrt-",           u"combase.dll" },
        { "api-ms-win-downlevel-shell32-",    u"shell32.dll" },
        { "api-ms-win-downlevel-user32-",     u"user32.dll" },
        { "api-ms-win-downlevel-advapi32-",   u"advapi32.dll" },
        { "api-ms-win-downlevel-ole32-",      u"ole32.dll" },
        { "api-ms-win-downlevel-shlwapi-",    u"shlwapi.dll" },
        { "api-ms-win-downlevel-version-",    u"version.dll" },
        { "api-ms-win-core-com-",             u"combase.dll" },
        { "api-ms-win-core-registry-",        u"advapi32.dll" },
        { "api-ms-win-core-version-",         u"version.dll" },
        { "api-ms-win-core-shlwapi-",         u"shlwapi.dll" },
        { "api-ms-win-core-string-l2-",       u"user32.dll" },
        { "api-ms-win-shcore-obsolete-",      u"shell32.dll" },
        { "api-ms-win-shcore-",               u"shcore.dll" },
        { "api-ms-win-shell-",                u"shell32.dll" },
        { "api-ms-win-power-",                u"powrprof.dll" },
        { "api-ms-win-service-",              u"advapi32.dll" },
        { "api-ms-win-security-",             u"advapi32.dll" },
        { "api-ms-win-eventing-",             u"advapi32.dll" },
        { "api-ms-win-ntuser-",               u"user32.dll" },
        { "api-ms-win-rtcore-ntuser-",        u"user32.dll" },
        { "ext-ms-win-ntuser-",               u"user32.dll" },
        { "ext-ms-win-uiacore-",              u"uiautomationcore.dll" },
        { "api-ms-win-",                      u"kernel32.dll" },
    };
    for (size_t k = 0; k < sizeof sets / sizeof *sets; k++)
        if (wstarts_i(out, sets[k].prefix)) { wcopy(out, sets[k].dll, cap); return 1; }
    return 0;
}

static int is_known_dll(const WCHAR *name)
{
    return !wb_wcsicmp(name, u"ntdll.dll") || !wb_wcsicmp(name, u"kernel32.dll") ||
           !wb_wcsicmp(name, u"kernelbase.dll");
}

/* DLLs apps bring along that drive Windows' own internals (node-pty's
 * conpty.dll starts Windows' console host): WinBridge's own is loaded,
 * whatever path the app gives */
static int is_builtin_only(const WCHAR *name)
{
    return !wb_wcsicmp(name, u"conpty.dll");
}

static int has_path(const WCHAR *in, size_t n)
{
    for (size_t i = 0; i < n; i++) if (in[i] == '\\' || in[i] == '/') return 1;
    return 0;
}

static LDR_DATA_TABLE_ENTRY *find_by_name(const WCHAR *base_name)
{
    LDR_DATA_TABLE_ENTRY *e;
    FOR_EACH_LOADED(e) {
        WCHAR tmp[260];
        size_t n = e->BaseDllName.Length / 2;
        if (n >= 260) continue;
        memcpy(tmp, e->BaseDllName.Buffer, n * 2);
        tmp[n] = 0;
        if (!wb_wcsicmp(tmp, base_name)) return e;
    }
    return NULL;
}

static LDR_DATA_TABLE_ENTRY *find_by_base(const void *base)
{
    LDR_DATA_TABLE_ENTRY *e;
    FOR_EACH_LOADED(e) if (e->DllBase == base) return e;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* entries                                                             */

static LDR_DATA_TABLE_ENTRY *new_entry(void *base, const WCHAR *full_path, int is_dll)
{
    LDR_DATA_TABLE_ENTRY *e = wb_alloc(sizeof *e);
    if (!e) return NULL;
    const pe_nt_headers64 *nt = nt_of(base);
    e->DllBase = base;
    e->SizeOfImage = nt->OptionalHeader.SizeOfImage;
    e->EntryPoint = nt->OptionalHeader.AddressOfEntryPoint ? (uint8_t *)base + nt->OptionalHeader.AddressOfEntryPoint : NULL;
    e->TimeDateStamp = nt->FileHeader.TimeDateStamp;
    e->Flags = is_dll ? LDRP_IMAGE_DLL : 0;
    e->ObsoleteLoadCount = 1;
    e->wb_load_count = 1;

    wcopy(e->wb_name_buf, full_path, 260);
    size_t n = wcslen(e->wb_name_buf), start = 0;
    for (size_t i = 0; i < n; i++) if (e->wb_name_buf[i] == '\\') start = i + 1;
    e->FullDllName.Buffer = e->wb_name_buf;
    e->FullDllName.Length = (USHORT)(n * 2);
    e->FullDllName.MaximumLength = (USHORT)(n * 2 + 2);
    e->BaseDllName.Buffer = e->wb_name_buf + start;
    e->BaseDllName.Length = (USHORT)((n - start) * 2);
    e->BaseDllName.MaximumLength = (USHORT)((n - start) * 2 + 2);

    list_append(&ldr_data.InLoadOrderModuleList, &e->InLoadOrderLinks);
    list_append(&ldr_data.InMemoryOrderModuleList, &e->InMemoryOrderLinks);
    return e;
}

static void free_entry(LDR_DATA_TABLE_ENTRY *e)
{
    list_remove(&e->InLoadOrderLinks);
    list_remove(&e->InMemoryOrderLinks);
    list_remove(&e->InInitializationOrderLinks);
    wb_free(e);
}

/* ------------------------------------------------------------------ */
/* mapping + relocation                                                */

static NTSTATUS map_file(const WCHAR *dos_path, void **base)
{
    WCHAR nt_path[300] = u"\\??\\";
    /* "\\?\C:\x" and "\??\C:\x" are already NT-style: keep the part after the prefix */
    if ((dos_path[0] == '\\' && dos_path[1] == '\\' && dos_path[2] == '?' && dos_path[3] == '\\') ||
        (dos_path[0] == '\\' && dos_path[1] == '?' && dos_path[2] == '?' && dos_path[3] == '\\'))
        dos_path += 4;
    wcat(nt_path, dos_path, 300);
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, nt_path);
    OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &us, OBJ_CASE_INSENSITIVE, NULL, NULL };
    IO_STATUS_BLOCK iosb;
    HANDLE file, section;

    NTSTATUS st = NtOpenFile(&file, GENERIC_READ | GENERIC_EXECUTE, &oa, &iosb, FILE_SHARE_READ,
                             FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (!NT_SUCCESS(st)) return st;
    st = NtCreateSection(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, file);
    NtClose(file);
    if (!NT_SUCCESS(st)) return st;

    PVOID b = NULL;
    SIZE_T size = 0;
    st = NtMapViewOfSection(section, NtCurrentProcess(), &b, 0, 0, NULL, &size, ViewShare, 0, PAGE_EXECUTE_READ);
    NtClose(section);
    if (NT_SUCCESS(st)) *base = b;
    return st;
}

static NTSTATUS relocate(void *base)
{
    const pe_nt_headers64 *nt = nt_of(base);
    int64_t delta = (int64_t)((uint64_t)(uintptr_t)base - nt->OptionalHeader.ImageBase);
    if (!delta) return STATUS_SUCCESS;
    if (nt->FileHeader.Characteristics & PE_FILE_RELOCS_STRIPPED) return STATUS_INVALID_IMAGE_FORMAT;

    const pe_data_dir *dir = dir_of(base, PE_DIR_BASERELOC);
    uint32_t size_of_image = nt->OptionalHeader.SizeOfImage;
    if (!dir->VirtualAddress || !dir->Size) return STATUS_SUCCESS;
    if (dir->VirtualAddress + (uint64_t)dir->Size > size_of_image) return STATUS_INVALID_IMAGE_FORMAT;

    uint32_t off = 0;
    while (off + sizeof(pe_base_reloc) <= dir->Size) {
        const pe_base_reloc *blk = (const pe_base_reloc *)((uint8_t *)base + dir->VirtualAddress + off);
        if (blk->SizeOfBlock < sizeof(pe_base_reloc) || off + blk->SizeOfBlock > dir->Size) return STATUS_INVALID_IMAGE_FORMAT;
        if (blk->VirtualAddress >= size_of_image) return STATUS_INVALID_IMAGE_FORMAT;

        uint8_t *page = (uint8_t *)base + blk->VirtualAddress;
        SIZE_T span = 0x1000 + 8;                         /* a DIR64 may straddle into the next page */
        if (blk->VirtualAddress + span > size_of_image) span = size_of_image - blk->VirtualAddress;
        unprotect_t u;
        if (!NT_SUCCESS(unprotect(&u, page, span))) { reprotect(&u); return STATUS_INVALID_IMAGE_FORMAT; }

        const uint16_t *e = (const uint16_t *)(blk + 1);
        size_t count = (blk->SizeOfBlock - sizeof(pe_base_reloc)) / 2;
        for (size_t i = 0; i < count; i++) {
            unsigned type = e[i] >> 12, ofs = e[i] & 0xFFF;
            if (type == PE_REL_BASED_DIR64)       *(uint64_t *)(page + ofs) += (uint64_t)delta;
            else if (type == PE_REL_BASED_HIGHLOW) *(uint32_t *)(page + ofs) += (uint32_t)delta;
            else if (type != PE_REL_BASED_ABSOLUTE) { reprotect(&u); return STATUS_INVALID_IMAGE_FORMAT; }
        }
        reprotect(&u);
        off += blk->SizeOfBlock;
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* exports                                                             */

static NTSTATUS load_internal(const WCHAR *name, size_t n, LDR_DATA_TABLE_ENTRY **out);

static NTSTATUS get_export(void *base, const char *name, ULONG ordinal, void **addr, int depth)
{
    if (depth > 16) return STATUS_PROCEDURE_NOT_FOUND;   /* forwarder loop */
    const pe_data_dir *dir = dir_of(base, PE_DIR_EXPORT);
    if (!dir->VirtualAddress) return STATUS_PROCEDURE_NOT_FOUND;
    uint8_t *b = base;
    const pe_export_directory *ed = (const pe_export_directory *)(b + dir->VirtualAddress);
    const uint32_t *funcs = (const uint32_t *)(b + ed->AddressOfFunctions);
    const uint32_t *names = (const uint32_t *)(b + ed->AddressOfNames);
    const uint16_t *ords  = (const uint16_t *)(b + ed->AddressOfNameOrdinals);

    uint32_t index;
    if (name) {
        uint32_t lo = 0, hi = ed->NumberOfNames;
        for (;;) {
            if (lo >= hi) return STATUS_PROCEDURE_NOT_FOUND;
            uint32_t mid = (lo + hi) / 2;
            int c = strcmp(name, (const char *)(b + names[mid]));
            if (!c) { index = ords[mid]; break; }
            if (c < 0) hi = mid; else lo = mid + 1;
        }
    } else {
        if (ordinal < ed->Base) return STATUS_PROCEDURE_NOT_FOUND;
        index = ordinal - ed->Base;
    }
    if (index >= ed->NumberOfFunctions || !funcs[index]) return STATUS_PROCEDURE_NOT_FOUND;

    uint32_t rva = funcs[index];
    if (rva < dir->VirtualAddress || rva >= dir->VirtualAddress + dir->Size) {
        *addr = b + rva;
        return STATUS_SUCCESS;
    }

    /* forwarder "OTHER.Func" / "OTHER.#12" */
    const char *fwd = (const char *)(b + rva);
    const char *dot = NULL;
    for (const char *p = fwd; *p; p++) if (*p == '.') dot = p;
    if (!dot || dot == fwd || dot - fwd >= 250) return STATUS_PROCEDURE_NOT_FOUND;
    WCHAR dll[260];
    size_t k = 0;
    for (const char *p = fwd; p < dot; p++) dll[k++] = (WCHAR)(uint8_t)*p;
    dll[k] = 0;

    LDR_DATA_TABLE_ENTRY *target;
    NTSTATUS st = load_internal(dll, k, &target);
    if (!NT_SUCCESS(st)) return st;
    if (dot[1] == '#') {
        ULONG ord = 0;
        for (const char *p = dot + 2; *p >= '0' && *p <= '9'; p++) ord = ord * 10 + (ULONG)(*p - '0');
        return get_export(target->DllBase, NULL, ord, addr, depth + 1);
    }
    return get_export(target->DllBase, dot + 1, 0, addr, depth + 1);
}

/* ------------------------------------------------------------------ */
/* imports                                                             */

static void missing_import_stub(void)
{
    wb_dbg("ntdll: the program called an import WinBridge does not implement yet\n");
    NtTerminateProcess(NtCurrentProcess(), STATUS_ENTRYPOINT_NOT_FOUND);
}

static NTSTATUS snap_imports(LDR_DATA_TABLE_ENTRY *e)
{
    uint8_t *b = e->DllBase;
    const pe_data_dir *dir = dir_of(b, PE_DIR_IMPORT);
    if (!dir->VirtualAddress || !dir->Size) return STATUS_SUCCESS;

    for (const pe_import_descriptor *d = (const pe_import_descriptor *)(b + dir->VirtualAddress);
         d->Name || d->FirstThunk; d++) {
        const char *dll_a = (const char *)(b + d->Name);
        WCHAR dll[260];
        size_t k = 0;
        for (; dll_a[k] && k < 259; k++) dll[k] = (WCHAR)(uint8_t)dll_a[k];
        dll[k] = 0;

        LDR_DATA_TABLE_ENTRY *dep;
        NTSTATUS st = load_internal(dll, k, &dep);
        if (!NT_SUCCESS(st)) {
            wb_dbg("ntdll: %U requires %s, which could not be loaded (0x%x)\n", &e->BaseDllName, dll_a, (unsigned)st);
            return st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND ? STATUS_DLL_NOT_FOUND : st;
        }

        const uint64_t *lookup = (const uint64_t *)(b + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        uint64_t *iat = (uint64_t *)(b + d->FirstThunk);
        size_t count = 0;
        while (lookup[count]) count++;
        if (!count) continue;

        unprotect_t u;
        if (!NT_SUCCESS(unprotect(&u, iat, count * 8))) { reprotect(&u); return STATUS_ACCESS_VIOLATION; }
        for (size_t i = 0; i < count; i++) {
            void *fn = NULL;
            const char *fname;
            char ordbuf[16];
            if (lookup[i] & PE_ORDINAL_FLAG64) {
                ULONG ord = (ULONG)(lookup[i] & 0xFFFF);
                st = get_export(dep->DllBase, NULL, ord, &fn, 0);
                int p = 0;
                ordbuf[p++] = '#';
                char tmp[8]; int t = 0;
                do { tmp[t++] = (char)('0' + ord % 10); ord /= 10; } while (ord);
                while (t) ordbuf[p++] = tmp[--t];
                ordbuf[p] = 0;
                fname = ordbuf;
            } else {
                fname = (const char *)(b + (lookup[i] & 0x7FFFFFFF) + 2);
                st = get_export(dep->DllBase, fname, 0, &fn, 0);
            }
            if (!NT_SUCCESS(st)) {
                wb_dbg("ntdll: %U: import %s!%s not found\n", &e->BaseDllName, dll_a, fname);
                missing_imports++;
                fn = (void *)missing_import_stub;
            }
            iat[i] = (uint64_t)(uintptr_t)fn;
        }
        reprotect(&u);
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* static TLS                                                          */

static NTSTATUS tls_grow_all_threads(ULONG index);

static NTSTATUS setup_tls(LDR_DATA_TABLE_ENTRY *e)
{
    const pe_data_dir *dir = dir_of(e->DllBase, PE_DIR_TLS);
    if (!dir->VirtualAddress) return STATUS_SUCCESS;
    const pe_tls_directory64 *t = (const pe_tls_directory64 *)((uint8_t *)e->DllBase + dir->VirtualAddress);
    if (tls_count >= MAX_TLS) return STATUS_NO_MEMORY;

    ULONG index = tls_count++;
    tls_modules[index] = e;
    e->TlsIndex = (USHORT)index;
    e->wb_tls_template = (PVOID)(uintptr_t)t->StartAddressOfRawData;
    e->wb_tls_raw_size = t->EndAddressOfRawData - t->StartAddressOfRawData;
    e->wb_tls_zero_fill = t->SizeOfZeroFill;
    e->wb_tls_callbacks = (PVOID *)(uintptr_t)t->AddressOfCallBacks;
    if (t->AddressOfIndex) {
        unprotect_t u;
        if (NT_SUCCESS(unprotect(&u, (void *)(uintptr_t)t->AddressOfIndex, 4)))
            *(ULONG *)(uintptr_t)t->AddressOfIndex = index;
        reprotect(&u);
    }
    /* after process start every running thread gets its block now, as
     * Windows does (code and TLS callbacks of a DLL loaded later use the
     * slot on threads that started before it) */
    return process_initialized ? tls_grow_all_threads(index) : STATUS_SUCCESS;
}

static void *tls_block_for(LDR_DATA_TABLE_ENTRY *m)
{
    uint8_t *blk = wb_alloc(m->wb_tls_raw_size + m->wb_tls_zero_fill + 16);
    if (blk && m->wb_tls_raw_size) memcpy(blk, m->wb_tls_template, m->wb_tls_raw_size);
    return blk;
}

/* Each thread's ThreadLocalStoragePointer array has MAX_TLS slots plus two
 * links: all arrays form a list (under the loader lock) so that a DLL with
 * TLS loaded later can give every thread its block. */
#define TLS_NEXT MAX_TLS
#define TLS_PREV (MAX_TLS + 1)
static void **tls_threads;                       /* head of the list of arrays */

NTSTATUS wb_tls_alloc_thread(void)
{
    void **arr = wb_alloc((MAX_TLS + 2) * sizeof(void *));
    if (!arr) return STATUS_NO_MEMORY;
    memset(arr, 0, (MAX_TLS + 2) * sizeof(void *));
    RtlEnterCriticalSection(&wb_loader_lock);
    NTSTATUS st = STATUS_SUCCESS;
    for (ULONG i = 0; i < tls_count; i++)
        if (tls_modules[i] && !(arr[i] = tls_block_for(tls_modules[i]))) st = STATUS_NO_MEMORY;
    arr[TLS_NEXT] = tls_threads;
    if (tls_threads) tls_threads[TLS_PREV] = arr;
    tls_threads = arr;
    RtlLeaveCriticalSection(&wb_loader_lock);
    *(void ***)(nt_teb() + 0x58) = arr;
    return st;
}

/* called with the loader lock held */
static NTSTATUS tls_grow_all_threads(ULONG index)
{
    if (!*(void ***)(nt_teb() + 0x58)) {          /* the loading thread itself */
        NTSTATUS st = wb_tls_alloc_thread();
        if (!NT_SUCCESS(st)) return st;
    }
    for (void **arr = tls_threads; arr; arr = arr[TLS_NEXT])
        if (!arr[index] && !(arr[index] = tls_block_for(tls_modules[index]))) return STATUS_NO_MEMORY;
    return STATUS_SUCCESS;
}

void wb_tls_free_thread(void)
{
    void **arr = *(void ***)(nt_teb() + 0x58);
    if (!arr) return;
    RtlEnterCriticalSection(&wb_loader_lock);
    if (arr[TLS_PREV]) ((void **)arr[TLS_PREV])[TLS_NEXT] = arr[TLS_NEXT];
    else tls_threads = arr[TLS_NEXT];
    if (arr[TLS_NEXT]) ((void **)arr[TLS_NEXT])[TLS_PREV] = arr[TLS_PREV];
    RtlLeaveCriticalSection(&wb_loader_lock);
    for (ULONG i = 0; i < MAX_TLS; i++) if (arr[i]) wb_free(arr[i]);
    wb_free(arr);
    *(void ***)(nt_teb() + 0x58) = NULL;
}

static void call_tls_callbacks(LDR_DATA_TABLE_ENTRY *e, ULONG reason)
{
    if (!e->wb_tls_callbacks) return;
    for (PVOID *cb = e->wb_tls_callbacks; *cb; cb++)
        ((tls_callback_fn)*cb)(e->DllBase, reason, NULL);
}

/* ------------------------------------------------------------------ */
/* load                                                                */

/* DllPath of the LdrLoadDll call in progress: directories separated by
 * ';', searched before the exe directory (loader lock held) */
static const WCHAR *search_path;

/* try base_name in each directory of search_path */
static NTSTATUS map_from_search_path(const WCHAR *base_name, WCHAR *path, void **base)
{
    NTSTATUS st = STATUS_DLL_NOT_FOUND;
    for (const WCHAR *p = search_path; p && *p && !NT_SUCCESS(st); ) {
        const WCHAR *e = p;
        while (*e && *e != ';') e++;
        size_t k = (size_t)(e - p);
        if (k && k < 250) {
            memcpy(path, p, k * 2);
            if (path[k - 1] != '\\') path[k++] = '\\';
            path[k] = 0;
            wcat(path, base_name, 300);
            st = map_file(path, base);
        }
        p = *e ? e + 1 : e;
    }
    return st;
}

/* Find or load one module and its imports. Newly loaded modules are
 * queued in `pending` in dependency order (dependencies first). */
static NTSTATUS load_internal(const WCHAR *name, size_t n, LDR_DATA_TABLE_ENTRY **out)
{
    WCHAR base_name[260];
    int apiset = normalize(name, n, base_name, 260);

    LDR_DATA_TABLE_ENTRY *e = find_by_name(base_name);
    if (e) { *out = e; return STATUS_SUCCESS; }   /* includes modules still loading (cycles) */

    /* candidate paths */
    WCHAR path[300];
    NTSTATUS st = STATUS_DLL_NOT_FOUND;
    void *base = NULL;

    int builtin = is_builtin_only(base_name);
    if (has_path(name, n) && !apiset && !builtin) {
        size_t k = n < 299 ? n : 299;
        memcpy(path, name, k * 2);
        path[k] = 0;
        st = map_file(path, &base);
    } else {
        if (search_path && !is_known_dll(base_name) && !builtin)  /* 0. the caller's DllPath */
            st = map_from_search_path(base_name, path, &base);
        if (!NT_SUCCESS(st) && !is_known_dll(base_name) && !builtin) {  /* 1. directory of the exe */
            const UNICODE_STRING *img = (const UNICODE_STRING *)(nt_params() + PARAMS_IMAGE_PATH_NAME);
            size_t len = img->Length / 2, cut = 0;
            for (size_t i = 0; i < len; i++) if (img->Buffer[i] == '\\') cut = i + 1;
            if (cut && cut < 250) {
                memcpy(path, img->Buffer, cut * 2);
                path[cut] = 0;
                wcat(path, base_name, 300);
                st = map_file(path, &base);
            }
        }
        if (!NT_SUCCESS(st)) {                        /* 2. system32 (WinBridge builtins) */
            wcopy(path, SYSTEM32, 300);
            wcat(path, base_name, 300);
            st = map_file(path, &base);
        }
    }
    if (!NT_SUCCESS(st)) return st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND ? STATUS_DLL_NOT_FOUND : st;

    if (st == STATUS_IMAGE_NOT_AT_BASE && !NT_SUCCESS(st = relocate(base))) {
        NtUnmapViewOfSection(NtCurrentProcess(), base);
        return st;
    }

    e = new_entry(base, path, 1);
    if (!e) { NtUnmapViewOfSection(NtCurrentProcess(), base); return STATUS_NO_MEMORY; }
    e->wb_state = STATE_LOADING;
    if (process_initialized) e->wb_load_count = 1; else e->wb_load_count = -1; /* static imports are pinned */

    st = snap_imports(e);
    if (NT_SUCCESS(st)) st = setup_tls(e);
    if (!NT_SUCCESS(st)) {
        NtUnmapViewOfSection(NtCurrentProcess(), base);
        free_entry(e);
        return st;
    }
    e->wb_state = STATE_LOADED;
    if (pending_n < MAX_PENDING) pending[pending_n++] = e;
    *out = e;
    return STATUS_SUCCESS;
}

static BOOLEAN init_module(LDR_DATA_TABLE_ENTRY *e, PVOID reserved)
{
    if (e->Flags & LDRP_PROCESS_ATTACH_CALLED) return 1;
    e->Flags |= LDRP_PROCESS_ATTACH_CALLED | LDRP_ENTRY_PROCESSED;
    list_append(&ldr_data.InInitializationOrderModuleList, &e->InInitializationOrderLinks);
    call_tls_callbacks(e, DLL_PROCESS_ATTACH);
    if (!e->EntryPoint) return 1;
    return ((dllmain_fn)e->EntryPoint)(e->DllBase, DLL_PROCESS_ATTACH, reserved);
}

/* Initialize what this operation queued; nested loads from DllMain work
 * because they only process entries they queued themselves. */
static NTSTATUS run_pending(size_t start, PVOID reserved)
{
    size_t end = pending_n;
    NTSTATUS st = STATUS_SUCCESS;
    for (size_t i = start; i < end; i++) {
        if (!init_module(pending[i], reserved)) {
            wb_dbg("ntdll: DllMain of %U returned FALSE\n", &pending[i]->BaseDllName);
            st = STATUS_DLL_INIT_FAILED;
            break;
        }
    }
    pending_n = start;
    return st;
}

/* ------------------------------------------------------------------ */
/* process / thread lifecycle                                          */

NTSTATUS wb_ldr_init_process(void)
{
    uint8_t *peb = nt_peb();
    ldr_data.Length = sizeof ldr_data;
    list_init(&ldr_data.InLoadOrderModuleList);
    list_init(&ldr_data.InMemoryOrderModuleList);
    list_init(&ldr_data.InInitializationOrderModuleList);
    *(PEB_LDR_DATA **)(peb + PEB_LDR) = &ldr_data;

    RtlEnterCriticalSection(&wb_loader_lock);

    /* the exe and ntdll are already mapped by the kernel side */
    void *exe_base = *(void **)(peb + 0x10);
    const UNICODE_STRING *img = (const UNICODE_STRING *)(nt_params() + PARAMS_IMAGE_PATH_NAME);
    WCHAR exe_path[260];
    size_t k = img->Length / 2 < 259 ? img->Length / 2 : 259;
    memcpy(exe_path, img->Buffer, k * 2);
    exe_path[k] = 0;

    NTSTATUS st = relocate(exe_base);   /* no-op when mapped at ImageBase */
    if (!NT_SUCCESS(st)) { wb_dbg("ntdll: cannot relocate the program (0x%x)\n", (unsigned)st); goto out; }

    exe_entry = new_entry(exe_base, exe_path, 0);
    WCHAR ntdll_path[64];
    wcopy(ntdll_path, SYSTEM32, 64);
    wcat(ntdll_path, u"ntdll.dll", 64);
    LDR_DATA_TABLE_ENTRY *self = new_entry(__ImageBase, ntdll_path, 1);
    if (!exe_entry || !self) { st = STATUS_NO_MEMORY; goto out; }
    exe_entry->wb_load_count = self->wb_load_count = -1;
    self->EntryPoint = NULL;                   /* ntdll has no DllMain to call */
    self->wb_state = exe_entry->wb_state = STATE_LOADING;

    st = snap_imports(exe_entry);
    if (NT_SUCCESS(st)) st = setup_tls(exe_entry);
    if (!NT_SUCCESS(st)) goto out;
    exe_entry->wb_state = self->wb_state = STATE_LOADED;

    if (missing_imports && !(__wb_config.flags & WB_CFG_ALLOW_MISSING)) {
        wb_dbg("ntdll: %d import(s) not implemented yet (set WB_ALLOW_MISSING=1 to run anyway)\n", missing_imports);
        st = STATUS_ENTRYPOINT_NOT_FOUND;
        goto out;
    }

    st = wb_tls_alloc_thread();
    if (!NT_SUCCESS(st)) goto out;

    /* DLLs in dependency order, then the exe's TLS callbacks */
    self->Flags |= LDRP_PROCESS_ATTACH_CALLED | LDRP_ENTRY_PROCESSED;
    list_append(&ldr_data.InInitializationOrderModuleList, &self->InInitializationOrderLinks);
    st = run_pending(0, (PVOID)1 /* static load */);
    if (!NT_SUCCESS(st)) goto out;
    call_tls_callbacks(exe_entry, DLL_PROCESS_ATTACH);
    ldr_data.Initialized = 1;
    process_initialized = 1;
out:
    RtlLeaveCriticalSection(&wb_loader_lock);
    return st;
}

void *wb_ldr_exe_entry(void) { return exe_entry ? exe_entry->EntryPoint : NULL; }

static void notify_threads(ULONG reason)
{
    RtlEnterCriticalSection(&wb_loader_lock);
    LIST_ENTRY *head = &ldr_data.InInitializationOrderModuleList;
    if (reason == DLL_THREAD_ATTACH) {
        for (LIST_ENTRY *le = head->Flink; le != head; le = le->Flink) {
            LDR_DATA_TABLE_ENTRY *e = CONTAINING(le, LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks);
            call_tls_callbacks(e, reason);
            if (e->EntryPoint && !(e->Flags & LDRP_DONT_CALL_FOR_THREADS))
                ((dllmain_fn)e->EntryPoint)(e->DllBase, reason, NULL);
        }
        if (exe_entry) call_tls_callbacks(exe_entry, reason);
    } else {
        if (exe_entry) call_tls_callbacks(exe_entry, reason);
        for (LIST_ENTRY *le = head->Blink; le != head; le = le->Blink) {
            LDR_DATA_TABLE_ENTRY *e = CONTAINING(le, LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks);
            if (e->EntryPoint && !(e->Flags & LDRP_DONT_CALL_FOR_THREADS))
                ((dllmain_fn)e->EntryPoint)(e->DllBase, reason, NULL);
            call_tls_callbacks(e, reason);
        }
    }
    RtlLeaveCriticalSection(&wb_loader_lock);
}

void wb_ldr_thread_attach(void) { if (process_initialized) notify_threads(DLL_THREAD_ATTACH); }
void wb_ldr_thread_detach(void) { if (process_initialized) notify_threads(DLL_THREAD_DETACH); }

void wb_ldr_process_detach(void)
{
    if (!process_initialized) return;
    RtlEnterCriticalSection(&wb_loader_lock);
    ldr_data.ShutdownInProgress = 1;
    if (exe_entry) call_tls_callbacks(exe_entry, DLL_PROCESS_DETACH);
    LIST_ENTRY *head = &ldr_data.InInitializationOrderModuleList;
    for (LIST_ENTRY *le = head->Blink; le != head; le = le->Blink) {
        LDR_DATA_TABLE_ENTRY *e = CONTAINING(le, LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks);
        if (e->EntryPoint) ((dllmain_fn)e->EntryPoint)(e->DllBase, DLL_PROCESS_DETACH, (PVOID)1 /* terminating */);
        call_tls_callbacks(e, DLL_PROCESS_DETACH);
    }
    RtlLeaveCriticalSection(&wb_loader_lock);
}

/* ------------------------------------------------------------------ */
/* exported API                                                        */

/* TRUE while the DLL_PROCESS_DETACH calls of process exit run */
BOOLEAN RtlDllShutdownInProgress(void)
{
    return ldr_data.ShutdownInProgress != 0;
}

NTSTATUS LdrLoadDll(const WCHAR *SearchPath, PULONG Flags, const UNICODE_STRING *Name, PVOID *Base)
{
    (void)Flags;
    if (!Name || !Name->Buffer || !Base) return STATUS_INVALID_PARAMETER;

    RtlEnterCriticalSection(&wb_loader_lock);
    size_t start = pending_n;
    WCHAR base_name[260];
    normalize(Name->Buffer, Name->Length / 2, base_name, 260);
    LDR_DATA_TABLE_ENTRY *existing = find_by_name(base_name), *e = NULL;

    const WCHAR *saved_path = search_path;          /* DllMains may load more, with their own path */
    search_path = SearchPath;
    NTSTATUS st = load_internal(Name->Buffer, Name->Length / 2, &e);
    search_path = saved_path;
    if (NT_SUCCESS(st)) {
        st = run_pending(start, NULL);
        if (NT_SUCCESS(st)) {
            if (existing && e->wb_load_count > 0) e->wb_load_count++;
            e->ObsoleteLoadCount = (USHORT)(e->wb_load_count > 0 ? e->wb_load_count : 0xFFFF);
            *Base = e->DllBase;
        }
    } else {
        pending_n = start;
    }
    RtlLeaveCriticalSection(&wb_loader_lock);
    return st;
}

NTSTATUS LdrUnloadDll(PVOID Base)
{
    RtlEnterCriticalSection(&wb_loader_lock);
    LDR_DATA_TABLE_ENTRY *e = find_by_base(Base);
    NTSTATUS st = STATUS_DLL_NOT_FOUND;
    if (e) {
        st = STATUS_SUCCESS;
        if (e->wb_load_count > 0 && --e->wb_load_count == 0) {
            if ((e->Flags & LDRP_PROCESS_ATTACH_CALLED) && e->EntryPoint)
                ((dllmain_fn)e->EntryPoint)(e->DllBase, DLL_PROCESS_DETACH, NULL);
            call_tls_callbacks(e, DLL_PROCESS_DETACH);
            if (e->wb_tls_template) tls_modules[e->TlsIndex] = NULL;
            void *b = e->DllBase;
            free_entry(e);
            NtUnmapViewOfSection(NtCurrentProcess(), b);
        } else if (e->wb_load_count > 0) {
            e->ObsoleteLoadCount = (USHORT)e->wb_load_count;
        }
    }
    RtlLeaveCriticalSection(&wb_loader_lock);
    return st;
}

NTSTATUS LdrGetDllHandle(const WCHAR *SearchPath, PULONG Flags, const UNICODE_STRING *Name, PVOID *Base)
{
    (void)SearchPath; (void)Flags;
    if (!Name || !Name->Buffer || !Base) return STATUS_INVALID_PARAMETER;
    WCHAR base_name[260];
    normalize(Name->Buffer, Name->Length / 2, base_name, 260);
    RtlEnterCriticalSection(&wb_loader_lock);
    LDR_DATA_TABLE_ENTRY *e = find_by_name(base_name);
    if (e) *Base = e->DllBase;
    RtlLeaveCriticalSection(&wb_loader_lock);
    return e ? STATUS_SUCCESS : STATUS_DLL_NOT_FOUND;
}

NTSTATUS LdrGetProcedureAddress(PVOID Base, const ANSI_STRING *Name, ULONG Ordinal, PVOID *Address)
{
    if (!Address) return STATUS_INVALID_PARAMETER;
    RtlEnterCriticalSection(&wb_loader_lock);
    NTSTATUS st;
    if (!find_by_base(Base)) {
        st = STATUS_DLL_NOT_FOUND;
    } else {
        char name[256];
        const char *n = NULL;
        if (Name && Name->Buffer) {
            size_t len = Name->Length < 255 ? Name->Length : 255;
            memcpy(name, Name->Buffer, len);
            name[len] = 0;
            n = name;
        }
        size_t start = pending_n;
        void *addr = NULL;
        st = get_export(Base, n, Ordinal, &addr, 0);
        if (NT_SUCCESS(st)) st = run_pending(start, NULL);   /* forwarder targets loaded on the way */
        else pending_n = start;
        if (NT_SUCCESS(st)) *Address = addr;
        else {                                       /* WB_DEBUG: what a program probes and misses */
            LDR_DATA_TABLE_ENTRY *e = find_by_base(Base);
            if (n) wb_dbg("ntdll: GetProcAddress(%U, \"%s\") failed\n", e ? &e->BaseDllName : NULL, n);
            else wb_dbg("ntdll: GetProcAddress(%U, #%u) failed\n", e ? &e->BaseDllName : NULL, (unsigned)Ordinal);
        }
    }
    RtlLeaveCriticalSection(&wb_loader_lock);
    return st;
}

NTSTATUS LdrDisableThreadCalloutsForDll(PVOID Base)
{
    RtlEnterCriticalSection(&wb_loader_lock);
    LDR_DATA_TABLE_ENTRY *e = find_by_base(Base);
    if (e) e->Flags |= LDRP_DONT_CALL_FOR_THREADS;
    RtlLeaveCriticalSection(&wb_loader_lock);
    return e ? STATUS_SUCCESS : STATUS_DLL_NOT_FOUND;
}

NTSTATUS LdrFindEntryForAddress(PVOID Address, LDR_DATA_TABLE_ENTRY **Entry)
{
    NTSTATUS st = STATUS_NOT_MAPPED_VIEW;
    RtlEnterCriticalSection(&wb_loader_lock);
    LDR_DATA_TABLE_ENTRY *e;
    FOR_EACH_LOADED(e) {
        if ((uint8_t *)Address >= (uint8_t *)e->DllBase && (uint8_t *)Address < (uint8_t *)e->DllBase + e->SizeOfImage) {
            *Entry = e;
            st = STATUS_SUCCESS;
            break;
        }
    }
    RtlLeaveCriticalSection(&wb_loader_lock);
    return st;
}

PVOID RtlPcToFileHeader(PVOID pc, PVOID *base)
{
    LDR_DATA_TABLE_ENTRY *e;
    *base = NT_SUCCESS(LdrFindEntryForAddress(pc, &e)) ? e->DllBase : NULL;
    return *base;
}

/* LdrLockLoaderLock / LdrUnlockLoaderLock: the loader lock taken from
 * outside. Flag 0x2 (LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY) reports through
 * *Disposition (1 = acquired, 2 = busy); the cookie is checked on unlock. */
#define LDR_LOCK_TRY_ONLY 0x2
#define LDR_LOCK_COOKIE   0x57420000UL

NTSTATUS LdrLockLoaderLock(ULONG Flags, PULONG Disposition, PULONG_PTR Cookie)
{
    if (Disposition) *Disposition = 0;
    if (Cookie) *Cookie = 0;
    if (Flags & LDR_LOCK_TRY_ONLY) {
        if (!Disposition) return STATUS_INVALID_PARAMETER;
        if (!RtlTryEnterCriticalSection(&wb_loader_lock)) { *Disposition = 2; return STATUS_SUCCESS; }
        *Disposition = 1;
    } else {
        RtlEnterCriticalSection(&wb_loader_lock);
        if (Disposition) *Disposition = 1;
    }
    if (Cookie) *Cookie = LDR_LOCK_COOKIE;
    return STATUS_SUCCESS;
}

NTSTATUS LdrUnlockLoaderLock(ULONG Flags, ULONG_PTR Cookie)
{
    (void)Flags;
    if (Cookie && Cookie != LDR_LOCK_COOKIE) return STATUS_INVALID_PARAMETER;
    if (!Cookie) return STATUS_SUCCESS;
    RtlLeaveCriticalSection(&wb_loader_lock);
    return STATUS_SUCCESS;
}
