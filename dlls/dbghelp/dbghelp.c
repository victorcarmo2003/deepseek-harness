/* dbghelp.c - stack walking and symbols (phase 9a).
 *
 * Crash reporters walk their own stack and name the frames. StackWalk64
 * unwinds an AMD64 CONTEXT with ntdll's RtlVirtualUnwind (the .pdata of
 * each image), so it works for the calling process only. There are no
 * PDBs: symbols come from the export tables of the loaded modules, the
 * nearest export at or below the address, and there are no line numbers.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define WB_MINIDLL_MAIN
#include "wb/minidll.h"
#include "wb/context.h"
#include "wb/pe.h"

typedef uint64_t DWORD64, ULONG64;
typedef char CHAR;

#define IMAGE_FILE_MACHINE_AMD64 0x8664
#define ERROR_MOD_NOT_FOUND      126
#define ERROR_INVALID_ADDRESS    487

IMPORT PRUNTIME_FUNCTION RtlLookupFunctionEntry(uint64_t pc, uint64_t *base, PUNWIND_HISTORY_TABLE history);
IMPORT PVOID RtlVirtualUnwind(uint32_t type, uint64_t base, uint64_t pc, PRUNTIME_FUNCTION func, PCONTEXT ctx,
                              PVOID *handler_data, uint64_t *establisher, PKNONVOLATILE_CONTEXT_POINTERS ptrs);
IMPORT PVOID RtlPcToFileHeader(PVOID pc, PVOID *base);
IMPORT DWORD GetModuleFileNameA(HANDLE, LPSTR, DWORD);

typedef enum { AddrMode1616, AddrMode1632, AddrModeReal, AddrModeFlat } ADDRESS_MODE;

typedef struct {
    DWORD64      Offset;
    WORD         Segment;
    ADDRESS_MODE Mode;
} ADDRESS64;

typedef struct {
    ADDRESS64 AddrPC, AddrReturn, AddrFrame, AddrStack;
    PVOID     FuncTableEntry;
    DWORD64   Params[4];
    BOOL      Far, Virtual;
    DWORD64   Reserved[3];
    /* KDHELP64 and AddrBStore follow; untouched */
} STACKFRAME64;

typedef struct {
    DWORD   SizeOfStruct;
    DWORD64 BaseOfImage;
    DWORD   ImageSize, TimeDateStamp, CheckSum, NumSyms;
    int     SymType;
    CHAR    ModuleName[32];
    CHAR    ImageName[256];
    CHAR    LoadedImageName[256];
    /* PDB fields follow; left as the caller set them */
} IMAGEHLP_MODULE64;

typedef struct {
    ULONG   SizeOfStruct, TypeIndex;
    ULONG64 Reserved[2];
    ULONG   Index, Size;
    ULONG64 ModBase;
    ULONG   Flags;
    ULONG64 Value, Address;
    ULONG   Register, Scope, Tag, NameLen, MaxNameLen;
    CHAR    Name[1];
} SYMBOL_INFO;

typedef struct {
    DWORD   SizeOfStruct;
    DWORD64 Address;
    DWORD   Size, Flags, MaxNameLength;
    CHAR    Name[1];
} IMAGEHLP_SYMBOL64;

#define SymExport 4          /* SYM_TYPE */
#define SYMFLAG_EXPORT 0x200
#define SymTagFunction 5

static DWORD options;

EXPORT BOOL  SymInitialize(HANDLE process, LPCSTR path, BOOL invade) { (void)process; (void)path; (void)invade; return TRUE; }
EXPORT BOOL  SymInitializeW(HANDLE process, LPCWSTR path, BOOL invade) { (void)process; (void)path; (void)invade; return TRUE; }
EXPORT BOOL  SymCleanup(HANDLE process) { (void)process; return TRUE; }
EXPORT DWORD SymSetOptions(DWORD o) { options = o; return options; }
EXPORT DWORD SymGetOptions(void) { return options; }
EXPORT BOOL  SymRefreshModuleList(HANDLE process) { (void)process; return TRUE; }

EXPORT PVOID SymFunctionTableAccess64(HANDLE process, DWORD64 addr)
{
    (void)process;
    uint64_t base;
    return RtlLookupFunctionEntry(addr, &base, NULL);
}

EXPORT DWORD64 SymGetModuleBase64(HANDLE process, DWORD64 addr)
{
    (void)process;
    PVOID base = NULL;
    RtlPcToFileHeader((PVOID)addr, &base);
    return (DWORD64)base;
}

static const pe_nt_headers64 *nt_of(BYTE *base)
{
    const pe_dos_header *dos = (const pe_dos_header *)base;
    if (dos->e_magic != PE_DOS_MAGIC) return NULL;
    const pe_nt_headers64 *nt = (const pe_nt_headers64 *)(base + dos->e_lfanew);
    return nt->Signature == PE_NT_SIGNATURE ? nt : NULL;
}

EXPORT BOOL SymGetModuleInfo64(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64 *info)
{
    BYTE *base = (BYTE *)SymGetModuleBase64(process, addr);
    const pe_nt_headers64 *nt = base ? nt_of(base) : NULL;
    if (!info || !nt) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
    info->BaseOfImage = (DWORD64)base;
    info->ImageSize = nt->OptionalHeader.SizeOfImage;
    info->TimeDateStamp = nt->FileHeader.TimeDateStamp;
    info->CheckSum = nt->OptionalHeader.CheckSum;
    info->NumSyms = 0;
    info->SymType = SymExport;
    DWORD n = GetModuleFileNameA(base, info->ImageName, sizeof info->ImageName);
    if (!n) info->ImageName[0] = 0;
    memcpy(info->LoadedImageName, info->ImageName, sizeof info->ImageName);
    const char *name = info->ImageName;
    for (const char *p = info->ImageName; *p; p++) if (*p == '\\' || *p == '/') name = p + 1;
    unsigned i = 0;
    for (; name[i] && name[i] != '.' && i < sizeof info->ModuleName - 1; i++) info->ModuleName[i] = name[i];
    info->ModuleName[i] = 0;
    return TRUE;
}

/* the nearest export at or below addr: its name, address and the next export's start */
static BOOL nearest_export(DWORD64 addr, const char **name, DWORD64 *start, DWORD64 *mod)
{
    BYTE *base = (BYTE *)SymGetModuleBase64(NULL, addr);
    const pe_nt_headers64 *nt = base ? nt_of(base) : NULL;
    if (!nt) return FALSE;
    const pe_data_dir *d = &nt->OptionalHeader.DataDirectory[PE_DIR_EXPORT];
    if (!d->VirtualAddress || !d->Size) return FALSE;
    const pe_export_directory *ex = (const pe_export_directory *)(base + d->VirtualAddress);
    const uint32_t *funcs = (const uint32_t *)(base + ex->AddressOfFunctions);
    const uint32_t *names = (const uint32_t *)(base + ex->AddressOfNames);
    const uint16_t *ords = (const uint16_t *)(base + ex->AddressOfNameOrdinals);
    DWORD rva = (DWORD)(addr - (DWORD64)base), best = 0;
    const char *best_name = NULL;
    for (DWORD i = 0; i < ex->NumberOfNames; i++) {
        DWORD f = funcs[ords[i]];
        if (f >= d->VirtualAddress && f < d->VirtualAddress + d->Size) continue;   /* forwarder */
        if (f <= rva && f >= best) { best = f; best_name = (const char *)(base + names[i]); }
    }
    if (!best_name) return FALSE;
    *name = best_name;
    *start = (DWORD64)base + best;
    *mod = (DWORD64)base;
    return TRUE;
}

EXPORT BOOL SymFromAddr(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO *sym)
{
    (void)process;
    const char *name;
    DWORD64 start, mod;
    if (!sym || !nearest_export(addr, &name, &start, &mod)) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
    size_t n = strlen(name);
    sym->TypeIndex = 0;
    sym->Index = 0;
    sym->Size = 0;
    sym->ModBase = mod;
    sym->Flags = SYMFLAG_EXPORT;
    sym->Value = sym->Address = start;
    sym->Register = sym->Scope = 0;
    sym->Tag = SymTagFunction;
    sym->NameLen = (ULONG)n;
    if (sym->MaxNameLen) {
        size_t c = n < sym->MaxNameLen - 1 ? n : sym->MaxNameLen - 1;
        memcpy(sym->Name, name, c);
        sym->Name[c] = 0;
    }
    if (disp) *disp = addr - start;
    return TRUE;
}

EXPORT BOOL SymGetSymFromAddr64(HANDLE process, DWORD64 addr, DWORD64 *disp, IMAGEHLP_SYMBOL64 *sym)
{
    (void)process;
    const char *name;
    DWORD64 start, mod;
    if (!sym || !nearest_export(addr, &name, &start, &mod)) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
    size_t n = strlen(name);
    sym->Address = start;
    sym->Size = 0;
    sym->Flags = SYMFLAG_EXPORT;
    if (sym->MaxNameLength) {
        size_t c = n < sym->MaxNameLength - 1 ? n : sym->MaxNameLength - 1;
        memcpy(sym->Name, name, c);
        sym->Name[c] = 0;
    }
    if (disp) *disp = addr - start;
    return TRUE;
}

EXPORT BOOL SymGetLineFromAddr64(HANDLE process, DWORD64 addr, DWORD *disp, void *line)
{
    (void)process; (void)addr; (void)disp; (void)line;
    SetLastError(ERROR_INVALID_ADDRESS);                     /* no PDBs, no line numbers */
    return FALSE;
}

/* ---------------- StackWalk64 ---------------- */

static uint64_t teb_q(unsigned off)
{
    uint64_t v;
    __asm__ volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"((uint64_t)off));
    return v;
}

#define WALK_STARTED 0x5742574B4C4B4153ull      /* marks a frame whose first call returned */

EXPORT BOOL StackWalk64(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME64 *frame, PVOID context,
                        PVOID read_mem, PVOID table_access, PVOID module_base, PVOID translate)
{
    (void)process; (void)thread; (void)read_mem; (void)table_access; (void)module_base; (void)translate;
    if (machine != IMAGE_FILE_MACHINE_AMD64 || !frame || !context) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    CONTEXT *ctx = context;
    uint64_t stack_base = teb_q(0x08), stack_limit = teb_q(0x10);

    if (frame->Reserved[0] != WALK_STARTED) {
        /* first call: report the context's own frame */
        frame->Reserved[0] = WALK_STARTED;
    } else {
        uint64_t rip = ctx->Rip, rsp = ctx->Rsp;
        if (!rip || rsp < stack_limit || rsp >= stack_base) return FALSE;
        uint64_t base;
        PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(rip, &base, NULL);
        if (fn) {
            PVOID data;
            uint64_t est;
            RtlVirtualUnwind(0, base, rip, fn, ctx, &data, &est, NULL);
        } else {
            /* leaf function: the return address is on top of the stack */
            ctx->Rip = *(uint64_t *)rsp;
            ctx->Rsp = rsp + 8;
        }
        if (!ctx->Rip || ctx->Rsp <= rsp || ctx->Rsp >= stack_base) return FALSE;
    }
    frame->AddrPC.Offset = ctx->Rip;
    frame->AddrPC.Mode = AddrModeFlat;
    frame->AddrStack.Offset = ctx->Rsp;
    frame->AddrStack.Mode = AddrModeFlat;
    frame->AddrFrame.Offset = ctx->Rbp;
    frame->AddrFrame.Mode = AddrModeFlat;
    frame->AddrReturn.Offset = 0;
    frame->AddrReturn.Mode = AddrModeFlat;
    frame->FuncTableEntry = SymFunctionTableAccess64(process, ctx->Rip);
    frame->Far = FALSE;
    frame->Virtual = TRUE;
    return TRUE;
}

/* ---- deepseek-harness fork: what Node's crash reporting imports ---- */

#define ERROR_NOT_SUPPORTED_ 50
#define ERROR_INSUFFICIENT_BUFFER_ 122

/* no dump writer: callers treat FALSE as "no dump", as when dbghelp refuses */
EXPORT BOOL MiniDumpWriteDump(HANDLE process, DWORD pid, HANDLE file, int type,
                              void *exc, void *user, void *callback)
{
    (void)process; (void)pid; (void)file; (void)type; (void)exc; (void)user; (void)callback;
    SetLastError(ERROR_NOT_SUPPORTED_);
    return FALSE;
}

static WCHAR search_path[1024];

EXPORT BOOL SymGetSearchPathW(HANDLE process, LPWSTR out, DWORD len)
{
    (void)process;
    DWORD n = 0;
    while (search_path[n]) n++;
    if (!out || len <= n) { SetLastError(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    for (DWORD i = 0; i <= n; i++) out[i] = search_path[i];
    return TRUE;
}

EXPORT BOOL SymSetSearchPathW(HANDLE process, LPCWSTR path)
{
    (void)process;
    DWORD i = 0;
    if (path) for (; path[i] && i < 1023; i++) search_path[i] = path[i];
    search_path[i] = 0;
    return TRUE;
}

/* no demangler: the decorated name comes back as is */
EXPORT DWORD UnDecorateSymbolName(LPCSTR name, LPSTR out, DWORD len, DWORD flags)
{
    (void)flags;
    if (!name || !out || !len) return 0;
    DWORD i = 0;
    for (; name[i] && i + 1 < len; i++) out[i] = name[i];
    out[i] = 0;
    return i;
}
