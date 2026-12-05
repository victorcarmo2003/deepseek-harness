/* unwind.c - x64 table-based unwinding (.pdata / .xdata).
 *
 * RtlLookupFunctionEntry finds the RUNTIME_FUNCTION covering a pc (image
 * .pdata or tables registered with RtlAddFunctionTable, for JITs).
 * RtlVirtualUnwind undoes one frame: epilog emulation when the pc is in
 * an epilog, otherwise the unwind codes of the executed part of the prolog.
 * Layouts and rules from the Microsoft x64 exception handling spec.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "ntdll.h"
#include "wb/context.h"
#include "wb/pe.h"

enum {
    UWOP_PUSH_NONVOL = 0, UWOP_ALLOC_LARGE, UWOP_ALLOC_SMALL, UWOP_SET_FPREG,
    UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR, UWOP_EPILOG, UWOP_SPARE_CODE,
    UWOP_SAVE_XMM128, UWOP_SAVE_XMM128_FAR, UWOP_PUSH_MACHFRAME,
};

typedef union {
    struct { uint8_t offset; uint8_t op : 4; uint8_t info : 4; } s;
    uint16_t frame_offset;
} UNWIND_CODE;

typedef struct {
    uint8_t version : 3;
    uint8_t flags : 5;
    uint8_t prolog;
    uint8_t count;
    uint8_t frame_reg : 4;
    uint8_t frame_offset : 4;
    UNWIND_CODE codes[1];
} UNWIND_INFO;

/* ---------------- dynamic function tables (JIT code) ---------------- */

typedef struct dyn_table {
    struct dyn_table *next;
    PRUNTIME_FUNCTION table;
    uint32_t count;
    uint64_t base;
} dyn_table;

static dyn_table *dyn_tables;
static RTL_CRITICAL_SECTION dyn_lock;
static volatile LONG dyn_lock_ready;

static void dyn_lock_init(void)
{
    LONG expected = 0;
    if (__atomic_compare_exchange_n(&dyn_lock_ready, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        RtlInitializeCriticalSection(&dyn_lock);
        __atomic_store_n(&dyn_lock_ready, 2, __ATOMIC_RELEASE);
    }
    while (__atomic_load_n(&dyn_lock_ready, __ATOMIC_ACQUIRE) != 2) NtYieldExecution();
}

BOOLEAN RtlAddFunctionTable(PRUNTIME_FUNCTION table, uint32_t count, uint64_t base)
{
    dyn_lock_init();
    dyn_table *t = wb_alloc(sizeof *t);
    if (!t) return 0;
    t->table = table;
    t->count = count;
    t->base = base;
    RtlEnterCriticalSection(&dyn_lock);
    t->next = dyn_tables;
    dyn_tables = t;
    RtlLeaveCriticalSection(&dyn_lock);
    return 1;
}

BOOLEAN RtlDeleteFunctionTable(PRUNTIME_FUNCTION table)
{
    dyn_lock_init();
    RtlEnterCriticalSection(&dyn_lock);
    for (dyn_table **p = &dyn_tables; *p; p = &(*p)->next) {
        if ((*p)->table == table) {
            dyn_table *t = *p;
            *p = t->next;
            RtlLeaveCriticalSection(&dyn_lock);
            wb_free(t);
            return 1;
        }
    }
    RtlLeaveCriticalSection(&dyn_lock);
    return 0;
}

/* growable tables (V8): the handle is the dyn_table; entries are appended
 * in place by the caller, which then publishes the new count */
NTSTATUS RtlAddGrowableFunctionTable(PVOID *handle, PRUNTIME_FUNCTION table, uint32_t count, uint32_t max,
                                     uint64_t base, uint64_t end)
{
    (void)max; (void)end;
    dyn_lock_init();
    dyn_table *t = wb_alloc(sizeof *t);
    if (!t) return STATUS_NO_MEMORY;
    t->table = table;
    t->count = count;
    t->base = base;
    RtlEnterCriticalSection(&dyn_lock);
    t->next = dyn_tables;
    dyn_tables = t;
    RtlLeaveCriticalSection(&dyn_lock);
    *handle = t;
    return STATUS_SUCCESS;
}

void RtlGrowFunctionTable(PVOID handle, uint32_t count)
{
    dyn_lock_init();
    RtlEnterCriticalSection(&dyn_lock);
    ((dyn_table *)handle)->count = count;
    RtlLeaveCriticalSection(&dyn_lock);
}

void RtlDeleteGrowableFunctionTable(PVOID handle)
{
    dyn_lock_init();
    RtlEnterCriticalSection(&dyn_lock);
    for (dyn_table **p = &dyn_tables; *p; p = &(*p)->next) {
        if (*p == handle) {
            *p = ((dyn_table *)handle)->next;
            break;
        }
    }
    RtlLeaveCriticalSection(&dyn_lock);
    wb_free(handle);
}

/* ---------------- lookup ---------------- */

static PRUNTIME_FUNCTION search_table(PRUNTIME_FUNCTION t, uint32_t count, uint32_t rva)
{
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (rva < t[mid].BeginAddress) hi = mid;
        else if (rva >= t[mid].EndAddress) lo = mid + 1;
        else return &t[mid];
    }
    return NULL;
}

PRUNTIME_FUNCTION RtlLookupFunctionEntry(uint64_t pc, uint64_t *base, PUNWIND_HISTORY_TABLE history)
{
    (void)history;
    LDR_DATA_TABLE_ENTRY *e;
    if (NT_SUCCESS(LdrFindEntryForAddress((PVOID)pc, &e))) {
        uint8_t *b = e->DllBase;
        const pe_nt_headers64 *nt = (const pe_nt_headers64 *)(b + ((const pe_dos_header *)b)->e_lfanew);
        const pe_data_dir *dir = &nt->OptionalHeader.DataDirectory[PE_DIR_EXCEPTION];
        *base = (uint64_t)(uintptr_t)b;
        if (!dir->VirtualAddress) return NULL;
        PRUNTIME_FUNCTION f = search_table((PRUNTIME_FUNCTION)(b + dir->VirtualAddress),
                                           dir->Size / sizeof(RUNTIME_FUNCTION), (uint32_t)(pc - *base));
        /* indirect entry: UnwindData points at another RUNTIME_FUNCTION */
        while (f && (f->UnwindData & 1)) f = (PRUNTIME_FUNCTION)(b + (f->UnwindData & ~1u));
        return f;
    }

    if (__atomic_load_n(&dyn_lock_ready, __ATOMIC_ACQUIRE) != 2) return NULL;
    PRUNTIME_FUNCTION f = NULL;
    RtlEnterCriticalSection(&dyn_lock);
    for (dyn_table *t = dyn_tables; t && !f; t = t->next) {
        if (pc < t->base) continue;
        f = search_table(t->table, t->count, (uint32_t)(pc - t->base));
        if (f) *base = t->base;
    }
    RtlLeaveCriticalSection(&dyn_lock);
    return f;
}

/* ---------------- epilog detection / emulation ---------------- */

static uint64_t *reg_ptr(CONTEXT *c, unsigned r) { return &c->Rax + r; }   /* Rax..R15 are contiguous */

/* Is pc at an epilog: [add rsp,imm | lea rsp,[reg+disp]] pop* (ret | jmp out) */
static int in_epilog(const uint8_t *pc, uint64_t base, const RUNTIME_FUNCTION *f)
{
    if (pc[0] == 0x48 && pc[1] == 0x83 && pc[2] == 0xC4) pc += 4;
    else if (pc[0] == 0x48 && pc[1] == 0x81 && pc[2] == 0xC4) pc += 7;
    else if ((pc[0] & 0xFE) == 0x48 && pc[1] == 0x8D && ((pc[2] >> 3) & 7) == 4) {
        unsigned mod = pc[2] >> 6, rm = pc[2] & 7;
        if (mod == 3) return 0;
        pc += 3 + (rm == 4) + (mod == 1 ? 1 : mod == 2 ? 4 : 0);
    }
    for (;;) {
        const uint8_t *q = pc;
        if ((*q & 0xF0) == 0x40) q++;
        if ((*q & 0xF8) == 0x58) { pc = q + 1; continue; }
        break;
    }
    if (pc[0] == 0xC3 || (pc[0] == 0xF3 && pc[1] == 0xC3) || pc[0] == 0xC2) return 1;
    if (pc[0] == 0xE9) {                                 /* jmp rel32: tail call if it leaves the function */
        uint64_t target = (uint64_t)(uintptr_t)pc + 5 + (int64_t)*(const int32_t *)(pc + 1);
        return target < base + f->BeginAddress || target >= base + f->EndAddress;
    }
    if (pc[0] == 0xFF && pc[1] == 0x25) return 1;        /* jmp [rip+x] */
    if (pc[0] == 0x48 && pc[1] == 0xFF && pc[2] == 0x25) return 1;
    return 0;
}

static void run_epilog(const uint8_t *pc, CONTEXT *c)
{
    if (pc[0] == 0x48 && pc[1] == 0x83 && pc[2] == 0xC4) { c->Rsp += (int64_t)(int8_t)pc[3]; pc += 4; }
    else if (pc[0] == 0x48 && pc[1] == 0x81 && pc[2] == 0xC4) { c->Rsp += (int64_t)*(const int32_t *)(pc + 3); pc += 7; }
    else if ((pc[0] & 0xFE) == 0x48 && pc[1] == 0x8D && ((pc[2] >> 3) & 7) == 4) {
        unsigned mod = pc[2] >> 6, rm = pc[2] & 7, b = rm | ((pc[0] & 1) << 3);
        const uint8_t *d = pc + 3;
        if (rm == 4) { b = (d[0] & 7) | ((pc[0] & 1) << 3); d++; }   /* SIB: base only */
        int64_t disp = mod == 1 ? (int8_t)d[0] : mod == 2 ? *(const int32_t *)d : 0;
        c->Rsp = *reg_ptr(c, b) + (uint64_t)disp;
        pc = d + (mod == 1 ? 1 : mod == 2 ? 4 : 0);
    }
    for (;;) {
        unsigned rex = 0;
        const uint8_t *q = pc;
        if ((*q & 0xF0) == 0x40) rex = *q++;
        if ((*q & 0xF8) != 0x58) break;
        *reg_ptr(c, (*q & 7) | ((rex & 1) << 3)) = *(uint64_t *)(uintptr_t)c->Rsp;
        c->Rsp += 8;
        pc = q + 1;
    }
    c->Rip = *(uint64_t *)(uintptr_t)c->Rsp;             /* ret, or tail call: same effect */
    c->Rsp += 8;
}

/* ---------------- RtlVirtualUnwind ---------------- */

static unsigned code_size(UNWIND_CODE c)
{
    switch (c.s.op) {
    case UWOP_ALLOC_LARGE:     return 2 + (c.s.info != 0);
    case UWOP_SAVE_NONVOL:
    case UWOP_SAVE_XMM128:
    case UWOP_EPILOG:          return 2;
    case UWOP_SAVE_NONVOL_FAR:
    case UWOP_SAVE_XMM128_FAR:
    case UWOP_SPARE_CODE:      return 3;
    default:                   return 1;
    }
}

PVOID RtlVirtualUnwind(uint32_t type, uint64_t base, uint64_t pc, PRUNTIME_FUNCTION func, PCONTEXT ctx,
                       PVOID *handler_data, uint64_t *establisher, PKNONVOLATILE_CONTEXT_POINTERS ptrs)
{
    (void)ptrs;
    const UNWIND_INFO *info = (const UNWIND_INFO *)(uintptr_t)(base + func->UnwindData);
    uint32_t prolog_offset = (uint32_t)(pc - base - func->BeginAddress);
    PVOID handler = NULL;
    int mach_frame = 0;

    /* establisher frame: rsp after the prolog, or frame register - offset */
    uint64_t frame = ctx->Rsp;
    if (info->frame_reg) {
        int fp_set = prolog_offset >= info->prolog;
        for (unsigned i = 0; !fp_set && i < info->count; i += code_size(info->codes[i]))
            if (info->codes[i].s.op == UWOP_SET_FPREG && prolog_offset >= info->codes[i].s.offset) fp_set = 1;
        if (fp_set) frame = *reg_ptr(ctx, info->frame_reg) - info->frame_offset * 16u;
    }
    *establisher = frame;
    if (handler_data) *handler_data = NULL;

    if (prolog_offset >= info->prolog && in_epilog((const uint8_t *)(uintptr_t)pc, base, func)) {
        run_epilog((const uint8_t *)(uintptr_t)pc, ctx);
        return NULL;                                     /* no handlers in epilogs */
    }

    int primary = 1;
    for (;;) {
        for (unsigned i = 0; i < info->count; i += code_size(info->codes[i])) {
            UNWIND_CODE c = info->codes[i];
            if (prolog_offset < c.s.offset) continue;    /* not executed yet */
            switch (c.s.op) {
            case UWOP_PUSH_NONVOL:
                *reg_ptr(ctx, c.s.info) = *(uint64_t *)(uintptr_t)ctx->Rsp;
                ctx->Rsp += 8;
                break;
            case UWOP_ALLOC_LARGE:
                ctx->Rsp += c.s.info ? *(const uint32_t *)&info->codes[i + 1] : info->codes[i + 1].frame_offset * 8u;
                break;
            case UWOP_ALLOC_SMALL:
                ctx->Rsp += c.s.info * 8u + 8;
                break;
            case UWOP_SET_FPREG:
                ctx->Rsp = *reg_ptr(ctx, info->frame_reg) - info->frame_offset * 16u;
                break;
            case UWOP_SAVE_NONVOL:
                *reg_ptr(ctx, c.s.info) = *(uint64_t *)(uintptr_t)(frame + info->codes[i + 1].frame_offset * 8u);
                break;
            case UWOP_SAVE_NONVOL_FAR:
                *reg_ptr(ctx, c.s.info) = *(uint64_t *)(uintptr_t)(frame + *(const uint32_t *)&info->codes[i + 1]);
                break;
            case UWOP_SAVE_XMM128:
                ctx->FltSave.XmmRegisters[c.s.info] = *(M128A *)(uintptr_t)(frame + info->codes[i + 1].frame_offset * 16u);
                break;
            case UWOP_SAVE_XMM128_FAR:
                ctx->FltSave.XmmRegisters[c.s.info] = *(M128A *)(uintptr_t)(frame + *(const uint32_t *)&info->codes[i + 1]);
                break;
            case UWOP_PUSH_MACHFRAME:
                if (c.s.info) ctx->Rsp += 8;                 /* error code */
                ctx->Rip = *(uint64_t *)(uintptr_t)ctx->Rsp;
                ctx->Rsp = *(uint64_t *)(uintptr_t)(ctx->Rsp + 24);
                mach_frame = 1;
                break;
            default:                                         /* UWOP_EPILOG (v2) etc.: nothing to undo */
                break;
            }
        }

        if (primary && (info->flags & type) && prolog_offset >= info->prolog) {
            const uint32_t *h = (const uint32_t *)&info->codes[(info->count + 1) & ~1];
            handler = (PVOID)(uintptr_t)(base + *h);
            if (handler_data) *handler_data = (PVOID)(h + 1);
        }
        if (!(info->flags & UNW_FLAG_CHAININFO)) break;
        func = (PRUNTIME_FUNCTION)&info->codes[(info->count + 1) & ~1];
        info = (const UNWIND_INFO *)(uintptr_t)(base + func->UnwindData);
        prolog_offset = ~0u;                                 /* chained prologs ran completely */
        primary = 0;
    }

    if (!mach_frame) {
        ctx->Rip = *(uint64_t *)(uintptr_t)ctx->Rsp;
        ctx->Rsp += 8;
    }
    return handler;
}

/* Return addresses of the calling stack, found by unwinding with .pdata.
 * frames[0] is in the caller of this function when skip is 0. */
void RtlCaptureContext(PCONTEXT ctx);

USHORT RtlCaptureStackBackTrace(ULONG skip, ULONG count, PVOID *frames, PULONG hash)
{
    CONTEXT ctx;
    ULONG n = 0, sum = 0;
    RtlCaptureContext(&ctx);
    /* stay on this thread's stack, as RtlWalkFrameChain does: a frame with no
     * unwind data (JIT code) can leave a garbage Rsp, and reading through it
     * would fault inside the walk */
    uint64_t stack_base = *(uint64_t *)(nt_teb() + 0x08), stack_limit = *(uint64_t *)(nt_teb() + 0x10);
    for (ULONG depth = 0; n < count && depth < skip + count + 1; depth++) {
        uint64_t base, frame;
        PVOID data;
        if (ctx.Rsp < stack_limit || ctx.Rsp + 8 > stack_base || (ctx.Rsp & 7)) break;
        PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
        if (f) {
            /* a frame register the unwind starts from must point into the stack too */
            const UNWIND_INFO *ui = (const UNWIND_INFO *)(uintptr_t)(base + f->UnwindData);
            unsigned freg = ui->frame_reg;
            if (freg) {
                uint64_t fv = (&ctx.Rax)[freg];
                if (fv < stack_limit || fv >= stack_base) break;
            }
            RtlVirtualUnwind(0, base, ctx.Rip, f, &ctx, &data, &frame, NULL);
        } else {                                   /* leaf function: return address on top */
            ctx.Rip = *(uint64_t *)(uintptr_t)ctx.Rsp;
            ctx.Rsp += 8;
        }
        if (!ctx.Rip) break;
        if (depth >= skip) {
            frames[n++] = (PVOID)(uintptr_t)ctx.Rip;
            sum += (ULONG)ctx.Rip;
        }
    }
    if (hash) *hash = sum;
    return (USHORT)n;
}
