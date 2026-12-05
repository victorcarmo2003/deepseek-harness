/* memory.c - NT virtual memory on top of mmap.
 *
 * Every reservation is one region (like a VAD node): reserved with
 * mmap(PROT_NONE), committed page ranges get mprotect'ed. Per-page state
 * and protection are kept so NtQueryVirtualMemory can answer like Windows.
 *
 * Address space we did not allocate (host libraries, glibc heap, TEBs) is
 * reported as reserved/no-access, so Windows code never thinks it is free.
 *
 * Not yet: PAGE_GUARD enforcement (needs the SIGSEGV path, phase 4),
 * ZeroBits, MEM_TOP_DOWN, MEM_RESET, large pages, other processes.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define PAGE        0x1000ULL
#define GRANULARITY 0x10000ULL           /* allocation granularity, 64 KiB */
#define USER_MAX    0x00007FFFFFFEFFFFULL

#define ALIGN_DOWN(x, a) ((x) & ~((a) - 1))
#define ALIGN_UP(x, a)   (((x) + (a) - 1) & ~((a) - 1))

enum { PG_RESERVED = 0, PG_COMMITTED = 1 };

typedef struct {
    uintptr_t base;
    size_t    size;
    ULONG     alloc_prot;
    ULONG     type;        /* MEM_PRIVATE or MEM_IMAGE */
    uint8_t  *state;       /* per page */
    ULONG    *prot;        /* per page, Windows PAGE_* value */
} region;

static pthread_mutex_t vm_lock = PTHREAD_MUTEX_INITIALIZER;
static region *regions;   /* sorted by base */
static size_t nregions, cap_regions;

int wb_win_prot_to_posix(ULONG win, int *posix)
{
    switch (win & 0xFF) {
    case PAGE_NOACCESS:          *posix = PROT_NONE; break;
    case PAGE_READONLY:          *posix = PROT_READ; break;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:         *posix = PROT_READ | PROT_WRITE; break;
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:      *posix = PROT_READ | PROT_EXEC; break;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY: *posix = PROT_READ | PROT_WRITE | PROT_EXEC; break;
    default: return -1;
    }
    /* PAGE_TARGETS_INVALID / PAGE_TARGETS_NO_UPDATE (same bit, 0x40000000):
     * Control Flow Guard hints, meaningless without CFG; V8 in Node 24 sets it */
    if (win & ~(0xFFu | PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE | 0x40000000u)) return -1;
    if (win & PAGE_GUARD) *posix = PROT_NONE;   /* first touch faults; wb_vm_take_guard lifts it */
    return 0;
}

/* index of region containing addr, or -1 */
static long find_region(uintptr_t addr)
{
    size_t lo = 0, hi = nregions;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (addr < regions[mid].base) hi = mid;
        else if (addr >= regions[mid].base + regions[mid].size) lo = mid + 1;
        else return (long)mid;
    }
    return -1;
}

static region *region_add(uintptr_t base, size_t size, ULONG alloc_prot, ULONG type)
{
    if (nregions == cap_regions) {
        size_t ncap = cap_regions ? cap_regions * 2 : 32;
        region *n = realloc(regions, ncap * sizeof *n);
        if (!n) return NULL;
        regions = n;
        cap_regions = ncap;
    }
    size_t pages = size / PAGE;
    uint8_t *state = calloc(pages, 1);
    ULONG *prot = calloc(pages, sizeof *prot);
    if (!state || !prot) { free(state); free(prot); return NULL; }

    size_t i = 0;
    while (i < nregions && regions[i].base < base) i++;
    memmove(regions + i + 1, regions + i, (nregions - i) * sizeof *regions);
    nregions++;
    regions[i] = (region){ base, size, alloc_prot, type, state, prot };
    return &regions[i];
}

static void region_remove(long idx)
{
    free(regions[idx].state);
    free(regions[idx].prot);
    memmove(regions + idx, regions + idx + 1, (nregions - (size_t)idx - 1) * sizeof *regions);
    nregions--;
}

static void mark(region *r, uintptr_t addr, size_t len, uint8_t state, ULONG prot)
{
    size_t first = (addr - r->base) / PAGE, n = len / PAGE;
    memset(r->state + first, state, n);
    for (size_t i = 0; i < n; i++) r->prot[first + i] = prot;
}

/* reserve size bytes at base (0 = anywhere, 64K aligned) */
static uintptr_t reserve(uintptr_t base, size_t size)
{
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    if (base) {
        void *p = mmap((void *)base, size, PROT_NONE, flags | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) return 0;
        if ((uintptr_t)p != base) { munmap(p, size); return 0; }
        return base;
    }
    size_t over = size + GRANULARITY;
    uint8_t *p = mmap(NULL, over, PROT_NONE, flags, -1, 0);
    if (p == MAP_FAILED) return 0;
    uintptr_t aligned = ALIGN_UP((uintptr_t)p, GRANULARITY);
    if (aligned > (uintptr_t)p) munmap(p, aligned - (uintptr_t)p);
    uintptr_t end = (uintptr_t)p + over;
    if (end > aligned + size) munmap((void *)(aligned + size), end - (aligned + size));
    return aligned;
}

/* commit [addr, addr+len) inside r */
static NTSTATUS commit_range(region *r, uintptr_t addr, size_t len, ULONG win_prot, int posix)
{
    /* like Windows, committing pages that are already committed keeps their
     * contents but gives them the new protection */
    if (mprotect((void *)addr, len, posix) != 0) return wb_errno_to_status(errno);
    mark(r, addr, len, PG_COMMITTED, win_prot);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtAllocateVirtualMemory(HANDLE ProcessHandle, PPVOID BaseAddress, SIZE_T ZeroBits,
                                    PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect)
{
    (void)ZeroBits;
    if (ProcessHandle != NtCurrentProcess()) return STATUS_NOT_IMPLEMENTED;
    if (!BaseAddress || !RegionSize) return STATUS_ACCESS_VIOLATION;
    if (!*RegionSize) return STATUS_INVALID_PARAMETER;
    if (!(AllocationType & (MEM_RESERVE | MEM_COMMIT))) return STATUS_INVALID_PARAMETER;
    if (AllocationType & ~(MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN)) return STATUS_INVALID_PARAMETER;

    int posix;
    if (wb_win_prot_to_posix(Protect, &posix) < 0) return STATUS_INVALID_PAGE_PROTECTION;

    uintptr_t want = (uintptr_t)*BaseAddress;
    size_t size = *RegionSize;
    if (want > USER_MAX || size > USER_MAX - want) return STATUS_INVALID_PARAMETER;

    NTSTATUS st = STATUS_SUCCESS;
    pthread_mutex_lock(&vm_lock);

    if ((AllocationType & MEM_RESERVE) || !want) {
        /* new region; MEM_COMMIT with no address implies reserve too */
        uintptr_t base = ALIGN_DOWN(want, GRANULARITY);
        size_t len = ALIGN_UP(want + size, PAGE) - base;
        if (!want) len = ALIGN_UP(size, PAGE);

        uintptr_t got = reserve(base, len);
        if (!got) { st = base ? STATUS_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY; goto out; }
        region *r = region_add(got, len, Protect, MEM_PRIVATE);
        if (!r) { munmap((void *)got, len); st = STATUS_NO_MEMORY; goto out; }
        if (AllocationType & MEM_COMMIT) {
            st = commit_range(r, got, len, Protect, posix);
            if (!NT_SUCCESS(st)) { munmap((void *)got, len); region_remove(find_region(got)); goto out; }
        }
        *BaseAddress = (PVOID)got;
        *RegionSize = len;
    } else {
        /* commit inside an existing reservation */
        uintptr_t base = ALIGN_DOWN(want, PAGE);
        size_t len = ALIGN_UP(want + size, PAGE) - base;
        long idx = find_region(base);
        if (idx < 0 || base + len > regions[idx].base + regions[idx].size || regions[idx].type != MEM_PRIVATE) {
            st = STATUS_CONFLICTING_ADDRESSES;
            goto out;
        }
        st = commit_range(&regions[idx], base, len, Protect, posix);
        if (!NT_SUCCESS(st)) goto out;
        *BaseAddress = (PVOID)base;
        *RegionSize = len;
    }
out:
    pthread_mutex_unlock(&vm_lock);
    return st;
}

#define STATUS_FREE_VM_NOT_AT_BASE ((NTSTATUS)0xC000009F)

NTSTATUS wb_NtFreeVirtualMemory(HANDLE ProcessHandle, PPVOID BaseAddress, PSIZE_T RegionSize, ULONG FreeType)
{
    if (ProcessHandle != NtCurrentProcess()) return STATUS_NOT_IMPLEMENTED;
    if (!BaseAddress || !RegionSize) return STATUS_ACCESS_VIOLATION;
    if (FreeType != MEM_RELEASE && FreeType != MEM_DECOMMIT) return STATUS_INVALID_PARAMETER;

    uintptr_t addr = (uintptr_t)*BaseAddress;
    size_t size = *RegionSize;
    NTSTATUS st = STATUS_SUCCESS;

    pthread_mutex_lock(&vm_lock);
    long idx = find_region(addr);
    if (idx < 0 || regions[idx].type != MEM_PRIVATE) { st = STATUS_MEMORY_NOT_ALLOCATED; goto out; }
    region *r = &regions[idx];

    if (FreeType == MEM_RELEASE) {
        if (size != 0) { st = STATUS_INVALID_PARAMETER; goto out; }
        if (addr != r->base) { st = STATUS_FREE_VM_NOT_AT_BASE; goto out; }
        uintptr_t base = r->base;
        size_t len = r->size;
        munmap((void *)base, len);
        region_remove(idx);
        *BaseAddress = (PVOID)base;
        *RegionSize = len;
    } else {
        uintptr_t base = ALIGN_DOWN(addr, PAGE);
        size_t len = size ? ALIGN_UP(addr + size, PAGE) - base : r->base + r->size - base;
        if (base + len > r->base + r->size) { st = STATUS_INVALID_PARAMETER; goto out; }
        /* replacing the pages throws their contents away; recommit gives zeros, like Windows */
        if (mmap((void *)base, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED) {
            st = wb_errno_to_status(errno);
            goto out;
        }
        mark(r, base, len, PG_RESERVED, 0);
        *BaseAddress = (PVOID)base;
        *RegionSize = len;
    }
out:
    pthread_mutex_unlock(&vm_lock);
    return st;
}

static NTSTATUS protect_locked(uintptr_t base, size_t len, ULONG win_prot, ULONG *old)
{
    int posix;
    if (wb_win_prot_to_posix(win_prot, &posix) < 0) return STATUS_INVALID_PAGE_PROTECTION;
    long idx = find_region(base);
    if (idx < 0 || base + len > regions[idx].base + regions[idx].size) return STATUS_NOT_COMMITTED;
    region *r = &regions[idx];
    size_t first = (base - r->base) / PAGE, n = len / PAGE;
    for (size_t i = 0; i < n; i++)
        if (r->state[first + i] != PG_COMMITTED) return STATUS_NOT_COMMITTED;
    if (mprotect((void *)base, len, posix) != 0) return wb_errno_to_status(errno);
    if (old) *old = r->prot[first];
    mark(r, base, len, PG_COMMITTED, win_prot);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtProtectVirtualMemory(HANDLE ProcessHandle, PPVOID BaseAddress, PSIZE_T RegionSize,
                                   ULONG NewProtect, PULONG OldProtect)
{
    if (ProcessHandle != NtCurrentProcess()) return STATUS_NOT_IMPLEMENTED;
    if (!BaseAddress || !RegionSize || !OldProtect) return STATUS_ACCESS_VIOLATION;
    uintptr_t addr = (uintptr_t)*BaseAddress;
    uintptr_t base = ALIGN_DOWN(addr, PAGE);
    size_t len = ALIGN_UP(addr + (*RegionSize ? *RegionSize : 1), PAGE) - base;

    pthread_mutex_lock(&vm_lock);
    NTSTATUS st = protect_locked(base, len, NewProtect, OldProtect);
    pthread_mutex_unlock(&vm_lock);
    if (NT_SUCCESS(st)) {
        *BaseAddress = (PVOID)base;
        *RegionSize = len;
    }
    return st;
}

/* Is addr inside some host mapping we do not track? Returns its bounds,
 * or the start of the next mapping above addr in *next. */
static int host_mapping(uintptr_t addr, uintptr_t *lo, uintptr_t *hi, uintptr_t *next)
{
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return 0;
    char line[512];
    int found = 0;
    *next = USER_MAX + 1;
    while (fgets(line, sizeof line, f)) {
        unsigned long long a, b;
        if (sscanf(line, "%llx-%llx", &a, &b) != 2) continue;
        if (addr >= a && addr < b) { *lo = a; *hi = b; found = 1; break; }
        if (a > addr && a < *next) *next = a;
    }
    fclose(f);
    return found;
}

NTSTATUS wb_NtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, ULONG MemoryInformationClass,
                                 PVOID MemoryInformation, SIZE_T MemoryInformationLength, PSIZE_T ReturnLength)
{
    if (ProcessHandle != NtCurrentProcess()) return STATUS_NOT_IMPLEMENTED;
    if (MemoryInformationClass != MemoryBasicInformation) return STATUS_NOT_IMPLEMENTED;
    if (MemoryInformationLength < sizeof(MEMORY_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!MemoryInformation) return STATUS_ACCESS_VIOLATION;

    uintptr_t addr = ALIGN_DOWN((uintptr_t)BaseAddress, PAGE);
    if (addr > USER_MAX) return STATUS_INVALID_PARAMETER;

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    mbi.BaseAddress = (PVOID)addr;

    pthread_mutex_lock(&vm_lock);
    long idx = find_region(addr);
    if (idx >= 0) {
        region *r = &regions[idx];
        size_t first = (addr - r->base) / PAGE, total = r->size / PAGE, i = first;
        while (i < total && r->state[i] == r->state[first] && r->prot[i] == r->prot[first]) i++;
        mbi.AllocationBase = (PVOID)r->base;
        mbi.AllocationProtect = r->alloc_prot;
        mbi.RegionSize = (i - first) * PAGE;
        mbi.State = r->state[first] == PG_COMMITTED ? MEM_COMMIT : MEM_RESERVE;
        mbi.Protect = r->state[first] == PG_COMMITTED ? r->prot[first] : 0;
        mbi.Type = r->type;
    } else {
        /* next tracked region bounds the answer */
        uintptr_t next_region = USER_MAX + 1;
        for (size_t k = 0; k < nregions; k++)
            if (regions[k].base > addr) { next_region = regions[k].base; break; }

        uintptr_t lo, hi, next_host = USER_MAX + 1;
        if (host_mapping(addr, &lo, &hi, &next_host)) {
            /* host memory: visible as someone else's reservation */
            uintptr_t end = hi < next_region ? hi : next_region;
            mbi.AllocationBase = (PVOID)lo;
            mbi.AllocationProtect = PAGE_NOACCESS;
            mbi.RegionSize = end - addr;
            mbi.State = MEM_RESERVE;
            mbi.Type = MEM_PRIVATE;
        } else {
            uintptr_t end = next_host < next_region ? next_host : next_region;
            mbi.RegionSize = end - addr;
            mbi.State = MEM_FREE;
            mbi.Protect = PAGE_NOACCESS;
        }
    }
    pthread_mutex_unlock(&vm_lock);

    memcpy(MemoryInformation, &mbi, sizeof mbi);
    if (ReturnLength) *ReturnLength = sizeof mbi;
    return STATUS_SUCCESS;
}

/* ---- loader hooks ---- */

void wb_vm_register_image(void *base, size_t size)
{
    pthread_mutex_lock(&vm_lock);
    region *r = region_add((uintptr_t)base, ALIGN_UP(size, PAGE), PAGE_EXECUTE_WRITECOPY, MEM_IMAGE);
    if (r) mark(r, r->base, r->size, PG_COMMITTED, PAGE_READWRITE);
    pthread_mutex_unlock(&vm_lock);
}

NTSTATUS wb_vm_protect_range(void *addr, size_t len, ULONG win_prot, ULONG *old)
{
    uintptr_t base = ALIGN_DOWN((uintptr_t)addr, PAGE);
    size_t l = ALIGN_UP((uintptr_t)addr + len, PAGE) - base;
    pthread_mutex_lock(&vm_lock);
    NTSTATUS st = protect_locked(base, l, win_prot, old);
    pthread_mutex_unlock(&vm_lock);
    return st;
}

/* Called from the signal handler: never block. A busy lock almost always
 * means another thread is inside the VM manager, so the fault is assumed
 * to be in Windows code. (A host bug faulting while holding vm_lock would
 * be misrouted; acceptable, it is a crash either way.) */
int wb_vm_is_windows_code(void *ip)
{
    if (pthread_mutex_trylock(&vm_lock) != 0) return 1;  /* busy: assume Windows code, safest for dispatch */
    int found = find_region((uintptr_t)ip) >= 0;
    pthread_mutex_unlock(&vm_lock);
    return found;
}

/* Debugging: the base of the image (an "MZ" region start among the
 * contiguous MEM_IMAGE regions) that holds addr, or 0. */
uintptr_t wb_vm_image_base(uintptr_t addr)
{
    uintptr_t base = 0;
    if (pthread_mutex_trylock(&vm_lock) != 0) return 0;   /* may run in a signal handler */
    for (long i = find_region(addr); i >= 0 && regions[i].type == MEM_IMAGE; i--) {
        if (regions[i].state[0] == PG_COMMITTED && regions[i].prot[0] != PAGE_NOACCESS
            && !(regions[i].prot[0] & PAGE_GUARD) && *(const uint16_t *)regions[i].base == 0x5a4d) {
            base = regions[i].base;
            break;
        }
        if (i && regions[i - 1].base + regions[i - 1].size != regions[i].base) break;
    }
    pthread_mutex_unlock(&vm_lock);
    return base;
}

int wb_vm_take_guard(void *addr)
{
    if (pthread_mutex_trylock(&vm_lock) != 0) return 0;
    int hit = 0;
    long idx = find_region((uintptr_t)addr);
    if (idx >= 0) {
        region *r = &regions[idx];
        size_t pg = ((uintptr_t)addr - r->base) / PAGE;
        if (r->state[pg] == PG_COMMITTED && (r->prot[pg] & PAGE_GUARD)) {
            int posix;
            r->prot[pg] &= ~PAGE_GUARD;               /* one-shot, like Windows */
            if (wb_win_prot_to_posix(r->prot[pg], &posix) == 0 &&
                mprotect((void *)(r->base + pg * PAGE), PAGE, posix) == 0)
                hit = 1;
        }
    }
    pthread_mutex_unlock(&vm_lock);
    return hit;
}

NTSTATUS wb_vm_unmap_image(void *base)
{
    pthread_mutex_lock(&vm_lock);
    long idx = find_region((uintptr_t)base);
    if (idx < 0 || regions[idx].type != MEM_IMAGE || regions[idx].base != (uintptr_t)base) {
        pthread_mutex_unlock(&vm_lock);
        return STATUS_NOT_MAPPED_VIEW;
    }
    munmap((void *)regions[idx].base, regions[idx].size);
    region_remove(idx);
    pthread_mutex_unlock(&vm_lock);
    return STATUS_SUCCESS;
}

/* ---- views of data sections (section.c) ---- */

NTSTATUS wb_vm_map_view(int fd, uint64_t offset, size_t len, ULONG win_prot, void **base)
{
    int posix;
    if (wb_win_prot_to_posix(win_prot, &posix) < 0) return STATUS_INVALID_PAGE_PROTECTION;
    /* PAGE_WRITECOPY views get private pages, everything else is shared */
    int cow = (win_prot & 0xFF) == PAGE_WRITECOPY || (win_prot & 0xFF) == PAGE_EXECUTE_WRITECOPY;
    size_t size = ALIGN_UP(len, PAGE);
    uintptr_t want = (uintptr_t)*base;
    if (want & (GRANULARITY - 1)) return STATUS_MAPPED_ALIGNMENT;

    NTSTATUS st = STATUS_SUCCESS;
    pthread_mutex_lock(&vm_lock);
    uintptr_t got = reserve(want, size);          /* 64K-aligned hole, then the file on top */
    if (!got) { st = want ? STATUS_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY; goto out; }
    if (mmap((void *)got, size, posix, (cow ? MAP_PRIVATE : MAP_SHARED) | MAP_FIXED, fd, (off_t)offset) == MAP_FAILED) {
        st = wb_errno_to_status(errno);
        munmap((void *)got, size);
        goto out;
    }
    region *r = region_add(got, size, win_prot, MEM_MAPPED);
    if (!r) { munmap((void *)got, size); st = STATUS_NO_MEMORY; goto out; }
    mark(r, got, size, PG_COMMITTED, win_prot);
    *base = (void *)got;
out:
    pthread_mutex_unlock(&vm_lock);
    return st;
}

NTSTATUS wb_vm_unmap_view(void *base)
{
    pthread_mutex_lock(&vm_lock);
    /* like Windows, any address inside the view identifies it */
    long idx = find_region((uintptr_t)base);
    if (idx < 0 || (regions[idx].type != MEM_MAPPED && regions[idx].type != MEM_IMAGE)) {
        pthread_mutex_unlock(&vm_lock);
        return STATUS_NOT_MAPPED_VIEW;
    }
    munmap((void *)regions[idx].base, regions[idx].size);
    region_remove(idx);
    pthread_mutex_unlock(&vm_lock);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtFlushVirtualMemory(HANDLE ProcessHandle, PPVOID BaseAddress, PSIZE_T RegionSize, PIO_STATUS_BLOCK IoStatusBlock)
{
    if (ProcessHandle != NtCurrentProcess()) return STATUS_NOT_IMPLEMENTED;
    if (!BaseAddress || !RegionSize) return STATUS_ACCESS_VIOLATION;
    uintptr_t addr = ALIGN_DOWN((uintptr_t)*BaseAddress, PAGE);

    pthread_mutex_lock(&vm_lock);
    long idx = find_region(addr);
    if (idx < 0 || regions[idx].type != MEM_MAPPED) { pthread_mutex_unlock(&vm_lock); return STATUS_NOT_MAPPED_VIEW; }
    uintptr_t end = regions[idx].base + regions[idx].size;
    if (*RegionSize) {
        uintptr_t e = ALIGN_UP((uintptr_t)*BaseAddress + *RegionSize, PAGE);
        if (e < end) end = e;
    }
    int r = msync((void *)addr, end - addr, MS_SYNC);
    pthread_mutex_unlock(&vm_lock);
    if (r != 0) return wb_errno_to_status(errno);
    *BaseAddress = (PVOID)addr;
    *RegionSize = end - addr;
    if (IoStatusBlock) { IoStatusBlock->u.Status = STATUS_SUCCESS; IoStatusBlock->Information = 0; }
    return STATUS_SUCCESS;
}
