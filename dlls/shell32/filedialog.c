/* filedialog.c - IFileOpenDialog and IFileSaveDialog (CLSID_FileOpenDialog,
 * CLSID_FileSaveDialog) backed by the host's file chooser, plus the
 * path-only IShellItem / IShellItemArray they hand out and
 * SHCreateItemFromParsingName.
 *
 * Show() runs NtWbUnixCall(WB_UNIX_SHELL, WB_SHELL_PICK) on a worker
 * thread (src/wbcore/shellopen.c: zenity or kdialog) and pumps the
 * caller's messages meanwhile, with the owner window disabled as a modal
 * dialog would. Filters, places and events are accepted and ignored: the
 * chooser shows every file, and no IFileDialogEvents callback is made.
 * The class objects come from shell32's DllGetClassObject; ole32 knows
 * both CLSIDs without a registry entry (dlls/ole32/com.c).
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "wb/minidll.h"
#include "wb/shellinfo.h"

IMPORT LPVOID CoTaskMemAlloc(SIZE_T);
IMPORT void   CoTaskMemFree(LPVOID);
IMPORT DWORD  GetFileAttributesW(LPCWSTR);
IMPORT int    lstrcmpiW(LPCWSTR, LPCWSTR);
IMPORT HANDLE CreateThread(void *, SIZE_T, DWORD (*)(void *), void *, DWORD, DWORD *);
IMPORT BOOL   CloseHandle(HANDLE);
IMPORT DWORD  MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
IMPORT BOOL   PeekMessageW(MSG *, HWND, UINT, UINT, UINT);
IMPORT BOOL   TranslateMessage(const MSG *);
IMPORT LRESULT DispatchMessageW(const MSG *);
IMPORT BOOL   EnableWindow(HWND, BOOL);
IMPORT BOOL   IsWindowEnabled(HWND);

#define E_UNEXPECTED_           ((HRESULT)0x8000FFFF)
#define CLASS_E_NOAGGREGATION   ((HRESULT)0x80040110)
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)
#define ERROR_FILE_NOT_FOUND    2
#define ERROR_NOT_SUPPORTED     50
#define ERROR_CANCELLED         1223
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define INFINITE_               0xFFFFFFFFu
#define QS_ALLINPUT             0x04FF

#define FOS_PICKFOLDERS         0x20
#define FOS_FORCEFILESYSTEM     0x40
#define FOS_ALLOWMULTISELECT    0x200
#define FOS_PATHMUSTEXIST       0x800

#define SIGDN_NORMALDISPLAY             0
#define SIGDN_PARENTRELATIVEPARSING     0x80018001
#define SIGDN_PARENTRELATIVEEDITING     0x80031001
#define SIGDN_PARENTRELATIVEFORADDRESSBAR 0x8001C001
#define SIGDN_PARENTRELATIVE            0x80080001

#define SFGAO_FOLDER            0x20000000u
#define SFGAO_FILESYSTEM        0x40000000u
#define SFGAO_FILESYSANCESTOR   0x10000000u
#define SFGAO_STREAM            0x00400000u

static const CLSID CLSID_FileOpenDialog = { 0xDC1C5A9C, 0xE88A, 0x4DDE, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 } };
static const CLSID CLSID_FileSaveDialog = { 0xC0B4E2F3, 0xBA21, 0x4773, { 0x8D, 0xBA, 0x33, 0x5E, 0xC9, 0x46, 0xEB, 0x8B } };
static const IID IID_IUnknown_       = OLE_IID(0x00000000);
static const IID IID_IClassFactory_  = OLE_IID(0x00000001);
static const IID IID_IModalWindow    = { 0xB4DB1657, 0x70D7, 0x485E, { 0x8E, 0x3E, 0x6F, 0xCB, 0x5A, 0x5C, 0x18, 0x02 } };
static const IID IID_IFileDialog     = { 0x42F85136, 0xDB7E, 0x439C, { 0x85, 0xF1, 0xE4, 0x07, 0x5D, 0x13, 0x5F, 0xC8 } };
static const IID IID_IFileOpenDialog = { 0xD57C7288, 0xD4AD, 0x4768, { 0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60 } };
static const IID IID_IFileSaveDialog = { 0x84BCCD23, 0x5FDE, 0x4CDB, { 0xAE, 0xA4, 0xAF, 0x64, 0xB8, 0x3D, 0x78, 0xAB } };
static const IID IID_IShellItem      = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE } };
static const IID IID_IShellItemArray = { 0xB63EA76D, 0x1F85, 0x456F, { 0xA1, 0x9C, 0x48, 0x15, 0x9E, 0xFA, 0x85, 0x8B } };

typedef const void *const *vtbl_t;

static WCHAR *wdup(LPCWSTR s)
{
    if (!s) return NULL;
    SIZE_T n = (wcslen(s) + 1) * sizeof(WCHAR);
    WCHAR *d = heap_alloc(n);
    if (d) memcpy(d, s, n);
    return d;
}

static WCHAR *task_wdup(LPCWSTR s)
{
    SIZE_T n = (wcslen(s) + 1) * sizeof(WCHAR);
    WCHAR *d = CoTaskMemAlloc(n);
    if (d) memcpy(d, s, n);
    return d;
}

/* ---------------- IShellItem: a file system path ---------------- */

typedef struct {
    vtbl_t vt;
    LONG   refs;
    WCHAR *path;
} item_t;

static HRESULT item_new(LPCWSTR path, item_t **out);

static HRESULT item_qi(item_t *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IShellItem)) {
        __atomic_add_fetch(&s->refs, 1, __ATOMIC_SEQ_CST);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG item_addref(item_t *s) { return (ULONG)__atomic_add_fetch(&s->refs, 1, __ATOMIC_SEQ_CST); }

static ULONG item_release(item_t *s)
{
    LONG r = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_SEQ_CST);
    if (!r) { heap_free(s->path); heap_free(s); }
    return (ULONG)r;
}

static HRESULT item_BindToHandler(item_t *s, void *bc, REFGUID bhid, REFIID iid, void **out)
{
    (void)s; (void)bc; (void)bhid; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

/* index of the last component: after the last '\', or 0 */
static SIZE_T last_part(const WCHAR *p)
{
    SIZE_T n = wcslen(p), i = n;
    while (i > 0 && p[i - 1] == '\\' && i == n) n = --i;     /* trailing separators */
    while (i > 0 && p[i - 1] != '\\') i--;
    return i;
}

static HRESULT item_GetParent(item_t *s, item_t **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    SIZE_T i = last_part(s->path);
    if (i == 0 || wcslen(s->path) <= 3) return S_FALSE;    /* "C:\" has no parent here */
    WCHAR *p = wdup(s->path);
    if (!p) return E_OUTOFMEMORY;
    p[i > 3 ? i - 1 : i] = 0;                               /* keep the '\' of "C:\" */
    HRESULT hr = item_new(p, out);
    heap_free(p);
    return hr;
}

static HRESULT item_GetDisplayName(item_t *s, DWORD sigdn, WCHAR **out)
{
    if (!out) return E_POINTER;
    const WCHAR *name = s->path;
    if (sigdn == SIGDN_NORMALDISPLAY || sigdn == SIGDN_PARENTRELATIVEPARSING ||
        sigdn == SIGDN_PARENTRELATIVEEDITING || sigdn == SIGDN_PARENTRELATIVEFORADDRESSBAR ||
        sigdn == SIGDN_PARENTRELATIVE) {
        SIZE_T i = last_part(s->path);
        if (s->path[i]) name = s->path + i;
    }
    *out = task_wdup(name);
    return *out ? S_OK : E_OUTOFMEMORY;
}

static HRESULT item_GetAttributes(item_t *s, DWORD mask, DWORD *out)
{
    if (!out) return E_POINTER;
    DWORD a = GetFileAttributesW(s->path), have = SFGAO_FILESYSTEM;
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) have |= SFGAO_FOLDER | SFGAO_FILESYSANCESTOR;
    else have |= SFGAO_STREAM;
    *out = have & mask;
    return *out == mask ? S_OK : S_FALSE;
}

static HRESULT item_Compare(item_t *s, item_t *other, DWORD hint, int *order)
{
    (void)hint;
    if (!other || !order) return E_INVALIDARG;
    WCHAR *o = NULL;
    HRESULT hr = ((HRESULT (*)(void *, DWORD, WCHAR **))other->vt[5])(other, 0x80058000 /* SIGDN_FILESYSPATH */, &o);
    if (hr) return hr;
    *order = lstrcmpiW(s->path, o);
    CoTaskMemFree(o);
    return *order ? S_FALSE : S_OK;
}

static const void *const item_vtbl[] = {
    item_qi, item_addref, item_release,
    item_BindToHandler, item_GetParent, item_GetDisplayName, item_GetAttributes, item_Compare,
};

static HRESULT item_new(LPCWSTR path, item_t **out)
{
    item_t *s = heap_zalloc(sizeof *s);
    if (!s) return E_OUTOFMEMORY;
    s->vt = item_vtbl;
    s->refs = 1;
    s->path = wdup(path);
    if (!s->path) { heap_free(s); return E_OUTOFMEMORY; }
    *out = s;
    return S_OK;
}

EXPORT HRESULT SHCreateItemFromParsingName(LPCWSTR path, void *ctx, REFIID iid, void **out)
{
    (void)ctx;
    if (!out) return E_POINTER;
    *out = NULL;
    if (!path || !*path || !iid) return E_INVALIDARG;
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    item_t *s;
    HRESULT hr = item_new(path, &s);
    if (hr) return hr;
    hr = item_qi(s, iid, out);
    item_release(s);
    return hr;
}

/* ---------------- IShellItemArray ---------------- */

typedef struct {
    vtbl_t  vt;
    LONG    refs;
    DWORD   count;
    item_t *items[];
} array_t;

static HRESULT array_qi(array_t *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IShellItemArray)) {
        __atomic_add_fetch(&s->refs, 1, __ATOMIC_SEQ_CST);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG array_addref(array_t *s) { return (ULONG)__atomic_add_fetch(&s->refs, 1, __ATOMIC_SEQ_CST); }

static ULONG array_release(array_t *s)
{
    LONG r = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_SEQ_CST);
    if (!r) {
        for (DWORD i = 0; i < s->count; i++) item_release(s->items[i]);
        heap_free(s);
    }
    return (ULONG)r;
}

static HRESULT array_notimpl3(array_t *s, void *a, REFIID iid, void **out)
{
    (void)s; (void)a; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static HRESULT array_BindToHandler(array_t *s, void *bc, REFGUID bhid, REFIID iid, void **out)
{
    (void)bc;
    return array_notimpl3(s, (void *)bhid, iid, out);
}

static HRESULT array_GetPropertyStore(array_t *s, DWORD flags, REFIID iid, void **out)
{
    (void)flags;
    return array_notimpl3(s, NULL, iid, out);
}

static HRESULT array_GetPropertyDescriptionList(array_t *s, const void *key, REFIID iid, void **out)
{
    return array_notimpl3(s, (void *)key, iid, out);
}

static HRESULT array_GetAttributes(array_t *s, DWORD how, DWORD mask, DWORD *out)
{
    if (!out) return E_POINTER;
    DWORD all = mask, any = 0;
    for (DWORD i = 0; i < s->count; i++) {
        DWORD a = 0;
        item_GetAttributes(s->items[i], mask, &a);
        all &= a;
        any |= a;
    }
    *out = how == 2 /* SIATTRIBFLAGS_OR */ ? any : all;
    return *out == mask ? S_OK : S_FALSE;
}

static HRESULT array_GetCount(array_t *s, DWORD *out)
{
    if (!out) return E_POINTER;
    *out = s->count;
    return S_OK;
}

static HRESULT array_GetItemAt(array_t *s, DWORD i, item_t **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (i >= s->count) return E_INVALIDARG;
    item_addref(s->items[i]);
    *out = s->items[i];
    return S_OK;
}

static HRESULT array_EnumItems(array_t *s, void **out)
{
    (void)s;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static const void *const array_vtbl[] = {
    array_qi, array_addref, array_release,
    array_BindToHandler, array_GetPropertyStore, array_GetPropertyDescriptionList,
    array_GetAttributes, array_GetCount, array_GetItemAt, array_EnumItems,
};

/* ---------------- the dialog ---------------- */

typedef struct {
    vtbl_t    vt;
    LONG      refs;
    BOOL      save;
    DWORD     options;
    UINT      type_index;
    WCHAR    *title;
    WCHAR    *file_name;
    item_t   *folder;           /* SetFolder, else SetDefaultFolder */
    item_t   *default_folder;
    IUnknown *events;           /* the one Advise()d sink, cookie 1 */
    array_t  *results;
} dialog_t;

static HRESULT dlg_qi(dialog_t *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IModalWindow) || guid_eq(iid, &IID_IFileDialog) ||
        guid_eq(iid, s->save ? &IID_IFileSaveDialog : &IID_IFileOpenDialog)) {
        __atomic_add_fetch(&s->refs, 1, __ATOMIC_SEQ_CST);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG dlg_addref(dialog_t *s) { return (ULONG)__atomic_add_fetch(&s->refs, 1, __ATOMIC_SEQ_CST); }

static ULONG dlg_release(dialog_t *s)
{
    LONG r = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_SEQ_CST);
    if (!r) {
        heap_free(s->title);
        heap_free(s->file_name);
        if (s->folder) item_release(s->folder);
        if (s->default_folder) item_release(s->default_folder);
        if (s->events) s->events->lpVtbl->Release(s->events);
        if (s->results) array_release(s->results);
        heap_free(s);
    }
    return (ULONG)r;
}

/* UTF-16 -> heap UTF-8, *len without the NUL; NULL for NULL or empty */
static char *utf8(LPCWSTR w, uint32_t *len)
{
    *len = 0;
    if (!w || !*w) return NULL;
    int n = WideCharToMultiByte(65001, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 1) return NULL;
    char *s = heap_alloc((SIZE_T)n);
    if (!s) return NULL;
    WideCharToMultiByte(65001, 0, w, -1, s, n, NULL, NULL);
    *len = (uint32_t)(n - 1);
    return s;
}

typedef struct { wb_shell_pick p; NTSTATUS st; } pick_job;

static DWORD pick_thread(void *arg)
{
    pick_job *j = arg;
    j->st = NtWbUnixCall(WB_UNIX_SHELL, WB_SHELL_PICK, &j->p);
    return 0;
}

#define PICK_OUT_CAP (256 * 1024)

static HRESULT dlg_Show(dialog_t *s, HWND owner)
{
    if (s->results) { array_release(s->results); s->results = NULL; }

    /* where the chooser opens: the folder, plus the file name for a save */
    item_t *dir = s->folder ? s->folder : s->default_folder;
    WCHAR *start = NULL;
    if (dir || s->file_name) {
        SIZE_T a = dir ? wcslen(dir->path) : 0, b = s->file_name ? wcslen(s->file_name) : 0;
        start = heap_alloc((a + b + 2) * sizeof(WCHAR));
        if (!start) return E_OUTOFMEMORY;
        SIZE_T n = 0;
        if (a) { memcpy(start, dir->path, a * sizeof(WCHAR)); n = a; }
        if (b && s->save) {
            if (n && start[n - 1] != '\\') start[n++] = '\\';
            memcpy(start + n, s->file_name, b * sizeof(WCHAR));
            n += b;
        }
        start[n] = 0;
    }

    pick_job *j = heap_zalloc(sizeof *j);
    char *out = heap_alloc(PICK_OUT_CAP);
    uint32_t tlen, slen;
    char *t = utf8(s->title, &tlen), *st = utf8(start, &slen);
    heap_free(start);
    HRESULT hr = E_OUTOFMEMORY;
    if (!j || !out) goto done;

    j->p.title = (uint64_t)(ULONG_PTR)t;
    j->p.title_len = tlen;
    j->p.start = (uint64_t)(ULONG_PTR)st;
    j->p.start_len = slen;
    j->p.flags = (s->options & FOS_PICKFOLDERS) ? WB_PICK_FOLDER : 0;
    if (s->save) j->p.flags |= WB_PICK_SAVE;
    else if (s->options & FOS_ALLOWMULTISELECT) j->p.flags |= WB_PICK_MULTI;
    j->p.out = (uint64_t)(ULONG_PTR)out;
    j->p.out_cap = PICK_OUT_CAP;

    /* modal: the owner takes no input while the chooser is up, but its messages still flow */
    BOOL disabled = owner && IsWindowEnabled(owner);
    if (disabled) EnableWindow(owner, FALSE);
    HANDLE th = CreateThread(NULL, 0, pick_thread, j, 0, NULL);
    if (!th) pick_thread(j);
    else {
        for (;;) {
            DWORD w = MsgWaitForMultipleObjects(1, &th, FALSE, INFINITE_, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) break;
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
            if (w != WAIT_OBJECT_0 + 1) break;
        }
        CloseHandle(th);
    }
    if (disabled) EnableWindow(owner, TRUE);

    if (j->st) { hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED); goto done; }
    if (j->p.error) { hr = HRESULT_FROM_WIN32(j->p.error); goto done; }

    DWORD count = 0;
    for (uint32_t i = 0; i < j->p.out_len; i++) if (!out[i]) count++;
    if (!count) { hr = HRESULT_FROM_WIN32(ERROR_CANCELLED); goto done; }
    array_t *arr = heap_zalloc(sizeof *arr + count * sizeof(item_t *));
    if (!arr) goto done;
    arr->vt = array_vtbl;
    arr->refs = 1;
    for (uint32_t i = 0; i < j->p.out_len && arr->count < count;) {
        const char *p = out + i;
        uint32_t n = (uint32_t)strlen(p);
        int wn = MultiByteToWideChar(65001, 0, p, -1, NULL, 0);
        WCHAR *w = wn > 0 ? heap_alloc((SIZE_T)wn * sizeof(WCHAR)) : NULL;
        if (w) {
            MultiByteToWideChar(65001, 0, p, -1, w, wn);
            if (!item_new(w, &arr->items[arr->count])) arr->count++;
            heap_free(w);
        }
        i += n + 1;
    }
    if (!arr->count) { array_release(arr); goto done; }
    s->results = arr;
    hr = S_OK;
done:
    heap_free(t);
    heap_free(st);
    heap_free(out);
    heap_free(j);
    return hr;
}

static HRESULT dlg_SetFileTypes(dialog_t *s, UINT n, const void *spec) { (void)s; (void)n; (void)spec; return S_OK; }
static HRESULT dlg_SetFileTypeIndex(dialog_t *s, UINT i) { s->type_index = i; return S_OK; }

static HRESULT dlg_GetFileTypeIndex(dialog_t *s, UINT *i)
{
    if (!i) return E_POINTER;
    *i = s->type_index ? s->type_index : 1;
    return S_OK;
}

static HRESULT dlg_Advise(dialog_t *s, IUnknown *sink, DWORD *cookie)
{
    if (!sink || !cookie) return E_INVALIDARG;
    sink->lpVtbl->AddRef(sink);
    if (s->events) s->events->lpVtbl->Release(s->events);
    s->events = sink;
    *cookie = 1;
    return S_OK;
}

static HRESULT dlg_Unadvise(dialog_t *s, DWORD cookie)
{
    if (cookie != 1 || !s->events) return E_INVALIDARG;
    s->events->lpVtbl->Release(s->events);
    s->events = NULL;
    return S_OK;
}

static HRESULT dlg_SetOptions(dialog_t *s, DWORD o) { s->options = o; return S_OK; }

static HRESULT dlg_GetOptions(dialog_t *s, DWORD *o)
{
    if (!o) return E_POINTER;
    *o = s->options;
    return S_OK;
}

/* any IShellItem: ours, or another implementation through GetDisplayName */
static HRESULT keep_item(item_t **slot, IUnknown *in)
{
    if (!in) return E_INVALIDARG;
    item_t *it;
    if (((const void *const *)in->lpVtbl) == item_vtbl) {
        it = (item_t *)in;
        item_addref(it);
    } else {
        IUnknown *si = NULL;
        if (in->lpVtbl->QueryInterface(in, &IID_IShellItem, (void **)&si)) return E_INVALIDARG;
        WCHAR *p = NULL;
        HRESULT hr = ((HRESULT (*)(void *, DWORD, WCHAR **))((const void *const *)si->lpVtbl)[5])(si, 0x80058000, &p);
        si->lpVtbl->Release(si);
        if (hr) return hr;
        hr = item_new(p, &it);
        CoTaskMemFree(p);
        if (hr) return hr;
    }
    if (*slot) item_release(*slot);
    *slot = it;
    return S_OK;
}

static HRESULT dlg_SetDefaultFolder(dialog_t *s, IUnknown *it) { return keep_item(&s->default_folder, it); }
static HRESULT dlg_SetFolder(dialog_t *s, IUnknown *it) { return keep_item(&s->folder, it); }

static HRESULT dlg_GetFolder(dialog_t *s, item_t **out)
{
    if (!out) return E_POINTER;
    item_t *f = s->folder ? s->folder : s->default_folder;
    *out = NULL;
    if (!f) return E_FAIL;
    item_addref(f);
    *out = f;
    return S_OK;
}

static HRESULT dlg_GetCurrentSelection(dialog_t *s, item_t **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!s->results) return E_FAIL;
    item_addref(s->results->items[0]);
    *out = s->results->items[0];
    return S_OK;
}

static HRESULT set_str(WCHAR **slot, LPCWSTR v)
{
    WCHAR *d = NULL;
    if (v && !(d = wdup(v))) return E_OUTOFMEMORY;
    heap_free(*slot);
    *slot = d;
    return S_OK;
}

static HRESULT dlg_SetFileName(dialog_t *s, LPCWSTR n) { return set_str(&s->file_name, n); }

static HRESULT dlg_GetFileName(dialog_t *s, WCHAR **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    const WCHAR *n = s->file_name;
    if (s->results) n = s->results->items[0]->path + last_part(s->results->items[0]->path);
    if (!n) return E_FAIL;
    *out = task_wdup(n);
    return *out ? S_OK : E_OUTOFMEMORY;
}

static HRESULT dlg_SetTitle(dialog_t *s, LPCWSTR t) { return set_str(&s->title, t); }
static HRESULT dlg_SetString(dialog_t *s, LPCWSTR t) { (void)s; (void)t; return S_OK; }

static HRESULT dlg_GetResult(dialog_t *s, item_t **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!s->results) return E_UNEXPECTED_;
    item_addref(s->results->items[0]);
    *out = s->results->items[0];
    return S_OK;
}

static HRESULT dlg_AddPlace(dialog_t *s, IUnknown *it, int where) { (void)s; (void)it; (void)where; return S_OK; }
static HRESULT dlg_Close(dialog_t *s, HRESULT hr) { (void)s; (void)hr; return S_OK; }
static HRESULT dlg_SetClientGuid(dialog_t *s, REFGUID g) { (void)s; (void)g; return S_OK; }
static HRESULT dlg_ClearClientData(dialog_t *s) { (void)s; return S_OK; }
static HRESULT dlg_SetFilter(dialog_t *s, IUnknown *f) { (void)s; (void)f; return S_OK; }

static HRESULT dlg_GetResults(dialog_t *s, array_t **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!s->results) return E_UNEXPECTED_;
    array_addref(s->results);
    *out = s->results;
    return S_OK;
}

static HRESULT dlg_GetSelectedItems(dialog_t *s, array_t **out) { return dlg_GetResults(s, out); }

static HRESULT dlg_SetSaveAsItem(dialog_t *s, IUnknown *it)
{
    item_t *tmp = NULL;
    HRESULT hr = keep_item(&tmp, it);
    if (hr) return hr;
    SIZE_T i = last_part(tmp->path);
    hr = set_str(&s->file_name, tmp->path + i);
    if (!hr && i) {
        tmp->path[i > 3 ? i - 1 : i] = 0;
        if (s->folder) item_release(s->folder);
        s->folder = tmp;
        tmp = NULL;
    }
    if (tmp) item_release(tmp);
    return hr;
}

static HRESULT dlg_SetProperties(dialog_t *s, IUnknown *p) { (void)s; (void)p; return S_OK; }
static HRESULT dlg_SetCollectedProperties(dialog_t *s, IUnknown *l, BOOL a) { (void)s; (void)l; (void)a; return S_OK; }

static HRESULT dlg_GetProperties(dialog_t *s, void **out)
{
    (void)s;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static HRESULT dlg_ApplyProperties(dialog_t *s, IUnknown *it, IUnknown *st, HWND w, IUnknown *sink)
{
    (void)s; (void)it; (void)st; (void)w; (void)sink;
    return E_NOTIMPL;
}

#define DIALOG_COMMON \
    dlg_qi, dlg_addref, dlg_release, \
    dlg_Show, \
    dlg_SetFileTypes, dlg_SetFileTypeIndex, dlg_GetFileTypeIndex, dlg_Advise, dlg_Unadvise, \
    dlg_SetOptions, dlg_GetOptions, dlg_SetDefaultFolder, dlg_SetFolder, dlg_GetFolder, \
    dlg_GetCurrentSelection, dlg_SetFileName, dlg_GetFileName, dlg_SetTitle, \
    dlg_SetString /* SetOkButtonLabel */, dlg_SetString /* SetFileNameLabel */, dlg_GetResult, \
    dlg_AddPlace, dlg_SetString /* SetDefaultExtension */, dlg_Close, dlg_SetClientGuid, \
    dlg_ClearClientData, dlg_SetFilter

static const void *const open_vtbl[] = { DIALOG_COMMON, dlg_GetResults, dlg_GetSelectedItems };
static const void *const save_vtbl[] = {
    DIALOG_COMMON, dlg_SetSaveAsItem, dlg_SetProperties, dlg_SetCollectedProperties, dlg_GetProperties,
    dlg_ApplyProperties,
};

/* ---------------- class factories ---------------- */

typedef struct { vtbl_t vt; BOOL save; } factory_t;

static HRESULT cf_qi(factory_t *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IClassFactory_)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG cf_refs(factory_t *s) { (void)s; return 2; }

static HRESULT cf_CreateInstance(factory_t *s, IUnknown *outer, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    dialog_t *d = heap_zalloc(sizeof *d);
    if (!d) return E_OUTOFMEMORY;
    d->vt = s->save ? save_vtbl : open_vtbl;
    d->refs = 1;
    d->save = s->save;
    d->options = s->save ? 0x2 /* FOS_OVERWRITEPROMPT */ | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM
                         : 0x1000 /* FOS_FILEMUSTEXIST */ | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM;
    HRESULT hr = dlg_qi(d, iid, out);
    dlg_release(d);
    return hr;
}

static HRESULT cf_LockServer(factory_t *s, BOOL lock) { (void)s; (void)lock; return S_OK; }

static const void *const cf_vtbl[] = { cf_qi, cf_refs, cf_refs, cf_CreateInstance, cf_LockServer };
static factory_t open_factory = { cf_vtbl, FALSE };
static factory_t save_factory = { cf_vtbl, TRUE };

EXPORT HRESULT DllGetClassObject(REFCLSID clsid, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (guid_eq(clsid, &CLSID_FileOpenDialog)) return cf_qi(&open_factory, iid, out);
    if (guid_eq(clsid, &CLSID_FileSaveDialog)) return cf_qi(&save_factory, iid, out);
    return CLASS_E_CLASSNOTAVAILABLE;
}

EXPORT HRESULT DllCanUnloadNow(void) { return S_FALSE; }
