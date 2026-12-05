/* comctl32.c - common controls, window subclassing (phase 9a).
 *
 * SetWindowSubclass chains callbacks in front of a window's procedure.
 * The chain lives in a window property; the window's procedure is
 * replaced once by subclass_proc, which calls the newest callback, and
 * DefSubclassProc moves one link down until the original procedure.
 * After WM_NCDESTROY the chain is freed and the original restored.
 * InitCommonControls(Ex) succeed; no control classes are registered yet.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define WB_MINIDLL_MAIN
#include "wb/minidll.h"

typedef LONG_PTR LRESULT_;
typedef LRESULT_ (__stdcall *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT_ (__stdcall *SUBCLASSPROC)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

IMPORT HANDLE   GetPropW(HWND, LPCWSTR);
IMPORT BOOL     SetPropW(HWND, LPCWSTR, HANDLE);
IMPORT HANDLE   RemovePropW(HWND, LPCWSTR);
IMPORT LONG_PTR SetWindowLongPtrW(HWND, int, LONG_PTR);
IMPORT LONG_PTR GetWindowLongPtrW(HWND, int);
IMPORT LRESULT_ CallWindowProcW(WNDPROC_, HWND, UINT, WPARAM, LPARAM);

#define GWLP_WNDPROC (-4)
#define WM_NCDESTROY 0x0082

typedef struct link {
    struct link *next;            /* older */
    SUBCLASSPROC proc;
    UINT_PTR     id;
    DWORD_PTR    ref;
} link;

typedef struct {
    WNDPROC_ orig;
    link    *head;                /* newest first */
    link    *running;             /* the link whose callback is active */
    int      depth;
} chain;

static const WCHAR prop_name[] = u"WbSubclassChain";

static chain *chain_of(HWND hwnd) { return (chain *)GetPropW(hwnd, prop_name); }

static LRESULT_ call_from(chain *c, link *l, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    link *saved = c->running;
    LRESULT_ r;
    c->running = l;
    c->depth++;
    if (l) r = l->proc(hwnd, msg, wp, lp, l->id, l->ref);
    else r = CallWindowProcW(c->orig, hwnd, msg, wp, lp);
    c->depth--;
    c->running = saved;
    return r;
}

static void chain_free(HWND hwnd, chain *c)
{
    if ((WNDPROC_)GetWindowLongPtrW(hwnd, GWLP_WNDPROC) != c->orig)
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)c->orig);
    RemovePropW(hwnd, prop_name);
    for (link *l = c->head, *n; l; l = n) { n = l->next; heap_free(l); }
    heap_free(c);
}

static LRESULT_ __stdcall subclass_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    chain *c = chain_of(hwnd);
    if (!c) return 0;
    LRESULT_ r = call_from(c, c->head, hwnd, msg, wp, lp);
    if (msg == WM_NCDESTROY && !c->depth) chain_free(hwnd, c);
    return r;
}

EXPORT BOOL SetWindowSubclass(HWND hwnd, SUBCLASSPROC proc, UINT_PTR id, DWORD_PTR ref)
{
    if (!hwnd || !proc) return FALSE;
    chain *c = chain_of(hwnd);
    if (!c) {
        c = heap_zalloc(sizeof *c);
        if (!c) return FALSE;
        if (!SetPropW(hwnd, prop_name, c)) { heap_free(c); return FALSE; }
        c->orig = (WNDPROC_)SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)subclass_proc);
        if (!c->orig) { RemovePropW(hwnd, prop_name); heap_free(c); return FALSE; }
    }
    for (link *l = c->head; l; l = l->next)
        if (l->proc == proc && l->id == id) { l->ref = ref; return TRUE; }
    link *l = heap_alloc(sizeof *l);
    if (!l) return FALSE;
    l->proc = proc;
    l->id = id;
    l->ref = ref;
    l->next = c->head;
    c->head = l;
    return TRUE;
}

EXPORT BOOL GetWindowSubclass(HWND hwnd, SUBCLASSPROC proc, UINT_PTR id, DWORD_PTR *ref)
{
    chain *c = hwnd ? chain_of(hwnd) : NULL;
    for (link *l = c ? c->head : NULL; l; l = l->next)
        if (l->proc == proc && l->id == id) { if (ref) *ref = l->ref; return TRUE; }
    if (ref) *ref = 0;
    return FALSE;
}

EXPORT BOOL RemoveWindowSubclass(HWND hwnd, SUBCLASSPROC proc, UINT_PTR id)
{
    chain *c = hwnd ? chain_of(hwnd) : NULL;
    if (!c) return FALSE;
    for (link **pp = &c->head; *pp; pp = &(*pp)->next) {
        link *l = *pp;
        if (l->proc != proc || l->id != id) continue;
        *pp = l->next;
        if (c->running == l) c->running = l->next;      /* removed from inside its own callback */
        heap_free(l);
        if (!c->head && !c->depth) chain_free(hwnd, c);
        return TRUE;
    }
    return FALSE;
}

EXPORT LRESULT_ DefSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    chain *c = chain_of(hwnd);
    if (!c) return 0;
    link *next = c->running ? c->running->next : NULL;
    return call_from(c, next, hwnd, msg, wp, lp);
}

/* ---------------- initialization ---------------- */

typedef struct { DWORD dwSize, dwICC; } INITCOMMONCONTROLSEX;

EXPORT void InitCommonControls(void) {}

EXPORT BOOL InitCommonControlsEx(const INITCOMMONCONTROLSEX *icc)
{
    return icc && icc->dwSize == sizeof *icc;
}

/* ---- deepseek-harness fork: task dialogs ----
 * Electron's dialog.showMessageBox goes through TaskDialogIndirect (delay
 * loaded: a missing export kills the process). Like user32's MessageBox
 * here, there is no dialog window yet: the text and buttons go to stderr and
 * the answer is the default button. */

IMPORT HANDLE GetStdHandle(DWORD);
IMPORT BOOL   WriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPVOID);

#pragma pack(push, 1)
typedef struct { int id; LPCWSTR text; } task_button;
typedef struct {
    UINT cbSize;
    HWND hwndParent;
    HANDLE hInstance;
    int dwFlags, dwCommonButtons;
    LPCWSTR pszWindowTitle;
    LPCWSTR mainIcon;
    LPCWSTR pszMainInstruction, pszContent;
    UINT cButtons;
    const task_button *pButtons;
    int nDefaultButton;
    UINT cRadioButtons;
    const task_button *pRadioButtons;
    int nDefaultRadioButton;
    LPCWSTR pszVerificationText, pszExpandedInformation, pszExpandedControlText, pszCollapsedControlText;
    LPCWSTR footerIcon;
    LPCWSTR pszFooter;
    void *pfCallback;
    LONG_PTR lpCallbackData;
    UINT cxWidth;
} task_config;
#pragma pack(pop)

#define TDF_VERIFICATION_FLAG_CHECKED 0x0100

static void td_out(const char *prefix, LPCWSTR s)
{
    char buf[2048];
    DWORD w;
    HANDLE err = GetStdHandle((DWORD)-12);
    if (!s || (ULONG_PTR)s < 0x10000) return;            /* MAKEINTRESOURCE: no string table here */
    int n = WideCharToMultiByte(65001, 0, s, -1, buf, sizeof buf, NULL, NULL);
    if (n <= 1) return;
    WriteFile(err, prefix, (DWORD)strlen(prefix), &w, NULL);
    WriteFile(err, buf, (DWORD)(n - 1), &w, NULL);
    WriteFile(err, "\n", 1, &w, NULL);
}

EXPORT HRESULT TaskDialogIndirect(const task_config *c, int *button, int *radio, BOOL *verified)
{
    static const struct { int flag, id; } common[] = {
        { 0x01, 1 /* IDOK */ }, { 0x02, 6 /* IDYES */ }, { 0x04, 7 /* IDNO */ },
        { 0x08, 2 /* IDCANCEL */ }, { 0x10, 4 /* IDRETRY */ }, { 0x20, 8 /* IDCLOSE */ },
    };
    if (!c || c->cbSize < sizeof *c) return E_INVALIDARG;
    td_out("[TaskDialog] ", c->pszWindowTitle);
    td_out("[TaskDialog]   ", c->pszMainInstruction);
    td_out("[TaskDialog]   ", c->pszContent);
    td_out("[TaskDialog]   ", c->pszExpandedInformation);
    for (UINT i = 0; i < c->cButtons && c->pButtons; i++) td_out("[TaskDialog]   button: ", c->pButtons[i].text);
    int id = c->nDefaultButton;
    if (!id && c->cButtons && c->pButtons) id = c->pButtons[0].id;
    for (size_t i = 0; !id && i < sizeof common / sizeof *common; i++)
        if (c->dwCommonButtons & common[i].flag) id = common[i].id;
    if (!id) id = 1;
    if (button) *button = id;
    if (radio) *radio = c->nDefaultRadioButton ? c->nDefaultRadioButton
                      : (c->cRadioButtons && c->pRadioButtons ? c->pRadioButtons[0].id : 0);
    if (verified) *verified = (c->dwFlags & TDF_VERIFICATION_FLAG_CHECKED) != 0;
    return S_OK;
}

EXPORT HRESULT TaskDialog(HWND owner, HANDLE inst, LPCWSTR title, LPCWSTR instruction, LPCWSTR content,
                          int buttons, LPCWSTR icon, int *button)
{
    task_config c = { 0 };
    c.cbSize = sizeof c;
    c.hwndParent = owner;
    c.hInstance = inst;
    c.dwCommonButtons = buttons;
    c.pszWindowTitle = title;
    c.mainIcon = icon;
    c.pszMainInstruction = instruction;
    c.pszContent = content;
    return TaskDialogIndirect(&c, button, NULL, NULL);
}
