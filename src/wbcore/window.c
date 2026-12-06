/* window.c - the window manager: what win32k.sys does on Windows.
 *
 * Window classes, windows, per-thread message queues, timers, paint
 * bookkeeping and the pixels of top-level windows live here; user32 (PE)
 * calls in through the NtUser* services and runs window procedures itself.
 * The display is winbridge-gui.so (src/gui), loaded on the first window
 * shown or the first text request: its event thread reports input and
 * window events through the wb_gui_host callbacks below.
 *
 * Message retrieval order, as on Windows: sent messages, posted and input
 * messages (in arrival order), WM_QUIT, WM_PAINT, WM_TIMER.
 *
 * Child windows draw into their top-level's surface through a visible
 * region computed here (parent clipping, WS_CLIPSIBLINGS against siblings
 * above, WS_CLIPCHILDREN), and get mouse input from a hit-test over the
 * z-order. Owned popups become xdg_popups placed relative to their owner:
 * screen coordinates are a consistent fiction (Wayland gives none).
 *
 * Limits: top-level windows have no non-client area of their own (the
 * compositor draws the frame, or the app draws a custom one in its client
 * area); update regions are bounding rectangles.
 *
 * Files: window.c (classes, windows), win_core.c (state, helpers),
 * win_surface.c (pixels, painting), win_input.c (display events),
 * win_message.c (queues, timers), win_state.c (state, text, clipboard).
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "win_private.h"

static wclass *find_class(const WCHAR *name)
{
    uintptr_t v = (uintptr_t)name;
    if (v < 0x10000) {
        if (v >= CLASS_ATOM_BASE && v < CLASS_ATOM_BASE + MAX_CLASSES && classes[v - CLASS_ATOM_BASE].used)
            return &classes[v - CLASS_ATOM_BASE];
        return NULL;
    }
    for (int i = 0; i < MAX_CLASSES; i++)
        if (classes[i].used && !wcsicmp_(classes[i].name, name)) return &classes[i];
    return NULL;
}

NTSTATUS wb_NtUserRegisterClassEx(PVOID WndClassEx, PULONG Atom)
{
    const w_wndclassex *wc = WndClassEx;
    if (!wc || !Atom || wc->cbSize != sizeof *wc) return STATUS_INVALID_PARAMETER;
    if (!wc->lpszClassName || (uintptr_t)wc->lpszClassName < 0x10000 || !wc->lpszClassName[0] ||
        wlen(wc->lpszClassName) > 255 || wc->cbClsExtra < 0 || wc->cbWndExtra < 0 || wc->cbWndExtra > 40000)
        return STATUS_INVALID_PARAMETER;
    pthread_mutex_lock(&win_lock);
    NTSTATUS st = STATUS_SUCCESS;
    if (find_class(wc->lpszClassName)) { st = STATUS_OBJECT_NAME_COLLISION; goto out; }   /* ERROR_CLASS_ALREADY_EXISTS in user32 */
    int i;
    for (i = 0; i < MAX_CLASSES && classes[i].used; i++) {}
    if (i == MAX_CLASSES) { st = STATUS_NO_MEMORY; goto out; }
    wclass *c = &classes[i];
    memset(c, 0, sizeof *c);
    c->used = 1;
    memcpy(c->name, wc->lpszClassName, (size_t)(wlen(wc->lpszClassName) + 1) * sizeof(WCHAR));
    c->style = wc->style;
    c->wndproc = wc->lpfnWndProc;
    c->cls_extra = wc->cbClsExtra;
    c->wnd_extra = wc->cbWndExtra;
    c->inst = wc->hInstance;
    c->icon = wc->hIcon;
    c->cursor = wc->hCursor;
    c->brush = wc->hbrBackground;
    c->icon_sm = wc->hIconSm;
    c->menu_name = (void *)wc->lpszMenuName;
    c->extra = c->cls_extra ? calloc(1, (size_t)c->cls_extra) : NULL;
    *Atom = CLASS_ATOM_BASE + (ULONG)i;
out:
    pthread_mutex_unlock(&win_lock);
    return st;
}

NTSTATUS wb_NtUserUnregisterClass(PVOID ClassName, HANDLE Instance)
{
    (void)Instance;
    pthread_mutex_lock(&win_lock);
    wclass *c = find_class(ClassName);
    NTSTATUS st = c ? STATUS_SUCCESS : STATUS_CANNOT_FIND_CLASS;
    if (c) {
        for (int i = 1; i < MAX_WINDOWS; i++)
            if (windows[i] && windows[i]->used && windows[i]->cls == c) { st = STATUS_ACCESS_DENIED; break; }  /* ERROR_CLASS_HAS_WINDOWS */
        if (NT_SUCCESS(st)) { free(c->extra); memset(c, 0, sizeof *c); }
    }
    pthread_mutex_unlock(&win_lock);
    return st;
}

NTSTATUS wb_NtUserGetClassInfoEx(HANDLE Instance, PVOID ClassName, PVOID WndClassEx)
{
    (void)Instance;
    w_wndclassex *wc = WndClassEx;
    if (!wc) return STATUS_ACCESS_VIOLATION;
    pthread_mutex_lock(&win_lock);
    wclass *c = find_class(ClassName);
    if (c) {
        wc->style = c->style;
        wc->lpfnWndProc = c->wndproc;
        wc->cbClsExtra = c->cls_extra;
        wc->cbWndExtra = c->wnd_extra;
        wc->hInstance = c->inst;
        wc->hIcon = c->icon;
        wc->hCursor = c->cursor;
        wc->hbrBackground = c->brush;
        wc->lpszMenuName = c->menu_name;
        wc->lpszClassName = c->name;
        wc->hIconSm = c->icon_sm;
    }
    pthread_mutex_unlock(&win_lock);
    return c ? STATUS_SUCCESS : STATUS_CANNOT_FIND_CLASS;
}


NTSTATUS wb_NtUserCreateWindowEx(PVOID CreateStruct, PHANDLE Window, PVOID WndProc)
{
    w_createstruct *cs = CreateStruct;
    if (!cs || !Window || !WndProc) return STATUS_ACCESS_VIOLATION;
    win_share_init();
    if ((intptr_t)cs->hwndParent == -3) win_name_slot_init();   /* HWND_MESSAGE */
    pthread_mutex_lock(&win_lock);
    NTSTATUS st = STATUS_SUCCESS;
    wclass *c = find_class(cs->lpszClass);
    wwin *parent = cs->hwndParent ? get_win((uint64_t)cs->hwndParent) : NULL;
    int child = (cs->style & WS_CHILD) != 0;
    if (!c) { st = STATUS_CANNOT_FIND_CLASS; goto out; }
    if (child && !parent) { st = STATUS_INVALID_HANDLE; goto out; }       /* ERROR_TLW_WITH_WSCHILD */
    int i;
    for (i = 1; i < MAX_WINDOWS && windows[i] && windows[i]->used; i++) {}
    if (i == MAX_WINDOWS) { st = STATUS_NO_MEMORY; goto out; }
    wwin *w = windows[i] ? windows[i] : calloc(1, sizeof *w);
    if (!w) { st = STATUS_NO_MEMORY; goto out; }
    memset(w, 0, sizeof *w);
    windows[i] = w;

    /* CW_USEDEFAULT: cascade top-level windows, 0 for children */
    int x = cs->x, y = cs->y, cx = cs->cx, cy = cs->cy;
    if (x == CW_USEDEFAULT) {
        if (child) { x = 0; y = 0; }
        else { x = next_x; y = next_y; next_x = next_x >= 300 ? 100 : next_x + 26; next_y = next_y >= 300 ? 100 : next_y + 26; }
    }
    if (cx == CW_USEDEFAULT) { cx = child ? 0 : 800; cy = child ? 0 : 600; }
    if (cx < 0) cx = 0;
    if (cy < 0) cy = 0;
    cs->x = x; cs->y = y; cs->cx = cx; cs->cy = cy;

    w->used = 1;
    w->hwnd = WB_HWND_DESKTOP + ((uint32_t)i + win_slot * MAX_WINDOWS) * 4;
    w->cls = c;
    w->wndproc = c->wndproc;
    w->style = (uint32_t)cs->style;
    w->exstyle = cs->dwExStyle;
    w->msgonly = (intptr_t)cs->hwndParent == -3;    /* HWND_MESSAGE */
    if (child) w->parent = (uint32_t)(uintptr_t)cs->hwndParent;
    else if (parent) w->owner = top_of(parent)->hwnd;
    w->wr = (wb_rect){ x, y, x + cx, y + cy };
    w->tid = cur_tid();
    if (!child) w->mon_scale = primary_scale();
    w->inst = cs->hInstance;
    w->id = child ? (uint64_t)cs->hMenu : 0;
    w->extra = c->wnd_extra ? calloc(1, (size_t)c->wnd_extra) : NULL;
    w->text = wdup(cs->lpszName && (uintptr_t)cs->lpszName >= 0x10000 ? cs->lpszName : NULL);
    if (!child && surface_resize(w, cx, cy) < 0) { w->used = 0; st = STATUS_NO_MEMORY; goto out; }
    if (i >= win_hi) win_hi = i + 1;
    /* new top-levels go on top; children at the bottom, so creation order is tab order */
    z_place(w, child ? (wwin *)1 : NULL);
    get_queue(w->tid, 1);
    win_name_sync(w, 0);
    *Window = (HANDLE)(uintptr_t)w->hwnd;
    *(void **)WndProc = w->wndproc;
out:
    pthread_mutex_unlock(&win_lock);
    return st;
}

NTSTATUS wb_NtUserDestroyWindow(HANDLE Window)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    uint32_t h = w->hwnd;
    layout_changed();
    void *d = w->drv;
    /* forget everything that points at it */
    for (int i = 0; i < MAX_QUEUES; i++) {
        queue *q = queues[i];
        if (!q) continue;
        size_t k = 0;
        for (size_t j = 0; j < q->n; j++) if (q->posted[j].m.hwnd != h) q->posted[k++] = q->posted[j];
        q->n = k;
        for (timer **t = &q->timers; *t;) {
            if ((*t)->hwnd == h) { timer *x = *t; *t = x->next; free(x); }
            else t = &(*t)->next;
        }
    }
    if (focus_hwnd == h) focus_hwnd = 0;
    if (active_hwnd == h) active_hwnd = 0;
    if (capture_hwnd == h) capture_hwnd = 0;
    if (hover_hwnd == h) hover_hwnd = 0;
    if (ptr_hwnd == h) ptr_hwnd = 0;
    if (track_hwnd == h) { track_hwnd = 0; track_flags = 0; }
    if (cb.owner == h) cb.owner = 0;
    if (cb.opener == h) cb.opener = 0;
    /* a visible child leaves a hole in its parent */
    wwin *p = is_child(w) && w->visible ? get_win(w->parent) : NULL;
    if (p) invalidate(p, &w->wr, 1);
    win_unpublish(w);
    win_name_sync(w, 1);
    w->used = 0;
    free(w->text);
    free(w->extra);
    /* the surface: user32 may still hold a DC; keep the memory (bounded: one per window) */
    w->drv = NULL;
    pthread_mutex_unlock(&win_lock);
    if (d && drv) drv->destroy(d);
    gl_window_destroyed(h);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserGetWindowLong(HANDLE Window, LONG Index, PVOID Value)
{
    if (!Value) return STATUS_ACCESS_VIOLATION;
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    NTSTATUS st = STATUS_SUCCESS;
    uint64_t v = 0;
    if (!w) {
        pthread_mutex_unlock(&win_lock);
        st = remote_window_long((uint64_t)Window, Index, &v);
        if (NT_SUCCESS(st)) memcpy(Value, &v, 8);
        return st;
    }
    if (!w) st = STATUS_INVALID_HANDLE;
    else if (Index >= 0) {
        if (Index + 8 > w->cls->wnd_extra && !(Index + 4 <= w->cls->wnd_extra)) st = STATUS_INVALID_PARAMETER;
        else memcpy(&v, w->extra + Index, Index + 8 <= w->cls->wnd_extra ? 8 : 4);
    } else if (Index <= -1000) {                     /* class fields: GetClassLongPtr(index) = -1000 + index */
        int ci = Index + 1000;
        wclass *c = w->cls;
        switch (ci) {
        case -8:  v = (uint64_t)(uintptr_t)c->menu_name; break;     /* GCLP_MENUNAME */
        case -10: v = (uint64_t)(uintptr_t)c->brush; break;         /* GCLP_HBRBACKGROUND */
        case -12: v = (uint64_t)(uintptr_t)c->cursor; break;        /* GCLP_HCURSOR */
        case -14: v = (uint64_t)(uintptr_t)c->icon; break;          /* GCLP_HICON */
        case -16: v = (uint64_t)(uintptr_t)c->inst; break;          /* GCLP_HMODULE */
        case -18: v = (uint64_t)c->wnd_extra; break;                /* GCL_CBWNDEXTRA */
        case -20: v = (uint64_t)c->cls_extra; break;                /* GCL_CBCLSEXTRA */
        case -24: v = (uint64_t)(uintptr_t)c->wndproc; break;       /* GCLP_WNDPROC */
        case -26: v = c->style; break;                              /* GCL_STYLE */
        case -32: v = (uint64_t)(c - classes) + CLASS_ATOM_BASE; break;  /* GCW_ATOM */
        case -34: v = (uint64_t)(uintptr_t)c->icon_sm; break;       /* GCLP_HICONSM */
        default:
            if (ci >= 0 && ci + 4 <= c->cls_extra) memcpy(&v, c->extra + ci, ci + 8 <= c->cls_extra ? 8 : 4);
            else st = STATUS_INVALID_PARAMETER;
        }
    } else {
        switch (Index) {
        case GWLP_WNDPROC:    v = (uint64_t)(uintptr_t)w->wndproc; break;
        case GWLP_HINSTANCE:  v = (uint64_t)(uintptr_t)w->inst; break;
        case GWLP_HWNDPARENT: v = (w->style & WS_CHILD) ? w->parent : w->owner; break;
        case GWLP_ID:         v = w->id; break;
        case GWL_STYLE:       v = w->style | (w->visible ? WS_VISIBLE : 0); break;
        case GWL_EXSTYLE:     v = w->exstyle; break;
        case GWLP_USERDATA:   v = w->userdata; break;
        default:              st = STATUS_INVALID_PARAMETER;
        }
    }
    pthread_mutex_unlock(&win_lock);
    if (NT_SUCCESS(st)) memcpy(Value, &v, 8);
    return st;
}

NTSTATUS wb_NtUserSetWindowLong(HANDLE Window, LONG Index, ULONG_PTR NewValue, PVOID OldValue)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    NTSTATUS st = STATUS_SUCCESS;
    uint64_t old = 0;
    if (!w) st = STATUS_INVALID_HANDLE;
    else if (Index >= 0) {
        int sz = Index + 8 <= w->cls->wnd_extra ? 8 : 4;
        if (Index + sz > w->cls->wnd_extra) st = STATUS_INVALID_PARAMETER;
        else { memcpy(&old, w->extra + Index, (size_t)sz); memcpy(w->extra + Index, &NewValue, (size_t)sz); }
    } else if (Index <= -1000) {
        int ci = Index + 1000;
        wclass *c = w->cls;
        switch (ci) {
        case -10: old = (uint64_t)(uintptr_t)c->brush;   c->brush = (void *)NewValue; break;
        case -12: old = (uint64_t)(uintptr_t)c->cursor;  c->cursor = (void *)NewValue; break;
        case -14: old = (uint64_t)(uintptr_t)c->icon;    c->icon = (void *)NewValue; break;
        case -24: old = (uint64_t)(uintptr_t)c->wndproc; c->wndproc = (void *)NewValue; break;
        case -26: old = c->style; c->style = (uint32_t)NewValue; break;
        case -34: old = (uint64_t)(uintptr_t)c->icon_sm; c->icon_sm = (void *)NewValue; break;
        default:
            if (ci >= 0 && ci + 4 <= c->cls_extra) {
                int sz = ci + 8 <= c->cls_extra ? 8 : 4;
                memcpy(&old, c->extra + ci, (size_t)sz);
                memcpy(c->extra + ci, &NewValue, (size_t)sz);
            } else st = STATUS_INVALID_PARAMETER;
        }
    } else {
        switch (Index) {
        case GWLP_WNDPROC:   old = (uint64_t)(uintptr_t)w->wndproc; w->wndproc = (void *)NewValue; break;
        case GWLP_HINSTANCE: old = (uint64_t)(uintptr_t)w->inst; w->inst = (void *)NewValue; break;
        case GWLP_ID:        old = w->id; w->id = NewValue; break;
        case GWL_STYLE:      old = w->style | (w->visible ? WS_VISIBLE : 0); w->style = (uint32_t)NewValue & ~WS_VISIBLE; break;
        case GWL_EXSTYLE:    old = w->exstyle; w->exstyle = (uint32_t)NewValue; break;
        case GWLP_USERDATA:  old = w->userdata; w->userdata = NewValue; break;
        case GWLP_HWNDPARENT: old = w->owner; w->owner = (uint32_t)NewValue; break;
        default:             st = STATUS_INVALID_PARAMETER;
        }
        share_sync_style(w);
    }
    pthread_mutex_unlock(&win_lock);
    if (NT_SUCCESS(st) && OldValue) memcpy(OldValue, &old, 8);
    return st;
}

/* Changed: bit 0 moved, bit 1 resized */
NTSTATUS wb_NtUserSetWindowPos(HANDLE Window, HANDLE After, LONG X, LONG Y, LONG Cx, LONG Cy, ULONG Flags, PULONG Changed)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    ULONG ch = 0;
    wb_rect r = w->wr, old = w->wr;
    if (!(Flags & SWP_NOMOVE)) { int cw = r.right - r.left, chh = r.bottom - r.top; r = (wb_rect){ X, Y, X + cw, Y + chh }; }
    if (!(Flags & SWP_NOSIZE)) { if (Cx < 0) Cx = 0; if (Cy < 0) Cy = 0; r.right = r.left + Cx; r.bottom = r.top + Cy; }
    if (r.left != w->wr.left || r.top != w->wr.top) ch |= 1;
    if (r.right - r.left != client_w(w) || r.bottom - r.top != client_h(w)) ch |= 2;
    {
        static int debug = -1;
        if (debug < 0) debug = getenv("WB_DEBUG") != NULL;
        if (debug && (ch & 2) && !is_child(w) && !w->text[0])   /* untitled top-levels: helper windows */
            fprintf(stderr, "winbridge: size window %#x %dx%d -> %dx%d at (%d,%d) flags %#x\n", w->hwnd,
                    old.right - old.left, old.bottom - old.top, r.right - r.left, r.bottom - r.top, r.left, r.top, (unsigned)Flags);
    }
    if (!(Flags & SWP_NOZORDER)) {
        uint64_t a = (uint64_t)After;
        int64_t oz = w->z;
        if (a == HWND_TOPMOST) { w->exstyle |= WS_EX_TOPMOST; z_place(w, NULL); }
        else if (a == HWND_NOTOPMOST) { w->exstyle &= ~WS_EX_TOPMOST; z_place(w, NULL); }
        else if (a == HWND_TOP) z_place(w, NULL);
        else if (a == HWND_BOTTOM) z_place(w, (wwin *)1);
        else {
            /* below After, which must be a sibling */
            wwin *s = get_win(a);
            if (s && same_level(s, w)) z_place(w, s);
        }
        if (w->z != oz) ch |= 4;
    }
    w->wr = r;
    if (ch) layout_changed();
    if ((ch & 2) && w->surf) surface_resize(w, client_w(w), client_h(w));
    if (ch & 2) invalidate(w, NULL, 1);
    if (is_child(w) && w->visible && (ch & 7)) {
        /* the parent repaints what the child uncovered; the child repaints itself */
        wwin *p = get_win(w->parent);
        if (p && (ch & 3)) invalidate(p, &old, 1);
        if (ch & 1) invalidate(w, NULL, 1);
        if (ch & 4) invalidate(w, NULL, 1);
    }
    /* a shown popup follows on screen */
    void *d = NULL;
    int px = 0, py = 0, pw = client_w(w), ph = client_h(w);
    wwin *pp = get_win(w->pop_parent);
    if ((ch & 3) && w->drv && w->drv_shown && w->drv_kind == WB_SURF_POPUP && pp) {
        d = w->drv;
        px = r.left - pp->wr.left;
        py = r.top - pp->wr.top;
    }
    pthread_mutex_unlock(&win_lock);
    if (d && drv) drv->move_popup(d, px, py, pw, ph);
    if (ch & 3) gl_window_moved((uint32_t)(uint64_t)Window);
    if (Changed) *Changed = ch & 3;
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserShowWindow(HANDLE Window, LONG Cmd, PULONG WasVisible)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    int was = w->visible, show = Cmd != SW_HIDE;
    w->visible = show;
    if (show != was) layout_changed();
    if (show && !was) {
        mark_update(w);
        w->erase = 1;
        w->update = (wb_rect){ 0, 0, client_w(w), client_h(w) };
        if (!is_child(w)) z_place(w, NULL);         /* shown top-levels come to the front */
        else invalidate(w, NULL, 1);
    }
    if (!show && was && is_child(w)) {             /* the parent repaints the hole */
        wwin *p = get_win(w->parent);
        if (p) invalidate(p, &w->wr, 1);
    }
    int top = !is_child(w);
    uint32_t h = w->hwnd;
    char title[512];
    to_utf8(w->text, title, sizeof title);
    int cw = client_w(w), chh = client_h(w);
    static int debug = -1;
    if (debug < 0) debug = getenv("WB_DEBUG") != NULL;
    if (debug && show != was)
        fprintf(stderr, "winbridge: %s window %#x \"%s\" %dx%d%s style %#x ex %#x owner %#x\n", show ? "show" : "hide", h, title,
                cw, chh, top ? " top-level" : "", w->style, w->exstyle, w->owner);
    void *d = w->drv;
    int state = Cmd == 3 ? WB_STATE_MAXIMIZED : (Cmd == 2 || Cmd == 6 || Cmd == 7 || Cmd == 11) ? WB_STATE_MINIMIZED :
                (Cmd == 9 || Cmd == 1) && (w->style & (WS_MAXIMIZE | WS_MINIMIZE)) ? WB_STATE_NORMAL : -1;
    if (state == WB_STATE_MINIMIZED && show) w->style |= WS_MINIMIZE;   /* Wayland does not say; a configure clears it */

    /* how it goes on screen: an owned popup hangs from its owner's surface */
    wb_surf_opts o = { WB_SURF_TOPLEVEL, NULL, 0, 0, 0, (int)render_scale(w), 0 };
    int captioned = (w->style & WS_CAPTION) == WS_CAPTION;
    o.decorations = captioned && !w->custom_frame;
    o.fixed = !(w->style & WS_THICKFRAME);
    /* the nearest owner on screen: one shown a moment later (a panel's resize borders come
     * up before the panel) cannot hold it, its own owner can */
    wwin *own = NULL;
    int hops = 0;                                 /* owner chains can loop */
    for (wwin *c = get_win(w->owner), *x; c && !own && hops++ < 8; c = get_win(x->owner)) {
        x = top_of(c);
        if (x == w) break;
        if (x->drv && x->drv_shown) own = x;
    }
    if (!own && (w->style & WS_POPUP) && !captioned &&
        ((w->exstyle & (WS_EX_TOOLWINDOW | WS_EX_TOPMOST)) || !(w->style & WS_THICKFRAME)) && active_hwnd != h) {
        /* ownerless (or owner not shown) tooltips, frameless helpers (drop shadows, resize
         * borders): hung from the active window, or the window it belongs to, never tiled */
        hops = 0;
        for (wwin *c = get_win(active_hwnd), *x; c && !own && hops++ < 8; c = get_win(x->owner)) {
            x = top_of(c);
            if (x == w) break;
            if (x->drv && x->drv_shown) own = x;
        }
    }
    /* a floating tool panel (owned tool window, or one drawing its own frame: docking frameworks) hangs from its
     * owner as a popup: placed by us, so its moves (and the docking that follows them) work */
    int panel = own && captioned && (w->custom_frame || (w->exstyle & WS_EX_TOOLWINDOW)) && (w->style & WS_POPUP) &&
                own->drv_kind != WB_SURF_POPUP;
    if (own && (w->style & WS_POPUP) && (!captioned || panel)) {
        o.kind = WB_SURF_POPUP;
        o.x = w->wr.left - own->wr.left;
        o.y = w->wr.top - own->wr.top;
    } else if (own && captioned) {
        o.kind = WB_SURF_TRANSIENT;
    } else {
        own = NULL;
    }
    if (own) o.parent = own->drv;
    int recreate = d && show && !was && (w->drv_kind != o.kind || (o.kind != WB_SURF_TOPLEVEL && w->pop_parent != own->hwnd));
    if (show && !was) w->pop_parent = own ? own->hwnd : 0;
    pthread_mutex_unlock(&win_lock);
    if (WasVisible) *WasVisible = (ULONG)was;
    if (show != was) gl_window_moved(h);          /* GL/Vulkan subsurfaces leave or come back */
    if (!top || (show == was && state < 0)) return STATUS_SUCCESS;

    /* the display, outside the lock: the driver waits for its event thread */
    const wb_gui_driver *g = display();
    if (!g) return STATUS_SUCCESS;                /* no display: windows still work, invisibly */
    if (show != was) {
        if (recreate) { g->destroy(d); d = NULL; }
        if (show && o.kind == WB_SURF_POPUP) {
            o.x = 0; o.y = 0;
            pthread_mutex_lock(&win_lock);        /* the position may have moved meanwhile */
            w = get_win(h);
            wwin *pp = w ? get_win(w->pop_parent) : NULL;
            if (w && pp) { o.x = w->wr.left - pp->wr.left; o.y = w->wr.top - pp->wr.top; }
            pthread_mutex_unlock(&win_lock);
            /* a reused popup was moved while hidden, which the driver did not see */
            if (d) g->move_popup(d, o.x, o.y, cw, chh);
        }
        if (show && !d) d = g->create(h, title, cw, chh, &o);
        if (d) g->show(d, show);
        pthread_mutex_lock(&win_lock);
        w = get_win(h);
        if (w) {
            w->drv = d;
            w->drv_shown = show;
            if (d && show) w->drv_kind = o.kind;
            if (show && w->surf) w->surf->dirty = (wb_rect){ 0, 0, w->surf->width, w->surf->height };
            if (show && !focus_hwnd && o.kind != WB_SURF_POPUP) { focus_hwnd = h; active_hwnd = h; }
        }
        pthread_mutex_unlock(&win_lock);
    }
    if (d && state >= 0 && show) g->set_state(d, state);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserGetWindowRect(HANDLE Window, ULONG Which, PVOID Rect)
{
    if (!Rect) return STATUS_ACCESS_VIOLATION;
    wb_rect r = { 0, 0, 0, 0 };
    pthread_mutex_lock(&win_lock);
    NTSTATUS st = STATUS_SUCCESS;
    if ((uint64_t)Window == WB_HWND_DESKTOP) {
        wb_screen_info si;
        get_screen_app(&si);
        r = (wb_rect){ 0, 0, si.width, si.height };
    } else {
        wwin *w = get_win((uint64_t)Window);
        if (!w) st = STATUS_INVALID_HANDLE;
        else if (Which == WB_RECT_CLIENT) r = (wb_rect){ 0, 0, client_w(w), client_h(w) };
        else {
            /* screen coordinates: add the parents' client origins */
            r = w->wr;
            for (wwin *p = (w->style & WS_CHILD) ? get_win(w->parent) : NULL; p; p = (p->style & WS_CHILD) ? get_win(p->parent) : NULL) {
                r.left += p->wr.left; r.right += p->wr.left;
                r.top += p->wr.top;   r.bottom += p->wr.top;
            }
        }
    }
    pthread_mutex_unlock(&win_lock);
    if (NT_SUCCESS(st)) memcpy(Rect, &r, sizeof r);
    return st;
}

NTSTATUS wb_NtUserSetWindowText(HANDLE Window, PVOID Text)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    WCHAR *t = wdup(Text);
    free(w->text);
    w->text = t;
    win_name_sync(w, 0);
    char title[512];
    to_utf8(t, title, sizeof title);
    void *d = w->drv;
    pthread_mutex_unlock(&win_lock);
    if (d && drv) drv->set_title(d, title);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserGetWindowText(HANDLE Window, PVOID Buffer, ULONG Chars, PULONG Length)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    ULONG n = (ULONG)wlen(w->text);
    if (Buffer && Chars) {
        ULONG c = n < Chars - 1 ? n : Chars - 1;
        if (c) memcpy(Buffer, w->text, c * sizeof(WCHAR));
        ((WCHAR *)Buffer)[c] = 0;
        n = c;
    }
    pthread_mutex_unlock(&win_lock);
    if (Length) *Length = n;
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserGetWindowThread(HANDLE Window, PULONG ThreadId, PULONG ProcessId)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    ULONG t = w ? w->tid : 0;
    pthread_mutex_unlock(&win_lock);
    if (!w) {                                         /* a named window of another process */
        uint32_t pid, tid;
        if (!NT_SUCCESS(remote_window_owner((uint64_t)(uintptr_t)Window, &pid, &tid))) return STATUS_INVALID_HANDLE;
        if (ThreadId) *ThreadId = tid;
        if (ProcessId) *ProcessId = pid;
        return STATUS_SUCCESS;
    }
    if (ThreadId) *ThreadId = t;
    if (ProcessId) *ProcessId = (ULONG)getpid();
    return STATUS_SUCCESS;
}


/* GetWindow: z-order relatives (first = topmost); Window = desktop for the top-levels */
NTSTATUS wb_NtUserWbGetRelative(HANDLE Window, ULONG Cmd, PHANDLE Result)
{
    if (!Result) return STATUS_ACCESS_VIOLATION;
    pthread_mutex_lock(&win_lock);
    uint64_t h = (uint64_t)Window;
    int desk = h == WB_HWND_DESKTOP || h == 0;
    wwin *w = desk ? NULL : get_win(h);
    if (!desk && !w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    wwin *best = NULL;
    int child_level = 0, self = 0;
    uint32_t parent = 0;
    if (Cmd == WB_REL_OWNER) {
        best = w ? get_win(w->owner) : NULL;
        Cmd = 99;
    } else if (Cmd == WB_REL_CHILD) {
        child_level = w != NULL;               /* the desktop's children are the top-levels */
        parent = w ? w->hwnd : 0;
        Cmd = WB_REL_FIRST;
    } else if (w) {
        child_level = is_child(w);
        parent = parent_of(w);
        self = 1;                              /* FIRST/LAST among w's siblings include w */
    } else {
        Cmd = 99;                              /* the desktop has no siblings */
    }
    if (Cmd <= WB_REL_PREV) {
        for (int i = 1; i < win_hi; i++) {
            wwin *s = windows[i];
            if (!s || !s->used || is_child(s) != child_level || parent_of(s) != parent) continue;
            if (s == w && !(self && (Cmd == WB_REL_FIRST || Cmd == WB_REL_LAST))) continue;
            int ok = Cmd == WB_REL_FIRST ? (!best || s->z > best->z) :
                     Cmd == WB_REL_LAST  ? (!best || s->z < best->z) :
                     Cmd == WB_REL_NEXT  ? (s->z < w->z && (!best || s->z > best->z)) :
                                           (s->z > w->z && (!best || s->z < best->z));
            if (ok) best = s;
        }
    }
    *Result = best ? (HANDLE)(uintptr_t)best->hwnd : NULL;
    pthread_mutex_unlock(&win_lock);
    return STATUS_SUCCESS;
}

/* WindowFromPoint (screen coordinates, the deepest window) or
 * ChildWindowFromPointEx (WB_WFP_CHILDREN: Parent's client coordinates) */
NTSTATUS wb_NtUserWbWindowFromPoint(LONG X, LONG Y, HANDLE Parent, HANDLE Skip, ULONG Flags, PHANDLE Result)
{
    if (!Result) return STATUS_ACCESS_VIOLATION;
    pthread_mutex_lock(&win_lock);
    uint32_t skip = (uint32_t)(uintptr_t)Skip;
    wwin *r = NULL;
    if (Flags & WB_WFP_CHILDREN) {
        wwin *p = get_win((uint64_t)Parent);
        if (!p) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
        if (X >= 0 && Y >= 0 && X < client_w(p) && Y < client_h(p)) {
            r = child_at(p, X, Y, Flags, skip);
            if (!r) r = p;
        }
    } else {
        wwin *top = NULL;
        for (int i = 1; i < win_hi; i++) {
            wwin *t = windows[i];
            if (!t || !t->used || is_child(t) || !t->visible || t->hwnd == skip) continue;
            if (X < t->wr.left || X >= t->wr.right || Y < t->wr.top || Y >= t->wr.bottom) continue;
            /* topmost windows first, then z */
            int tt = (t->exstyle & WS_EX_TOPMOST) != 0, bt = top && (top->exstyle & WS_EX_TOPMOST);
            if (!top || tt > bt || (tt == bt && t->z > top->z)) top = t;
        }
        r = top;
        if (top && !(Flags & WB_WFP_TOPLEVEL)) r = hit_window(top, X - top->wr.left, Y - top->wr.top, skip);
    }
    *Result = r ? (HANDLE)(uintptr_t)r->hwnd : NULL;
    pthread_mutex_unlock(&win_lock);
    return STATUS_SUCCESS;
}

static int is_descendant(wwin *w, uint32_t of)
{
    for (; w; w = is_child(w) ? get_win(w->parent) : NULL) if (w->hwnd == of) return 1;
    return 0;
}

/* SetParent: Parent 0 or the desktop makes a top-level */
NTSTATUS wb_NtUserWbSetParent(HANDLE Window, HANDLE Parent, PHANDLE Old)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    uint64_t ph = (uint64_t)Parent == WB_HWND_DESKTOP ? 0 : (uint64_t)Parent;
    wwin *p = ph ? get_win(ph) : NULL;
    if (!w || (ph && !p)) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    if (p && is_descendant(p, w->hwnd)) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_PARAMETER; }
    uint32_t old = is_child(w) ? w->parent : WB_HWND_DESKTOP;
    /* as on Windows, the window keeps its coordinates, now in the new parent's
     * client area (or the screen's): Qt reparents native widgets that are at
     * (0,0) and does not move them again; keeping the screen position put the
     * Explorer of Roblox Studio outside its floating window when undocked */
    int sx = w->wr.left, sy = w->wr.top;
    int cw = client_w(w), ch = client_h(w);
    if (is_child(w) && w->visible) {
        wwin *op = get_win(w->parent);
        if (op) invalidate(op, &w->wr, 1);
    }
    void *d = NULL;
    if (p) {
        /* becomes a child: its own surface goes away */
        w->style |= WS_CHILD;
        w->parent = p->hwnd;
        w->wr = (wb_rect){ sx, sy, sx + cw, sy + ch };
        d = w->drv;
        w->drv = NULL;
        w->drv_shown = 0;
    } else {
        if (surface_resize(w, cw, ch) < 0) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }
        w->style &= ~WS_CHILD;
        w->parent = 0;
        w->wr = (wb_rect){ sx, sy, sx + cw, sy + ch };
    }
    z_place(w, NULL);
    invalidate(w, NULL, 1);
    layout_changed();
    int show_top = !p && w->visible;
    if (show_top) w->visible = 0;                  /* ShowWindow below maps it */
    pthread_mutex_unlock(&win_lock);
    if (d && drv) drv->destroy(d);
    if (show_top) wb_NtUserShowWindow(Window, 5 /* SW_SHOW */, NULL);
    if (Old) *Old = (HANDLE)(uintptr_t)old;
    return STATUS_SUCCESS;
}

/* Custom: the app draws its own frame in the client area (WM_NCCALCSIZE made client = window) */
NTSTATUS wb_NtUserWbSetFrame(HANDLE Window, ULONG Custom)
{
    pthread_mutex_lock(&win_lock);
    wwin *w = get_win((uint64_t)Window);
    if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    int changed = w->custom_frame != (Custom != 0);
    w->custom_frame = Custom != 0;
    void *d = changed && w->drv && w->drv_kind != WB_SURF_POPUP ? w->drv : NULL;
    int deco = (w->style & WS_CAPTION) == WS_CAPTION && !w->custom_frame;
    pthread_mutex_unlock(&win_lock);
    if (d && drv) drv->set_decorations(d, deco);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserWbSetWindowState(HANDLE Window, ULONG State)
{
    if (State > WB_STATE_FULLSCREEN) return STATUS_INVALID_PARAMETER;
    pthread_mutex_lock(&win_lock);
    wwin *w = top_of(get_win((uint64_t)Window));
    void *d = w && w->drv_shown && w->drv_kind != WB_SURF_POPUP ? w->drv : NULL;
    pthread_mutex_unlock(&win_lock);
    if (!w) return STATUS_INVALID_HANDLE;
    if (d && drv) drv->set_state(d, (int)State);
    return STATUS_SUCCESS;
}
