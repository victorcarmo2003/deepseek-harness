/* input.c - mouse routing through WM_NCHITTEST, non-client mouse messages,
 * interactive move/size, cursors and icons, window relationships and
 * TrackMouseEvent.
 *
 * Hit-testing: the host routes the pointer to the deepest visible, enabled
 * window; before a mouse message is returned to the application it is
 * offered to that window as WM_NCHITTEST. HTTRANSPARENT passes it to the
 * window beneath; anything but HTCLIENT turns it into the WM_NC* message
 * with screen coordinates. Frames drawn by the compositor never reach us,
 * so DefWindowProc answers HTCLIENT; windows that draw their own frame
 * (WM_NCCALCSIZE returning the whole window, Chromium/Electron/Qt
 * frameless) answer HTCAPTION / HTLEFT ... themselves, and
 * WM_NCLBUTTONDOWN starts a compositor-driven move or resize.
 *
 * Cursors and icons are user32 objects: a theme cursor name (LoadCursor
 * with IDC_*) or premultiplied ARGB pixels. SetCursor hands them to the
 * host, which forwards them to the compositor.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "user32.h"
#include "wb/guiinfo.h"

#define WM_NCMOUSEMOVE     0x00A0
#define WM_NCLBUTTONDOWN   0x00A1
#define WM_NCLBUTTONUP     0x00A2
#define WM_NCLBUTTONDBLCLK 0x00A3
#define WM_NCRBUTTONUP     0x00A5
#define WM_MOUSEWHEEL_     0x020A
#define WM_MOUSEHWHEEL_    0x020E
#define WM_XBUTTONDOWN_    0x020B
#define WM_XBUTTONDBLCLK_  0x020D
#define WM_NCXBUTTONDOWN   0x00AB
#define WM_CONTEXTMENU     0x007B

#define HTERROR        (-2)
#define HTTRANSPARENT  (-1)
#define HTNOWHERE      0
#define HTCAPTION      2
#define HTSYSMENU      3
#define HTMINBUTTON    8
#define HTMAXBUTTON    9
#define HTLEFT         10
#define HTRIGHT        11
#define HTTOP          12
#define HTTOPLEFT      13
#define HTTOPRIGHT     14
#define HTBOTTOM       15
#define HTBOTTOMLEFT   16
#define HTBOTTOMRIGHT  17
#define HTCLOSE        20

#define SC_SIZE        0xF000
#define SC_MOVE        0xF010
#define SC_MINIMIZE    0xF020
#define SC_MAXIMIZE    0xF030
#define SC_RESTORE     0xF120

#define SW_MINIMIZE    6

#define DI_MASK        0x0001
#define DI_IMAGE       0x0002
#define DI_NORMAL      0x0003
#define DI_DEFAULTSIZE 0x0008

#define IMAGE_BITMAP   0
#define IMAGE_ICON     1
#define IMAGE_CURSOR   2
#define LR_LOADFROMFILE 0x0010
#define LR_DEFAULTSIZE 0x0040
#define LR_SHARED      0x8000

typedef struct {
    BOOL    fIcon;
    DWORD   xHotspot, yHotspot;
    HBITMAP hbmMask, hbmColor;
} ICONINFO;

typedef struct {
    DWORD   cbSize, flags;
    HCURSOR hCursor;
    POINT   ptScreenPos;
} CURSORINFO;

typedef struct {
    DWORD cbSize, dwFlags;
    HWND  hwndTrack;
    DWORD dwHoverTime;
} TRACKMOUSEEVENT;

/* gdi32 */
BOOL    DeleteObject(HGDIOBJ);
HBITMAP CreateDIBSection(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
void   *WbGdiBitmapBits(HBITMAP h, int *w, int *hgt, int *stride_bytes);
BOOL    WbGdiBlendBits(HDC hdc, int x, int y, int w, int h, const uint32_t *src, int sw, int sh);

USER BOOL ScreenToClient(HWND hwnd, POINT *p);
USER BOOL IsZoomed(HWND hwnd);
USER HCURSOR SetCursor(HCURSOR c);
USER HWND GetCapture(void);

/* ================================================================ move / size loop
 * Top-levels are moved by the compositor. Windows that hang from another as
 * popups (floating tool panels that draw their own frame) cannot be: the host
 * says so and the loop runs here, as on Windows, so the program sees
 * WM_ENTERSIZEMOVE, WM_MOVING / WM_SIZING, WM_MOVE and WM_EXITSIZEMOVE
 * (docking frameworks drop panels on these). */

#define WM_SIZING_        0x0214
#define WM_MOVING_        0x0216
#define WM_ENTERSIZEMOVE_ 0x0231
#define WM_EXITSIZEMOVE_  0x0232
#define WM_MOUSEFIRST_    0x0200
#define WM_MOUSELAST_     0x020E
#define WB_MOVESIZE_END   0xFFFFFFFFu

USER BOOL GetCursorPos(POINT *p);
USER BOOL GetWindowRect(HWND hwnd, RECT *r);
USER BOOL SetWindowPos(HWND hwnd, HWND after, int x, int y, int cx, int cy, UINT flags);
USER HWND SetCapture(HWND hwnd);
USER BOOL ReleaseCapture(void);
USER SHORT GetKeyState(int vk);
USER BOOL GetMessageW(MSG *msg, HWND hwnd, UINT min, UINT max);
USER BOOL TranslateMessage(const MSG *msg);
USER LRESULT DispatchMessageW(const MSG *msg);
USER void PostQuitMessage(int code);
USER BOOL UpdateWindow(HWND hwnd);

static void move_size_loop(HWND hwnd, ULONG edges)
{
    /* xdg resize edges -> WMSZ_* */
    static const unsigned char wmsz[11] = { 0, 3, 6, 0, 1, 4, 7, 0, 2, 5, 8 };
    RECT r0;
    POINT p0;
    if (!GetWindowRect(hwnd, &r0) || !GetCursorPos(&p0)) { NtUserWbBeginMoveSize(hwnd, WB_MOVESIZE_END); return; }
    SetCapture(hwnd);
    send_w(hwnd, WM_ENTERSIZEMOVE_, 0, 0);
    MSG m;
    int quit = 0;
    for (;;) {
        int got = GetMessageW(&m, NULL, 0, 0);
        if (got <= 0) { quit = got == 0; break; }
        if (m.message == WM_LBUTTONUP || (m.message == WM_KEYDOWN && m.wParam == 0x1B /* VK_ESCAPE */)) break;
        if (m.message == WM_MOUSEMOVE) {
            if (!(GetKeyState(0x01 /* VK_LBUTTON */) & 0x8000) || GetCapture() != hwnd) break;
            POINT p;
            GetCursorPos(&p);
            int dx = p.x - p0.x, dy = p.y - p0.y;
            RECT r = r0;
            if (!edges) { r.left += dx; r.right += dx; r.top += dy; r.bottom += dy; }
            else {
                if (edges & 4) r.left += dx;
                if (edges & 8) r.right += dx;
                if (edges & 1) r.top += dy;
                if (edges & 2) r.bottom += dy;
            }
            send_w(hwnd, edges ? WM_SIZING_ : WM_MOVING_, edges ? wmsz[edges < 11 ? edges : 0] : 0, (LPARAM)&r);
            SetWindowPos(hwnd, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top,
                         SWP_NOZORDER | SWP_NOACTIVATE | (edges ? 0 : SWP_NOSIZE));
            /* mouse and raw input keep the queue busy, so WM_PAINT (lowest priority)
             * would wait for the drop: the panel would travel unpainted */
            UpdateWindow(hwnd);
            continue;
        }
        if (m.message >= WM_MOUSEFIRST_ && m.message <= WM_MOUSELAST_) continue;   /* the loop owns the mouse */
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    if (GetCapture() == hwnd) ReleaseCapture();
    NtUserWbBeginMoveSize(hwnd, WB_MOVESIZE_END);
    send_w(hwnd, WM_EXITSIZEMOVE_, 0, 0);
    if (quit) PostQuitMessage((int)m.wParam);
}

/* the compositor moves top-levels; popups move here */
static void begin_move_size(HWND hwnd, ULONG edges)
{
    if (NtUserWbBeginMoveSize(hwnd, edges) == STATUS_NOT_SUPPORTED) move_size_loop(hwnd, edges);
}

/* ================================================================ hit-testing */

static void edges_move(HWND hwnd, int ht)
{
    static const signed char edge[] = {
        /* HTLEFT .. HTBOTTOMRIGHT -> xdg_toplevel resize edges */
        4, 8, 1, 5, 9, 2, 6, 10
    };
    ULONG e = 0;
    if (ht >= HTLEFT && ht <= HTBOTTOMRIGHT) e = (ULONG)edge[ht - HTLEFT];
    else if (ht != HTCAPTION) return;
    begin_move_size(hwnd, e);
}

/* called on every mouse message about to be returned by GetMessage/PeekMessage(PM_REMOVE) */
void nc_translate(MSG *m)
{
    UINT msg = m->message;
    if (msg < WM_MOUSEMOVE || msg > WM_XBUTTONDBLCLK_ || msg == WM_MOUSEWHEEL_ || !m->hwnd) return;
    if (GetCapture()) return;                          /* captured: always client messages */
    LPARAM sp = MAKELPARAM((SHORT)m->pt.x, (SHORT)m->pt.y);
    HWND h = m->hwnd;
    LRESULT ht = HTCLIENT;
    for (int i = 0; i < 8; i++) {
        ht = send_w(h, WM_NCHITTEST, 0, sp);
        if (ht != HTTRANSPARENT) break;
        HANDLE n = NULL;
        NtUserWbWindowFromPoint(m->pt.x, m->pt.y, NULL, h, WB_WFP_SKIPINVISIBLE | WB_WFP_SKIPDISABLED, &n);
        if (!n || n == h) { ht = HTNOWHERE; break; }
        h = n;
    }
    if (h != m->hwnd) {
        POINT c = m->pt;
        ScreenToClient(h, &c);
        m->hwnd = h;
        m->lParam = MAKELPARAM((SHORT)c.x, (SHORT)c.y);
    }
    int down = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == 0x0207 || msg == WM_XBUTTONDOWN_;
    if (msg == WM_MOUSEMOVE || down) send_w(h, WM_SETCURSOR, (WPARAM)h, MAKELPARAM((WORD)(SHORT)ht, msg));
    if (ht == HTCLIENT) return;
    m->message = msg >= WM_XBUTTONDOWN_ ? msg - WM_XBUTTONDOWN_ + WM_NCXBUTTONDOWN : msg - WM_MOUSEMOVE + WM_NCMOUSEMOVE;
    m->wParam = msg >= WM_XBUTTONDOWN_ ? (m->wParam & 0xFFFF0000u) | (WORD)(SHORT)ht : (WPARAM)(LONG_PTR)ht;
    m->lParam = sp;
}

static const char *const size_cursor[] = {
    /* HTLEFT .. HTBOTTOMRIGHT */
    "sb_h_double_arrow", "sb_h_double_arrow", "sb_v_double_arrow", "bd_double_arrow",
    "fd_double_arrow", "sb_v_double_arrow", "fd_double_arrow", "bd_double_arrow",
};

static HCURSOR named_cursor(const char *name);

/* DefWindowProc parts for the non-client area; 1 = handled (*r set) */
int def_nc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LRESULT *r)
{
    *r = 0;
    switch (msg) {
    case WM_NCLBUTTONDOWN:
        if (wp == HTCAPTION || (wp >= HTLEFT && wp <= HTBOTTOMRIGHT)) {
            if (IsZoomed(hwnd) && wp != HTCAPTION) return 1;
            SetActiveWindow(GetAncestor(hwnd, GA_ROOT));
            edges_move(GetAncestor(hwnd, GA_ROOT), (int)wp);
        }
        return 1;
    case WM_NCLBUTTONDBLCLK:
        if (wp == HTCAPTION) send_w(hwnd, WM_SYSCOMMAND, IsZoomed(hwnd) ? SC_RESTORE : SC_MAXIMIZE, lp);
        return 1;
    case WM_NCLBUTTONUP:
        if (wp == HTMINBUTTON) send_w(hwnd, WM_SYSCOMMAND, SC_MINIMIZE, lp);
        else if (wp == HTMAXBUTTON) send_w(hwnd, WM_SYSCOMMAND, IsZoomed(hwnd) ? SC_RESTORE : SC_MAXIMIZE, lp);
        else if (wp == HTCLOSE) send_w(hwnd, WM_SYSCOMMAND, SC_CLOSE, lp);
        return 1;
    case WM_NCRBUTTONUP:
        if (wp == HTCAPTION || wp == HTSYSMENU) send_w(hwnd, WM_CONTEXTMENU, (WPARAM)hwnd, lp);
        return 1;
    case WM_SETCURSOR: {
        /* a child asks its parent first */
        uint64_t style = (uint64_t)GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style & WS_CHILD) {
            HWND p = GetParent(hwnd);
            if (p && send_w(p, WM_SETCURSOR, wp, lp)) { *r = TRUE; return 1; }
        }
        short ht = (short)LOWORD(lp);
        if (ht == HTCLIENT) {
            HCURSOR c = (HCURSOR)GetClassLongPtrW(hwnd, GCLP_HCURSOR);
            if (c) { SetCursor(c); *r = TRUE; }
            return 1;
        }
        if (ht >= HTLEFT && ht <= HTBOTTOMRIGHT) SetCursor(named_cursor(size_cursor[ht - HTLEFT]));
        else if (ht != HTERROR || HIWORD(lp) == WM_MOUSEMOVE) SetCursor(named_cursor("left_ptr"));
        *r = TRUE;
        return 1;
    }
    case WM_SYSCOMMAND:
        switch (wp & 0xFFF0) {
        case SC_CLOSE:    send_w(hwnd, WM_CLOSE, 0, 0); return 1;
        case SC_MINIMIZE: ShowWindow(hwnd, SW_MINIMIZE); return 1;
        case SC_MAXIMIZE: ShowWindow(hwnd, SW_MAXIMIZE); return 1;
        case SC_RESTORE:  ShowWindow(hwnd, SW_RESTORE); return 1;
        case SC_MOVE:     begin_move_size(hwnd, 0); return 1;
        case SC_SIZE:     begin_move_size(hwnd, 10); return 1;
        }
        return 1;
    case WM_MOUSEWHEEL_:
    case WM_MOUSEHWHEEL_: {
        /* unhandled wheel goes up the parent chain */
        uint64_t style = (uint64_t)GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style & WS_CHILD) { HWND p = GetParent(hwnd); if (p) *r = send_w(p, msg, wp, lp); }
        return 1;
    }
    }
    return 0;
}

USER BOOL TrackMouseEvent(TRACKMOUSEEVENT *t)
{
    if (!t || t->cbSize != sizeof *t) { set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    NTSTATUS st = NtUserWbTrackMouseEvent(t);
    if (!NT_SUCCESS(st)) { set_nt_error(st); return FALSE; }
    return TRUE;
}

USER BOOL DragDetect(HWND hwnd, POINT pt) { (void)hwnd; (void)pt; return FALSE; }

/* ================================================================ window from point */

USER HWND WindowFromPoint(POINT pt)
{
    HANDLE h = NULL;
    NtUserWbWindowFromPoint(pt.x, pt.y, NULL, NULL, WB_WFP_SKIPINVISIBLE, &h);
    /* HTTRANSPARENT windows are skipped like Windows does for the caller's thread */
    for (int i = 0; h && i < 8; i++) {
        if (GetWindowThreadProcessId(h, NULL) != GetCurrentThreadId()) break;
        if (send_w(h, WM_NCHITTEST, 0, MAKELPARAM((SHORT)pt.x, (SHORT)pt.y)) != HTTRANSPARENT) break;
        HANDLE n = NULL;
        NtUserWbWindowFromPoint(pt.x, pt.y, NULL, h, WB_WFP_SKIPINVISIBLE, &n);
        if (n == h) break;
        h = n;
    }
    return h;
}

USER HWND WindowFromPhysicalPoint(POINT pt) { return WindowFromPoint(pt); }

#define CWP_SKIPINVISIBLE 0x1
#define CWP_SKIPDISABLED  0x2

USER HWND ChildWindowFromPointEx(HWND parent, POINT pt, UINT flags)
{
    HANDLE h = NULL;
    ULONG f = WB_WFP_CHILDREN | ((flags & CWP_SKIPINVISIBLE) ? WB_WFP_SKIPINVISIBLE : 0) |
              ((flags & CWP_SKIPDISABLED) ? WB_WFP_SKIPDISABLED : 0);
    if (!NT_SUCCESS(NtUserWbWindowFromPoint(pt.x, pt.y, parent, NULL, f, &h))) return NULL;
    return h;
}

USER HWND ChildWindowFromPoint(HWND parent, POINT pt) { return ChildWindowFromPointEx(parent, pt, 0); }
USER HWND RealChildWindowFromPoint(HWND parent, POINT pt) { return ChildWindowFromPointEx(parent, pt, CWP_SKIPINVISIBLE); }

/* ================================================================ cursors and icons */

typedef struct {
    int       used;
    int       cursor;          /* 1 cursor, 0 icon */
    int       shared;          /* LoadCursor/LoadIcon of the system: never freed */
    char      name[32];        /* theme cursor; "" = pixels */
    int       w, h, hx, hy;
    uint32_t *px;              /* premultiplied ARGB, top-down */
    uint32_t  gen;
} uicon;

#define MAX_ICONS 2048
#define ICON_BASE 0x00200000u
static uicon icons[MAX_ICONS];
static uint32_t icon_gen;
static RTL_CRITICAL_SECTION icon_cs;
static int icon_cs_ready;

static void icon_lock(void)
{
    if (!icon_cs_ready) {
        static volatile long once;
        if (__sync_lock_test_and_set(&once, 1) == 0) { RtlInitializeCriticalSection(&icon_cs); icon_cs_ready = 1; }
        else while (!icon_cs_ready) __asm__ volatile("pause");
    }
    RtlEnterCriticalSection(&icon_cs);
}
static void icon_unlock(void) { RtlLeaveCriticalSection(&icon_cs); }

static uicon *icon_get(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v < ICON_BASE || ((v - ICON_BASE) & 3)) return NULL;
    uintptr_t i = (v - ICON_BASE) >> 2;
    return i < MAX_ICONS && icons[i].used ? &icons[i] : NULL;
}

static HANDLE icon_new(int cursor, const char *name, int w, int h, int hx, int hy, uint32_t *px, int shared)
{
    icon_lock();
    for (int i = 1; i < MAX_ICONS; i++) {
        if (icons[i].used) continue;
        uicon *c = &icons[i];
        memset(c, 0, sizeof *c);
        c->used = 1;
        c->cursor = cursor;
        c->shared = shared;
        for (int k = 0; name && name[k] && k < 31; k++) c->name[k] = name[k];
        c->w = w; c->h = h; c->hx = hx; c->hy = hy;
        c->px = px;
        c->gen = ++icon_gen;
        icon_unlock();
        return (HANDLE)(uintptr_t)(ICON_BASE + ((uintptr_t)i << 2));
    }
    icon_unlock();
    u_free(px);
    set_error(ERROR_NOT_ENOUGH_MEMORY);
    return NULL;
}

static HCURSOR named_cursor(const char *name)
{
    /* one shared object per theme name */
    static struct { const char *name; HCURSOR h; } cache[24];
    for (int i = 0; i < 24; i++) {
        if (!cache[i].name) {
            cache[i].name = name;
            cache[i].h = icon_new(1, name, 32, 32, 0, 0, NULL, 1);
            return cache[i].h;
        }
        const char *a = cache[i].name, *b = name;
        while (*a && *a == *b) { a++; b++; }
        if (*a == *b) return cache[i].h;
    }
    return cache[0].h;
}

static const char *idc_name(uintptr_t id)
{
    switch (id) {
    case 32512: return "left_ptr";            /* IDC_ARROW */
    case 32513: return "xterm";               /* IDC_IBEAM */
    case 32514: return "watch";               /* IDC_WAIT */
    case 32515: return "crosshair";           /* IDC_CROSS */
    case 32516: return "sb_up_arrow";         /* IDC_UPARROW */
    case 32640:                               /* IDC_SIZE */
    case 32646: return "fleur";               /* IDC_SIZEALL */
    case 32642: return "bd_double_arrow";     /* IDC_SIZENWSE */
    case 32643: return "fd_double_arrow";     /* IDC_SIZENESW */
    case 32644: return "sb_h_double_arrow";   /* IDC_SIZEWE */
    case 32645: return "sb_v_double_arrow";   /* IDC_SIZENS */
    case 32648: return "crossed_circle";      /* IDC_NO */
    case 32649: return "hand2";               /* IDC_HAND */
    case 32650: return "left_ptr_watch";      /* IDC_APPSTARTING */
    case 32651: return "question_arrow";      /* IDC_HELP */
    }
    return "left_ptr";
}

USER HCURSOR LoadCursorW(HINSTANCE inst, LPCWSTR name)
{
    (void)inst;                                    /* application cursor resources: phase 7d */
    return named_cursor(idc_name(IS_INTRESOURCE(name) ? (uintptr_t)name : 32512));
}
USER HCURSOR LoadCursorA(HINSTANCE inst, LPCSTR name) { return LoadCursorW(inst, (LPCWSTR)name); }

static HICON system_icon(uintptr_t id)
{
    static HICON cache[8];
    int k = id >= 32512 && id <= 32518 ? (int)(id - 32512) : 7;
    if (!cache[k]) cache[k] = icon_new(0, "", 32, 32, 16, 16, NULL, 1);
    return cache[k];
}

USER HICON LoadIconW(HINSTANCE inst, LPCWSTR name)
{
    (void)inst;                                    /* icon resources: phase 7d */
    return system_icon(IS_INTRESOURCE(name) ? (uintptr_t)name : 32512);
}
USER HICON LoadIconA(HINSTANCE inst, LPCSTR name) { return LoadIconW(inst, (LPCWSTR)name); }

/* ---- DIB icon images (resources, .ico/.cur files, CreateIconFromResourceEx) ---- */

static inline uint32_t premul(uint32_t b, uint32_t g, uint32_t r, uint32_t a)
{
    return (a << 24) | (((r * a + 127) / 255) << 16) | (((g * a + 127) / 255) << 8) | ((b * a + 127) / 255);
}

/* BITMAPINFOHEADER + palette + XOR rows + AND mask (height doubled); NULL if unsupported */
static uint32_t *dib_icon(const BYTE *p, DWORD size, int *ow, int *oh)
{
    if (size < 40) return NULL;
    const BITMAPINFOHEADER *bi = (const BITMAPINFOHEADER *)p;
    int w = bi->biWidth, h = bi->biHeight / 2, bpp = bi->biBitCount;
    if (w <= 0 || h <= 0 || w > 1024 || h > 1024 || bi->biCompression != 0) return NULL;
    if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 24 && bpp != 32) return NULL;
    DWORD ncol = bpp <= 8 ? (bi->biClrUsed ? bi->biClrUsed : (1u << bpp)) : 0;
    const BYTE *pal = p + bi->biSize;
    const BYTE *xr = pal + ncol * 4;
    DWORD xstride = (DWORD)((w * bpp + 31) / 32) * 4, astride = (DWORD)((w + 31) / 32) * 4;
    const BYTE *ar = xr + xstride * (DWORD)h;
    int have_mask = (DWORD)(ar - p) + astride * (DWORD)h <= size;
    if ((DWORD)(xr - p) + xstride * (DWORD)h > size) return NULL;
    uint32_t *out = u_malloc((size_t)w * h * 4);
    if (!out) return NULL;
    int any_alpha = 0;
    if (bpp == 32)
        for (int y = 0; y < h && !any_alpha; y++)
            for (int x = 0; x < w; x++) if (xr[(DWORD)y * xstride + (DWORD)x * 4 + 3]) { any_alpha = 1; break; }
    for (int y = 0; y < h; y++) {
        const BYTE *row = xr + (DWORD)(h - 1 - y) * xstride;      /* bottom-up */
        const BYTE *mrow = have_mask ? ar + (DWORD)(h - 1 - y) * astride : NULL;
        for (int x = 0; x < w; x++) {
            uint32_t b, g, r, a;
            if (bpp == 32) { b = row[x * 4]; g = row[x * 4 + 1]; r = row[x * 4 + 2]; a = row[x * 4 + 3]; }
            else if (bpp == 24) { b = row[x * 3]; g = row[x * 3 + 1]; r = row[x * 3 + 2]; a = 255; }
            else {
                DWORD idx = bpp == 8 ? row[x] : bpp == 4 ? (DWORD)((row[x / 2] >> (x & 1 ? 0 : 4)) & 15) : (DWORD)((row[x / 8] >> (7 - (x & 7))) & 1);
                if (idx >= ncol) idx = 0;
                b = pal[idx * 4]; g = pal[idx * 4 + 1]; r = pal[idx * 4 + 2]; a = 255;
            }
            if (!any_alpha) {
                int transparent = mrow && ((mrow[x / 8] >> (7 - (x & 7))) & 1);
                a = transparent ? 0 : 255;
            }
            out[(size_t)y * w + x] = premul(b, g, r, a);
        }
    }
    *ow = w;
    *oh = h;
    return out;
}

USER HICON CreateIconFromResourceEx(BYTE *bits, DWORD size, BOOL icon, DWORD ver, int cx, int cy, UINT flags)
{
    (void)ver; (void)cx; (void)cy; (void)flags;
    if (!bits) return NULL;
    int hx = 0, hy = 0;
    if (!icon) {                                   /* cursors start with the hotspot */
        if (size < 4) return NULL;
        hx = ((WORD *)bits)[0];
        hy = ((WORD *)bits)[1];
        bits += 4;
        size -= 4;
    }
    int w, h;
    uint32_t *px = dib_icon(bits, size, &w, &h);
    if (!px) { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (icon) { hx = w / 2; hy = h / 2; }
    return icon_new(!icon, NULL, w, h, hx, hy, px, 0);
}

USER HICON CreateIconFromResource(BYTE *bits, DWORD size, BOOL icon, DWORD ver)
{
    return CreateIconFromResourceEx(bits, size, icon, ver, 0, 0, 0);
}

/* monochrome AND/XOR planes (CreateCursor, CreateIcon with 1 bpp) */
static uint32_t *mono_planes(int w, int h, const BYTE *andp, const BYTE *xorp)
{
    uint32_t *out = u_malloc((size_t)w * h * 4);
    if (!out) return NULL;
    int stride = ((w + 15) / 16) * 2;              /* WORD-aligned rows */
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            int a = (andp[y * stride + x / 8] >> (7 - (x & 7))) & 1;
            int o = (xorp[y * stride + x / 8] >> (7 - (x & 7))) & 1;
            /* and=1 xor=0: transparent; xor=1: white (inverted on and=1: shown black) */
            out[(size_t)y * w + x] = a && !o ? 0 : !a && o ? 0xFFFFFFFFu : 0xFF000000u;
        }
    return out;
}

USER HCURSOR CreateCursor(HINSTANCE inst, int hx, int hy, int w, int h, const void *andp, const void *xorp)
{
    (void)inst;
    if (w <= 0 || h <= 0 || !andp || !xorp) { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    uint32_t *px = mono_planes(w, h, andp, xorp);
    return px ? icon_new(1, NULL, w, h, hx, hy, px, 0) : NULL;
}

USER HICON CreateIcon(HINSTANCE inst, int w, int h, BYTE planes, BYTE bpp, const BYTE *andp, const BYTE *xorp)
{
    (void)inst; (void)planes;
    if (w <= 0 || h <= 0 || !andp || !xorp) { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    uint32_t *px;
    if (bpp == 1) px = mono_planes(w, h, andp, xorp);
    else if (bpp == 32) {
        px = u_malloc((size_t)w * h * 4);
        if (!px) return NULL;
        int any = 0, astride = ((w + 15) / 16) * 2;
        for (int i = 0; i < w * h && !any; i++) any = xorp[i * 4 + 3] != 0;
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) {
                const BYTE *s = xorp + ((size_t)y * w + x) * 4;
                uint32_t a = any ? s[3] : ((andp[y * astride + x / 8] >> (7 - (x & 7))) & 1) ? 0 : 255;
                px[(size_t)y * w + x] = premul(s[0], s[1], s[2], a);
            }
    } else { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    return px ? icon_new(0, NULL, w, h, w / 2, h / 2, px, 0) : NULL;
}

USER HICON CreateIconIndirect(ICONINFO *ii)
{
    if (!ii) { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    int w = 0, h = 0, stride = 0;
    const BYTE *bits = ii->hbmColor ? WbGdiBitmapBits(ii->hbmColor, &w, &h, &stride) : NULL;
    int mw = 0, mh = 0, mstride = 0;
    const BYTE *mbits = ii->hbmMask ? WbGdiBitmapBits(ii->hbmMask, &mw, &mh, &mstride) : NULL;
    if (!bits) {
        /* monochrome cursor (mask with AND above XOR) or a depth we cannot read: theme arrow */
        if (!ii->fIcon) return named_cursor("left_ptr");
        return icon_new(0, "", 32, 32, 16, 16, NULL, 0);
    }
    uint32_t *px = u_malloc((size_t)w * h * 4);
    if (!px) return NULL;
    int any = 0;
    for (int y = 0; y < h && !any; y++)
        for (int x = 0; x < w; x++) if (bits[(ptrdiff_t)y * stride + x * 4 + 3]) { any = 1; break; }
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            const BYTE *s = bits + (ptrdiff_t)y * stride + x * 4;
            uint32_t a = s[3];
            if (!any) {
                /* the mask (stored as 32 bpp here): white = transparent */
                a = 255;
                if (mbits && x < mw && y < mh && (mbits[(ptrdiff_t)y * mstride + x * 4] & 0x80)) a = 0;
            }
            px[(size_t)y * w + x] = premul(s[0], s[1], s[2], a);
        }
    int hx = ii->fIcon ? w / 2 : (int)ii->xHotspot, hy = ii->fIcon ? h / 2 : (int)ii->yHotspot;
    return icon_new(!ii->fIcon, NULL, w, h, hx, hy, px, 0);
}

static HBITMAP make_dib(int w, int h, void **bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    return CreateDIBSection(NULL, &bi, 0, bits, NULL, 0);
}

USER BOOL GetIconInfo(HICON hi, ICONINFO *ii)
{
    uicon *c = icon_get(hi);
    if (!c || !ii) { set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int w = c->w, h = c->h;
    uint32_t *cb = NULL, *mb = NULL;
    HBITMAP color = make_dib(w, h, (void **)&cb), mask = make_dib(w, h, (void **)&mb);
    if (!color || !mask) { if (color) DeleteObject(color); if (mask) DeleteObject(mask); return FALSE; }
    for (int i = 0; i < w * h; i++) {
        uint32_t p = c->px ? c->px[i] : 0, a = p >> 24;
        if (a && a < 255) {                        /* back to straight alpha */
            uint32_t r = ((p >> 16) & 0xFF) * 255 / a, g = ((p >> 8) & 0xFF) * 255 / a, b = (p & 0xFF) * 255 / a;
            p = (a << 24) | ((r > 255 ? 255 : r) << 16) | ((g > 255 ? 255 : g) << 8) | (b > 255 ? 255 : b);
        }
        cb[i] = p;
        mb[i] = a ? 0 : 0xFFFFFF;
    }
    ii->fIcon = !c->cursor;
    ii->xHotspot = (DWORD)c->hx;
    ii->yHotspot = (DWORD)c->hy;
    ii->hbmColor = color;
    ii->hbmMask = mask;
    return TRUE;
}

static HICON icon_copy(HICON h)
{
    uicon *c = icon_get(h);
    if (!c) { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (c->shared) return h;
    uint32_t *px = NULL;
    if (c->px) {
        px = u_malloc((size_t)c->w * c->h * 4);
        if (!px) return NULL;
        memcpy(px, c->px, (size_t)c->w * c->h * 4);
    }
    return icon_new(c->cursor, c->name, c->w, c->h, c->hx, c->hy, px, 0);
}

USER HICON CopyIcon(HICON h) { return icon_copy(h); }

USER HANDLE CopyImage(HANDLE h, UINT type, int cx, int cy, UINT flags)
{
    (void)cx; (void)cy; (void)flags;
    if (type == IMAGE_ICON || type == IMAGE_CURSOR) return icon_copy(h);
    set_error(ERROR_INVALID_PARAMETER);
    return NULL;
}

static HCURSOR cur_cursor;
static int cursor_count;

static void push_cursor(void)
{
    wb_cursor wc;
    memset(&wc, 0, sizeof wc);
    uicon *c = cursor_count >= 0 ? icon_get(cur_cursor) : NULL;
    if (c && c->name[0]) {
        wc.kind = 1;
        memcpy(wc.name, c->name, sizeof wc.name);
    } else if (c && c->px) {
        wc.kind = 2;
        wc.width = c->w; wc.height = c->h; wc.hot_x = c->hx; wc.hot_y = c->hy;
        wc.pixels = c->px;
        /* a fully transparent image (Qt's BlankCursor, games) is a hidden cursor:
         * the host locks the pointer for camera drags only when it knows */
        int blank = 1;
        for (int i = 0; blank && i < c->w * c->h; i++) if (c->px[i] >> 24) blank = 0;
        if (blank) wc.kind = 0;
    }
    wc.id = c ? ((uint64_t)c->gen << 32) | 1 : 0;
    NtUserWbSetCursor(&wc);
}

USER BOOL DestroyIcon(HICON h)
{
    icon_lock();
    uicon *c = icon_get(h);
    if (!c) { icon_unlock(); set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (c->shared) { icon_unlock(); return TRUE; }
    if (h == cur_cursor) { icon_unlock(); return FALSE; }   /* Windows refuses the current cursor */
    u_free(c->px);
    memset(c, 0, sizeof *c);
    icon_unlock();
    return TRUE;
}

USER BOOL DestroyCursor(HCURSOR h) { return DestroyIcon(h); }

USER HCURSOR SetCursor(HCURSOR c)
{
    HCURSOR o = cur_cursor;
    cur_cursor = c;
    push_cursor();
    return o;
}

USER HCURSOR GetCursor(void) { return cur_cursor; }

USER int ShowCursor(BOOL show)
{
    int was = cursor_count;
    cursor_count += show ? 1 : -1;
    if ((was >= 0) != (cursor_count >= 0)) push_cursor();
    return cursor_count;
}

USER BOOL GetCursorInfo(CURSORINFO *ci)
{
    if (!ci) return FALSE;
    ci->flags = cursor_count >= 0 ? 1 /* CURSOR_SHOWING */ : 0;
    ci->hCursor = cur_cursor;
    GetCursorPos(&ci->ptScreenPos);
    return TRUE;
}

USER BOOL SetSystemCursor(HCURSOR c, DWORD id) { (void)c; (void)id; return TRUE; }

USER BOOL DrawIconEx(HDC hdc, int x, int y, HICON h, int cx, int cy, UINT step, HBRUSH bg, UINT flags)
{
    (void)step;
    uicon *c = icon_get(h);
    if (!c) { set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!cx) cx = (flags & DI_DEFAULTSIZE) ? GetSystemMetrics(11 /* SM_CXICON */) : c->w;
    if (!cy) cy = (flags & DI_DEFAULTSIZE) ? GetSystemMetrics(12 /* SM_CYICON */) : c->h;
    if (bg) { RECT r = { x, y, x + cx, y + cy }; FillRect(hdc, &r, bg); }
    if (!c->px || !(flags & DI_IMAGE)) return TRUE;
    return WbGdiBlendBits(hdc, x, y, cx, cy, c->px, c->w, c->h);
}

USER BOOL DrawIcon(HDC hdc, int x, int y, HICON h) { return DrawIconEx(hdc, x, y, h, 0, 0, 0, NULL, DI_NORMAL | DI_DEFAULTSIZE); }

/* LoadImage: system cursors/icons and 7d resources; files of .ico/.cur */
static HANDLE load_icon_file(LPCWSTR path, int cursor);

USER HANDLE LoadImageW(HINSTANCE inst, LPCWSTR name, UINT type, int cx, int cy, UINT flags)
{
    (void)cx; (void)cy;
    if (type == IMAGE_CURSOR || type == IMAGE_ICON) {
        if ((flags & LR_LOADFROMFILE) && !IS_INTRESOURCE(name)) return load_icon_file(name, type == IMAGE_CURSOR);
        return type == IMAGE_CURSOR ? LoadCursorW(inst, name) : LoadIconW(inst, name);
    }
    set_error(ERROR_NOT_FOUND);                    /* bitmap resources: phase 7d */
    return NULL;
}

USER HANDLE LoadImageA(HINSTANCE inst, LPCSTR name, UINT type, int cx, int cy, UINT flags)
{
    WCHAR *w = a_to_w(name);
    HANDLE h = LoadImageW(inst, w, type, cx, cy, flags);
    free_conv(w, name);
    return h;
}

/* .ico / .cur: ICONDIR { reserved, type 1 icon / 2 cursor, count } + 16-byte entries; the largest image wins */
HANDLE CreateFileW(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
BOOL   ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
BOOL   CloseHandle(HANDLE);
DWORD  GetFileSize(HANDLE, DWORD *);

static HANDLE load_icon_file(LPCWSTR path, int cursor)
{
    HANDLE f = CreateFileW(path, 0x80000000 /* GENERIC_READ */, 1, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
    if (f == (HANDLE)(intptr_t)-1) return NULL;
    DWORD size = GetFileSize(f, NULL), got = 0;
    BYTE *buf = size && size < (16u << 20) ? u_malloc(size) : NULL;
    int ok = buf && ReadFile(f, buf, size, &got, NULL) && got == size;
    CloseHandle(f);
    HANDLE r = NULL;
    if (ok && size >= 6) {
        WORD count = *(WORD *)(buf + 4);
        int best = -1, best_area = -1;
        for (int i = 0; i < count && 6 + (DWORD)(i + 1) * 16 <= size; i++) {
            const BYTE *e = buf + 6 + i * 16;
            int w = e[0] ? e[0] : 256, h = e[1] ? e[1] : 256;
            if (w * h > best_area) { best_area = w * h; best = i; }
        }
        if (best >= 0) {
            const BYTE *e = buf + 6 + best * 16;
            DWORD isz = *(DWORD *)(e + 8), off = *(DWORD *)(e + 12);
            int hx = *(WORD *)(e + 4), hy = *(WORD *)(e + 6);
            int w, h;
            uint32_t *px = off < size && isz <= size - off ? dib_icon(buf + off, isz, &w, &h) : NULL;
            if (px) r = icon_new(cursor, NULL, w, h, cursor ? hx : w / 2, cursor ? hy : h / 2, px, 0);
        }
    }
    u_free(buf);
    if (!r) set_error(ERROR_INVALID_PARAMETER);
    return r;
}

/* ================================================================ relationships (host z-order) */

static HWND rel(HWND hwnd, ULONG cmd)
{
    HANDLE r = NULL;
    NTSTATUS st = NtUserWbGetRelative(hwnd, cmd, &r);
    if (!NT_SUCCESS(st)) { set_nt_error(st); return NULL; }
    return r;
}

USER HWND GetWindow(HWND hwnd, UINT cmd)
{
    if (cmd > GW_CHILD) { set_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (!win_valid(hwnd) && (uintptr_t)hwnd != WB_HWND_DESKTOP) { set_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    return rel(hwnd, cmd);
}

USER HWND GetTopWindow(HWND hwnd) { return rel(hwnd ? hwnd : (HWND)(uintptr_t)WB_HWND_DESKTOP, WB_REL_CHILD); }
USER HWND GetNextWindow(HWND hwnd, UINT cmd) { return GetWindow(hwnd, cmd); }
USER HWND GetLastActivePopup(HWND hwnd) { return hwnd; }

USER HWND SetParent(HWND hwnd, HWND parent)
{
    HANDLE old = NULL;
    if (!win_valid(hwnd)) { set_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    NTSTATUS st = NtUserWbSetParent(hwnd, parent, &old);
    if (!NT_SUCCESS(st)) { set_nt_error(st); return NULL; }
    wininfo *wi = win_info(hwnd);
    if (wi) wi->parent = parent && (uintptr_t)parent != WB_HWND_DESKTOP ? (uint32_t)(uintptr_t)parent : 0;
    return old;
}

typedef BOOL (*WNDENUMPROC)(HWND, LPARAM);

/* children of parent in z-order, each followed by its own descendants */
static int collect(HWND parent, HWND *out, int n, int cap, int depth)
{
    if (depth > 32) return n;
    for (HWND c = rel(parent, WB_REL_CHILD); c && n < cap; c = rel(c, WB_REL_NEXT)) {
        out[n++] = c;
        n = collect(c, out, n, cap, depth + 1);
    }
    return n;
}

USER BOOL EnumChildWindows(HWND parent, WNDENUMPROC proc, LPARAM lp)
{
    if (!parent) parent = (HWND)(uintptr_t)WB_HWND_DESKTOP;
    HWND *list = u_malloc(MAX_WINDOWS * sizeof *list);
    if (!list) return FALSE;
    int n = collect(parent, list, 0, MAX_WINDOWS, 0);
    BOOL r = TRUE;
    for (int i = 0; i < n; i++) {
        if (!win_valid(list[i])) continue;
        if (!proc(list[i], lp)) { r = FALSE; break; }
    }
    u_free(list);
    return r;
}

static BOOL enum_top(WNDENUMPROC proc, LPARAM lp, DWORD tid)
{
    HWND *list = u_malloc(MAX_WINDOWS * sizeof *list);
    if (!list) return FALSE;
    int n = 0;
    for (HWND c = rel((HWND)(uintptr_t)WB_HWND_DESKTOP, WB_REL_CHILD); c && n < MAX_WINDOWS; c = rel(c, WB_REL_NEXT))
        list[n++] = c;
    BOOL r = TRUE;
    for (int i = 0; i < n; i++) {
        if (!win_valid(list[i]) || (tid && GetWindowThreadProcessId(list[i], NULL) != tid)) continue;
        if (!proc(list[i], lp)) { r = FALSE; break; }
    }
    u_free(list);
    return r;
}

USER BOOL EnumWindows(WNDENUMPROC proc, LPARAM lp) { return enum_top(proc, lp, 0); }
USER BOOL EnumThreadWindows(DWORD tid, WNDENUMPROC proc, LPARAM lp) { return tid ? enum_top(proc, lp, tid) : FALSE; }
USER BOOL EnumDesktopWindows(HANDLE desk, WNDENUMPROC proc, LPARAM lp) { (void)desk; return enum_top(proc, lp, 0); }

static int name_eq(LPCWSTR a, LPCWSTR b)
{
    for (;; a++, b++) {
        WCHAR x = *a, y = *b;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return 0;
        if (!x) return 1;
    }
}

USER HWND FindWindowExW(HWND parent, HWND after, LPCWSTR cls, LPCWSTR title)
{
    if ((intptr_t)parent == -3) {                    /* HWND_MESSAGE: also other processes' (win_remote.c) */
        HANDLE h = NULL;                             /* by class name (an atom class: not found) */
        if (after || (cls && IS_INTRESOURCE(cls)) || !NT_SUCCESS(NtUserFindMessageWindow((PVOID)cls, (PVOID)title, &h))) {
            set_error(ERROR_NOT_FOUND);
            return NULL;
        }
        return (HWND)h;
    }
    if (!parent) parent = (HWND)(uintptr_t)WB_HWND_DESKTOP;
    HWND h = after ? rel(after, WB_REL_NEXT) : rel(parent, WB_REL_CHILD);
    for (; h; h = rel(h, WB_REL_NEXT)) {
        if (cls) {
            if (IS_INTRESOURCE(cls)) { if ((ATOM)GetClassLongPtrW(h, GCW_ATOM) != (ATOM)(uintptr_t)cls) continue; }
            else { WCHAR n[257]; GetClassNameW(h, n, 257); if (!name_eq(n, cls)) continue; }
        }
        if (title) {
            WCHAR t[512];
            t[0] = 0;
            NtUserGetWindowText(h, t, 512, NULL);
            int k = 0;
            while (t[k] == title[k] && t[k]) k++;
            if (t[k] != title[k]) continue;
        }
        return h;
    }
    set_error(ERROR_NOT_FOUND);
    return NULL;
}

USER HWND FindWindowW(LPCWSTR cls, LPCWSTR title) { return FindWindowExW(NULL, NULL, cls, title); }

USER HWND FindWindowExA(HWND parent, HWND after, LPCSTR cls, LPCSTR title)
{
    WCHAR *c = a_to_w(cls), *t = a_to_w(title);
    HWND h = FindWindowExW(parent, after, c, t);
    free_conv(c, cls);
    free_conv(t, title);
    return h;
}

USER HWND FindWindowA(LPCSTR cls, LPCSTR title) { return FindWindowExA(NULL, NULL, cls, title); }
