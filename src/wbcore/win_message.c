/* win_message.c - message queues: post, send, get, translate, timers
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "win_private.h"

NTSTATUS wb_NtUserPostMessage(HANDLE Window, ULONG Msg, ULONG_PTR WParam, ULONG_PTR LParam)
{
    pthread_mutex_lock(&win_lock);
    NTSTATUS st = STATUS_SUCCESS;
    if (!Window) {
        queue *q = get_queue(cur_tid(), 1);
        if (!q || post_to(q, 0, Msg, WParam, LParam) < 0) st = STATUS_NO_MEMORY;
    } else {
        wwin *w = get_win((uint64_t)Window);
        if (!w) st = STATUS_INVALID_HANDLE;
        else if (post_win(w, Msg, WParam, LParam) < 0) st = STATUS_NO_MEMORY;
    }
    pthread_mutex_unlock(&win_lock);
    return st;
}

NTSTATUS wb_NtUserPostThreadMessage(ULONG ThreadId, ULONG Msg, ULONG_PTR WParam, ULONG_PTR LParam)
{
    pthread_mutex_lock(&win_lock);
    if (ThreadId == 0 && Msg == WM_QUIT) {          /* PostQuitMessage: the quit flag of this thread */
        queue *me = get_queue(cur_tid(), 1);
        if (me) { me->quit = 1; me->quit_code = WParam; wake(me); }
        pthread_mutex_unlock(&win_lock);
        return me ? STATUS_SUCCESS : STATUS_NO_MEMORY;
    }
    queue *q = get_queue(ThreadId, ThreadId == cur_tid());
    NTSTATUS st = !q ? STATUS_INVALID_PARAMETER : post_to(q, 0, Msg, WParam, LParam) < 0 ? STATUS_NO_MEMORY : STATUS_SUCCESS;
    pthread_mutex_unlock(&win_lock);
    return st;
}

static int filter_ok(const wb_msg *m, uint64_t hwnd, ULONG min, ULONG max)
{
    if (hwnd == (uint64_t)-1) { if (m->hwnd) return 0; }
    else if (hwnd && m->hwnd != hwnd) return 0;
    if (min || max) {
        if (m->message == WM_QUIT) return 1;
        if (m->message < min || m->message > max) return 0;
    }
    return 1;
}

/* internal entries are handled here: resize/focus; returns a message to deliver or 0 */
static int process_internal(queue *q, const entry *e, wb_msg *out)
{
    wwin *w = get_win(e->m.hwnd);
    if (!w) return 0;
    if (e->internal == INT_CONFIGURE) {
        int cw = e->a > 0 ? e->a : client_w(w), ch = e->b > 0 ? e->b : client_h(w);
        uint32_t st = (e->c & (WB_CFG_MAXIMIZED | WB_CFG_FULLSCREEN)) ? WS_MAXIMIZE : 0;
        int state_changed = (w->style & (WS_MAXIMIZE | WS_MINIMIZE)) != st;
        if (w->drv && drv) drv->configured(w->drv);   /* its next present acknowledges the configure */
        w->style = (w->style & ~(WS_MAXIMIZE | WS_MINIMIZE)) | st;
        if (cw == client_w(w) && ch == client_h(w) && !state_changed) return 0;
        w->wr.right = w->wr.left + cw;
        w->wr.bottom = w->wr.top + ch;
        if (w->surf) surface_resize(w, cw, ch);
        invalidate(w, NULL, 1);
        fill_msg(out, w->hwnd, WB_WM_CONFIGURED, st ? 2 /* SIZE_MAXIMIZED */ : 0 /* SIZE_RESTORED */, pack_pt(cw, ch));
        return 1;
    }
    if (e->internal == INT_FOCUS) {
        if (getenv("WB_DEBUG"))
            fprintf(stderr, "winbridge: compositor keyboard focus %s %#x (active %#x, focus %#x)\n",
                    e->a ? "in" : "out", w->hwnd, active_hwnd, focus_hwnd);
        if (e->a) {
            uint32_t old = focus_hwnd;
            active_hwnd = w->hwnd;
            if (!focus_hwnd || top_of(get_win(focus_hwnd)) != w) focus_hwnd = w->hwnd;
            post_to(q, w->hwnd, WM_ACTIVATE, 1 /* WA_ACTIVE */, 0);
            if (focus_hwnd != old) post_to(q, focus_hwnd, WM_SETFOCUS, old, 0);
        } else {
            uint32_t f = focus_hwnd;
            if (active_hwnd == w->hwnd) active_hwnd = 0;
            if (f && top_of(get_win(f)) == w) { focus_hwnd = 0; post_to(q, f, WM_KILLFOCUS, 0, 0); }
            post_to(q, w->hwnd, WM_ACTIVATE, 0 /* WA_INACTIVE */, 0);
        }
        return 0;
    }
    return 0;
}

static NTSTATUS get_message(PVOID Msg, HANDLE Window, ULONG Min, ULONG Max, ULONG Flags, PULONG Kind)
{
    if (!Msg || !Kind) return STATUS_ACCESS_VIOLATION;
    wb_msg *out = Msg;
    uint32_t tid = cur_tid();
    uint64_t hfilter = (uint64_t)Window;
    gl_thread_sync();
    flush_thread(tid);

    for (;;) {
        pthread_mutex_lock(&win_lock);
        queue *q = get_queue(tid, 1);
        if (!q) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }

        /* 1. sent messages (always, whatever the filter) */
        if (q->sent_head && q->nproc < 32) {
            sent *s = q->sent_head;
            q->sent_head = s->next;
            if (!q->sent_head) q->sent_tail = NULL;
            *out = s->m;
            q->processing[q->nproc++] = s;
            *Kind = WB_MSG_SENT;
            pthread_mutex_unlock(&win_lock);
            return STATUS_SUCCESS;
        }
        /* 2. posted and input messages */
        for (size_t i = 0; i < q->n; i++) {
            entry e = q->posted[i];
            if (!e.internal && !filter_ok(&e.m, hfilter, Min, Max)) continue;
            if (e.internal && hfilter == (uint64_t)-1) continue;
            if (e.internal || (Flags & WB_GM_REMOVE)) {
                memmove(q->posted + i, q->posted + i + 1, (q->n - i - 1) * sizeof *q->posted);
                q->n--;
            }
            if (e.internal) {
                wb_msg m;
                if (!process_internal(q, &e, &m)) { i = (size_t)-1; continue; }   /* restart the scan */
                if (!filter_ok(&m, hfilter, Min, Max) || !(Flags & WB_GM_REMOVE)) {
                    /* deliver it later through the normal path */
                    entry x;
                    memset(&x, 0, sizeof x);
                    x.m = m;
                    if (q->n == q->cap) { push_entry(q, &x); }
                    else { memmove(q->posted + 1, q->posted, q->n * sizeof *q->posted); q->posted[0] = x; q->n++; }
                    i = (size_t)-1;
                    continue;
                }
                *out = m;
            } else {
                *out = e.m;
                if (e.m.message == WM_MOUSEMOVE && (Flags & WB_GM_REMOVE)) {
                    cursor_seen = e.m.pt;
                    CTRACE("msg %d,%d client %d,%d queued %u ms", e.m.pt.x, e.m.pt.y, (int16_t)(uint16_t)e.m.lparam,
                           (int16_t)(uint16_t)(e.m.lparam >> 16), now_ms() - e.m.time);
                }
            }
            *Kind = WB_MSG_POSTED;
            pthread_mutex_unlock(&win_lock);
            return STATUS_SUCCESS;
        }
        /* 3. WM_QUIT */
        if (q->quit && hfilter != (uint64_t)-2) {
            fill_msg(out, 0, WM_QUIT, q->quit_code, 0);
            if (Flags & WB_GM_REMOVE) q->quit = 0;
            *Kind = WB_MSG_POSTED;
            pthread_mutex_unlock(&win_lock);
            return STATUS_SUCCESS;
        }
        /* 4. WM_PAINT */
        if (!(Min || Max) || (WM_PAINT >= Min && WM_PAINT <= Max)) {
            wwin *w = hfilter == (uint64_t)-1 ? NULL : next_paint(q, hfilter);
            if (w) {
                fill_msg(out, w->hwnd, WM_PAINT, 0, 0);
                *Kind = WB_MSG_POSTED;
                pthread_mutex_unlock(&win_lock);
                return STATUS_SUCCESS;
            }
        }
        /* 5. WM_TIMER */
        struct timespec now, next = { 0, 0 };
        int have_next = 0;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (!(Min || Max) || (WM_TIMER >= Min && WM_TIMER <= Max)) {
            for (timer *t = q->timers; t; t = t->next) {
                if (hfilter && hfilter != (uint64_t)-1 && t->hwnd != hfilter) continue;
                if (!ts_before(&now, &t->due)) {
                    fill_msg(out, t->hwnd, WM_TIMER, t->id, (uint64_t)(uintptr_t)t->proc);
                    if (Flags & WB_GM_REMOVE) { t->due = now; ts_add_ms(&t->due, t->elapse); }
                    *Kind = WB_MSG_POSTED;
                    pthread_mutex_unlock(&win_lock);
                    return STATUS_SUCCESS;
                }
                if (!have_next || ts_before(&t->due, &next)) { next = t->due; have_next = 1; }
            }
        }
        /* TrackMouseEvent(TME_HOVER): the pointer rested long enough */
        wwin *tw = (track_flags & TME_HOVER) ? get_win(track_hwnd) : NULL;
        if (tw && tw->tid == tid) {
            struct timespec due = hover_since;
            ts_add_ms(&due, track_hover_ms);
            if (!ts_before(&now, &due)) {
                int ox, oy;
                screen_origin(tw, &ox, &oy);
                track_flags &= ~TME_HOVER;
                post_to(q, tw->hwnd, (track_flags & TME_NONCLIENT) ? 0x02A0 /* WM_NCMOUSEHOVER */ : WM_MOUSEHOVER,
                        mk_flags(), (track_flags & TME_NONCLIENT) ? pack_pt(cursor_pos.x, cursor_pos.y)
                                                                  : pack_pt(cursor_pos.x - ox, cursor_pos.y - oy));
                pthread_mutex_unlock(&win_lock);
                continue;
            }
            if (!have_next || ts_before(&due, &next)) { next = due; have_next = 1; }
        }
        if (!(Flags & WB_GM_WAIT)) {
            /* nothing ready: the queue event goes quiet, so MsgWaitForMultipleObjects
             * after an empty PeekMessage waits for something new instead of spinning */
            wb_event_signal(q->event, 0);
            pthread_mutex_unlock(&win_lock);
            return STATUS_TIMEOUT;
        }
        wb_event_signal(q->event, 0);
        wb_object *ev = q->event;
        pthread_mutex_unlock(&win_lock);
        wb_event_wait(ev, have_next ? &next : NULL);
        flush_thread(tid);
    }
}

NTSTATUS wb_NtUserReplyMessage(ULONG_PTR Result)
{
    pthread_mutex_lock(&win_lock);
    queue *q = get_queue(cur_tid(), 0);
    if (!q || !q->nproc) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_PARAMETER; }
    sent *s = q->processing[--q->nproc];
    if (s->notify) free(s);
    else { s->result = Result; s->done = 1; wake(s->from); }
    pthread_mutex_unlock(&win_lock);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserSendMessage(HANDLE Window, ULONG Msg, ULONG_PTR WParam, ULONG_PTR LParam, ULONG Flags,
                              PVOID Result, PVOID Incoming, PULONG Kind)
{
    if (!Kind) return STATUS_ACCESS_VIOLATION;
    uint32_t tid = cur_tid();
    pthread_mutex_lock(&win_lock);
    queue *me = get_queue(tid, 1);
    if (!me) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }
    if (!(Flags & WB_SM_CONTINUE)) {
        wwin *w = get_win((uint64_t)Window);
        if (!w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
        if (w->tid == tid) { *Kind = WB_SEND_LOCAL; pthread_mutex_unlock(&win_lock); return STATUS_SUCCESS; }
        queue *q = get_queue(w->tid, 1);
        sent *s = q ? calloc(1, sizeof *s) : NULL;
        if (!s) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }
        fill_msg(&s->m, w->hwnd, Msg, WParam, LParam);
        s->notify = (Flags & WB_SM_NOTIFY) != 0;
        s->from = me;
        if (q->sent_tail) q->sent_tail->next = s; else q->sent_head = s;
        q->sent_tail = s;
        wake(q);
        if (s->notify) { *Kind = WB_SEND_DONE; if (Result) memset(Result, 0, 8); pthread_mutex_unlock(&win_lock); return STATUS_SUCCESS; }
        if (me->nwait == 32) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }
        me->waiting[me->nwait++] = s;
    }
    if (!me->nwait) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_PARAMETER; }
    sent *s = me->waiting[me->nwait - 1];
    for (;;) {
        if (s->done) {
            me->nwait--;
            if (Result) memcpy(Result, &s->result, 8);
            free(s);
            *Kind = WB_SEND_DONE;
            pthread_mutex_unlock(&win_lock);
            return STATUS_SUCCESS;
        }
        /* while waiting, messages sent to us are processed (no deadlock between two senders) */
        if (me->sent_head && me->nproc < 32 && Incoming) {
            sent *in = me->sent_head;
            me->sent_head = in->next;
            if (!me->sent_head) me->sent_tail = NULL;
            memcpy(Incoming, &in->m, sizeof in->m);
            me->processing[me->nproc++] = in;
            *Kind = WB_SEND_INCOMING;
            pthread_mutex_unlock(&win_lock);
            return STATUS_SUCCESS;
        }
        wb_event_signal(me->event, 0);
        wb_object *ev = me->event;
        pthread_mutex_unlock(&win_lock);
        wb_event_wait(ev, NULL);
        pthread_mutex_lock(&win_lock);
    }
}

NTSTATUS wb_NtUserTranslateMessage(PVOID Msg, PULONG Posted)
{
    const wb_msg *m = Msg;
    if (!m) return STATUS_ACCESS_VIOLATION;
    /* 1: chars queued; 0: a driver key without a char; 2: not a driver key
     * (PostMessage'd): user32 derives the char from the key state, as Windows does */
    ULONG posted = 2;
    if (m->message == WM_KEYDOWN || m->message == WM_SYSKEYDOWN) {
        pthread_mutex_lock(&win_lock);
        queue *q = get_queue(cur_tid(), 0);
        if (q) {
            for (int i = 0; i < 16; i++) {
                keychar *k = &q->chars[i];
                if (!k->live || k->time != m->time || k->lparam != (uint32_t)m->lparam || k->vk != (uint32_t)m->wparam) continue;
                k->live = 0;
                posted = 0;
                if (!k->ch) break;
                uint32_t c = k->ch, msg = m->message == WM_KEYDOWN ? WM_CHAR : WM_SYSCHAR;
                k->ch = 0;
                /* insert right after the current position: before later input */
                entry e[2];
                int ne = 0;
                memset(e, 0, sizeof e);
                if (c >= 0x10000) {
                    c -= 0x10000;
                    fill_msg(&e[ne++].m, m->hwnd, msg, 0xD800 | (c >> 10), m->lparam);
                    fill_msg(&e[ne++].m, m->hwnd, msg, 0xDC00 | (c & 0x3FF), m->lparam);
                } else {
                    fill_msg(&e[ne++].m, m->hwnd, msg, c, m->lparam);
                }
                for (int j = ne - 1; j >= 0; j--) {
                    if (push_entry(q, &e[j]) < 0) break;
                    memmove(q->posted + 1, q->posted, (q->n - 1) * sizeof *q->posted);
                    q->posted[0] = e[j];
                }
                posted = 1;
                break;
            }
        }
        pthread_mutex_unlock(&win_lock);
    }
    if (Posted) *Posted = posted;
    return STATUS_SUCCESS;
}


NTSTATUS wb_NtUserSetTimer(HANDLE Window, ULONG_PTR Id, ULONG Elapse, PVOID Proc, PVOID OutId)
{
    pthread_mutex_lock(&win_lock);
    uint32_t hwnd = (uint32_t)(uintptr_t)Window;
    wwin *w = hwnd ? get_win(hwnd) : NULL;
    if (hwnd && !w) { pthread_mutex_unlock(&win_lock); return STATUS_INVALID_HANDLE; }
    queue *q = get_queue(w ? w->tid : cur_tid(), 1);
    if (!q) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }
    if (Elapse < 10) Elapse = 10;                  /* USER_TIMER_MINIMUM */
    if (!hwnd) {                                   /* thread timer: a fresh id */
        static uint64_t next_id = 0x7FF0;
        Id = ++next_id;
    }
    timer *t;
    for (t = q->timers; t && !(t->hwnd == hwnd && t->id == Id); t = t->next) {}
    if (!t) {
        t = calloc(1, sizeof *t);
        if (!t) { pthread_mutex_unlock(&win_lock); return STATUS_NO_MEMORY; }
        t->next = q->timers;
        q->timers = t;
    }
    t->hwnd = hwnd;
    t->id = Id;
    t->elapse = Elapse;
    t->proc = Proc;
    clock_gettime(CLOCK_MONOTONIC, &t->due);
    ts_add_ms(&t->due, Elapse);
    wake(q);
    pthread_mutex_unlock(&win_lock);
    if (OutId) memcpy(OutId, &Id, 8);
    return STATUS_SUCCESS;
}

NTSTATUS wb_NtUserKillTimer(HANDLE Window, ULONG_PTR Id)
{
    pthread_mutex_lock(&win_lock);
    uint32_t hwnd = (uint32_t)(uintptr_t)Window;
    int found = 0;
    for (int i = 0; i < MAX_QUEUES && !found; i++) {
        queue *q = queues[i];
        if (!q) continue;
        for (timer **t = &q->timers; *t; t = &(*t)->next) {
            if ((*t)->hwnd == hwnd && (*t)->id == Id) {
                timer *x = *t;
                *t = x->next;
                free(x);
                found = 1;
                break;
            }
        }
        /* a WM_TIMER already queued stays only until retrieved: timers are not queued here */
    }
    pthread_mutex_unlock(&win_lock);
    return found ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* WB_FPS=1: what the main loop takes from the queue, every 2 s */
NTSTATUS wb_NtUserGetMessage(PVOID Msg, HANDLE Window, ULONG Min, ULONG Max, ULONG Flags, PULONG Kind)
{
    static int on = -1;
    if (on < 0) on = getenv("WB_FPS") != NULL;
    NTSTATUS st = get_message(Msg, Window, Min, Max, Flags, Kind);
    if (!on) return st;
    static __thread uint64_t since, calls, empty, peeks, ids[0x10000 >> 4], raw_n, raw_lat, raw_max;
    static __thread uint32_t top[0x400];
    calls++;
    if (st != STATUS_SUCCESS) empty++;
    else if (!(Flags & WB_GM_REMOVE)) peeks++;
    else {
        uint32_t m = ((wb_msg *)Msg)->message;
        if (m < 0x400) top[m]++;
        else ids[(m & 0xffff) >> 4]++;
        if (m == 0x00FF) {                         /* WM_INPUT: how long it waited in the queue */
            uint32_t lat = now_ms() - ((wb_msg *)Msg)->time;
            raw_n++;
            raw_lat += lat;
            if (lat > raw_max) raw_max = lat;
        }
    }
    uint64_t now = fps_now_us();
    if (!since) since = now;
    if (now - since >= 2000000) {
        char buf[1024];
        int n = snprintf(buf, sizeof buf, "[fps] msgs tid %u: %llu calls, %llu empty, %llu peeks;", cur_tid(),
                         (unsigned long long)calls, (unsigned long long)empty, (unsigned long long)peeks);
        for (int k = 0; k < 8; k++) {           /* the busiest message ids */
            uint32_t best = 0, bi = 0; int user = 0;
            for (uint32_t i = 0; i < 0x400; i++) if (top[i] > best) { best = top[i]; bi = i; user = 0; }
            for (uint32_t i = 0; i < (0x10000 >> 4); i++) if (ids[i] > best) { best = (uint32_t)ids[i]; bi = i; user = 1; }
            if (!best) break;
            n += snprintf(buf + n, sizeof buf - n, " %s%#x=%u", user ? "~" : "", user ? bi << 4 : bi, best);
            if (user) ids[bi] = 0; else top[bi] = 0;
        }
        if (raw_n) n += snprintf(buf + n, sizeof buf - n, "; WM_INPUT waited %.1f ms avg, %llu max",
                                 (double)raw_lat / raw_n, (unsigned long long)raw_max);
        fprintf(stderr, "%s\n", buf);
        memset(top, 0, sizeof top); memset(ids, 0, sizeof ids);
        calls = empty = peeks = raw_n = raw_lat = raw_max = 0;
        since = now;
    }
    return st;
}
