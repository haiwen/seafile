#include <string.h>

#include "wt-monitor-structs.h"

/* WTEvent */

WTEvent *wt_event_new (int type, const char *path, const char *new_path)
{
    WTEvent *event = g_new0 (WTEvent, 1);

    event->ev_type = type;
    if (path)
        event->path = g_strdup (path);
    if (new_path)
        event->new_path = g_strdup(new_path);

    return event;
}

static void free_path (gpointer data, gpointer user_data)
{
    g_free (data);
}

void wt_event_free (WTEvent *event)
{
    if (event->ledger)
        g_atomic_int_add (event->ledger, -event->charge);
    g_free (event->path);
    g_free (event->new_path);
    if (event->remain_files) {
        g_queue_foreach (event->remain_files, free_path, NULL);
        g_queue_free (event->remain_files);
    }
    g_free (event);
}

/* Queue budgets */

static gint
event_charge (const WTEvent *event)
{
    gint n = sizeof(WTEvent) + sizeof(GList);
    if (event->path)
        n += strlen (event->path) + 1;
    if (event->new_path)
        n += strlen (event->new_path) + 1;
    return n;
}

/* Exact bytes of queued events. Caller holds q_lock. */
static gint
recount_event_bytes (GQueue *q)
{
    gint n = 0;
    GList *ptr;
    for (ptr = q->head; ptr; ptr = ptr->next)
        n += ((WTEvent *)ptr->data)->charge;
    return n;
}

/* A later CREATE_OR_UPDATE of a path is redundant while an earlier one is still
 * queued with only CREATE_OR_UPDATE after it: repo-mgr stats the path when it
 * gets there. Stop at anything else so delete/rename order is kept.
 */
static gboolean
create_is_pending (GQueue *q, const char *path)
{
    GList *ptr;
    int i;
    for (ptr = q->tail, i = 0; ptr && i < WT_COALESCE_WINDOW; ptr = ptr->prev, ++i) {
        WTEvent *e = ptr->data;
        if (e->ev_type != WT_EVENT_CREATE_OR_UPDATE)
            return FALSE;
        /* remain_files replays a cached list, it won't see new files. */
        if (!e->remain_files && g_strcmp0 (e->path, path) == 0)
            return TRUE;
    }
    return FALSE;
}

static gboolean
event_over_budget (WTStatus *status, gint charge)
{
    if (g_queue_get_length (status->event_q) >= status->event_count_limit)
        return TRUE;
    if (g_atomic_int_get (&status->event_bytes) + charge <= status->event_bytes_limit)
        return FALSE;
    /* The ledger can only run high (events repo-mgr leaks are never refunded),
     * so confirm with an exact count before overflowing.
     * shortcut: refunds of events borrowed during this reset are lost (a few KB
     * low until the next recount), fine for a soft memory cap.
     */
    gint exact = recount_event_bytes (status->event_q);
    g_atomic_int_set (&status->event_bytes, exact);
    return exact + charge > status->event_bytes_limit;
}

static void
charge_event (WTStatus *status, WTEvent *event)
{
    event->charge = event_charge (event);
    event->ledger = &status->event_bytes;
    g_atomic_int_add (&status->event_bytes, event->charge);
}

WTPushResult
wt_status_push_event (WTStatus *status, WTEvent *event)
{
    WTPushResult ret = WT_PUSH_QUEUED;
    int type = event->ev_type;
    /* Control events are never dropped or budgeted. */
    gboolean control = (type == WT_EVENT_OVERFLOW || type == WT_EVENT_WATCH_ERROR);

    pthread_mutex_lock (&status->q_lock);

    WTEvent *tail = g_queue_peek_tail (status->event_q);
    if (!control && tail && tail->ev_type == WT_EVENT_OVERFLOW) {
        /* The pending full rescan runs after this change and will see it. */
        ret = WT_PUSH_DROPPED;
    } else if (type == WT_EVENT_CREATE_OR_UPDATE &&
               create_is_pending (status->event_q, event->path)) {
        ret = WT_PUSH_COALESCED;
    } else if (!control && event_over_budget (status, event_charge (event))) {
        /* Keep what is queued (repo-mgr may hold pointers into it) and append
         * one rescan that covers this and every later change until it runs.
         */
        wt_event_free (event);
        event = wt_event_new (WT_EVENT_OVERFLOW, "", NULL);
        charge_event (status, event);
        g_queue_push_tail (status->event_q, event);
        ret = WT_PUSH_OVERFLOW;
    } else {
        charge_event (status, event);
        g_queue_push_tail (status->event_q, event);
    }

    pthread_mutex_unlock (&status->q_lock);

    if (ret == WT_PUSH_DROPPED || ret == WT_PUSH_COALESCED)
        wt_event_free (event);
    return ret;
}

static gint
ap_charge (const char *path)
{
    return strlen (path) + 1 + sizeof(GList);
}

WTPushResult
wt_status_push_active_path (WTStatus *status, const char *path)
{
    WTPushResult ret = WT_PUSH_QUEUED;
    GQueue *q = status->active_paths;
    GList *ptr;
    int i;

    pthread_mutex_lock (&status->ap_q_lock);

    /* repo-mgr pops and g_frees these itself, so resync the estimate here. */
    if (g_queue_is_empty (q))
        status->ap_bytes = 0;

    for (ptr = q->tail, i = 0; ptr && i < WT_COALESCE_WINDOW; ptr = ptr->prev, ++i) {
        if (strcmp (ptr->data, path) == 0) {
            ret = WT_PUSH_COALESCED;
            goto out;
        }
    }

    gint charge = ap_charge (path);
    if (g_queue_get_length (q) >= status->ap_count_limit) {
        ret = WT_PUSH_DROPPED;
        goto out;
    }
    if (status->ap_bytes + charge > status->ap_bytes_limit) {
        status->ap_bytes = 0;
        for (ptr = q->head; ptr; ptr = ptr->next)
            status->ap_bytes += ap_charge (ptr->data);
        if (status->ap_bytes + charge > status->ap_bytes_limit) {
            ret = WT_PUSH_DROPPED;
            goto out;
        }
    }

    g_queue_push_tail (q, g_strdup (path));
    status->ap_bytes += charge;

out:
    pthread_mutex_unlock (&status->ap_q_lock);
    return ret;
}

/* WTStatus */

WTStatus *create_wt_status (const char *repo_id)
{
    WTStatus *status = g_new0 (WTStatus, 1);

    memcpy (status->repo_id, repo_id, 36);
    status->event_q = g_queue_new ();
    pthread_mutex_init (&status->q_lock, NULL);

    status->active_paths = g_queue_new ();
    pthread_mutex_init (&status->ap_q_lock, NULL);

    status->event_count_limit = WT_EVENT_COUNT_LIMIT;
    status->event_bytes_limit = WT_EVENT_BYTES_LIMIT;
    status->ap_count_limit = WT_AP_COUNT_LIMIT;
    status->ap_bytes_limit = WT_AP_BYTES_LIMIT;

    /* The monitor thread always holds a reference to this status
     * until it's unwatched
     */
    status->ref_count = 1;

    return status;
}

static void free_event_cb (gpointer data, gpointer user_data)
{
    WTEvent *event = data;
    wt_event_free (event);
}

static void free_wt_status (WTStatus *status)
{
    if (status->event_q) {
        g_queue_foreach (status->event_q, free_event_cb, NULL);
        g_queue_free (status->event_q);
    }
    pthread_mutex_destroy (&status->q_lock);
    if (status->active_paths)
        g_queue_free_full (status->active_paths, g_free);
    pthread_mutex_destroy (&status->ap_q_lock);
    g_free (status);
}

void
wt_status_ref (WTStatus *status)
{
    ++(status->ref_count);
}

void
wt_status_unref (WTStatus *status)
{
    if (!status) return;

    if (--(status->ref_count) <= 0)
        free_wt_status (status);
}
