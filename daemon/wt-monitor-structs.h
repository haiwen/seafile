#ifndef WT_MONITOR_STRUCTS_H
#define WT_MONITOR_STRUCTS_H

#include <glib.h>
#include <pthread.h>

enum {
    WT_EVENT_CREATE_OR_UPDATE = 0,
    WT_EVENT_DELETE,
    WT_EVENT_RENAME,
    WT_EVENT_ATTRIB,
    WT_EVENT_OVERFLOW,
    WT_EVENT_SCAN_DIR,
    WT_EVENT_WATCH_ERROR,
};

typedef struct WTEvent {
    int ev_type;
    char *path;
    char *new_path;             /* only used by rename event */

    /* For CREATE_OR_UPDATE events, if a partial commit was created when
     * adding files recursively, the remaining files will be cached in
     * this queue so that we don't have to rescan the dir from beginning.
     */
    GQueue *remain_files;
    /* The directory is revisited because its deferred list was capped. */
    gboolean replay;

    /* Queue budget accounting: bytes charged to *ledger while queued.
     * wt_event_free refunds them, so events borrowed by repo-mgr stay counted
     * until freed. NULL for events never pushed via wt_status_push_event.
     */
    gint charge;
    gint *ledger;
} WTEvent;

WTEvent *wt_event_new (int type, const char *path, const char *new_path);

void wt_event_free (WTEvent *event);

typedef struct WTStatus {
    int         ref_count;

    char        repo_id[37];
    gint        last_check;
    gint        last_changed;

    /* If partial_commit is TRUE, the last commit is partial.
     * We need to produce another commit from the remaining events.
     */
    gboolean    partial_commit;

    pthread_mutex_t q_lock;
    GQueue *event_q;

    /* Paths that're updated. They corresponds to CREATE_OR_UPDATE events.
     * Use a separate queue since we need to process them simultaneously with
     * the event queue. And this queue is usually shorter and consumed faster,
     * because we don't need to process them in multiple batches.
     */
    pthread_mutex_t ap_q_lock;
    GQueue *active_paths;

    /* Backpressure budgets, see wt_status_push_event. */
    guint       event_count_limit;
    gint        event_bytes_limit;
    gint        event_bytes;        /* atomic: refunded by wt_event_free */
    guint       ap_count_limit;
    gint        ap_bytes_limit;
    gint        ap_bytes;           /* under ap_q_lock */
} WTStatus;

/* A null tail records that the original directory must be visited again
 * after this bounded batch. The queued paths themselves are never null. */
#define WT_DEFERRED_LIMIT 8192
/* Returns TRUE only if path itself was queued. */
static inline gboolean
wt_defer_path (GQueue *paths, const char *path)
{
    if (paths->length < WT_DEFERRED_LIMIT) {
        g_queue_push_tail (paths, g_strdup (path));
        return TRUE;
    }
    if (paths->length == WT_DEFERRED_LIMIT)
        g_queue_push_tail (paths, NULL);
    return FALSE;
}

/* Defaults per library. Worst case pending memory is about the byte limits. */
#define WT_EVENT_COUNT_LIMIT 100000
#define WT_EVENT_BYTES_LIMIT (32 * 1024 * 1024)
#define WT_AP_COUNT_LIMIT 50000
#define WT_AP_BYTES_LIMIT (8 * 1024 * 1024)
/* How far back from the tail to look for a duplicate pending path. */
#define WT_COALESCE_WINDOW 16

typedef enum WTPushResult {
    WT_PUSH_QUEUED = 0,
    WT_PUSH_COALESCED,          /* an equivalent entry is already pending */
    WT_PUSH_OVERFLOW,           /* budget hit: OVERFLOW queued instead */
    WT_PUSH_DROPPED,            /* covered by a pending OVERFLOW rescan, or ap budget hit */
} WTPushResult;

/* Takes ownership of event (freed unless queued). Never touches events that
 * are not in the queue, and never frees queued ones.
 */
WTPushResult wt_status_push_event (WTStatus *status, WTEvent *event);

/* Copies path. Active paths only drive the pre-upload "syncing" status, so
 * over budget they are dropped; upload recomputes statuses from the diff.
 */
WTPushResult wt_status_push_active_path (WTStatus *status, const char *path);

WTStatus *create_wt_status (const char *repo_id);

void wt_status_ref (WTStatus *status);

void wt_status_unref (WTStatus *status);

#endif
