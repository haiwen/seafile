/* Backpressure tests for the worktree event queues (wt-monitor-structs.c).
 * In-memory and seeded, so runs are deterministic. No worktree or daemon needed.
 */
#include <stdlib.h>
#include <string.h>
#include <glib.h>
#include <pthread.h>

#include "wt-monitor-structs.h"

static const char REPO[] = "00000000-0000-0000-0000-000000000000";

static WTPushResult
push (WTStatus *st, int type, const char *path, const char *new_path)
{
    return wt_status_push_event (st, wt_event_new (type, path, new_path));
}

static WTEvent *
pop (WTStatus *st)
{
    return g_queue_pop_head (st->event_q);
}

static void
drain (WTStatus *st)
{
    WTEvent *e;
    while ((e = pop (st)))
        wt_event_free (e);
    g_assert_cmpint (st->event_bytes, ==, 0);
}

static void
test_coalesce_keeps_order (void)
{
    WTStatus *st = create_wt_status (REPO);

    g_assert_cmpint (push (st, WT_EVENT_CREATE_OR_UPDATE, "a", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_CREATE_OR_UPDATE, "b", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_CREATE_OR_UPDATE, "a", NULL), ==, WT_PUSH_COALESCED);
    g_assert_cmpint (g_queue_get_length (st->event_q), ==, 2);

    /* delete and rename are barriers: the create after them must stay */
    g_assert_cmpint (push (st, WT_EVENT_DELETE, "a", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_CREATE_OR_UPDATE, "a", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_RENAME, "a", "c"), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_CREATE_OR_UPDATE, "a", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_DELETE, "a", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (push (st, WT_EVENT_DELETE, "a", NULL), ==, WT_PUSH_QUEUED);

    static const int types[] = {
        WT_EVENT_CREATE_OR_UPDATE, WT_EVENT_CREATE_OR_UPDATE, WT_EVENT_DELETE,
        WT_EVENT_CREATE_OR_UPDATE, WT_EVENT_RENAME, WT_EVENT_CREATE_OR_UPDATE,
        WT_EVENT_DELETE, WT_EVENT_DELETE,
    };
    GList *p = st->event_q->head;
    for (guint i = 0; i < G_N_ELEMENTS (types); ++i, p = p->next)
        g_assert_cmpint (((WTEvent *)p->data)->ev_type, ==, types[i]);
    g_assert_null (p);

    drain (st);
    wt_status_unref (st);
}

static void
test_no_coalesce_into_remain_files (void)
{
    WTStatus *st = create_wt_status (REPO);

    /* repo-mgr pushed back a partial event: it only replays its cached list */
    WTEvent *e = wt_event_new (WT_EVENT_CREATE_OR_UPDATE, "dir", NULL);
    e->remain_files = g_queue_new ();
    g_queue_push_tail (e->remain_files, g_strdup ("dir/old"));
    g_queue_push_head (st->event_q, e);

    g_assert_cmpint (push (st, WT_EVENT_CREATE_OR_UPDATE, "dir", NULL), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (g_queue_get_length (st->event_q), ==, 2);

    drain (st);
    wt_status_unref (st);
}

static void
test_count_limit_overflows_once (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->event_count_limit = 10;
    int counts[4] = {0};

    for (int i = 0; i < 1000; ++i) {
        char path[32];
        g_snprintf (path, sizeof(path), "f%d", i);
        counts[push (st, i % 3 ? WT_EVENT_CREATE_OR_UPDATE : WT_EVENT_DELETE, path, NULL)]++;
    }

    g_assert_cmpint (counts[WT_PUSH_QUEUED], ==, 10);
    g_assert_cmpint (counts[WT_PUSH_OVERFLOW], ==, 1);
    g_assert_cmpint (counts[WT_PUSH_DROPPED], ==, 989);
    g_assert_cmpint (g_queue_get_length (st->event_q), ==, 11);

    /* queued prefix is intact and in order, overflow is last */
    GList *p = st->event_q->head;
    for (int i = 0; i < 10; ++i, p = p->next) {
        char path[32];
        g_snprintf (path, sizeof(path), "f%d", i);
        g_assert_cmpstr (((WTEvent *)p->data)->path, ==, path);
    }
    g_assert_cmpint (((WTEvent *)p->data)->ev_type, ==, WT_EVENT_OVERFLOW);

    /* once repo-mgr takes the overflow, new changes queue again */
    for (int i = 0; i < 10; ++i)
        wt_event_free (pop (st));
    WTEvent *ov = pop (st);
    g_assert_cmpint (push (st, WT_EVENT_DELETE, "late", NULL), ==, WT_PUSH_QUEUED);
    wt_event_free (ov);

    drain (st);
    wt_status_unref (st);
}

static void
test_byte_limit (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->event_bytes_limit = 64 * 1024;

    char *path = g_strnfill (1000, 'x');
    int queued = 0;
    for (int i = 0; i < 1000; ++i) {
        path[0] = 'a' + i % 26;
        path[1] = 'a' + (i / 26) % 26;
        path[2] = 'a' + (i / 676) % 26;
        WTPushResult r = push (st, WT_EVENT_CREATE_OR_UPDATE, path, NULL);
        if (r == WT_PUSH_QUEUED)
            queued++;
        g_assert_cmpint (st->event_bytes, <=, st->event_bytes_limit + 256);
    }
    g_assert_cmpint (queued, >, 50);
    g_assert_cmpint (queued, <, 70);
    g_assert_cmpint (((WTEvent *)g_queue_peek_tail (st->event_q))->ev_type, ==, WT_EVENT_OVERFLOW);

    g_free (path);
    drain (st);
    wt_status_unref (st);
}

static void
test_ledger_drift_recount (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->event_bytes_limit = 4096;

    /* repo-mgr leaks some events on partial commits: their bytes never refund */
    for (int i = 0; i < 40; ++i) {
        char path[32];
        g_snprintf (path, sizeof(path), "leak%d", i);
        push (st, WT_EVENT_DELETE, path, NULL);
        WTEvent *leaked = pop (st);
        leaked->ledger = NULL;      /* stands in for a never-freed event */
        wt_event_free (leaked);
    }
    g_assert_cmpint (st->event_bytes, >, 2048);

    /* recount sees the queue is empty, so no spurious overflow */
    g_assert_cmpint (push (st, WT_EVENT_DELETE, "real", NULL), ==, WT_PUSH_QUEUED);
    for (int i = 0; i < 20; ++i) {
        char path[32];
        g_snprintf (path, sizeof(path), "r%d", i);
        g_assert_cmpint (push (st, WT_EVENT_DELETE, path, NULL), ==, WT_PUSH_QUEUED);
    }

    drain (st);
    wt_status_unref (st);
}

static void
test_borrowed_event_survives_overflow (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->event_count_limit = 4;

    push (st, WT_EVENT_CREATE_OR_UPDATE, "big", NULL);
    push (st, WT_EVENT_RENAME, "x", "y");
    WTEvent *borrowed = pop (st);
    WTEvent *last = g_queue_peek_tail (st->event_q);

    for (int i = 0; i < 100; ++i) {
        char path[32];
        g_snprintf (path, sizeof(path), "n%d", i);
        push (st, WT_EVENT_CREATE_OR_UPDATE, path, NULL);
    }

    /* borrowed and queued events are untouched; ASan would flag a free */
    g_assert_cmpstr (borrowed->path, ==, "big");
    g_assert_true (g_queue_find (st->event_q, last) != NULL);
    g_assert_cmpstr (last->new_path, ==, "y");

    /* partial commit: repo-mgr pushes the borrowed event back with remain_files */
    borrowed->remain_files = g_queue_new ();
    g_queue_push_tail (borrowed->remain_files, g_strdup ("big/1"));
    g_queue_push_head (st->event_q, borrowed);
    g_assert_cmpint (((WTEvent *)g_queue_peek_tail (st->event_q))->ev_type, ==, WT_EVENT_OVERFLOW);

    drain (st);
    wt_status_unref (st);
}

static void
test_active_paths (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->ap_count_limit = 100;
    st->ap_bytes_limit = 100 * 1024;

    g_assert_cmpint (wt_status_push_active_path (st, "a"), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (wt_status_push_active_path (st, "b"), ==, WT_PUSH_QUEUED);
    g_assert_cmpint (wt_status_push_active_path (st, "a"), ==, WT_PUSH_COALESCED);

    int dropped = 0;
    for (int i = 0; i < 500; ++i) {
        char path[32];
        g_snprintf (path, sizeof(path), "p%d", i);
        dropped += wt_status_push_active_path (st, path) == WT_PUSH_DROPPED;
    }
    g_assert_cmpint (g_queue_get_length (st->active_paths), ==, 100);
    g_assert_cmpint (dropped, ==, 402);

    /* repo-mgr drains with pop + g_free; budget comes back */
    char *p;
    while ((p = g_queue_pop_head (st->active_paths)))
        g_free (p);
    g_assert_cmpint (wt_status_push_active_path (st, "again"), ==, WT_PUSH_QUEUED);

    /* byte cap with long paths */
    st->ap_count_limit = 1000000;
    st->ap_bytes_limit = 32 * 1024;
    char *longp = g_strnfill (2000, 'y');
    int queued = 0;
    for (int i = 0; i < 200; ++i) {
        longp[0] = 'a' + i % 26;
        longp[1] = 'a' + i / 26;
        queued += wt_status_push_active_path (st, longp) == WT_PUSH_QUEUED;
    }
    g_assert_cmpint (queued, <=, 16);
    g_free (longp);

    wt_status_unref (st);       /* frees remaining active paths */
}

/* Seeded model check: every change pushed is either consumed itself, covered
 * by a pending identical create that is consumed later, or covered by an
 * overflow rescan consumed later.
 */
static void
test_seeded_model (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->event_count_limit = 200;
    st->event_bytes_limit = 16 * 1024;
    GRand *rand = g_rand_new_with_seed (20261221);
    GHashTable *dirty = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
    int overflows = 0, rescans = 0;
    WTEvent *held = NULL;

    for (int step = 0; step < 200000; ++step) {
        if (g_rand_int_range (rand, 0, 100) < 55) {
            char path[32];
            g_snprintf (path, sizeof(path), "d%d/f%d",
                        g_rand_int_range (rand, 0, 8), g_rand_int_range (rand, 0, 64));
            int r = g_rand_int_range (rand, 0, 10);
            int type = r < 7 ? WT_EVENT_CREATE_OR_UPDATE : r < 9 ? WT_EVENT_DELETE : WT_EVENT_RENAME;
            WTEvent *e = wt_event_new (type, path, type == WT_EVENT_RENAME ? "renamed" : NULL);
            g_hash_table_add (dirty, g_strdup (path));
            WTPushResult res = wt_status_push_event (st, e);
            if (res == WT_PUSH_OVERFLOW)
                overflows++;
            g_assert_cmpuint (g_queue_get_length (st->event_q), <=, st->event_count_limit + 2);
        } else {
            if (held) {
                /* push back a borrowed partial event like repo-mgr does */
                g_queue_push_head (st->event_q, held);
                held = NULL;
            }
            WTEvent *e = pop (st);
            if (!e)
                continue;
            if (e->ev_type == WT_EVENT_OVERFLOW) {
                g_hash_table_remove_all (dirty);
                rescans++;
            } else {
                g_hash_table_remove (dirty, e->path);
            }
            if (e->ev_type == WT_EVENT_CREATE_OR_UPDATE && !e->remain_files &&
                g_rand_int_range (rand, 0, 20) == 0) {
                e->remain_files = g_queue_new ();
                held = e;
                continue;
            }
            wt_event_free (e);
        }
    }

    if (held)
        g_queue_push_head (st->event_q, held);
    WTEvent *e;
    while ((e = pop (st))) {
        if (e->ev_type == WT_EVENT_OVERFLOW) {
            g_hash_table_remove_all (dirty);
            rescans++;
        } else
            g_hash_table_remove (dirty, e->path);
        wt_event_free (e);
    }

    g_assert_cmpint (g_hash_table_size (dirty), ==, 0);
    g_assert_cmpint (overflows, >, 0);
    g_assert_cmpint (rescans, ==, overflows);
    g_assert_cmpint (st->event_bytes, ==, 0);

    g_hash_table_destroy (dirty);
    g_rand_free (rand);
    wt_status_unref (st);
}

/* Delete/rename order: tag queued barriers with a sequence in new_path and
 * check they come out strictly increasing.
 */
static void
test_barrier_order_under_pressure (void)
{
    WTStatus *st = create_wt_status (REPO);
    st->event_count_limit = 50;
    GRand *rand = g_rand_new_with_seed (7);
    int next_seq = 0, last_seen = -1;

    for (int step = 0; step < 100000; ++step) {
        if (g_rand_int_range (rand, 0, 100) < 52) {
            char path[16], seq[16];
            g_snprintf (path, sizeof(path), "f%d", g_rand_int_range (rand, 0, 5));
            g_snprintf (seq, sizeof(seq), "%d", next_seq);
            gboolean barrier = g_rand_boolean (rand);
            WTPushResult r = push (st, barrier ? WT_EVENT_RENAME : WT_EVENT_CREATE_OR_UPDATE,
                                   path, barrier ? seq : NULL);
            if (barrier && r == WT_PUSH_QUEUED)
                next_seq++;
            /* only an overflow may swallow a barrier */
            if (barrier)
                g_assert_true (r == WT_PUSH_QUEUED || r == WT_PUSH_DROPPED || r == WT_PUSH_OVERFLOW);
        } else {
            WTEvent *e = pop (st);
            if (!e)
                continue;
            if (e->ev_type == WT_EVENT_RENAME) {
                int s = atoi (e->new_path);
                g_assert_cmpint (s, ==, last_seen + 1);
                last_seen = s;
            }
            wt_event_free (e);
        }
    }
    WTEvent *e;
    while ((e = pop (st))) {
        if (e->ev_type == WT_EVENT_RENAME) {
            g_assert_cmpint (atoi (e->new_path), ==, last_seen + 1);
            last_seen++;
        }
        wt_event_free (e);
    }
    g_assert_cmpint (last_seen, ==, next_seq - 1);

    g_rand_free (rand);
    wt_status_unref (st);
}

/* Real threads, locking like wt-monitor-macos.c and repo-mgr.c. Run under
 * ASan/TSan by run.sh to catch use-after-free of borrowed events.
 */
typedef struct {
    WTStatus *st;
    volatile gint done;
} Shared;

static void *
producer (void *arg)
{
    Shared *sh = arg;
    GRand *rand = g_rand_new_with_seed (42);
    for (int i = 0; i < 300000; ++i) {
        char path[32];
        g_snprintf (path, sizeof(path), "t/%d", g_rand_int_range (rand, 0, 2000));
        int type = g_rand_int_range (rand, 0, 4) ? WT_EVENT_CREATE_OR_UPDATE : WT_EVENT_DELETE;
        wt_status_push_event (sh->st, wt_event_new (type, path, NULL));
        if (type == WT_EVENT_CREATE_OR_UPDATE)
            wt_status_push_active_path (sh->st, path);
    }
    g_rand_free (rand);
    g_atomic_int_set (&sh->done, 1);
    return NULL;
}

static void *
consumer (void *arg)
{
    Shared *sh = arg;
    WTStatus *st = sh->st;
    int n = 0;
    while (1) {
        pthread_mutex_lock (&st->ap_q_lock);
        char *ap = g_queue_pop_head (st->active_paths);
        pthread_mutex_unlock (&st->ap_q_lock);
        g_free (ap);

        pthread_mutex_lock (&st->q_lock);
        WTEvent *e = g_queue_pop_head (st->event_q);
        pthread_mutex_unlock (&st->q_lock);
        if (!e) {
            if (g_atomic_int_get (&sh->done))
                break;
            g_thread_yield ();
            continue;
        }
        /* touch the borrowed event while the producer is busy */
        g_assert_true (e->ev_type == WT_EVENT_OVERFLOW || strlen (e->path) > 0);
        if (++n % 97 == 0 && !e->remain_files && e->ev_type == WT_EVENT_CREATE_OR_UPDATE) {
            e->remain_files = g_queue_new ();
            g_queue_push_tail (e->remain_files, g_strdup ("t/rest"));
            pthread_mutex_lock (&st->q_lock);
            g_queue_push_head (st->event_q, e);
            pthread_mutex_unlock (&st->q_lock);
            continue;
        }
        wt_event_free (e);
    }
    return NULL;
}

static void
test_threaded_stress (void)
{
    Shared sh = { create_wt_status (REPO), 0 };
    sh.st->event_count_limit = 1000;
    sh.st->event_bytes_limit = 64 * 1024;
    sh.st->ap_count_limit = 500;

    pthread_t p, c;
    pthread_create (&c, NULL, consumer, &sh);
    pthread_create (&p, NULL, producer, &sh);
    pthread_join (p, NULL);
    pthread_join (c, NULL);

    g_assert_cmpint (g_queue_get_length (sh.st->event_q), ==, 0);
    g_assert_cmpint (sh.st->event_bytes, ==, 0);
    wt_status_unref (sh.st);
}

int
main (int argc, char **argv)
{
    g_test_init (&argc, &argv, NULL);
    g_test_add_func ("/pressure/coalesce-keeps-order", test_coalesce_keeps_order);
    g_test_add_func ("/pressure/no-coalesce-into-remain-files", test_no_coalesce_into_remain_files);
    g_test_add_func ("/pressure/count-limit-overflows-once", test_count_limit_overflows_once);
    g_test_add_func ("/pressure/byte-limit", test_byte_limit);
    g_test_add_func ("/pressure/ledger-drift-recount", test_ledger_drift_recount);
    g_test_add_func ("/pressure/borrowed-event-survives-overflow", test_borrowed_event_survives_overflow);
    g_test_add_func ("/pressure/active-paths", test_active_paths);
    g_test_add_func ("/pressure/seeded-model", test_seeded_model);
    g_test_add_func ("/pressure/barrier-order", test_barrier_order_under_pressure);
    g_test_add_func ("/pressure/threaded-stress", test_threaded_stress);
    return g_test_run ();
}
