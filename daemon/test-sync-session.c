/* Exclusions, multipart uploads and pauses on a real session in a temporary
 * directory. The server and the worktree watcher are replaced by fakes. */
#include "common.h"

#include <glib/gstdio.h>
#include <event2/thread.h>

#include "seafile-session.h"
#include "http-tx-mgr.h"
#include "change-burst.h"

static int
fake_add_upload (HttpTxManager *manager, const char *repo_id, int repo_version,
                 const char *host, const char *token, int protocol_version,
                 gboolean use_fileserver_port, GError **error);
static int
fake_check_head_commit (HttpTxManager *manager, const char *repo_id, int repo_version,
                        const char *host, const char *token,
                        gboolean use_fileserver_port,
                        HttpHeadCommitCallback callback, void *user_data);

#define http_tx_manager_add_upload fake_add_upload
#define http_tx_manager_check_head_commit fake_check_head_commit
#include "sync-mgr.c"

#define REPO_ID "11111111-2222-3333-4444-555555555555"

SeafileSession *seaf;

static SeafRepo *repo;
static WTStatus *watch;
static char *top_dir;
static int n_uploads, n_head_checks;
static gboolean upload_pending;

/* Fake watcher */

SeafWTMonitor *
seaf_wt_monitor_new (SeafileSession *session)
{
    return g_new0 (SeafWTMonitor, 1);
}

int
seaf_wt_monitor_start (SeafWTMonitor *monitor)
{
    return 0;
}

int
seaf_wt_monitor_watch_repo (SeafWTMonitor *monitor, const char *repo_id, const char *worktree)
{
    if (!watch) {
        watch = create_wt_status (repo_id);
        wt_status_push_event (watch, wt_event_new (WT_EVENT_SCAN_DIR, "", NULL));
    }
    return 0;
}

int
seaf_wt_monitor_unwatch_repo (SeafWTMonitor *monitor, const char *repo_id)
{
    wt_status_unref (watch);
    watch = NULL;
    return 0;
}

int
seaf_wt_monitor_refresh_repo (SeafWTMonitor *monitor, const char *repo_id)
{
#if !defined WIN32 && !defined __APPLE__
    seaf_wt_monitor_unwatch_repo (monitor, repo_id);
    seaf_wt_monitor_watch_repo (monitor, repo_id, repo->worktree);
#endif
    return 0;
}

WTStatus *
seaf_wt_monitor_get_worktree_status (SeafWTMonitor *monitor, const char *repo_id)
{
    if (watch)
        wt_status_ref (watch);
    return watch;
}

/* Fake server */

static int
fake_add_upload (HttpTxManager *manager, const char *repo_id, int repo_version,
                 const char *host, const char *token, int protocol_version,
                 gboolean use_fileserver_port, GError **error)
{
    n_uploads++;
    upload_pending = TRUE;
    return 0;
}

static void
finish_upload (void)
{
    HttpTxTask task;

    upload_pending = FALSE;
    SeafBranch *master = seaf_branch_new ("master", REPO_ID, repo->head->commit_id);
    seaf_branch_manager_update_branch (seaf->branch_mgr, master);
    seaf_branch_unref (master);

    memset (&task, 0, sizeof(task));
    strcpy (task.repo_id, REPO_ID);
    strcpy (task.head, repo->head->commit_id);
    task.state = HTTP_TASK_STATE_FINISHED;
    on_repo_http_uploaded (seaf, &task, seaf->sync_mgr);
}

static int
answer_head_check (void *vtask)
{
    SyncTask *task = vtask;
    HttpHeadCommit result;

    seaf_timer_free (&task->commit_timer);
    memset (&result, 0, sizeof(result));
    result.check_success = TRUE;
    strcpy (result.head_commit, repo->head->commit_id);
    check_head_commit_done (&result, task);
    return 0;
}

static int
fake_check_head_commit (HttpTxManager *manager, const char *repo_id, int repo_version,
                        const char *host, const char *token,
                        gboolean use_fileserver_port,
                        HttpHeadCommitCallback callback, void *user_data)
{
    SyncTask *task = user_data;

    n_head_checks++;
    task->commit_timer = seaf_timer_new (answer_head_check, task, 1);
    return 0;
}

/* Helpers */

static char *
wt_path (const char *path)
{
    return g_build_filename (repo->worktree, path, NULL);
}

static void
write_file (const char *path, const char *content)
{
    char *full = wt_path (path), *dir = g_path_get_dirname (full);
    g_assert_cmpint (g_mkdir_with_parents (dir, 0755), ==, 0);
    g_assert_true (g_file_set_contents (full, content, -1, NULL));
    g_free (dir);
    g_free (full);
}

static void
make_big_file (const char *path)
{
    write_file (path, path);
    char *full = wt_path (path);
    g_assert_cmpint (truncate (full, 60 * 1024 * 1024), ==, 0);
    g_free (full);
}

static void
remove_tree (const char *full)
{
    if (g_file_test (full, G_FILE_TEST_IS_DIR)) {
        GDir *dir = g_dir_open (full, 0, NULL);
        const char *name;
        while ((name = g_dir_read_name (dir))) {
            char *sub = g_build_filename (full, name, NULL);
            remove_tree (sub);
            g_free (sub);
        }
        g_dir_close (dir);
    }
    g_assert_cmpint (g_remove (full), ==, 0);
}

static void
remove_path (const char *path)
{
    char *full = wt_path (path);
    remove_tree (full);
    g_free (full);
}

static void
rename_path (const char *path, const char *new_path)
{
    char *full = wt_path (path), *new_full = wt_path (new_path);
    g_assert_cmpint (g_rename (full, new_full), ==, 0);
    g_free (full);
    g_free (new_full);
}

static void
push (int type, const char *path, const char *new_path)
{
    wt_status_push_event (watch, wt_event_new (type, path, new_path));
}

static void
commit (gboolean is_force_commit)
{
    GError *error = NULL;
    repo->create_partial_commit = TRUE;
    g_free (seaf_repo_index_commit (repo, is_force_commit, FALSE, &error));
    g_assert_no_error (error);
}

/* Whether the path is in the committed tree, i.e. what is uploaded. */
static gboolean
in_tree (const char *path)
{
    guint32 mode;
    SeafCommit *head = seaf_repo_get_head_commit (REPO_ID);
    char *id = seaf_fs_manager_path_to_obj_id (seaf->fs_mgr, REPO_ID, 1, head->root_id,
                                               path, &mode, NULL);
    gboolean ret = id != NULL;
    g_free (id);
    seaf_commit_unref (head);
    return ret;
}

static void
setup_repo (const char *name)
{
    char *worktree = g_build_filename (top_dir, name, NULL);
    SeafCommit *head;
    SeafBranch *branch;

    g_assert_cmpint (g_mkdir (worktree, 0755), ==, 0);
    if (repo) {
        /* Start over from an empty tree in a new folder. */
        seaf_wt_monitor_unwatch_repo (seaf->wt_monitor, REPO_ID);
        seaf_repo_manager_del_repo (seaf->repo_mgr, repo);
        g_hash_table_remove (seaf->sync_mgr->sync_infos, REPO_ID);
    }

    repo = seaf_repo_new (REPO_ID, name, name);
    repo->version = 1;
    repo->email = g_strdup ("user@example.com");
    repo->token = g_strdup ("token");
    g_assert_cmpint (seaf_repo_manager_add_repo (seaf->repo_mgr, repo), ==, 0);

    head = seaf_commit_new (NULL, REPO_ID, EMPTY_SHA1, repo->email, seaf->client_id, "", 0);
    seaf_repo_to_commit (repo, head);
    g_assert_cmpint (seaf_commit_manager_add_commit (seaf->commit_mgr, head), ==, 0);
    branch = seaf_branch_new ("master", REPO_ID, head->commit_id);
    seaf_branch_manager_add_branch (seaf->branch_mgr, branch);
    seaf_branch_unref (branch);
    branch = seaf_branch_new ("local", REPO_ID, head->commit_id);
    seaf_branch_manager_add_branch (seaf->branch_mgr, branch);
    g_assert_cmpint (seaf_repo_set_head (repo, branch), ==, 0);
    seaf_branch_unref (branch);
    seaf_commit_unref (head);

    g_assert_cmpint (seaf_repo_manager_set_repo_worktree (seaf->repo_mgr, repo, worktree), ==, 0);
    repo->server_url = g_strdup ("http://127.0.0.1:1");
    seaf_wt_monitor_watch_repo (seaf->wt_monitor, REPO_ID, worktree);
    n_uploads = n_head_checks = 0;
    g_free (worktree);
}

/* Exclusions */

static void
setup_exclusions (const char *name)
{
    setup_repo (name);
    write_file ("build/a.o", "a");
    write_file ("src/main.c", "main");
    write_file ("src/gen/b.o", "b");
    write_file ("src/sub/c.c", "c");
    write_file ("docs/one", "1");
    write_file ("docs/two", "2");
    commit (FALSE);
    g_assert_true (in_tree ("build/a.o") && in_tree ("src/gen/b.o"));

    write_file ("seafile-ignore.txt", "build/\nsrc/gen/\ncache?\n");
    push (WT_EVENT_CREATE_OR_UPDATE, "seafile-ignore.txt", NULL);
    commit (FALSE);
    g_assert_true (in_tree ("seafile-ignore.txt"));
    commit (FALSE);
    g_assert_true (g_queue_is_empty (watch->event_q));
}

static void
test_rescan_keeps_excluded (void)
{
    setup_exclusions ("rescan");
    remove_path ("build/a.o");
    remove_path ("src/gen");
    remove_path ("docs/one");
    commit (TRUE);
    g_assert_true (in_tree ("build/a.o") && in_tree ("src/gen/b.o"));
    g_assert_false (in_tree ("docs/one"));

    /* A startup scan, now with the folder and its parent gone as well. */
    remove_path ("build");
    remove_path ("src");
    push (WT_EVENT_SCAN_DIR, "", NULL);
    commit (FALSE);
    g_assert_true (in_tree ("build/a.o") && in_tree ("src/gen/b.o"));
    g_assert_false (in_tree ("src/main.c") || in_tree ("src/sub"));

    /* Removing the rule must not turn the missing files into deletions. */
    remove_path ("seafile-ignore.txt");
    commit (TRUE);
    g_assert_false (in_tree ("seafile-ignore.txt"));
    g_assert_true (in_tree ("build/a.o") && in_tree ("src/gen/b.o"));
}

static void
test_events_keep_excluded (void)
{
    setup_exclusions ("events");

    /* A file below an excluded folder is excluded too. */
    write_file ("cache/x", "x");
    push (WT_EVENT_CREATE_OR_UPDATE, "cache/x", NULL);
    commit (FALSE);
    g_assert_false (in_tree ("cache"));

    remove_path ("build");
    push (WT_EVENT_DELETE, "build", NULL);
    commit (FALSE);
    g_assert_true (in_tree ("build/a.o"));

    remove_path ("src");
    push (WT_EVENT_DELETE, "src", NULL);
    commit (FALSE);
    g_assert_true (in_tree ("src/gen/b.o"));
    g_assert_false (in_tree ("src/main.c") || in_tree ("src/sub"));

    remove_path ("docs");
    push (WT_EVENT_DELETE, "docs", NULL);
    commit (FALSE);
    g_assert_false (in_tree ("docs"));

    remove_path ("seafile-ignore.txt");
    push (WT_EVENT_DELETE, "seafile-ignore.txt", NULL);
    commit (FALSE);
    commit (FALSE);
    g_assert_true (in_tree ("build/a.o") && in_tree ("src/gen/b.o"));
}

static void
test_renames_keep_excluded (void)
{
    setup_exclusions ("renames");

    /* src/gen/ would no longer be excluded as lib/gen/. */
    remove_path ("src/gen");
    push (WT_EVENT_DELETE, "src/gen", NULL);
    rename_path ("src", "lib");
    push (WT_EVENT_RENAME, "src", "lib");
    commit (FALSE);
    g_assert_true (in_tree ("lib/main.c") && in_tree ("lib/sub/c.c") && in_tree ("src/gen/b.o"));
    g_assert_false (in_tree ("src/main.c"));

    /* The old name still has an excluded server copy to keep. */
    rename_path ("docs", "src");
    push (WT_EVENT_RENAME, "docs", "src");
    commit (FALSE);
    g_assert_true (in_tree ("src/one") && in_tree ("src/gen/b.o"));
    g_assert_false (in_tree ("docs"));

    /* An ordinary rename still moves the whole folder. */
    rename_path ("lib", "lib2");
    push (WT_EVENT_RENAME, "lib", "lib2");
    commit (FALSE);
    g_assert_true (in_tree ("lib2/sub/c.c"));
    g_assert_false (in_tree ("lib"));
}

static void
test_rule_change_rescans_once (void)
{
    setup_exclusions ("rules");
    write_file ("cache/x", "x");
    push (WT_EVENT_CREATE_OR_UPDATE, "cache/x", NULL);
    commit (FALSE);

    write_file ("seafile-ignore.txt", "build/\n");
    push (WT_EVENT_CREATE_OR_UPDATE, "seafile-ignore.txt", NULL);
    push (WT_EVENT_DELETE, "nothing", NULL);
    push (WT_EVENT_CREATE_OR_UPDATE, "seafile-ignore.txt", NULL);
    watch->last_changed = 0;
    commit (FALSE);
    g_assert_cmpint (g_queue_get_length (watch->event_q), ==, 1);
#if defined WIN32 || defined __APPLE__
    g_assert_cmpint (watch->last_changed, !=, 0);
#endif
    commit (FALSE);
    g_assert_true (in_tree ("cache/x"));
    g_assert_true (g_queue_is_empty (watch->event_q));
}

/* Multipart uploads */

static SyncInfo *
run_task (int max_uploads)
{
    SyncInfo *info = get_sync_info (seaf->sync_mgr, REPO_ID);
    gint64 deadline = g_get_monotonic_time () + 60 * G_USEC_PER_SEC;

    while (info->in_sync) {
        g_assert_cmpint (g_get_monotonic_time (), <, deadline);
        g_assert_cmpint (n_uploads, <=, max_uploads);
        g_assert_cmpint (n_head_checks, <=, max_uploads + 1);
        event_base_loop (seaf->ev_base, EVLOOP_ONCE | EVLOOP_NONBLOCK);
        if (upload_pending)
            finish_upload ();
        g_usleep (1000);
    }
    return info;
}

/* Leaves the first of two batches held, like a large startup scan does. */
static SyncInfo *
hold_first_batch (const char *name)
{
    setup_repo (name);
    make_big_file ("big1");
    make_big_file ("big2");
    make_big_file ("big3");
    repo->change_burst = g_new0 (ChangeBurst, 1);
    repo->change_burst->hold = TRUE;
    sync_repo_v2 (seaf->sync_mgr, repo, FALSE);

    SyncInfo *info = run_task (0);
    g_assert_cmpint (info->current_task->state, ==, SYNC_STATE_CANCELED);
    g_assert_true (info->multipart_upload && !info->end_multipart_upload);
    g_assert_true (watch->partial_commit);
    g_assert_false (in_tree ("big1") && in_tree ("big2") && in_tree ("big3"));

    /* Only the displayed snapshot can be approved, and only once. */
    char *held = seaf_repo_manager_get_repo_property (seaf->repo_mgr, REPO_ID, UPLOAD_HOLD_KEY);
    g_assert_cmpstr (held, ==, repo->head->commit_id);
    g_assert_cmpint (seaf_repo_manager_set_repo_property (
        seaf->repo_mgr, REPO_ID, UPLOAD_RELEASE_KEY, EMPTY_SHA1), ==, -1);
    g_assert_cmpint (seaf_repo_upload_held (repo, held), ==, 1);
    g_assert_cmpint (seaf_repo_manager_set_repo_property (
        seaf->repo_mgr, REPO_ID, UPLOAD_RELEASE_KEY, held), ==, 0);
    g_assert_cmpint (seaf_repo_manager_set_repo_property (
        seaf->repo_mgr, REPO_ID, UPLOAD_RELEASE_KEY, held), ==, -1);
    g_free (held);
    return info;
}

static void
finish_batches (SyncInfo *info)
{
    int i;

    /* The scheduler picks up whatever the task left in the queue. */
    for (i = 0; i < 3; ++i) {
        sync_repo_v2 (seaf->sync_mgr, repo, FALSE);
        run_task (4);
    }
    g_assert_cmpint (info->current_task->state, ==, SYNC_STATE_DONE);
    g_assert_true (in_tree ("big1") && in_tree ("big2") && in_tree ("big3"));
    g_assert_false (info->multipart_upload || info->end_multipart_upload);
    g_assert_false (watch->partial_commit);
    g_assert_true (g_queue_is_empty (watch->event_q));

    int checks = n_head_checks;
    sync_repo_v2 (seaf->sync_mgr, repo, FALSE);
    g_assert_false (info->in_sync);
    g_assert_cmpint (n_head_checks, ==, checks);
}

static void
test_multipart_retries (void)
{
    SyncInfo *info = hold_first_batch ("multipart-auto");
    repo->last_sync_time = 0;
    sync_repo_v2 (seaf->sync_mgr, repo, FALSE);
    run_task (2);
    g_assert_cmpint (n_uploads, ==, 2);
    finish_batches (info);

    info = hold_first_batch ("multipart-manual");
    sync_repo_v2 (seaf->sync_mgr, repo, TRUE);
    run_task (2);
    g_assert_cmpint (n_uploads, ==, 2);
    finish_batches (info);

    /* Pausing or a rule change on Linux replaces the watcher and its queue. */
    info = hold_first_batch ("multipart-new-watch");
    seaf_wt_monitor_unwatch_repo (seaf->wt_monitor, REPO_ID);
    seaf_wt_monitor_watch_repo (seaf->wt_monitor, REPO_ID, repo->worktree);
    sync_repo_v2 (seaf->sync_mgr, repo, TRUE);
    run_task (1);
    finish_batches (info);

    /* The same with nothing left to upload when the task starts. */
    info = hold_first_batch ("multipart-no-watch");
    seaf_wt_monitor_unwatch_repo (seaf->wt_monitor, REPO_ID);
    commit (TRUE);
    sync_repo_v2 (seaf->sync_mgr, repo, TRUE);
    run_task (1);
    seaf_wt_monitor_watch_repo (seaf->wt_monitor, REPO_ID, repo->worktree);
    finish_batches (info);
}

static void
test_cancel_waiting_batch (void)
{
    SyncInfo *info = hold_first_batch ("multipart-cancel");
    int uploads;

    repo->last_sync_time = 0;
    sync_repo_v2 (seaf->sync_mgr, repo, FALSE);
    /* Another library is being indexed, so the next batch has to wait. */
    seaf->sync_mgr->commit_job_running = TRUE;
    finish_upload ();
    /* The timer first belongs to the head check, then to the waiting commit. */
    while (info->current_task->commit_timer)
        event_base_loop (seaf->ev_base, EVLOOP_ONCE);
    while (!info->current_task->commit_timer)
        event_base_loop (seaf->ev_base, EVLOOP_ONCE);
    uploads = n_uploads;

    g_assert_cmpint (seaf_sync_manager_set_pause (seaf->sync_mgr, "-1"), ==, 0);
    g_assert_cmpint (info->current_task->state, ==, SYNC_STATE_CANCEL_PENDING);
    seaf->sync_mgr->commit_job_running = FALSE;
    run_task (uploads);
    g_assert_cmpint (info->current_task->state, ==, SYNC_STATE_CANCELED);

    g_assert_cmpint (seaf_sync_manager_set_pause (seaf->sync_mgr, "0"), ==, 0);
    finish_batches (info);
}

/* Pause */

static void
assert_pause (const char *expected)
{
    char *value = seaf_sync_manager_get_pause (seaf->sync_mgr);
    g_assert_cmpstr (value, ==, expected);
    g_free (value);
    value = seafile_session_config_get_string (seaf, KEY_SYNC_PAUSE_UNTIL);
    g_assert_cmpstr (value, ==, expected);
    g_free (value);
    g_assert_cmpint (seaf_sync_manager_is_auto_sync_enabled (seaf->sync_mgr), ==,
                     strcmp (expected, "0") == 0);
}

static void
restart_with (const char *value, const char *legacy)
{
    sqlite_query_exec (seaf->config_db, "DELETE FROM Config WHERE key IN (?, ?)", 2,
                       "string", KEY_SYNC_PAUSE_UNTIL, "string", KEY_LEGACY_RESUME_AT);
    if (value)
        seafile_session_config_set_string (seaf, KEY_SYNC_PAUSE_UNTIL, value);
    if (legacy)
        seafile_session_config_set_string (seaf, KEY_LEGACY_RESUME_AT, legacy);
    seaf_sync_manager_init (seaf->sync_mgr);
    legacy = seafile_session_config_get_string (seaf, KEY_LEGACY_RESUME_AT);
    g_assert_true (!legacy || !legacy[0]);
}

static void
test_pause (void)
{
    static const char *invalid[] = {
        "", " ", "-2", "+5", " 5", "5 ", "1e9", "0x10", "00", "-0", "garbage",
        "99999999999999999999",
    };
    SeafSyncManager *mgr = seaf->sync_mgr;
    char *future = g_strdup_printf ("%"G_GINT64_FORMAT, (gint64)time(NULL) + 1000);
    guint i;

    setup_repo ("pause");
    assert_pause ("0");

    g_assert_cmpint (seaf_sync_manager_set_pause (mgr, future), ==, 0);
    assert_pause (future);
    g_assert_null (watch);
    for (i = 0; i < G_N_ELEMENTS (invalid); ++i)
        g_assert_cmpint (seaf_sync_manager_set_pause (mgr, invalid[i]), ==, -1);
    g_assert_cmpint (seaf_sync_manager_set_pause (mgr, NULL), ==, -1);
    resume_expired_pause (mgr);
    assert_pause (future);

    /* A newer indefinite pause outlives the timed one. */
    g_assert_cmpint (seaf_sync_manager_disable_auto_sync (mgr), ==, 0);
    resume_expired_pause (mgr);
    assert_pause ("-1");
    g_assert_cmpint (seaf_sync_manager_enable_auto_sync (mgr), ==, 0);
    assert_pause ("0");
    g_assert_nonnull (watch);

    g_assert_cmpint (seaf_sync_manager_set_pause (mgr, future), ==, 0);
    mgr->priv->pause_until = time(NULL);
    resume_expired_pause (mgr);
    assert_pause ("0");
    g_assert_nonnull (watch);

    /* Nothing changes if the state can't be saved. */
    sqlite_query_exec (seaf->config_db, "ALTER TABLE Config RENAME TO Hidden", 0);
    g_assert_cmpint (seaf_sync_manager_set_pause (mgr, "-1"), ==, -1);
    sqlite_query_exec (seaf->config_db, "ALTER TABLE Hidden RENAME TO Config", 0);
    assert_pause ("0");

    restart_with ("-1", NULL);
    assert_pause ("-1");
    restart_with (future, NULL);
    assert_pause (future);
    restart_with ("100", NULL);
    assert_pause ("0");
    restart_with (NULL, NULL);
    assert_pause ("0");
    restart_with (NULL, future);
    assert_pause (future);
    restart_with (NULL, "100");
    assert_pause ("0");
    restart_with (NULL, "garbage");
    assert_pause ("0");
    restart_with ("0", future);
    assert_pause ("0");
    g_free (future);
}

int
main (void)
{
    top_dir = g_dir_make_tmp ("seafile-session-XXXXXX", NULL);
    g_assert_nonnull (top_dir);
    char *data = g_build_filename (top_dir, "data", NULL);
    char *conf = g_build_filename (top_dir, "conf", NULL);
    char *worktrees = g_build_filename (top_dir, "worktrees", NULL);
    g_assert_cmpint (g_mkdir (conf, 0755), ==, 0);

    evthread_use_pthreads ();
    cdc_init ();
    seaf = seafile_session_new (data, worktrees, conf);
    g_assert_nonnull (seaf);
    seafile_session_prepare (seaf);
    g_assert_cmpint (cevent_manager_start (seaf->ev_mgr), ==, 0);
    seaf->started = TRUE;

    test_pause ();
    test_rescan_keeps_excluded ();
    test_events_keep_excluded ();
    test_renames_keep_excluded ();
    test_rule_change_rescans_once ();
    test_multipart_retries ();
    test_cancel_waiting_batch ();

    remove_tree (top_dir);
    return 0;
}
