/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include "common.h"

#include <CoreServices/CoreServices.h>
#include <sys/event.h>

#include <sys/time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

#include "job-mgr.h"
#include "seafile-session.h"
#include "utils.h"
#include "wt-monitor.h"
#define DEBUG_FLAG SEAFILE_DEBUG_WATCH
#include "log.h"

#define RENAME_EXPIRE_TIME 10

typedef struct RenameInfo {
    char *old_path;
    char *old_event_path;
    gboolean processing;
    gint64 expire;
} RenameInfo;

typedef struct RepoWatchInfo {
    WTStatus *status;
    char *worktree;
    RenameInfo *rename_info;
} RepoWatchInfo;

struct SeafWTMonitorPriv {
    pthread_mutex_t hash_lock;
    GHashTable *handle_hash;        /* repo_id -> inotify_fd (or handle) */
    GHashTable *info_hash;          /* inotify_fd(or handle in deeed) -> RepoWatchInfo */
};

static void
add_event_to_queue (WTStatus *status,
                    int type, const char *path, const char *new_path);

static void handle_watch_command (SeafWTMonitor *monitor, WatchCommand *cmd);

inline static void
set_rename_processing_state (RenameInfo *info, const char *path, const char *event_path)
{
    gint64 now = (gint64)time(NULL);
    info->old_path = g_strdup(path);
    info->old_event_path = g_strdup(event_path);
    info->processing = TRUE;
    info->expire = now + RENAME_EXPIRE_TIME;
}

inline static void
unset_rename_processing_state (RenameInfo *info)
{
    g_free (info->old_path);
    g_free (info->old_event_path);
    info->old_path = NULL;
    info->old_event_path = NULL;
    info->processing = FALSE;
    info->expire = 0;
}

/* RepoWatchInfo */

static RepoWatchInfo *
create_repo_watch_info (const char *repo_id, const char *worktree)
{
    WTStatus *status = create_wt_status (repo_id);

    RepoWatchInfo *info = g_new0 (RepoWatchInfo, 1);
    info->status = status;
    /* FSEvents reports resolved paths (/tmp is /private/tmp), and event paths
     * are made relative by stripping this prefix. */
    char *real = realpath (worktree, NULL);
    /* realpath returns the on-disk (often NFD) form; event paths are NFC. */
    info->worktree = g_utf8_normalize (real ? real : worktree, -1, G_NORMALIZE_NFC);
    if (!info->worktree)
        info->worktree = g_strdup (worktree);
    free (real);
    info->rename_info = g_new0 (RenameInfo, 1);

    return info;
}

static void
free_repo_watch_info (RepoWatchInfo *info)
{
    wt_status_unref (info->status);
    g_free (info->worktree);
    unset_rename_processing_state (info->rename_info);
    g_free (info->rename_info);
    g_free (info);
}

// Since macOS does not distinguish filename case, we need to perform an additional check during rename operations to verify that the filename matches the actual name exactly.
static gboolean
is_filename_case_conflict (const char *eventPath)
{
    gboolean ret = FALSE;
    int fd = -1;

    fd = open (eventPath, O_RDONLY);
    if (fd < 0) {
        goto out;
    }

    char buffer[SEAF_PATH_MAX];
    if (fcntl (fd, F_GETPATH, buffer) < 0) {
        goto out;
    }

    if (strcasecmp (buffer, eventPath) == 0 &&
        strcmp (buffer, eventPath) != 0) {
        ret = TRUE;
    }

out:
    if (fd >= 0)
        close (fd);
    return ret;
}

static void
check_and_handle_rename (WTStatus *status, RenameInfo *rename_info,
                        const char *eventPath, const char *filename)
{
    struct stat st;
    gboolean old_path_exists = TRUE;
    gboolean new_path_exists = TRUE;

    if ((stat (rename_info->old_event_path, &st) < 0 && errno == ENOENT) ||
         is_filename_case_conflict (rename_info->old_event_path)) {
        old_path_exists = FALSE;
    }
    if ((stat (eventPath, &st) < 0 && errno == ENOENT) ||
         is_filename_case_conflict (eventPath)) {
        new_path_exists = FALSE;
    }

    if (!old_path_exists && new_path_exists) {
        seaf_debug ("Rename dir %s to %s\n", rename_info->old_path, filename);
        add_event_to_queue (status, WT_EVENT_RENAME, rename_info->old_path, filename);
    } else {
        if (old_path_exists) {
            seaf_debug ("Rename: old path exist, add create event for %s\n", rename_info->old_path);
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, rename_info->old_path, NULL);
        } else {
            seaf_debug ("Rename: old path doesn't exist, add delete event for %s\n", rename_info->old_path);
            add_event_to_queue (status, WT_EVENT_DELETE, rename_info->old_path, NULL);
        }
        if (new_path_exists) {
            seaf_debug ("Rename: new path exist, add create event for %s\n", filename);
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, filename, NULL);
        } else {
            seaf_debug ("Rename: new path doesn't exist, add delete event for %s\n", filename);
            add_event_to_queue (status, WT_EVENT_DELETE, filename, NULL);
        }
    }

    unset_rename_processing_state (rename_info);
}

static void
handle_rename (RepoWatchInfo *info,
               const FSEventStreamEventFlags eventFlags,
               const char *eventPath,
               const char *filename)
{
    WTStatus *status = info->status;
    RenameInfo *rename_info = info->rename_info;
    gboolean is_dir = FALSE;
    gint64 now = (gint64)time(NULL);

    // If processing is set for more than 10 seconds, the system may not generate paired renaming events.
    // In this case, we add creation event or deletion event based on whether the file exists.
    if (rename_info->expire > 0 && now >= rename_info->expire) {
        struct stat st;
        if ((stat (rename_info->old_event_path, &st) < 0 && errno == ENOENT) || is_filename_case_conflict (eventPath)) {
            seaf_debug ("Rename info expired, delete renamed dir %s\n", rename_info->old_path);
            add_event_to_queue (status, WT_EVENT_DELETE, rename_info->old_path, NULL);
        } else {
            seaf_debug ("Rename info expired, create renamed dir %s\n", rename_info->old_path);
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, rename_info->old_path, NULL);
        }
        unset_rename_processing_state (rename_info);
    }

    if (!(eventFlags & kFSEventStreamEventFlagItemRenamed)) {
        return;
    }

    seaf_debug ("Rename flag set for %s \n", filename);

    if (eventFlags & kFSEventStreamEventFlagItemIsDir) {
        is_dir = TRUE;
    }

    // It is not always possible to reliably determine if a file has been renamed on  Mac, as system events do not guarantee that renamed files appear consecutively.
    // However, we can detect directory renaming, and handling directory renaming is generally not overly complex.
    if (is_dir) {
        if (!rename_info->processing) {
            seaf_debug ("Move %s ->\n", filename);
            set_rename_processing_state (rename_info, filename, eventPath);
        } else {
            seaf_debug ("Move -> %s.\n", filename);
            // If a dir is renamed, the old path should not exist, and the new path should exist.
            // If this condition is not met, split the renaming event into deletion event or creation event based on whether the dir exists.
            check_and_handle_rename (status, rename_info, eventPath, filename);
        }
    } else {
        struct stat st;
        if ((stat (eventPath, &st) < 0 && errno == ENOENT) || is_filename_case_conflict (eventPath)) {
            seaf_debug ("Delete renamed file %s\n", filename);
            add_event_to_queue (status, WT_EVENT_DELETE, filename, NULL);
        } else {
            seaf_debug ("Create renamed file %s\n", filename);
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, filename, NULL);
        }
    }
}

static void
add_event_to_queue (WTStatus *status,
                    int type, const char *path, const char *new_path)
{
    char *nfc_path = NULL, *nfc_new_path = NULL;

    if (path)
        nfc_path = g_utf8_normalize (path, -1, G_NORMALIZE_NFC);
    if (new_path)
        nfc_new_path = g_utf8_normalize (new_path, -1, G_NORMALIZE_NFC);

    WTEvent *event = wt_event_new (type, nfc_path, nfc_new_path);

    g_free (nfc_path);
    g_free (nfc_new_path);

    char *name;
    switch (type) {
    case WT_EVENT_CREATE_OR_UPDATE:
        name = "create/update";
        break;
    case WT_EVENT_SCAN_DIR:
        name = "scan dir";
        break;
    case WT_EVENT_DELETE:
        name = "delete";
        break;
    case WT_EVENT_RENAME:
        name = "rename";
        break;
    case WT_EVENT_OVERFLOW:
        name = "overflow";
        break;
    case WT_EVENT_ATTRIB:
        name = "attribute change";
        break;
    default:
        name = "unknown";
    }

    seaf_debug ("Adding event: %s, %s %s\n", name, path, new_path?new_path:"");

    if (wt_status_push_event (status, event) == WT_PUSH_OVERFLOW)
        seaf_warning ("[wt mon] Event queue of repo %.8s is full, "
                      "dropping events until a full rescan.\n", status->repo_id);

    if (type == WT_EVENT_CREATE_OR_UPDATE)
        wt_status_push_active_path (status, path);
}

static void
process_one_event (const char* eventPath,
                   RepoWatchInfo *info,
                   const char *worktree,
                   const FSEventStreamEventId eventId,
                   const FSEventStreamEventFlags eventFlags,
                   gboolean last_event)
{
    WTStatus *status = info->status;
    char *filename;
    char *event_path_nfc;
    const char *tmp;
    struct stat buf;

    event_path_nfc = g_utf8_normalize (eventPath, -1, G_NORMALIZE_NFC);

    tmp = event_path_nfc + strlen(worktree);
    if (*tmp == '/')
        tmp++;
    filename = g_strdup(tmp);
    g_free (event_path_nfc);

    /* Path for folder returned from system may contain a '/' at the end. */
    int len = strlen(filename);
    if (len > 0 && filename[len - 1] == '/')
        filename[len - 1] = 0;

    handle_rename (info, eventFlags, eventPath, filename);

    if (eventFlags & kFSEventStreamEventFlagItemRemoved) {
        seaf_debug ("Deleted flag set for %s.\n", filename);
        if (stat (eventPath, &buf) < 0) {
            add_event_to_queue (status, WT_EVENT_DELETE, filename, NULL);
        }
    }

    if (eventFlags & kFSEventStreamEventFlagItemModified) {
        seaf_debug ("Modified flag set for %s.\n", filename);
        if (stat (eventPath, &buf) == 0) {
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, filename, NULL);
        }
    }

    if (eventFlags & kFSEventStreamEventFlagItemCreated) {
        seaf_debug ("Created flag set for %s.\n", filename);
         /**
          * no need to rechecking recursively in FSEventStream
          *
          * these flags are useful if necessary:
          * kFSEventStreamEventFlagItemIsFile
          * kFSEventStreamEventFlagItemIsDir
          * kFSEventStreamEventFlagItemIsSymlink
          */
        if (stat (eventPath, &buf) == 0) {
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, filename, NULL);
        }
    }

    // If this is the last event, check rename_info and split the renaming event into deletion event or creation event.
    RenameInfo *rename_info = info->rename_info;
    if (last_event && rename_info->processing) {
        if (stat (rename_info->old_event_path, &buf) < 0 && errno == ENOENT) {
            seaf_debug ("Delete renamed file %s\n", rename_info->old_path);
            add_event_to_queue (status, WT_EVENT_DELETE, rename_info->old_path, NULL);
        } else {
            seaf_debug ("Create renamed file %s\n", rename_info->old_path);
            add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, rename_info->old_path, NULL);
        }
        unset_rename_processing_state (rename_info);
    }

    g_free (filename);
    g_atomic_int_set (&info->status->last_changed, (gint)time(NULL));
}

#if 0
static void
process_one_event (const char* eventPath,
                   RepoWatchInfo *info,
                   const char *worktree,
                   const FSEventStreamEventId eventId,
                   const FSEventStreamEventFlags eventFlags)
{
    WTStatus *status = info->status;
    char *dirname;
    char *event_path_nfc;
    const char *tmp;

    event_path_nfc = g_utf8_normalize (eventPath, -1, G_NORMALIZE_NFC);

    tmp = event_path_nfc + strlen(worktree);
    if (*tmp == '/')
        tmp++;
    dirname = g_strdup(tmp);
    g_free (event_path_nfc);

    /* Path for folder returned from system may contain a '/' at the end. */
    int len = strlen(dirname);
    if (len > 0 && dirname[len - 1] == '/')
        dirname[len - 1] = 0;

    if (eventFlags & kFSEventStreamEventFlagItemRenamed) {
        seaf_debug ("Rename event in dir: %s \n", dirname);
    } else if (eventFlags & kFSEventStreamEventFlagItemModified) {
        seaf_debug ("Modified event in dir %s.\n", dirname);
    } else if (eventFlags & kFSEventStreamEventFlagItemCreated) {
        seaf_debug ("Created event in dir %s.\n", dirname);
    } else if (eventFlags & kFSEventStreamEventFlagItemRemoved) {
        seaf_debug ("Deleted event in dir %s.\n", dirname);
    } else if (eventFlags & kFSEventStreamEventFlagItemXattrMod) {
        seaf_debug ("XattrMod event in dir %s.\n", dirname);
    } else {
        seaf_debug ("Unhandled event with flags %x.\n", eventFlags);
    }

    add_event_to_queue (status, WT_EVENT_CREATE_OR_UPDATE, dirname, NULL);

    g_free (dirname);
    g_atomic_int_set (&info->status->last_changed, (gint)time(NULL));
}
#endif

/* Path relative to worktree (NFC, no trailing slash), or NULL if outside it. */
static char *
relative_event_path (const char *worktree, const char *event_path)
{
    char *nfc = g_utf8_normalize (event_path, -1, G_NORMALIZE_NFC);
    char *wt = g_utf8_normalize (worktree, -1, G_NORMALIZE_NFC);
    char *ret = NULL;
    size_t n = wt ? strlen (wt) : 0;
    if (nfc && wt && strncmp (nfc, wt, n) == 0 && (nfc[n] == '/' || nfc[n] == 0)) {
        const char *rel = nfc + n;
        while (*rel == '/')
            rel++;
        ret = g_strdup (rel);
        size_t len = strlen (ret);
        while (len > 0 && ret[len - 1] == '/')
            ret[--len] = 0;
    }
    g_free (nfc);
    g_free (wt);
    return ret;
}

static void
stream_callback (ConstFSEventStreamRef streamRef,
                      void *clientCallBackInfo,
                      size_t numEvents,
                      void *eventPaths,
                      const FSEventStreamEventFlags eventFlags[],
                      const FSEventStreamEventId eventIds[])
{
    RepoWatchInfo *info;
    SeafWTMonitor *monitor = (SeafWTMonitor *)clientCallBackInfo;
    SeafWTMonitorPriv *priv = monitor->priv;
    char **paths = (char **)eventPaths;

    info = g_hash_table_lookup (priv->info_hash, (gpointer)(long)streamRef);
    if (!info) {
        seaf_warning ("Repo watch info not found.\n");
        return;
    }

    int i;
    for (i = 0; i < numEvents; i++) {
        seaf_debug("%ld Change %llu in %s, flags %x\n", (long)CFRunLoopGetCurrent(),
                   eventIds[i], paths[i], eventFlags[i]);
        if (eventFlags[i] & kFSEventStreamEventFlagMustScanSubDirs) {
            /* Coalesced events for one subtree only need that subtree scanned.
             * Dropped events, a half-seen rename, or anything we can't place
             * rescan the library. */
            char *sub = NULL;
            if (!info->rename_info->processing &&
                !(eventFlags[i] & (kFSEventStreamEventFlagUserDropped |
                                   kFSEventStreamEventFlagKernelDropped)))
                sub = relative_event_path (info->worktree, paths[i]);
            unset_rename_processing_state (info->rename_info);
            if (sub && sub[0] != 0)
                add_event_to_queue (info->status, WT_EVENT_SCAN_DIR, sub, NULL);
            else
                add_event_to_queue (info->status, WT_EVENT_OVERFLOW, "", NULL);
            g_free (sub);
            g_atomic_int_set (&info->status->last_changed, (gint)time(NULL));
            continue;
        }
        process_one_event (paths[i], info, info->worktree,
                           eventIds[i], eventFlags[i], i==(numEvents - 1));
    }
}

static FSEventStreamRef
add_watch (SeafWTMonitor *monitor, const char* repo_id, const char* worktree)
{
    SeafWTMonitorPriv *priv = monitor->priv;
    RepoWatchInfo *info;
    double latency = 0.25; /* unit: second */

    char *worktree_nfd = g_utf8_normalize (worktree, -1, G_NORMALIZE_NFD);

    CFStringRef mypaths[1];
    mypaths[0] = CFStringCreateWithCString (kCFAllocatorDefault,
                                            worktree_nfd, kCFStringEncodingUTF8);
    g_free (worktree_nfd);
    CFArrayRef pathsToWatch = CFArrayCreate(NULL, (const void **)mypaths, 1, NULL);
    FSEventStreamRef stream;

    /* Create the stream, passing in a callback */
    // kFSEventStreamCreateFlagFileEvents does not work for libraries with name
    // containing accent characters.
    struct FSEventStreamContext ctx = {0, monitor, NULL, NULL, NULL};
    stream = FSEventStreamCreate(kCFAllocatorDefault,
                                 stream_callback,
                                 &ctx,
                                 pathsToWatch,
                                 kFSEventStreamEventIdSinceNow,
                                 latency,
                                 kFSEventStreamCreateFlagFileEvents
                                 );

    CFRelease (mypaths[0]);
    CFRelease (pathsToWatch);

    if (!stream) {
        seaf_warning ("[wt] Failed to create event stream.\n");
        return stream;
    }

    FSEventStreamScheduleWithRunLoop(stream, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    FSEventStreamStart (stream);
    /* FSEventStreamShow (stream); */
    seaf_debug ("[wt mon] Add repo %s watch success: %s.\n", repo_id, worktree);

    pthread_mutex_lock (&priv->hash_lock);
    g_hash_table_insert (priv->handle_hash,
                         g_strdup(repo_id), (gpointer)(long)stream);

    info = create_repo_watch_info (repo_id, worktree);
    g_hash_table_insert (priv->info_hash, (gpointer)(long)stream, info);
    pthread_mutex_unlock (&priv->hash_lock);

    /* A special event indicates repo-mgr to scan the whole worktree. */
    add_event_to_queue (info->status, WT_EVENT_SCAN_DIR, "", NULL);
    return stream;
}

static void
command_read_cb (CFFileDescriptorRef fdref,
                             CFOptionFlags callBackTypes,
                             void *info)
{
    SeafWTMonitor *monitor = (SeafWTMonitor *)info;
    WatchCommand cmd;
    int n;

    n = seaf_pipe_readn (monitor->cmd_pipe[0], &cmd, sizeof(cmd));
    if (n != sizeof(cmd)) {
        seaf_warning ("[wt mon] failed to read command.\n");
        CFFileDescriptorEnableCallBacks (fdref, kCFFileDescriptorReadCallBack);
        return;
    }

    seaf_debug ("[wt mon] %ld receive command type=%d, repo=%s\n",
                (long)CFRunLoopGetCurrent(), cmd.type, cmd.repo_id);
    handle_watch_command (monitor, &cmd);
    CFFileDescriptorEnableCallBacks (fdref, kCFFileDescriptorReadCallBack);
}

static int
add_command_pipe (SeafWTMonitor *monitor)
{
    CFFileDescriptorContext ctx = {0, monitor, NULL, NULL, NULL};
    CFFileDescriptorRef fdref = CFFileDescriptorCreate(NULL,
                                                       monitor->cmd_pipe[0], true,
                                                       command_read_cb, &ctx);
    if (fdref == NULL) {
        return -1;
    }

    CFFileDescriptorEnableCallBacks(fdref, kCFFileDescriptorReadCallBack);
    CFRunLoopSourceRef source = CFFileDescriptorCreateRunLoopSource(kCFAllocatorDefault, fdref, 0);
    CFRunLoopAddSource (CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
    CFRelease(source);
    return 0;
}

static void *
wt_monitor_job_darwin (void *vmonitor)
{
    SeafWTMonitor *monitor = (SeafWTMonitor *)vmonitor;

    add_command_pipe (monitor);
    while (1) {
        CFRunLoopRun();
    }
    return NULL;
}

static int
handle_add_repo (SeafWTMonitor *monitor, const char *repo_id, const char *worktree)
{
    FSEventStreamRef stream = add_watch (monitor, repo_id, worktree);
    if (!stream)
        return -1;
    return 0;
}

static int
handle_rm_repo (SeafWTMonitor *monitor, const char *repo_id, gpointer handle)
{
    SeafWTMonitorPriv *priv = monitor->priv;
    FSEventStreamRef stream = (FSEventStreamRef)handle;
    FSEventStreamStop (stream);
    FSEventStreamInvalidate (stream);
    FSEventStreamRelease (stream);

    pthread_mutex_lock (&priv->hash_lock);
    g_hash_table_remove (priv->handle_hash, repo_id);
    g_hash_table_remove (priv->info_hash, (gpointer)(long)stream);
    pthread_mutex_unlock (&priv->hash_lock);
    return 0;
}

static int
handle_refresh_repo (SeafWTMonitor *monitor, const char *repo_id)
{
    return 0;
}

static void
reply_watch_command (SeafWTMonitor *monitor, int result)
{
    int n;

    n = seaf_pipe_writen (monitor->res_pipe[1], &result, sizeof(int));
    if (n != sizeof(int))
        seaf_warning ("[wt mon] fail to write command result.\n");
}

static void
handle_watch_command (SeafWTMonitor *monitor, WatchCommand *cmd)
{
    SeafWTMonitorPriv *priv = monitor->priv;

    if (cmd->type == CMD_ADD_WATCH) {
        if (g_hash_table_lookup_extended (priv->handle_hash, cmd->repo_id,
                                          NULL, NULL)) {
            reply_watch_command (monitor, 0);
            return;
        }

        if (handle_add_repo(monitor, cmd->repo_id, cmd->worktree) < 0) {
            seaf_warning ("[wt mon] failed to watch worktree of repo %s.\n",
                          cmd->repo_id);
            reply_watch_command (monitor, -1);
            return;
        }

        seaf_debug ("[wt mon] add watch for repo %s\n", cmd->repo_id);
        reply_watch_command (monitor, 0);
    } else if (cmd->type == CMD_DELETE_WATCH) {
        gpointer key, value;
        if (!g_hash_table_lookup_extended (priv->handle_hash, cmd->repo_id,
                                           &key, &value)) {
            reply_watch_command (monitor, 0);
            return;
        }

        handle_rm_repo (monitor, cmd->repo_id, value);
        reply_watch_command (monitor, 0);
    } else if (cmd->type ==  CMD_REFRESH_WATCH) {
        if (handle_refresh_repo (monitor, cmd->repo_id) < 0) {
            seaf_warning ("[wt mon] failed to refresh watch of repo %s.\n",
                          cmd->repo_id);
            reply_watch_command (monitor, -1);
            return;
        }
        reply_watch_command (monitor, 0);
    }
}

SeafWTMonitor *
seaf_wt_monitor_new (SeafileSession *seaf)
{
    SeafWTMonitor *monitor = g_new0 (SeafWTMonitor, 1);
    SeafWTMonitorPriv *priv = g_new0 (SeafWTMonitorPriv, 1);

    pthread_mutex_init (&priv->hash_lock, NULL);

    priv->handle_hash = g_hash_table_new_full
        (g_str_hash, g_str_equal, g_free, NULL);

    priv->info_hash = g_hash_table_new_full
        (g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)free_repo_watch_info);

    monitor->priv = priv;
    monitor->seaf = seaf;

    monitor->job_func = wt_monitor_job_darwin;

    return monitor;
}

WTStatus *
seaf_wt_monitor_get_worktree_status (SeafWTMonitor *monitor,
                                     const char *repo_id)
{
    SeafWTMonitorPriv *priv = monitor->priv;
    gpointer key, value;
    RepoWatchInfo *info;

    pthread_mutex_lock (&priv->hash_lock);

    if (!g_hash_table_lookup_extended (priv->handle_hash, repo_id,
                                       &key, &value)) {
        pthread_mutex_unlock (&priv->hash_lock);
        return NULL;
    }

    info = g_hash_table_lookup(priv->info_hash, value);
    wt_status_ref (info->status);

    pthread_mutex_unlock (&priv->hash_lock);

    return info->status;
}
