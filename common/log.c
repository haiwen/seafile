/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include "common.h"

#include <stdio.h>
#include <fcntl.h>
#include <glib/gstdio.h>
#include <pthread.h>

#ifndef WIN32
#ifdef SEAFILE_SERVER
#include <sys/syslog.h>
#endif
#endif

#include "log.h"
#include "utils.h"

#define MAX_LOG_SIZE (10 * 1024 * 1024)
/* Total files per log, including the current one: x.log, x.log.1 .. x.log.4 */
#define MAX_LOG_FILES 5
#define SUPPRESS_SLOTS 64
#define SUPPRESS_PREFIX_LEN 160
#define ROTATE_RETRY_USEC (60 * G_USEC_PER_SEC)
#define LOG_CHECK_INTERVAL_USEC (60 * G_USEC_PER_SEC)

/* Not const so the standalone tests can shrink them. */
static gint64 max_log_size = MAX_LOG_SIZE;
static gint64 suppress_window_usec = 60 * G_USEC_PER_SEC;

/* Guards logfp writes, rotation and the suppression table. Never call g_log while holding it. */
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
static gint64 last_rotate_attempt;

/* Fixed-size table of recent warnings/errors, so repeats are counted with bounded memory. */
typedef struct {
    guint hash;
    gint64 window_start;
    guint suppressed;
    char prefix[SUPPRESS_PREFIX_LEN];
} SuppressSlot;
static SuppressSlot suppress_slots[SUPPRESS_SLOTS];

/* message with greater log levels will be ignored */
static int ccnet_log_level;
static int seafile_log_level;
static char *logfile;
static FILE *logfp;

#ifndef WIN32
#ifdef SEAFILE_SERVER
static gboolean enable_syslog;
#endif
#endif

#ifndef WIN32
#ifdef SEAFILE_SERVER
static int
get_syslog_level (GLogLevelFlags level)
{
    switch (level) {
        case G_LOG_LEVEL_DEBUG:
            return LOG_DEBUG;
        case G_LOG_LEVEL_INFO:
            return LOG_INFO;
        case G_LOG_LEVEL_WARNING:
            return LOG_WARNING;
        case G_LOG_LEVEL_ERROR:
            return LOG_ERR;
        default:
            return LOG_DEBUG;
    }
}
#endif
#endif

static void
write_line (FILE *fp, const char *message)
{
    time_t t = time(NULL);
    char buf[1024];

    if (strftime (buf, sizeof(buf), "[%x %X] ", localtime(&t)) == 0)
        buf[0] = 0;
    if (fp != NULL) {
        fputs (buf, fp);
        fputs (message, fp);
        fflush (fp);
    } else { // log file not available
        printf("%s %s", buf, message);
    }
}

static void
emit_suppressed (SuppressSlot *slot)
{
    char *msg;

    if (slot->suppressed == 0)
        return;
    msg = g_strdup_printf ("Suppressed %u repeats of: %s\n", slot->suppressed, slot->prefix);
    write_line (logfp, msg);
    g_free (msg);
    slot->suppressed = 0;
}

/* Returns TRUE if the message is a repeat inside the current window. Caller holds log_lock. */
static gboolean
suppress_repeat (const char *message, gint64 now)
{
    guint hash = g_str_hash (message);
    SuppressSlot *slot = NULL, *victim = &suppress_slots[0];
    int i;

    for (i = 0; i < SUPPRESS_SLOTS; i++) {
        SuppressSlot *s = &suppress_slots[i];
        if (s->window_start != 0 && s->hash == hash &&
            strncmp (s->prefix, message, strlen (s->prefix)) == 0) {
            slot = s;
            break;
        }
        if (s->window_start < victim->window_start)
            victim = s;
    }

    if (slot) {
        if (now - slot->window_start < suppress_window_usec) {
            slot->suppressed++;
            return TRUE;
        }
        emit_suppressed (slot);
        slot->window_start = now;
        return FALSE;
    }

    emit_suppressed (victim);
    victim->hash = hash;
    victim->window_start = now;
    g_strlcpy (victim->prefix, message, sizeof(victim->prefix));
    victim->prefix[strcspn (victim->prefix, "\n")] = 0;
    return FALSE;
}

/* Report and clear counts whose window has ended. Caller holds log_lock. */
static void
flush_suppressed (gint64 now)
{
    int i;

    for (i = 0; i < SUPPRESS_SLOTS; i++) {
        SuppressSlot *s = &suppress_slots[i];
        if (s->window_start != 0 && now - s->window_start >= suppress_window_usec) {
            emit_suppressed (s);
            s->window_start = 0;
        }
    }
}

static void
shift_log_files (const char *path)
{
    int i;

    for (i = MAX_LOG_FILES - 1; i >= 1; i--) {
        char *src = i == 1 ? g_strdup (path) : g_strdup_printf ("%s.%d", path, i - 1);
        char *dst = g_strdup_printf ("%s.%d", path, i);
        if (i == MAX_LOG_FILES - 1)
            g_unlink (dst);
        if (g_file_test (src, G_FILE_TEST_EXISTS) && seaf_util_rename (src, dst) < 0)
            fprintf (stderr, "Failed to rename %s to %s: %s\n", src, dst, strerror(errno));
        g_free (src);
        g_free (dst);
    }
}

/* Rotate path, keeping *fpp the same FILE object so holders like curl stay valid.
 * Caller holds the lock that guards *fpp. */
static void
rotate_open_log (const char *path, FILE **fpp)
{
#ifndef WIN32
    /* curl may retain this stream. Swap descriptors under the stream lock
     * so a failed reopen never leaves curl with a closed FILE pointer. */
    FILE *fp = *fpp;
    flockfile (fp);
    fflush (fp);
    shift_log_files (path);
    int fd = open (path, O_CREAT | O_EXCL | O_RDWR | O_APPEND, 0600);
    if (fd >= 0) {
        if (dup2 (fd, fileno (fp)) < 0)
            fprintf (stderr, "Failed to switch log %s: %s\n", path, strerror(errno));
        close (fd);
    } else {
        /* A read-only directory may still have a writable log. Never open
         * the pathname for truncation after a failed rename. */
        if (ftruncate (fileno (fp), 0) < 0)
            fprintf (stderr, "Failed to rotate log %s: %s\n", path, strerror(errno));
    }
    fseek (fp, 0, SEEK_END);
    funlockfile (fp);
#else
    const char *mode = "a+";
    /* Windows can't rename an open file: park the stream on NUL first. */
    if (!freopen ("NUL", "a", *fpp)) {
        *fpp = NULL;
        return;
    }
    shift_log_files (path);
    /* If the current file could not be moved, truncate it so the log stays bounded. */
    if (g_file_test (path, G_FILE_TEST_EXISTS))
        mode = "w";
    *fpp = freopen (path, mode, *fpp);
    if (*fpp == NULL)
        fprintf (stderr, "Failed to reopen log file %s: %s\n", path, strerror(errno));
#endif
}

static gboolean
log_over_limit (FILE *fp)
{
    /* ftell is -1 past 2 GiB on 32-bit long; treat that as over the limit too. */
    long pos = ftell (fp);
    return pos < 0 || pos >= max_log_size;
}

/* Caller holds the lock that guards *fpp. */
static void
maybe_rotate (const char *path, FILE **fpp, gint64 *last_attempt, gint64 now)
{
    if (*fpp == NULL || *fpp == stdout || g_strcmp0 (path, "-") == 0)
        return;
    if (!log_over_limit (*fpp))
        return;
    /* Don't retry a failing rotation on every write. */
    if (*last_attempt != 0 && now - *last_attempt < ROTATE_RETRY_USEC)
        return;
    *last_attempt = now;
    rotate_open_log (path, fpp);
    /* Back off only when rotation failed to shrink the file. */
    if (*fpp && !log_over_limit (*fpp))
        *last_attempt = 0;
}

/* Rotate a file that is already too big before we open it. */
static void
rotate_at_startup (const char *path)
{
    SeafStat st;

    if (seaf_stat (path, &st) >= 0 && st.st_size >= max_log_size)
        shift_log_files (path);
}

static void
log_message (int threshold, GLogLevelFlags log_level, const gchar *message)
{
    gint64 now;
    gboolean suppressed = FALSE;

    if (log_level > threshold)
        return;

    now = g_get_monotonic_time ();
    pthread_mutex_lock (&log_lock);
    if ((log_level & G_LOG_LEVEL_MASK) <= G_LOG_LEVEL_WARNING)
        suppressed = suppress_repeat (message, now);
    if (!suppressed) {
        write_line (logfp, message);
        maybe_rotate (logfile, &logfp, &last_rotate_attempt, now);
    }
    pthread_mutex_unlock (&log_lock);

#ifndef WIN32
#ifdef SEAFILE_SERVER
    if (enable_syslog && !suppressed)
        syslog (get_syslog_level (log_level), "%s", message);
#endif
#endif
}

static void
seafile_log (const gchar *log_domain, GLogLevelFlags log_level,
             const gchar *message,    gpointer user_data)
{
    log_message (seafile_log_level, log_level, message);
}

static void
ccnet_log (const gchar *log_domain, GLogLevelFlags log_level,
             const gchar *message,    gpointer user_data)
{
    log_message (ccnet_log_level, log_level, message);
}

static int
get_debug_level(const char *str, int default_level)
{
    if (strcmp(str, "debug") == 0)
        return G_LOG_LEVEL_DEBUG;
    if (strcmp(str, "info") == 0)
        return G_LOG_LEVEL_INFO;
    if (strcmp(str, "warning") == 0)
        return G_LOG_LEVEL_WARNING;
    return default_level;
}

int
seafile_log_init (const char *_logfile, const char *ccnet_debug_level_str,
                  const char *seafile_debug_level_str)
{
    g_log_set_handler (NULL, G_LOG_LEVEL_MASK | G_LOG_FLAG_FATAL
                       | G_LOG_FLAG_RECURSION, seafile_log, NULL);
    g_log_set_handler ("Ccnet", G_LOG_LEVEL_MASK | G_LOG_FLAG_FATAL
                       | G_LOG_FLAG_RECURSION, ccnet_log, NULL);

    /* record all log message */
    ccnet_log_level = get_debug_level(ccnet_debug_level_str, G_LOG_LEVEL_INFO);
    seafile_log_level = get_debug_level(seafile_debug_level_str, G_LOG_LEVEL_DEBUG);

    if (strcmp(_logfile, "-") == 0) {
        logfp = stdout;
        logfile = g_strdup (_logfile);
    }
    else {
        logfile = ccnet_expand_path(_logfile);
        rotate_at_startup (logfile);
        if ((logfp = g_fopen (logfile, "a+")) == NULL) {
            seaf_message ("Failed to open file %s\n", logfile);
            return -1;
        }
    }

    return 0;
}

const int
seafile_log_reopen (const char *logfile_old)
{
    int ret = 0;

    /* Reopen in place (same FILE object) so holders of seafile_get_log_fp stay valid. */
    pthread_mutex_lock (&log_lock);
    if (logfp == NULL || logfp == stdout) {
        pthread_mutex_unlock (&log_lock);
        return -1;
    }
#ifdef WIN32
    if (!freopen ("NUL", "a", logfp)) {
        logfp = NULL;
        pthread_mutex_unlock (&log_lock);
        return -1;
    }
#endif
    if (seaf_util_rename (logfile, logfile_old) < 0) {
        fprintf (stderr, "Failed to rename %s to %s, error: %s\n", logfile, logfile_old, strerror(errno));
        ret = -1;
    }
    if ((logfp = freopen (logfile, "a+", logfp)) == NULL) {
        fprintf (stderr, "Failed to open file %s\n", logfile);
        ret = -1;
    }
    pthread_mutex_unlock (&log_lock);

    return ret;
}

static SeafileDebugFlags debug_flags = 0;

static GDebugKey debug_keys[] = {
  { "Transfer", SEAFILE_DEBUG_TRANSFER },
  { "Sync", SEAFILE_DEBUG_SYNC },
  { "Watch", SEAFILE_DEBUG_WATCH },
  { "Http", SEAFILE_DEBUG_HTTP },
  { "Merge", SEAFILE_DEBUG_MERGE },
  { "Curl", SEAFILE_DEBUG_CURL },
  { "Notification", SEAFILE_DEBUG_NOTIFICATION },
  { "Other", SEAFILE_DEBUG_OTHER },
};

gboolean
seafile_debug_flag_is_set (SeafileDebugFlags flag)
{
    return (debug_flags & flag) != 0;
}

void
seafile_debug_set_flags (SeafileDebugFlags flags)
{
    g_message ("Set debug flags %#x\n", flags);
    debug_flags |= flags;
}

void
seafile_debug_set_flags_string (const gchar *flags_string)
{
    guint nkeys = G_N_ELEMENTS (debug_keys);

    if (flags_string)
        seafile_debug_set_flags (
            g_parse_debug_string (flags_string, debug_keys, nkeys));
}

void
seafile_debug_impl (SeafileDebugFlags flag, const gchar *format, ...)
{
    if (flag & debug_flags) {
        va_list args;
        va_start (args, format);
        g_logv (G_LOG_DOMAIN, G_LOG_LEVEL_DEBUG, format, args);
        va_end (args);
    }
}

#ifndef WIN32
#ifdef SEAFILE_SERVER
void
set_syslog_config (GKeyFile *config)
{
    enable_syslog = g_key_file_get_boolean (config,
                                            "general", "enable_syslog",
                                            NULL);
    if (enable_syslog)
        openlog (NULL, LOG_NDELAY | LOG_PID, LOG_USER);
}
#endif
#endif

FILE *
seafile_get_log_fp ()
{
    return logfp;
}

// seafile event log
static char *eventfile;
static FILE *eventfp;
static pthread_mutex_t event_lock = PTHREAD_MUTEX_INITIALIZER;
static gint64 last_event_rotate_attempt;

int
seafile_event_log_init (const char *_logfile)
{
    eventfile = ccnet_expand_path(_logfile);
    rotate_at_startup (eventfile);

    if ((eventfp = g_fopen (eventfile, "a+")) == NULL) {
        seaf_message ("Failed to open event file %s\n", eventfile);
        g_free (eventfile);
        eventfile = NULL;
        return -1;
    }

    return 0;
}

void 
seafile_event_message(const char *message)
{
    pthread_mutex_lock (&event_lock);
    if (eventfp != NULL) {
        write_line (eventfp, message);
        maybe_rotate (eventfile, &eventfp, &last_event_rotate_attempt,
                      g_get_monotonic_time ());
    }
    pthread_mutex_unlock (&event_lock);
}

/* Catches growth from writers that bypass the handlers (e.g. curl on seafile_get_log_fp)
 * and reports repeat counts for errors that stopped recurring. */
static void
check_logs ()
{
    gint64 now = g_get_monotonic_time ();

    pthread_mutex_lock (&log_lock);
    flush_suppressed (now);
    maybe_rotate (logfile, &logfp, &last_rotate_attempt, now);
    pthread_mutex_unlock (&log_lock);

    pthread_mutex_lock (&event_lock);
    maybe_rotate (eventfile, &eventfp, &last_event_rotate_attempt, now);
    pthread_mutex_unlock (&event_lock);
}

static void*
log_rotate (void *vdata)
{
    while (1) {
        g_usleep (LOG_CHECK_INTERVAL_USEC);
        check_logs ();
    }
    return NULL;
}

int
seafile_log_rotate_start ()
{
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

    int rc = pthread_create (&tid, &attr, log_rotate, NULL);
    pthread_attr_destroy (&attr);
    if (rc != 0) {
        seaf_warning ("Failed to start log rotate thread: %s\n", strerror(rc));
        return -1;
    }

    return 0;
}
