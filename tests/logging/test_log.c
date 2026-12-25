/* Standalone tests for common/log.c. Every test runs in a forked child with its own temp dir. */
#include "../../common/log.c"

#include <sys/wait.h>

#define MIB (1024 * 1024)

static char *tmpdir;

#define CHECK(cond) do { if (!(cond)) { \
    fprintf (stderr, "  CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #cond); exit (1); } } while (0)

static char *
path_in (const char *name)
{
    return g_build_filename (tmpdir, name, NULL);
}

static gint64
file_size (const char *name)
{
    char *p = path_in (name);
    struct stat st;
    gint64 ret = g_stat (p, &st) == 0 ? st.st_size : -1;
    g_free (p);
    return ret;
}

static int
count_files (void)
{
    GDir *d = g_dir_open (tmpdir, 0, NULL);
    int n = 0;
    while (g_dir_read_name (d))
        n++;
    g_dir_close (d);
    return n;
}

static char *
read_all (const char *name)
{
    char *p = path_in (name), *buf = NULL;
    g_file_get_contents (p, &buf, NULL, NULL);
    g_free (p);
    return buf ? buf : g_strdup ("");
}

static int
count_substr (const char *hay, const char *needle)
{
    int n = 0;
    for (const char *p = hay; (p = strstr (p, needle)); p += strlen (needle))
        n++;
    return n;
}

static void
init_log (void)
{
    char *p = path_in ("seafile.log");
    CHECK (seafile_log_init (p, "debug", "debug") == 0);
    g_free (p);
}

static void
assert_capped (const char *base, gint64 limit, gint64 slack)
{
    char name[64];
    CHECK (file_size (base) >= 0);
    CHECK (file_size (base) < limit + slack);
    for (int i = 1; i < MAX_LOG_FILES; i++) {
        g_snprintf (name, sizeof(name), "%s.%d", base, i);
        CHECK (file_size (name) >= limit);
        CHECK (file_size (name) < limit + slack);
    }
    g_snprintf (name, sizeof(name), "%s.%d", base, MAX_LOG_FILES);
    CHECK (file_size (name) == -1);
}

/* Runtime rotation at the real 10 MiB limit keeps exactly five files. */
static void
test_runtime_rotation (void)
{
    char *line = g_malloc (256 * 1024);
    memset (line, 'x', 256 * 1024 - 2);
    line[256 * 1024 - 2] = 0;

    CHECK (max_log_size == 10 * MIB);
    init_log ();
    for (int i = 0; i < 60 * 4; i++)  /* 60 MiB of debug lines */
        g_message ("%s", line);
    assert_capped ("seafile.log", 10 * MIB, 256 * 1024 + 1024);
    CHECK (count_files () == MAX_LOG_FILES);
    g_free (line);
}

/* An oversized file from a previous run is rotated before the daemon opens it,
 * and the legacy seafile-old.log is preserved. */
static void
test_startup_rotation (void)
{
    char *big = path_in ("seafile.log"), *old = path_in ("seafile-old.log");
    char *data = g_malloc0 (11 * MIB);

    CHECK (g_file_set_contents (big, data, 11 * MIB, NULL));
    CHECK (g_file_set_contents (old, "legacy", -1, NULL));
    init_log ();
    g_message ("fresh start\n");
    CHECK (file_size ("seafile.log.1") == 11 * MIB);
    CHECK (file_size ("seafile.log") < 1024);
    CHECK (file_size ("seafile-old.log") == 6);
    g_free (big); g_free (old); g_free (data);
}

/* The FILE* handed to curl stays the same object across rotation. */
static void
test_fp_stable (void)
{
    max_log_size = 4096;
    init_log ();
    FILE *fp = seafile_get_log_fp ();
    for (int i = 0; i < 200; i++)
        g_message ("line %d padding padding padding padding\n", i);
    CHECK (file_size ("seafile.log.1") > 0);
    CHECK (seafile_get_log_fp () == fp);
    fputs ("via curl handle\n", fp);
    fflush (fp);
    char *s = read_all ("seafile.log");
    CHECK (strstr (s, "via curl handle") != NULL);
    g_free (s);
}

/* Bytes written straight to the FILE* (bypassing handlers) are caught by the periodic check. */
static void
test_external_writer_rotation (void)
{
    max_log_size = 4096;
    init_log ();
    FILE *fp = seafile_get_log_fp ();
    for (int i = 0; i < 100; i++)
        fputs ("curl verbose output line .................................\n", fp);
    fflush (fp);
    check_logs ();
    CHECK (file_size ("seafile.log.1") >= 4096);
    CHECK (file_size ("seafile.log") == 0);
}

/* Repeated warnings are logged once per window, then summarised with a count. */
static void
test_suppression (void)
{
    suppress_window_usec = 300 * 1000;
    init_log ();
    for (int i = 0; i < 1000; i++) {
        g_warning ("disk full on %s\n", "/data");
        g_warning ("other error\n");
    }
    g_message ("info is never suppressed\n");
    g_message ("info is never suppressed\n");

    char *s = read_all ("seafile.log");
    CHECK (count_substr (s, "disk full on /data") == 1);
    CHECK (count_substr (s, "other error") == 1);
    CHECK (count_substr (s, "info is never suppressed") == 2);
    g_free (s);

    g_usleep (400 * 1000);
    check_logs ();  /* periodic flush */
    s = read_all ("seafile.log");
    CHECK (strstr (s, "Suppressed 999 repeats of: disk full on /data") != NULL);
    CHECK (strstr (s, "Suppressed 999 repeats of: other error") != NULL);
    g_free (s);

    /* After the window the message is logged again. */
    g_warning ("disk full on %s\n", "/data");
    s = read_all ("seafile.log");
    CHECK (count_substr (s, "disk full on /data") == 3);  /* first, summary, again */
    g_free (s);
}

/* More distinct errors than slots: table evicts and memory stays fixed. */
static void
test_suppression_bounded (void)
{
    init_log ();
    for (int round = 0; round < 3; round++)
        for (int i = 0; i < SUPPRESS_SLOTS * 4; i++)
            g_warning ("distinct error %d\n", i);
    char *s = read_all ("seafile.log");
    /* every distinct message logged at least once, nothing crashed */
    CHECK (strstr (s, "distinct error 0\n") != NULL);
    CHECK (strstr (s, "distinct error 255\n") != NULL);
    g_free (s);
}

/* Event log follows the same size cap. */
static void
test_event_log (void)
{
    char *p = path_in ("events.log");
    max_log_size = 8192;
    CHECK (seafile_event_log_init (p) == 0);
    for (int i = 0; i < 2000; i++)
        seafile_event_message ("event happened with some payload text\n");
    assert_capped ("events.log", 8192, 256);
    CHECK (count_files () == MAX_LOG_FILES);
    g_free (p);
}

static void *
writer (void *arg)
{
    for (int i = 0; i < 2000; i++)
        g_message ("thread %ld line %d abcdefghijklmnopqrstuvwxyz\n", (long)(intptr_t)arg, i);
    return NULL;
}

/* Concurrent writers across many rotations: no lost structure, cap holds. */
static void
test_threads (void)
{
    pthread_t t[8];
    max_log_size = 64 * 1024;
    init_log ();
    for (long i = 0; i < 8; i++)
        pthread_create (&t[i], NULL, writer, (void *)(intptr_t)i);
    for (int i = 0; i < 8; i++)
        pthread_join (t[i], NULL);
    assert_capped ("seafile.log", 64 * 1024, 256);
    CHECK (count_files () == MAX_LOG_FILES);
    char *s = read_all ("seafile.log.1");
    char **lines = g_strsplit (s, "\n", -1);
    for (int i = 0; lines[i] && lines[i][0]; i++)
        CHECK (lines[i][0] == '[' && g_str_has_suffix (lines[i], "xyz"));
    g_strfreev (lines);
    g_free (s);
}

/* "-" keeps logging to stdout and never rotates. */
static void
test_stdout (void)
{
    max_log_size = 16;
    CHECK (seafile_log_init ("-", "debug", "debug") == 0);
    CHECK (seafile_get_log_fp () == stdout);
    for (int i = 0; i < 10; i++)
        g_message ("to stdout %d\n", i);
    check_logs ();
    CHECK (seafile_get_log_fp () == stdout);
    CHECK (count_files () == 0);
}

/* If the current file can't be moved aside, it is truncated so it stays bounded. */
static void
test_rename_failure_truncates (void)
{
    max_log_size = 4096;
    init_log ();
    g_chmod (tmpdir, 0500);  /* read-only dir: every rename fails, the open file stays writable */
    for (int i = 0; i < 500; i++)
        g_message ("line %d padding padding padding padding\n", i);
    g_chmod (tmpdir, 0700);
    CHECK (count_files () == 1);
    CHECK (file_size ("seafile.log") < 4096 + 256);
}

static const struct { const char *name; void (*fn)(void); } tests[] = {
    { "runtime_rotation", test_runtime_rotation },
    { "startup_rotation", test_startup_rotation },
    { "fp_stable", test_fp_stable },
    { "external_writer_rotation", test_external_writer_rotation },
    { "suppression", test_suppression },
    { "suppression_bounded", test_suppression_bounded },
    { "event_log", test_event_log },
    { "threads", test_threads },
    { "stdout", test_stdout },
    { "rename_failure_truncates", test_rename_failure_truncates },
};

int
main (void)
{
    int failed = 0;
    char *base = g_dir_make_tmp ("seaf-log-test-XXXXXX", NULL);

    for (size_t i = 0; i < G_N_ELEMENTS (tests); i++) {
        tmpdir = g_build_filename (base, tests[i].name, NULL);
        g_mkdir (tmpdir, 0700);
        pid_t pid = fork ();
        if (pid == 0) {
            if (strcmp (tests[i].name, "stdout") == 0)
                freopen ("/dev/null", "w", stdout);
            tests[i].fn ();
            exit (0);
        }
        int status;
        waitpid (pid, &status, 0);
        int ok = WIFEXITED (status) && WEXITSTATUS (status) == 0;
        fprintf (stderr, "%s %s\n", ok ? "PASS" : "FAIL", tests[i].name);
        failed += !ok;
    }
    /* Only this run's own temp dir is removed. */
    char *cmd = g_strdup_printf ("rm -rf '%s'", base);
    if (system (cmd) != 0)
        fprintf (stderr, "could not remove %s\n", base);
    fprintf (stderr, "%d failed\n", failed);
    return failed != 0;
}
