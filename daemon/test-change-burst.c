#include "change-burst.h"

static void
test_holds (void)
{
    ChangeBurst fast = {0}, slow = {0};
    for (int i = 0; i < UPLOAD_HOLD_LIMIT - 1; ++i) {
        change_burst_record (&fast, i);
        change_burst_record (&slow, i);
    }
    g_assert_false (fast.hold);
    change_burst_record (&fast, UPLOAD_HOLD_WINDOW);
    change_burst_record (&slow, UPLOAD_HOLD_WINDOW + 1);
    g_assert_true (fast.hold);
    g_assert_false (slow.hold);
    change_burst_record (&slow, UPLOAD_HOLD_WINDOW + 1);
    g_assert_true (slow.hold);
    change_burst_record (&fast, 2 * BURST_COOLDOWN);
    g_assert_true (fast.hold);
    /* Without a hold, an empty pass keeps the window counting. */
    ChangeBurst counting = {0};
    for (int i = 0; i < UPLOAD_HOLD_LIMIT / 2; ++i)
        change_burst_record (&counting, i);
    change_burst_drop_hold (&counting);
    for (int i = 0; i < UPLOAD_HOLD_LIMIT / 2; ++i)
        change_burst_record (&counting, i);
    g_assert_true (counting.hold);
    /* A pass that commits nothing forgets the hold and its window. */
    change_burst_drop_hold (&fast);
    change_burst_drop_hold (NULL);
    g_assert_false (fast.hold);
    change_burst_record (&fast, 3 * BURST_COOLDOWN);
    g_assert_false (fast.hold);

    sqlite3 *db = NULL;
    g_assert_cmpint (sqlite3_open (":memory:", &db), ==, SQLITE_OK);
    g_assert_cmpint (upload_hold_query (db, "Dev", "first"), ==, -1);
    g_assert_cmpint (sqlite3_exec (db,
        "CREATE TABLE RepoProperty (repo_id TEXT, key TEXT, value TEXT);"
        "INSERT INTO RepoProperty VALUES ('Dev', 'upload-hold', 'second');"
        "INSERT INTO RepoProperty VALUES ('Other', 'upload-hold', 'second');",
        NULL, NULL, NULL), ==, SQLITE_OK);
    g_assert_false (upload_hold_release (db, "Dev", "first"));
    g_assert_cmpint (upload_hold_query (db, "Dev", "second"), ==, 1);
    g_assert_true (upload_hold_release (db, "Dev", "second"));
    g_assert_false (upload_hold_release (db, "Dev", "second"));
    g_assert_cmpint (upload_hold_query (db, "Dev", "second"), ==, 0);
    g_assert_cmpint (upload_hold_query (db, "Other", "second"), ==, 1);
    upload_hold_prune (db, "Other", "head");
    g_assert_cmpint (upload_hold_query (db, "Other", "second"), ==, 0);
    g_assert_cmpint (sqlite3_exec (db,
        "INSERT INTO RepoProperty VALUES ('Other', 'upload-hold', 'head');",
        NULL, NULL, NULL), ==, SQLITE_OK);
    upload_hold_prune (db, "Other", "head");
    g_assert_cmpint (upload_hold_query (db, "Other", "head"), ==, 1);
    g_assert_cmpint (sqlite3_close (db), ==, SQLITE_OK);
}

int
main (void)
{
    test_holds ();
    ChangeBurst a = {0}, b = {0};
    for (int i = 0; i < BURST_LIMIT - 1; ++i) {
        g_assert_false (change_burst_record (&a, i));
        g_assert_false (change_burst_record (&b, i));
    }
    g_assert_true (change_burst_record (&a, BURST_WINDOW));
    g_assert_false (change_burst_record (&b, BURST_WINDOW + 1));
    g_assert_true (change_burst_record (&b, BURST_WINDOW + 1));
    for (int i = 0; i < BURST_LIMIT * 2; ++i)
        g_assert_false (change_burst_record (&a, BURST_WINDOW + i));
    gint64 resume = BURST_WINDOW + BURST_COOLDOWN;
    for (int i = 0; i < BURST_LIMIT - 1; ++i)
        g_assert_false (change_burst_record (&a, resume));
    g_assert_true (change_burst_record (&a, resume));
    return 0;
}
