#ifndef SEAF_UPLOAD_HOLD_H
#define SEAF_UPLOAD_HOLD_H

#include <glib.h>
#include <sqlite3.h>

#define UPLOAD_HOLD_LIMIT 10000
#define UPLOAD_HOLD_WINDOW (60 * G_USEC_PER_SEC)
#define UPLOAD_HOLD_KEY "upload-hold"
#define UPLOAD_RELEASE_KEY "release-upload-hold"

/* The caller serializes access with the repository database lock. The
 * snapshot identity, never a boolean, is the unit of approval. */
static inline int
upload_hold_query (sqlite3 *db, const char *repo_id, const char *commit_id)
{
    sqlite3_stmt *stmt = NULL;
    int result = -1;
    if (sqlite3_prepare_v2 (db, "SELECT 1 FROM RepoProperty WHERE repo_id=? "
                            "AND key='" UPLOAD_HOLD_KEY "' AND value=? LIMIT 1",
                            -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_text (stmt, 1, repo_id, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text (stmt, 2, commit_id, -1, SQLITE_STATIC) == SQLITE_OK) {
        int rc = sqlite3_step (stmt);
        if (rc == SQLITE_ROW)
            result = 1;
        else if (rc == SQLITE_DONE)
            result = 0;
    }
    sqlite3_finalize (stmt);
    return result;
}

/* Compare and delete in one statement so a delayed dialog cannot release
 * a later snapshot, even if the library has since been reconnected. */
static inline gboolean
upload_hold_release (sqlite3 *db, const char *repo_id, const char *commit_id)
{
    sqlite3_stmt *stmt = NULL;
    gboolean ok = sqlite3_prepare_v2 (db, "DELETE FROM RepoProperty WHERE repo_id=? "
                                      "AND key='" UPLOAD_HOLD_KEY "' AND value=?",
                                      -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_text (stmt, 1, repo_id, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text (stmt, 2, commit_id, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step (stmt) == SQLITE_DONE && sqlite3_changes (db) == 1;
    sqlite3_finalize (stmt);
    return ok;
}

/* A hold row naming anything but the head can't block an upload, e.g. after
 * a crash between saving the hold and moving the branch. Drop it. */
static inline void
upload_hold_prune (sqlite3 *db, const char *repo_id, const char *head_id)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2 (db, "DELETE FROM RepoProperty WHERE repo_id=? "
                            "AND key='" UPLOAD_HOLD_KEY "' AND value<>?",
                            -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_text (stmt, 1, repo_id, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text (stmt, 2, head_id, -1, SQLITE_STATIC) == SQLITE_OK)
        sqlite3_step (stmt);
    sqlite3_finalize (stmt);
}

#endif
