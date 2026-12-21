#ifndef SEAF_CHANGE_BURST_H
#define SEAF_CHANGE_BURST_H

#include <glib.h>
#include "upload-hold.h"

#define BURST_LIMIT 1000
#define BURST_WINDOW (30 * G_USEC_PER_SEC)
#define BURST_COOLDOWN (5 * 60 * G_USEC_PER_SEC)

/* Per library, owned by the indexing worker. Keep timestamps only, never paths. */
typedef struct ChangeBurst {
    gint64 times[BURST_LIMIT];
    gint64 recent[UPLOAD_HOLD_LIMIT];
    guint recent_next;
    guint recent_count;
    gboolean hold;
    gint64 muted_until;
    guint next;
    guint count;
} ChangeBurst;

static inline gboolean
change_burst_record (ChangeBurst *burst, gint64 now)
{
    /* Warning cooldown must never suppress the upload gate. */
    if (!burst->hold) {
        burst->recent[burst->recent_next] = now;
        burst->recent_next = (burst->recent_next + 1) % UPLOAD_HOLD_LIMIT;
        if (burst->recent_count < UPLOAD_HOLD_LIMIT)
            ++burst->recent_count;
        if (burst->recent_count == UPLOAD_HOLD_LIMIT &&
            now - burst->recent[burst->recent_next] <= UPLOAD_HOLD_WINDOW)
            burst->hold = TRUE;
    }
    if (now < burst->muted_until)
        return FALSE;

    burst->times[burst->next] = now;
    burst->next = (burst->next + 1) % BURST_LIMIT;
    if (burst->count < BURST_LIMIT)
        ++burst->count;
    if (burst->count < BURST_LIMIT ||
        now - burst->times[burst->next] > BURST_WINDOW)
        return FALSE;

    burst->muted_until = now + BURST_COOLDOWN;
    burst->count = 0;
    return TRUE;
}

/* The changes that tripped the hold produced no commit, e.g. created and
 * deleted within one pass. Don't let them hold a later, unrelated commit. */
static inline void
change_burst_drop_hold (ChangeBurst *burst)
{
    if (burst && burst->hold) {
        burst->hold = FALSE;
        burst->recent_count = 0;
    }
}

#endif
