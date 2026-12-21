#ifndef SEAF_CHANGE_BURST_H
#define SEAF_CHANGE_BURST_H

#include <glib.h>

#define BURST_LIMIT 1000
#define BURST_WINDOW (30 * G_USEC_PER_SEC)
#define BURST_COOLDOWN (5 * 60 * G_USEC_PER_SEC)

/* Per library, owned by the indexing worker. Keep timestamps only, never paths. */
typedef struct ChangeBurst {
    gint64 times[BURST_LIMIT];
    gint64 muted_until;
    guint next;
    guint count;
} ChangeBurst;

static inline gboolean
change_burst_record (ChangeBurst *burst, gint64 now)
{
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

#endif
