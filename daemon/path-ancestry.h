#ifndef SEAF_PATH_ANCESTRY_H
#define SEAF_PATH_ANCESTRY_H

#include <glib.h>
#include <string.h>

/* TRUE if a proper ancestor of the '/'-separated relative path maps to value.
 * Pruned scans record ignored status only on the topmost ignored directory. */
static inline gboolean
path_has_ancestor_value (GHashTable *paths, const char *path, gpointer value)
{
    char *buf = g_strdup (path);
    char *slash;
    gboolean found = FALSE;

    while (!found && (slash = strrchr (buf, '/')) != NULL) {
        *slash = '\0';
        found = (g_hash_table_lookup (paths, buf) == value);
    }

    g_free (buf);
    return found;
}

#endif
