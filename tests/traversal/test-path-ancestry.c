#include "path-ancestry.h"

#define IGNORED GINT_TO_POINTER (3)
#define SYNCED GINT_TO_POINTER (4)

int
main (void)
{
    GHashTable *paths = g_hash_table_new (g_str_hash, g_str_equal);

    /* What a pruned scan records: the ignored dir, not its contents. */
    g_hash_table_insert (paths, "build", IGNORED);
    g_hash_table_insert (paths, "src/node_modules", IGNORED);
    g_hash_table_insert (paths, "src/main.c", SYNCED);

    g_assert_true (path_has_ancestor_value (paths, "build/a.o", IGNORED));
    g_assert_true (path_has_ancestor_value (paths, "build/x/y/z.o", IGNORED));
    g_assert_true (path_has_ancestor_value (paths, "src/node_modules/p/i.js", IGNORED));

    /* The dir itself is an exact hit, not an ancestor. */
    g_assert_false (path_has_ancestor_value (paths, "build", IGNORED));
    /* Name prefixes are not ancestors. */
    g_assert_false (path_has_ancestor_value (paths, "buildx/a.o", IGNORED));
    g_assert_false (path_has_ancestor_value (paths, "src/node_modules2/a", IGNORED));
    /* Tracked siblings keep their own status. */
    g_assert_false (path_has_ancestor_value (paths, "src/main.c", IGNORED));
    g_assert_false (path_has_ancestor_value (paths, "src/lib/a.c", IGNORED));
    g_assert_false (path_has_ancestor_value (paths, "top.txt", IGNORED));
    g_assert_false (path_has_ancestor_value (paths, "", IGNORED));
    /* Only the requested status counts. */
    g_assert_false (path_has_ancestor_value (paths, "src/main.c/x", IGNORED));
    g_assert_true (path_has_ancestor_value (paths, "src/main.c/x", SYNCED));

    /* Un-ignoring drops the dir entry and descendants stop inheriting it. */
    g_hash_table_remove (paths, "build");
    g_assert_false (path_has_ancestor_value (paths, "build/a.o", IGNORED));

    g_hash_table_destroy (paths);
    return 0;
}
