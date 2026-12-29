#include "dir-ancestry.h"
#include <glib.h>
#include <stdlib.h>
#include <unistd.h>

int
main (void)
{
    char tmp[] = "/tmp/seafile-ancestry-XXXXXX";
    struct stat st;
    DirAncestor root, child, alias, next;

    g_assert_nonnull (mkdtemp (tmp));
    g_assert_cmpint (chdir (tmp), ==, 0);
    g_assert_cmpint (mkdir ("framework", 0700), ==, 0);
    g_assert_cmpint (symlink ("..", "framework/back"), ==, 0);
    g_assert_cmpint (symlink (".", "framework/self"), ==, 0);
    g_assert_cmpint (symlink ("framework", "alias"), ==, 0);

    g_assert_cmpint (stat (".", &st), ==, 0);
    g_assert_true (enter_directory (&root, &st, NULL));
    g_assert_cmpint (stat ("framework", &st), ==, 0);
    g_assert_true (enter_directory (&child, &st, &root));
    g_assert_cmpint (stat ("framework/self", &st), ==, 0);
    g_assert_false (enter_directory (&next, &st, &child));
    g_assert_cmpint (stat ("framework/back", &st), ==, 0);
    g_assert_false (enter_directory (&next, &st, &child));

    g_assert_cmpint (stat ("alias", &st), ==, 0);
    g_assert_true (enter_directory (&alias, &st, &root));
    g_assert_cmpint (stat ("alias/back", &st), ==, 0);
    g_assert_false (enter_directory (&next, &st, &alias));
    /* Inode numbers alone are not unique across filesystems. */
    st.st_dev ^= 1;
    g_assert_true (enter_directory (&next, &st, &root));

    /* A scan that starts at framework/ still knows the root encloses it. */
    DirAncestor *frames = NULL;
    const DirAncestor *top = enclosing_directories (tmp, "framework", &frames);
    g_assert_nonnull (top);
    g_assert_null (top->parent);
    g_assert_cmpint (stat ("framework", &st), ==, 0);
    g_assert_true (enter_directory (&child, &st, top));
    g_assert_cmpint (stat ("framework/back", &st), ==, 0);
    g_assert_false (enter_directory (&next, &st, &child));
    free (frames);
    /* Two levels down: root and framework are both enclosing. */
    top = enclosing_directories (tmp, "framework/self", &frames);
    g_assert_nonnull (top);
    g_assert_nonnull (top->parent);
    g_assert_null (top->parent->parent);
    g_assert_cmpint (stat ("framework/back", &st), ==, 0);
    g_assert_false (enter_directory (&next, &st, top));
    free (frames);

    g_assert_cmpint (unlink ("alias"), ==, 0);
    g_assert_cmpint (unlink ("framework/self"), ==, 0);
    g_assert_cmpint (unlink ("framework/back"), ==, 0);
    g_assert_cmpint (rmdir ("framework"), ==, 0);
    g_assert_cmpint (chdir ("/"), ==, 0);
    g_assert_cmpint (rmdir (tmp), ==, 0);
    return 0;
}
