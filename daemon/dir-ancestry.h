#ifndef SEAF_DIR_ANCESTRY_H
#define SEAF_DIR_ANCESTRY_H

#include <sys/stat.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/* Each recursive call owns one frame. Only ancestors are cycles: sibling
 * symlinks to the same directory are distinct paths in the library. */
typedef struct DirAncestor {
    dev_t device;
    ino_t inode;
    const struct DirAncestor *parent;
} DirAncestor;

static inline bool
enter_directory (DirAncestor *frame, const struct stat *st,
                 const DirAncestor *parent)
{
    for (const DirAncestor *p = parent; p; p = p->parent) {
        if (p->device == st->st_dev && p->inode == st->st_ino)
            return false;
    }

    frame->device = st->st_dev;
    frame->inode = st->st_ino;
    frame->parent = parent;
    return true;
}

/* Frames for the worktree and every directory above path, innermost last.
 * A scan that starts below the root must still treat a link back to any
 * enclosing folder as a cycle. Returns the innermost frame or NULL; free
 * *frames with free (). */
static inline const DirAncestor *
enclosing_directories (const char *worktree, const char *path,
                       DirAncestor **frames)
{
    size_t wlen = strlen (worktree), plen = strlen (path);
    char *dir = malloc (wlen + plen + 2);
    size_t slots = 1;
    for (const char *c = path; *c; ++c)
        slots += (*c == '/');
    *frames = calloc (slots, sizeof (DirAncestor));
    if (!dir || !*frames) {
        free (dir);
        free (*frames);
        *frames = NULL;
        return NULL;
    }

    const DirAncestor *last = NULL;
    size_t n = 0;
    memcpy (dir, worktree, wlen + 1);
    for (const char *start = path;;) {
        struct stat st;
        if (stat (dir, &st) < 0)
            break;
        (*frames)[n] = (DirAncestor){ st.st_dev, st.st_ino, last };
        last = &(*frames)[n++];
        /* Stop before path itself: the scan enters it. */
        const char *slash = strchr (start, '/');
        if (!slash || n == slots)
            break;
        size_t len = strlen (dir);
        dir[len] = '/';
        memcpy (dir + len + 1, start, slash - start);
        dir[len + 1 + (slash - start)] = 0;
        start = slash + 1;
    }
    free (dir);
    return last;
}

#endif
