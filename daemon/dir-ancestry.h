#ifndef SEAF_DIR_ANCESTRY_H
#define SEAF_DIR_ANCESTRY_H

#include <sys/stat.h>
#include <stdbool.h>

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

#endif
