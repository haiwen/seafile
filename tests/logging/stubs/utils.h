/* Minimal stand-in for lib/utils.h so common/log.c builds without the daemon. */
#ifndef TEST_UTILS_STUB_H
#define TEST_UTILS_STUB_H
#include <sys/stat.h>
#include <glib.h>
#include <glib/gstdio.h>

#define SeafStat struct stat
static inline int seaf_stat (const char *p, SeafStat *st) { return g_stat (p, st); }
static inline int seaf_util_rename (const char *a, const char *b) { return g_rename (a, b); }
static inline char *ccnet_expand_path (const char *p) { return g_strdup (p); }
#endif
