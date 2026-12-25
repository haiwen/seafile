#!/bin/sh
# Build and run the standalone logging tests. Needs only a C compiler and glib.
set -e
cd "$(dirname "$0")"
out="${TMPDIR:-/tmp}/seaf-log-test.$$"
cc -std=gnu99 -Wall -Wno-unused-function -Istubs $(pkg-config --cflags glib-2.0) \
   test_log.c -o "$out" $(pkg-config --libs glib-2.0) -lpthread
trap 'rm -f "$out"' EXIT
"$out"
