#!/bin/sh
# Build and run the event queue backpressure tests. Needs only a C compiler and glib.
set -e
cd "$(dirname "$0")"
out="${TMPDIR:-/tmp}/seaf-pressure-test.$$"
trap 'rm -f "$out"' EXIT
build () {
    cc -std=gnu99 -Wall -g "$@" -I../../daemon $(pkg-config --cflags glib-2.0) \
       test_wt_queue.c ../../daemon/wt-monitor-structs.c -o "$out" \
       $(pkg-config --libs glib-2.0) -lpthread
    "$out"
}
build -O1 -fsanitize=address,undefined
build -O1 -fsanitize=thread
