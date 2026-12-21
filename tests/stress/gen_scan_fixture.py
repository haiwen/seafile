#!/usr/bin/env python3
"""Disposable worktree fixtures for macOS/POSIX scan benchmarks.

Builds a synthetic tree only. Never points at a live Seafile profile and never
starts a daemon.
"""
import argparse
import contextlib
import logging
import os
import shutil
import tempfile

log = logging.getLogger("gen_scan_fixture")

QT_MODULES = ("QtCore", "QtGui", "QtWidgets")
BUILD_DIRS_PER_SCALE = 10
BUILD_FILES_PER_DIR = 20
SRC_FILES_PER_SCALE = 40
BURST_PER_SCALE = 10  # per kind: modify, create, delete, rename
IGNORE_RULES = "build/\n*.o\n"
PROFILE_MARKERS = (".ccnet", ".seafile-data", "seafile-data", "Seafile")


def _write(path, data):
    with open(path, "w") as f:
        f.write(data)


def _refuse_unsafe(root):
    home = os.path.realpath(os.path.expanduser("~"))
    real = os.path.realpath(root)
    for marker in PROFILE_MARKERS:
        profile = os.path.join(home, marker)
        if real == profile or real.startswith(profile + os.sep):
            raise ValueError("refusing to write inside live profile path %s" % profile)
    if os.path.exists(real) and os.listdir(real):
        raise ValueError("refusing non-empty output dir %s" % real)


def _qt_framework(lib, name):
    """macOS Qt framework layout: Versions/Current, Headers and binary are sibling aliases."""
    fw = os.path.join(lib, name + ".framework")
    ver = os.path.join(fw, "Versions", "5")
    os.makedirs(os.path.join(ver, "Headers"))
    os.makedirs(os.path.join(ver, "Resources"))
    _write(os.path.join(ver, name), "binary\n")
    _write(os.path.join(ver, "Headers", name + ".h"), "#pragma once\n")
    _write(os.path.join(ver, "Resources", "Info.plist"), "<plist/>\n")
    os.symlink("5", os.path.join(fw, "Versions", "Current"))
    os.symlink("Versions/Current/Headers", os.path.join(fw, "Headers"))
    os.symlink("Versions/Current/Resources", os.path.join(fw, "Resources"))
    os.symlink("Versions/Current/" + name, os.path.join(fw, name))
    return 4


def generate(root, scale=1):
    """Create the fixture under root. Returns deterministic counts."""
    if scale < 1:
        raise ValueError("scale must be >= 1")
    _refuse_unsafe(root)
    os.makedirs(root, exist_ok=True)
    counts = {"aliases": 0, "cycles": 0, "src_files": 0, "ignored_files": 0}

    lib = os.path.join(root, "qt", "lib")
    os.makedirs(lib)
    for name in QT_MODULES:
        counts["aliases"] += _qt_framework(lib, name)
    # Ancestor cycle: link inside a framework that points back at qt/.
    os.symlink("../../../..", os.path.join(lib, "QtCore.framework", "Versions", "5", "qt-root"))
    counts["cycles"] += 1

    src = os.path.join(root, "src")
    os.makedirs(src)
    for i in range(SRC_FILES_PER_SCALE * scale):
        _write(os.path.join(src, "file%05d.cpp" % i), "int f%d;\n" % i)
        counts["src_files"] += 1

    _write(os.path.join(root, "seafile-ignore.txt"), IGNORE_RULES)
    for d in range(BUILD_DIRS_PER_SCALE * scale):
        bdir = os.path.join(root, "build", "obj%04d" % d)
        os.makedirs(bdir)
        for i in range(BUILD_FILES_PER_DIR):
            _write(os.path.join(bdir, "unit%03d.o" % i), "obj\n")
            counts["ignored_files"] += 1

    log.info("generated %s scale=%d %s", root, scale, counts)
    return counts


def burst(root, scale=1):
    """Apply a controlled burst of changes to src/. Returns per-kind counts."""
    src = os.path.join(root, "src")
    files = sorted(os.listdir(src))
    n = BURST_PER_SCALE * scale
    if len(files) < 3 * n:
        raise ValueError("burst scale larger than generated tree")
    modify, delete, rename = files[:n], files[n:2 * n], files[2 * n:3 * n]
    for name in modify:
        with open(os.path.join(src, name), "a") as f:
            f.write("// changed\n")  # size changes too, so mtime granularity can't hide it
    for name in delete:
        os.remove(os.path.join(src, name))
    for name in rename:
        os.rename(os.path.join(src, name), os.path.join(src, "renamed-" + name))
    for i in range(n):
        _write(os.path.join(src, "new%05d.cpp" % i), "int g%d;\n" % i)
    counts = {"modified": n, "deleted": n, "renamed": n, "created": n}
    log.info("burst %s %s", root, counts)
    return counts


@contextlib.contextmanager
def scan_fixture(scale=1):
    """Yield (root, counts) for a fresh fixture in a tempdir, removed on exit."""
    tmp = tempfile.mkdtemp(prefix="seaf-scan-fixture-")
    try:
        root = os.path.join(tmp, "worktree")
        yield root, generate(root, scale)
    finally:
        shutil.rmtree(tmp)


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", help="new or empty dir (default: fresh tempdir, kept)")
    p.add_argument("--scale", type=int, default=1)
    p.add_argument("--burst", action="store_true", help="apply the change burst after generating")
    args = p.parse_args(argv)
    root = args.out or os.path.join(tempfile.mkdtemp(prefix="seaf-scan-fixture-"), "worktree")
    generate(root, args.scale)
    if args.burst:
        burst(root, args.scale)
    log.info("fixture at %s (delete it when done)", root)


if __name__ == "__main__":
    main()
