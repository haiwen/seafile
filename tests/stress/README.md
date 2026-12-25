# Scan stress fixtures

Disposable trees for benchmarking macOS/POSIX worktree scans. Python stdlib only.
Nothing here touches a live Seafile profile or starts a daemon. The generator
refuses non-empty output dirs and paths under `~/Seafile`, `~/.ccnet`,
`~/.seafile-data` and `~/seafile-data`.

The tree contains:

- `qt/lib/Qt*.framework`: Qt-style frameworks with valid sibling aliases
  (`Versions/Current`, `Headers`, `Resources`, binary) plus one ancestor cycle,
  `QtCore.framework/Versions/5/qt-root -> qt/`
- `build/`: a large subtree excluded by `seafile-ignore.txt`
- `src/`: plain files that `--burst` modifies, deletes, renames and adds to

Counts are deterministic and grow linearly with `--scale` (default 1: 40 src
files, 200 ignored files, 12 aliases, 1 cycle; the burst is 10 of each change).

```sh
python3 tests/stress/gen_scan_fixture.py                    # small tree in a new tempdir
python3 tests/stress/gen_scan_fixture.py --out /tmp/wt --scale 50 --burst
rm -rf /tmp/wt                                              # CLI output is kept; delete it yourself
```

From Python, `scan_fixture(scale)` yields `(root, counts)` and deletes the tempdir on exit;
call `burst(root, scale)` between two timed scans.

Tests:

```sh
python3 -m unittest discover -s tests/stress -v
```
