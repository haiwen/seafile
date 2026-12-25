# Disposable server sync test

`run.py` starts a throwaway Seafile CE server in Docker, syncs one library with a
copied `seaf-daemon`, checks the results, then removes everything it created.

```sh
python3 tests/disposable/run.py --daemon ../build/engine/daemon/seaf-daemon
# no memcached image on this machine? cache on a temporary host redis-server instead
python3 tests/disposable/run.py --host-redis --daemon ../build/engine/daemon/seaf-daemon
```

Needs Docker Desktop, the images `seafileltd/seafile-mc:12.0-latest` and
`mariadb:10.11` (plus `memcached:1.6.29` unless you pass `--host-redis`), and pysearpc
(`--searpc`, which defaults to `../build/libsearpc`). Exits 0 on PASS.

## Isolation

- Every run gets a random id. The network and containers are named `seafdisp-<id>`
  and labelled `org.seafile-client.disposable-run=<id>`. Teardown removes only what
  carries that label.
- DB and server data sit on tmpfs, so nothing persists after `docker rm -fv`.
- The server is published on `127.0.0.1:<free port>` only. The admin account, DB
  passwords and JWT key are random for each run.
- The daemon is copied into `/tmp/seafdisp-<id>-*/` and runs with its own `HOME` and
  `-c conf -d data -w work`. Its RPC socket is `data/seafile.sock`. The path stays
  in `/tmp` to keep under macOS's 104 byte socket path limit. The dir is removed on
  PASS, and kept on FAIL or with `--keep`.

## What it checks

1. Clone an empty library through the daemon's `download` RPC.
2. Local to server: a 5 MiB multi-block file, a binary file, nested and empty dirs,
   a non-ASCII name (compared in NFC), and `seafile-ignore.txt` with `*.tmp` and
   `ignored_dir/`. It compares sizes and content through the web API.
3. Ignore rules: no `*.tmp` and no `ignored_dir/` path reaches the server, and the
   local copies stay untouched.
4. Symlinks: `cyc/loop -> ..` and `cyc/self -> .` are never descended into. The
   sibling `alias -> nested/deep` does get synced as `alias/a.bin`.
5. Local edit and delete show up on the server.
6. A server-side upload and delete show up locally.

## Limitations

- With the 12.0 image, `--host-redis` only keeps memcached out of the picture,
  because 12.0 ignores `CACHE_PROVIDER` and seahub runs without a cache. Redis is
  only used with a 13.x `--image`.
- The burst hold and large-scale scans are not covered here (see `tests/stress`).
- No notification server, so server-to-client changes wait for the daemon's
  periodic head check, which takes about 30 s.
- Intermittent: 1 of 4 runs timed out (240 s) waiting for server-side changes to
  reach the client. The cause is not yet known.
