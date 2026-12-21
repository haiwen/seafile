#!/usr/bin/env python3
"""Disposable end-to-end sync test: a throwaway Seafile CE server in Docker
plus a copied seaf-daemon with its own HOME, -c/-d/-w dirs and RPC socket.

Only resources labelled with this run's id are created and removed.
"""
import argparse
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

log = logging.getLogger("disposable")
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LABEL = "org.seafile-client.disposable-run"


def sh(*cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until(desc, fn, timeout=180, interval=2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = fn()
            if last:
                log.info("ok: %s", desc)
                return last
        except Exception as e:  # server still booting, RPC not up, etc.
            last = e
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {desc} (last: {last!r})")


class Server:
    """Seafile CE + MariaDB + memcached on a private network, tmpfs storage."""

    def __init__(self, image, run_id, redis_port=None, extra_env=None):
        self.image, self.run_id, self.redis_port = image, run_id, redis_port
        self.extra_env = extra_env or {}
        self.name = f"seafdisp-{run_id}"
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.email = f"admin-{run_id}@example.invalid"
        self.password = secrets.token_urlsafe(18)
        self.token = None

    def _run(self, role, image, *args):
        sh("docker", "run", "-d", "--name", f"{self.name}-{role}",
           "--label", f"{LABEL}={self.run_id}", "--network", self.name,
           "--network-alias", role, *args, image)

    def start(self):
        db_root, db_pw = secrets.token_hex(16), secrets.token_hex(16)
        sh("docker", "network", "create", "--label", f"{LABEL}={self.run_id}", self.name)
        self._run("db", "mariadb:10.11", "--tmpfs", "/var/lib/mysql",
                  "-e", f"MYSQL_ROOT_PASSWORD={db_root}", "-e", "MYSQL_LOG_CONSOLE=true")
        if self.redis_port == "container":
            self._run("redis", "redis:7-alpine")
        elif not self.redis_port:
            self._run("memcached", "memcached:1.6.29")
        env = {
            "DB_HOST": "db", "DB_PORT": "3306", "DB_USER": "seafile",
            "DB_ROOT_PASSWD": db_root, "DB_PASSWORD": db_pw,
            "INIT_SEAFILE_MYSQL_ROOT_PASSWORD": db_root,
            "SEAFILE_MYSQL_DB_HOST": "db", "SEAFILE_MYSQL_DB_USER": "seafile",
            "SEAFILE_MYSQL_DB_PASSWORD": db_pw,
            # 13.x setup stops with "missing ccnet db name parameter" without these
            "SEAFILE_MYSQL_DB_CCNET_DB_NAME": "ccnet_db", "SEAFILE_MYSQL_DB_SEAFILE_DB_NAME": "seafile_db",
            "SEAFILE_MYSQL_DB_SEAHUB_DB_NAME": "seahub_db",
            "JWT_PRIVATE_KEY": secrets.token_hex(32),
            "SEAFILE_SERVER_HOSTNAME": f"127.0.0.1:{self.port}",
            "SEAFILE_SERVER_PROTOCOL": "http", "SITE_ROOT": "/", "NON_ROOT": "false",
            "TIME_ZONE": "UTC", "ENABLE_SEADOC": "false",
            "INIT_SEAFILE_ADMIN_EMAIL": self.email,
            "INIT_SEAFILE_ADMIN_PASSWORD": self.password,
        }
        if self.redis_port == "container":  # 13.x caches in redis
            env.update(CACHE_PROVIDER="redis", REDIS_HOST="redis", REDIS_PORT="6379", REDIS_PASSWORD="")
        elif self.redis_port:  # host redis-server, for machines that can't pull memcached
            env.update(CACHE_PROVIDER="redis", REDIS_HOST="host.docker.internal",
                       REDIS_PORT=str(self.redis_port), REDIS_PASSWORD="")
        env.update(self.extra_env)
        envargs = [a for k, v in env.items() for a in ("-e", f"{k}={v}")]
        self._run("seafile", self.image, "--tmpfs", "/shared",
                  "-p", f"127.0.0.1:{self.port}:80", *envargs)
        log.info("server %s starting on %s", self.name, self.url)
        self.token = wait_until("server login", self._login, timeout=600, interval=5)

    def _login(self):
        data = urllib.parse.urlencode({"username": self.email, "password": self.password})
        return self.api("POST", "/api2/auth-token/", data.encode(), auth=False)["token"]

    def api(self, method, path, data=None, auth=True, raw=False, headers=None):
        url = path if path.startswith("http") else self.url + path
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        if auth:
            req.add_header("Authorization", f"Token {self.token}")
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
        return body if raw else json.loads(body or b"null")

    def tree(self, repo_id):
        """{nfc relative path: size or None for dirs} for the whole library."""
        out = {}
        r = self.api("GET", f"/api/v2.1/repos/{repo_id}/dir/?p=/&recursive=1")
        for d in r["dirent_list"]:
            p = (d["parent_dir"].rstrip("/") + "/" + d["name"]).lstrip("/")
            out[unicodedata.normalize("NFC", p)] = d.get("size") if d["type"] == "file" else None
        return out

    def read(self, repo_id, path):
        q = urllib.parse.quote("/" + path)
        link = self.api("GET", f"/api2/repos/{repo_id}/file/?p={q}&reuse=1")
        return self.api("GET", link, auth=False, raw=True)

    def upload(self, repo_id, name, content):
        link = self.api("GET", f"/api2/repos/{repo_id}/upload-link/")
        b = uuid.uuid4().hex
        body = (f'--{b}\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n/\r\n'
                f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode() + content + f"\r\n--{b}--\r\n".encode()
        self.api("POST", link + "?ret-json=1", body,
                 headers={"Content-Type": f"multipart/form-data; boundary={b}"})

    def delete(self, repo_id, path):
        self.api("DELETE", f"/api2/repos/{repo_id}/file/?p={urllib.parse.quote('/' + path)}")

    def logs(self):
        return sh("docker", "logs", "--tail", "80", f"{self.name}-seafile", check=False)


def teardown(run_id):
    """Remove only this run's containers (with anonymous volumes) and network."""
    ids = sh("docker", "ps", "-aq", "--filter", f"label={LABEL}={run_id}", check=False).split()
    if ids:
        sh("docker", "rm", "-fv", *ids, check=False)
    for n in sh("docker", "network", "ls", "-q", "--filter", f"label={LABEL}={run_id}", check=False).split():
        sh("docker", "network", "rm", n, check=False)
    log.info("removed %d containers for run %s", len(ids), run_id)


class Daemon:
    def __init__(self, src, root):
        self.root = root
        self.home, self.conf, self.data, self.work = (root / n for n in ("home", "conf", "data", "work"))
        for d in (self.home, self.conf, self.data, self.work):
            d.mkdir()
        (self.conf / "logs").mkdir()  # the daemon won't start without it
        self.exe = root / "seaf-daemon"
        shutil.copy2(src, self.exe)
        self.socket = self.data / "seafile.sock"  # daemon puts it in -d, so unique per run
        self.proc = None

    def start(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("SEAF")}
        env.update(HOME=str(self.home), CCNET_CONF_DIR=str(self.conf), SEAFILE_CONF_DIR=str(self.data))
        self.proc = subprocess.Popen(
            [str(self.exe), "-c", str(self.conf), "-d", str(self.data), "-w", str(self.work)],
            env=env, cwd=self.root, stdout=open(self.root / "daemon.out", "w"), stderr=subprocess.STDOUT)
        import seafile
        self.rpc = seafile.RpcClient(str(self.socket))
        wait_until("daemon rpc", lambda: self.proc.poll() is None and self.rpc.is_auto_sync_enabled() is not None, 30, 1)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def log_tail(self):
        p = self.conf / "logs" / "seafile.log"
        return p.read_text(errors="replace")[-3000:] if p.exists() else "(no seafile.log)"


def local_tree(root):
    return {unicodedata.normalize("NFC", str(p.relative_to(root))) for p in root.rglob("*") if not p.is_symlink()}


def scenario(srv, dmn):
    repo_id = srv.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": "disposable", "desc": "t"}).encode())["repo_id"]
    info = srv.api("GET", f"/api2/repos/{repo_id}/download-info/")
    more = json.dumps({"server_url": srv.url, "is_readonly": 0})
    dmn.rpc.download(repo_id, info.get("repo_version", 1), info["repo_name"], str(dmn.work),
                     info["token"], None, info.get("magic"), info["email"],
                     info.get("random_key"), info.get("enc_version"), more)
    wt = Path(wait_until("library cloned", lambda: next(
        (r.worktree for r in dmn.rpc.get_repo_list(-1, -1) if r.id == repo_id), None), 120))
    log.info("worktree %s", wt)

    # Synthetic tree
    big = os.urandom(5 * 1024 * 1024 + 123)  # several blocks
    files = {
        "top.txt": b"hello disposable\n",
        "nested/deep/a.bin": os.urandom(300_000),
        "big.bin": big,
        "caf\u00e9 \u00fc.txt": b"unicode\n",
        "cyc/file.txt": b"inside cycle dir\n",
        "keep/b.txt": b"to be deleted locally\n",
        "remote-del.txt": b"to be deleted remotely\n",
    }
    ignored = {"x.tmp": b"t", "nested/y.tmp": b"t", "ignored_dir/z.txt": b"z", "ignored_dir/sub/w.txt": b"w"}
    for rel, data in {**files, **ignored}.items():
        (wt / rel).parent.mkdir(parents=True, exist_ok=True)
        (wt / rel).write_bytes(data)
    (wt / "nested/empty_dir").mkdir()
    ign = b"*.tmp\nignored_dir/\n"
    (wt / "seafile-ignore.txt").write_bytes(ign)
    os.symlink("..", wt / "cyc/loop")          # ancestor cycle -> library root
    os.symlink(".", wt / "cyc/self")           # self cycle
    os.symlink("nested/deep", wt / "alias")    # non-cycle dir symlink, content duplicated

    expect = {unicodedata.normalize("NFC", k): len(v) for k, v in files.items()}
    expect["seafile-ignore.txt"] = len(ign)
    expect["alias/a.bin"] = len(files["nested/deep/a.bin"])

    def uploaded():
        t = srv.tree(repo_id)
        return t if all(t.get(k) == v for k, v in expect.items()) and "nested/empty_dir" in t else None
    t = wait_until("local tree uploaded", uploaded, 240)

    bad = [p for p in t if p.endswith(".tmp") or p.startswith("ignored_dir")]
    assert not bad, f"ignored paths reached server: {bad}"
    cyc = [p for p in t if p.startswith(("cyc/loop/", "cyc/self/"))]
    assert not cyc, f"symlink cycle descended: {cyc[:10]}"
    log.info("ok: ignore rules and cycle guard held (%d remote entries, cycle entries present: %s)",
             len(t), sorted(p for p in t if p in ("cyc/loop", "cyc/self")))
    for rel in ("big.bin", "nested/deep/a.bin", "alias/a.bin"):
        assert srv.read(repo_id, rel) == (files["nested/deep/a.bin"] if "a.bin" in rel else big), rel
    log.info("ok: remote content matches for big.bin and a.bin (direct + alias)")

    # Local edit + delete -> server
    (wt / "top.txt").write_bytes(b"edited locally\n")
    (wt / "keep/b.txt").unlink()
    wait_until("local edit/delete uploaded", lambda: (lambda t: t.get("top.txt") == 15 and "keep/b.txt" not in t)(srv.tree(repo_id)), 180)
    assert srv.read(repo_id, "top.txt") == b"edited locally\n"

    # Server upload + delete -> local
    srv.upload(repo_id, "from-server.txt", b"made on server\n")
    srv.delete(repo_id, "remote-del.txt")
    wait_until("remote changes downloaded", lambda: (wt / "from-server.txt").exists()
               and not (wt / "remote-del.txt").exists(), 240, 3)
    assert (wt / "from-server.txt").read_bytes() == b"made on server\n"

    # Ignored files stay local and untouched
    for rel, data in ignored.items():
        assert (wt / rel).read_bytes() == data, rel
    task = dmn.rpc.get_repo_sync_task(repo_id)
    log.info("final sync task state: %s, error: %s", getattr(task, "state", None), getattr(task, "error", None))
    errs = dmn.rpc.get_file_sync_errors(0, 100)
    log.info("file sync errors: %s", [(e.path, e.err_id) for e in errs] or "none")
    log.info("local tree: %s", sorted(local_tree(wt)))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--daemon", default=str(REPO.parent / "build/engine/daemon/seaf-daemon"))
    ap.add_argument("--searpc", default=str(REPO.parent / "build/libsearpc"),
                    help="dir containing the pysearpc package")
    ap.add_argument("--image", default="seafileltd/seafile-mc:12.0-latest")
    ap.add_argument("--host-redis", action="store_true",
                    help="cache in a temporary host redis-server instead of a memcached container")
    ap.add_argument("--keep", action="store_true", help="keep temp dir (server is always removed)")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("pysearpc").setLevel(logging.WARNING)
    sys.path[:0] = [a.searpc, str(REPO / "python")]

    run_id = secrets.token_hex(4)
    # /tmp keeps the unix socket path under macOS's 104 byte limit
    root = Path(tempfile.mkdtemp(prefix=f"seafdisp-{run_id}-", dir="/tmp"))
    redis = None
    if a.host_redis:
        port = free_port()
        # Docker Desktop reaches the host's loopback through host.docker.internal.
        redis = subprocess.Popen(["redis-server", "--port", str(port), "--save", "",
                                  "--appendonly", "no", "--protected-mode", "no",
                                  "--bind", "127.0.0.1 -::1"], stdout=subprocess.DEVNULL)
    srv, dmn = Server(a.image, run_id, port if redis else None), Daemon(a.daemon, root)
    ok = False
    try:
        srv.start()
        dmn.start()
        scenario(srv, dmn)
        ok = True
    except Exception:
        log.exception("FAILED")
        log.error("daemon log tail:\n%s", dmn.log_tail())
        log.error("server log tail:\n%s", srv.logs())
    finally:
        dmn.stop()
        teardown(run_id)
        if redis:
            redis.terminate()
            redis.wait()
        if a.keep or not ok:
            log.info("kept %s", root)
        else:
            shutil.rmtree(root, ignore_errors=True)
    log.info("RESULT: %s", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
