"""Forgejo NAS export worker. Production inputs come from the running unit."""
from __future__ import annotations

import configparser
import ctypes
import grp
import ipaddress
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from agathodaimon import _deed
from agathodaimon._nidus import run as nidus_run
from agathodaimon._nidus.lock import LockUnavailable, acquire_fd
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt_fields import nullable_signal

PREFIX = "forgejo-nas-export-"
PROOF = ("DESTINATION", "MOUNT", "UNIT", "WORK", "PG_HOST", "PG_PORT")


class Failure(Exception):
    def __init__(self, reason, outcome="failed"):
        self.reason, self.outcome = reason, outcome


def deed(outcome, reason, files, size):
    # An incomplete proof selection must never fall through to the live ledger.
    root = os.environ.get("CADUCEUS_ROOT")
    if (not root or not root.strip("/")) and any(
        k.startswith("FORGEJO_NAS_EXPORT_PROOF_") or k == "CADUCEUS_NAS_LOCK" for k in os.environ
    ):
        return False
    return _deed.send("sbin", "forgejo-nas-export", outcome == "ok", target="forgejo",
                      outcome=outcome, signal=reason, counts={"file_count": files, "total_bytes": size})


def settings():
    root = os.environ.get("CADUCEUS_ROOT")
    if root is not None and not root.strip("/") and root.startswith("/"):
        root = None
    values = {k: os.environ.get("FORGEJO_NAS_EXPORT_PROOF_" + k) for k in PROOF}
    lock = os.environ.get("CADUCEUS_NAS_LOCK")
    if root is None and not any(v is not None for v in values.values()) and lock is None:
        return {"destination": Path("/mnt/nas/backups/forgejo"), "mount": Path("/mnt/nas"),
                "unit": "forgejo.service", "lock": Path("/run/homeserver-nas-sync.lock"), "proof": False}
    if not root or not lock or not all(values.values()):
        raise Failure("launch-failed", "refused")
    base = Path(root).resolve(strict=True)
    if not Path(root).is_absolute() or base == Path("/"):
        raise Failure("launch-failed", "refused")
    def inside(value, *, lexical=False):
        p = Path(value)
        checked = p if lexical else p.resolve()
        if not p.is_absolute() or ".." in p.parts or not checked.is_relative_to(base):
            raise Failure("launch-failed", "refused")
        return p
    if not re.fullmatch(r"forgejo-export-proof-[a-z0-9-]+\.service", values["UNIT"]):
        raise Failure("launch-failed", "refused")
    if values["PG_HOST"] != "127.0.0.1" or not values["PG_PORT"].isdigit() or not 1024 <= int(values["PG_PORT"]) <= 65535:
        raise Failure("launch-failed", "refused")
    return {"destination": inside(values["DESTINATION"], lexical=True), "mount": inside(values["MOUNT"], lexical=True),
            "work": inside(values["WORK"]), "unit": values["UNIT"], "lock": inside(lock),
            "pg_host": values["PG_HOST"], "pg_port": values["PG_PORT"], "proof": True, "base": base}


def acquire(cfg):
    if os.geteuid() != 0:
        raise Failure("launch-failed", "refused")
    cfg["lock"].parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(cfg["lock"], os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    s = os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0:
        os.close(fd)
        raise Failure("launch-failed", "refused")
    try:
        acquire_fd(fd, blocking=False)
    except LockUnavailable:
        os.close(fd)
        raise Failure("busy", "refused")
    return fd


def mounted(path):
    with open("/proc/self/mountinfo", encoding="utf-8") as stream:
        return any(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), line.split()[4]) == str(path.resolve())
                   for line in stream if len(line.split()) >= 5)


def call(args, failure, timeout=None, **kwargs):
    try:
        if kwargs.get("stdout") is None:
            kwargs["stdout"] = 1
        p = nidus_run.run(args, stdin=subprocess.DEVNULL, discard_stderr=True,
                          timeout=timeout, check=False, text=False, **kwargs)
        if p.returncode:
            raise Failure(failure)
        return p
    except (OSError, subprocess.TimeoutExpired):
        raise Failure(failure)


def _systemctl(*args, failure, timeout, **kwargs):
    # Keep the fixed binary and call's stdin/stderr policy and failure mapping.
    return systemctl(*args, text=False, timeout=timeout, runner=lambda argv: call(
        ["/usr/bin/systemctl", *argv[1:]], failure, timeout=timeout, **kwargs,
    ))


def launch(wait=False):
    try:
        cfg = settings()
        fd = acquire(cfg)
        try:
            basefd, oldfd, newfd = destination(cfg, create=False)
            for handle in (newfd, oldfd, basefd):
                if handle is not None:
                    os.close(handle)
            if not mounted(cfg["mount"]):
                raise Failure("copy-failed", "refused")
        finally:
            os.close(fd)
        unit = PREFIX + uuid.uuid4().hex
        cmd = ["/usr/bin/systemd-run", "--quiet", "--unit=" + unit, "--property=Type=exec",
               "--working-directory=" + str(Path(__file__).resolve().parents[5])]
        if wait:
            # systemd-run holds the unit reference while it waits and prints
            # Result before releasing it; a later systemctl show can race GC.
            cmd.remove("--quiet")
            cmd += ["--wait", "--collect"]
        if cfg["proof"]:
            for key in ("CADUCEUS_ROOT", "CADUCEUS_NAS_LOCK", *("FORGEJO_NAS_EXPORT_PROOF_" + k for k in PROOF)):
                cmd.append("--setenv=" + key + "=" + os.environ[key])
        cmd += ["--", sys.executable, "-E", "-s", "-B", "-m",
                "agathodaimon.storage.backup.forgejo.nas-export._worker", "--worker"]
        if wait:
            try:
                completed = nidus_run.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          timeout=None, text=False, check=False, env={**os.environ, "LC_ALL": "C"})
            except OSError:
                raise Failure("launch-failed", "refused")
            match = re.search(rb"^Finished with result: ([a-z0-9-]+)\s*$", completed.stderr, re.M)
            if not match:
                raise Failure("launch-failed", "refused")
            result = match.group(1).decode("ascii")
            ok = completed.returncode == 0 and result == "success"
            return {"ok": ok, "status": "done", "unit": unit, "result": result,
                    "first_missing_signal": nullable_signal("none" if ok else PREFIX + "run-failed")}
        call(cmd, "launch-failed", timeout=15, stdout=subprocess.DEVNULL)
        return {"ok": True, "status": "accepted", "unit": unit, "first_missing_signal": None}
    except Failure as e:
        deed(e.outcome, PREFIX + e.reason, 0, 0)
        return {"ok": False, "step": "launch", "reason": e.reason, "first_missing_signal": nullable_signal(PREFIX + e.reason)}


def config(cfg):
    if cfg["proof"]:
        fragment = _systemctl("show", cfg["unit"], "--property=FragmentPath", "--value",
                              failure="copy-failed", timeout=10, stdout=subprocess.PIPE).stdout.decode().strip()
        if not fragment or not Path(fragment).is_absolute() or not Path(fragment).resolve().is_relative_to(cfg["base"]):
            raise Failure("copy-failed")
        work = cfg["work"]
        ini_path = work / "custom/conf/app.ini"
    else:
        raw = _systemctl("show", "forgejo.service", "--property=WorkingDirectory", "--property=ExecStart",
                         failure="copy-failed", timeout=10, stdout=subprocess.PIPE).stdout.decode()
        match_work = re.search(r"^WorkingDirectory=(.+)$", raw, re.M)
        match_ini = re.search(r"--config\s+([^ ;}]+)", raw)
        if not match_work or not match_ini:
            raise Failure("copy-failed")
        work, ini_path = Path(match_work.group(1)), Path(match_ini.group(1))
    ini = configparser.ConfigParser(interpolation=None, strict=False)
    ini.read_string("[__top__]\n" + ini_path.read_text(encoding="utf-8"))
    configured_work = Path(ini.get("__top__", "WORK_PATH", fallback=str(work)).strip().strip('"'))
    if configured_work != work:
        raise Failure("copy-failed")
    repo = Path(ini.get("repository", "ROOT").strip().strip('"'))
    db = ini.get("database", "NAME").strip()
    kind = ini.get("database", "DB_TYPE").strip().lower()
    host = ini.get("database", "HOST", fallback="127.0.0.1:5432").strip()
    if kind not in ("postgres", "postgresql") or not re.fullmatch(r"[A-Za-z0-9_.-]+", db) or not repo.is_absolute():
        raise Failure("copy-failed")
    if cfg["proof"]:
        if not repo.resolve().is_relative_to(cfg["base"]):
            raise Failure("copy-failed")
        host, port = cfg["pg_host"], cfg["pg_port"]
        data_dir = call(["/usr/sbin/runuser", "-u", "postgres", "--", "/usr/bin/psql",
                         "-X", "-At", "--host", host, "--port", port, "--dbname", db,
                         "--command", "SHOW data_directory"], "copy-failed", timeout=10,
                        stdout=subprocess.PIPE).stdout.decode().strip()
        if not Path(data_dir).is_absolute() or not Path(data_dir).resolve().is_relative_to(cfg["base"]):
            raise Failure("copy-failed")
    else:
        if host not in ("127.0.0.1:5432", "localhost:5432", "/var/run/postgresql", ""):
            raise Failure("copy-failed")
        host, port = "/var/run/postgresql", "5432"
    protocol = ini.get("server", "PROTOCOL", fallback="http").strip().lower()
    address = ini.get("server", "HTTP_ADDR", fallback="0.0.0.0").strip()
    listen_port = ini.get("server", "HTTP_PORT", fallback="3000").strip()
    if protocol != "http" or not listen_port.isdigit() or not 1 <= int(listen_port) <= 65535:
        raise Failure("start-failed")
    try:
        address = "127.0.0.1" if address in ("", "0.0.0.0", "localhost") else "::1" if address == "::" else address
        ip = ipaddress.ip_address(address)
        if not ip.is_loopback:
            raise ValueError("listener is not loopback")
        authority = "[" + str(ip) + "]" if ip.version == 6 else str(ip)
    except ValueError:
        raise Failure("start-failed")
    url = "http://" + authority + ":" + listen_port + "/api/healthz"
    return work, repo, db, host, port, url


def answering(url):
    class LocalOnly(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    deadline = time.monotonic() + 15
    opener = build_opener(ProxyHandler({}), LocalOnly())
    while True:
        try:
            with opener.open(url, timeout=2) as response:
                if not 200 <= response.status < 300:
                    raise Failure("start-failed")
                return
        except HTTPError:
            raise Failure("start-failed")
        except (URLError, TimeoutError, OSError):
            if time.monotonic() >= deadline:
                raise Failure("start-failed")
            time.sleep(0.1)


def directory(parent, name, mount_id=None):
    """Open exactly the directory lstat saw, never a link or another mount."""
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISDIR(before.st_mode):
        raise Failure("copy-failed")
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise Failure("copy-failed")
        if mount_id is not None and mount_identity(fd) != mount_id:
            raise Failure("copy-failed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def mount_identity(fd):
    with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as stream:
        return next(line.split()[1] for line in stream if line.startswith("mnt_id:"))


def destination(cfg, create):
    """Keep authority in directory fds rooted at the mounted NAS."""
    opened = []
    try:
        mount, base = cfg["mount"], cfg["destination"]
        if not mount.is_absolute() or not base.is_absolute() or base.relative_to(mount).parts != ("backups", "forgejo"):
            raise Failure("copy-failed")
        cur = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        opened.append(cur)
        for part in mount.parts[1:]:
            cur = directory(cur, part)
            opened.append(cur)
        mount_id = mount_identity(cur)
        try:
            backups = directory(cur, "backups", mount_id)
        except FileNotFoundError:
            if not create:
                return None, None, None
            try:
                os.mkdir("backups", mode=0o755, dir_fd=cur)
            except FileExistsError:
                pass
            backups = directory(cur, "backups", mount_id)
        opened.append(backups)
        try:
            basefd = directory(backups, "forgejo", mount_id)
        except FileNotFoundError:
            if not create:
                return None, None, None
            os.mkdir("forgejo", mode=0o750, dir_fd=backups)
            basefd = directory(backups, "forgejo", mount_id)
        opened.append(basefd)
        try:
            container = directory(basefd, "nas", mount_id)
            created = False
        except FileNotFoundError:
            if not create:
                return None, None, None
            os.mkdir("nas", mode=0o750, dir_fd=basefd)
            container = directory(basefd, "nas", mount_id)
            created = True
        opened.append(container)
        info = os.fstat(container)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise Failure("copy-failed")
        if created:
            gid = 0 if cfg["proof"] else grp.getgrnam("git").gr_gid
            os.fchown(container, 0, gid)
            os.fchmod(container, 0o750)
        generations = []
        for name in ("export", "export.new"):
            try:
                item = directory(container, name, mount_id)
                opened.append(item)
            except FileNotFoundError:
                item = None
            generations.append(item)
        result = (container, *generations)
        for item in result:
            if item is not None:
                opened.remove(item)
        return result
    except (OSError, ValueError, StopIteration):
        raise Failure("copy-failed")
    finally:
        for item in opened:
            os.close(item)


def same_directory(parent, name, fd):
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    opened = os.fstat(fd)
    if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        raise Failure("copy-failed")


def exchange(basefd, a, b):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.renameat2
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if fn(basefd, os.fsencode(a), basefd, os.fsencode(b), 2):
        raise OSError(ctypes.get_errno(), "rename exchange failed")


def worker():
    outcome, reason, files, size = "failed", PREFIX + "launch-failed", 0, 0
    fd, stopped, cfg = None, False, None
    basefd, oldfd, newfd, url = None, None, None, None
    def interrupted(*_):
        raise Failure("copy-failed")
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, interrupted)
    try:
        cfg = settings()
        fd = acquire(cfg)
        if not mounted(cfg["mount"]):
            raise Failure("copy-failed", "refused")
        work, repo, db, host, port, url = config(cfg)
        basefd, oldfd, newfd = destination(cfg, create=True)
        gid = 0 if cfg["proof"] else grp.getgrnam("git").gr_gid
        if newfd is not None:
            # rmtree uses fd-relative no-follow traversal on supported Python.
            if not shutil.rmtree.avoids_symlink_attacks:
                raise Failure("copy-failed")
            same_directory(basefd, "export.new", newfd)
            shutil.rmtree("export.new", dir_fd=basefd)
            os.close(newfd)
            newfd = None
        os.mkdir("export.new", mode=0o750, dir_fd=basefd)
        newfd = directory(basefd, "export.new", mount_identity(basefd))
        os.fchown(newfd, 0, gid)
        os.fchmod(newfd, 0o750)
        # The stop may take effect before its caller receives a signal or reply.
        # Arm the restart before asking systemd so that ambiguous stop failures
        # also leave the forge started.
        stopped = True
        _systemctl("stop", cfg["unit"], failure="stop-failed", timeout=60, stdout=subprocess.DEVNULL)
        dumpfd = os.open("forgejo.sql", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640, dir_fd=newfd)
        with os.fdopen(dumpfd, "wb") as output:
            os.fchmod(output.fileno(), 0o640)
            os.fchown(output.fileno(), 0, gid)
            call(["/usr/sbin/runuser", "-u", "postgres", "--", "/usr/bin/pg_dump", "--no-owner", "--format=plain",
                  "--host", host, "--port", port, "--dbname", db], "dump-failed", stdout=output)
        for name, source in (("repositories", repo), ("data", work / "data"), ("custom", work / "custom")):
            if not source.is_dir():
                raise Failure("copy-failed")
            os.mkdir(name, mode=0o750, dir_fd=newfd)
            args = ["/usr/bin/rsync", "-rlptog", "--chmod=Du=rwx,Dg=rx,Do=,Fu=rw,Fg=r,Fo=", "--chown=0:" + str(gid)]
            reference = None
            try:
                if oldfd is not None:
                    try:
                        reference = directory(oldfd, name, mount_identity(basefd))
                    except FileNotFoundError:
                        pass
                inherited = [newfd]
                if reference is not None:
                    inherited.append(reference)
                    args.append("--link-dest=/proc/self/fd/" + str(reference))
                args += [str(source) + "/", "/proc/self/fd/" + str(newfd) + "/" + name + "/"]
                call(args, "copy-failed", stdout=subprocess.DEVNULL, pass_fds=tuple(inherited))
            finally:
                if reference is not None:
                    os.close(reference)
        for path in Path("/proc/self/fd/" + str(newfd)).rglob("*"):
            if path.is_file() and not path.is_symlink():
                files += 1
                size += path.stat().st_size
        # Only a successful restart may promote this generation.
        _systemctl("start", cfg["unit"], failure="start-failed", timeout=120, stdout=subprocess.DEVNULL)
        _systemctl("is-active", "--quiet", cfg["unit"], failure="start-failed", timeout=10)
        stopped = False
        answering(url)
        markerfd = os.open("complete", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640, dir_fd=newfd)
        with os.fdopen(markerfd, "w", encoding="ascii") as stream:
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), 0, gid)
            stream.write(datetime.now(timezone.utc).isoformat().replace("+00:00", "Z") + "\n")
        same_directory(basefd, "export.new", newfd)
        if oldfd is not None:
            same_directory(basefd, "export", oldfd)
            exchange(basefd, "export.new", "export")
        else:
            # Refuse replacement if another writer introduced an export.
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.renameat2(basefd, b"export.new", basefd, b"export", 1):
                raise OSError(ctypes.get_errno(), "rename no-replace failed")
        outcome, reason = "ok", "none"
    except Failure as e:
        outcome, reason = e.outcome, PREFIX + e.reason
    except Exception:
        outcome, reason = "failed", PREFIX + "copy-failed"
    finally:
        if stopped and cfg is not None:
            try:
                _systemctl("start", cfg["unit"], failure="start-failed", timeout=120, stdout=subprocess.DEVNULL)
                _systemctl("is-active", "--quiet", cfg["unit"], failure="start-failed", timeout=10)
                answering(url)
            except Exception:
                outcome, reason = "failed", PREFIX + "start-failed"
        deed(outcome, reason, files, size)
        for handle in (newfd, oldfd, basefd):
            if handle is not None:
                os.close(handle)
        if fd is not None:
            os.close(fd)
    return 0 if outcome == "ok" else 1


if __name__ == "__main__":
    sys.exit(worker())
