"""Place a spooled upload at its destination under the NAS root."""
from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

from agathodaimon import _envelope
from agathodaimon._nidus.write import rename
from agathodaimon._nidus.receipt_fields import nullable_signal

ROOT_PREFIX = "/mnt/nas"
# Caduceus sends this at the top level, not as a hand option.
_REQUEST_FIELDS = ("metadata",)


def receipt(ok, action, planned=False, mutation=False, commands=None, signal=None, **facts):
    value = {"ok": ok, "action": action,
             "planned": planned, "mutation_performed": mutation, "commands": commands or [],
             "first_missing_signal": nullable_signal("none" if ok else (signal or "file_ingress.refused"))}
    value.update(facts)
    print(json.dumps(value, sort_keys=True))
    return 0 if ok else 1


def nas_root() -> Path:
    return Path(os.environ.get("CADUCEUS_NAS_ROOT", ROOT_PREFIX)).resolve()


def target_path(metadata: dict) -> Path:
    raw = metadata.get("path", metadata.get("targetPath"))
    if raw is None and isinstance(metadata.get("destination"), str) and isinstance(metadata.get("filename"), str):
        destination, filename = metadata["destination"], metadata["filename"]
        if "/" in filename or filename in {"", ".", ".."}:
            raise ValueError("filename is not admitted")
        raw = destination.rstrip("/") + "/" + filename
    if not isinstance(raw, str) or not raw.startswith(ROOT_PREFIX + "/"):
        raise ValueError("target must be below /mnt/nas")
    relative = raw[len(ROOT_PREFIX) + 1:]
    if not relative or any(part in {"", ".", ".."} for part in relative.split("/")):
        raise ValueError("target path is not admitted")
    base = nas_root()
    parent = (base / relative).parent.resolve(strict=True)
    if parent != base and base not in parent.parents:
        raise ValueError("target parent escapes NAS root")
    target = parent / Path(relative).name
    if os.path.lexists(target) and target.is_symlink():
        raise ValueError("target must not be a symlink")
    return target


def source_path(metadata: dict) -> Path:
    raw = metadata.get("spoolPath", metadata.get("sourcePath"))
    if not isinstance(raw, str) or not raw.startswith("/"):
        raise ValueError("spool path must be absolute")
    if any(part in {".", ".."} for part in raw.split("/") if part):
        raise ValueError("spool path is not admitted")
    source = Path(raw)
    if source.is_symlink():
        raise ValueError("spool path must not be a symlink")
    source = source.resolve(strict=True)
    if not source.is_file() or not stat.S_ISREG(source.stat(follow_symlinks=False).st_mode):
        raise ValueError("spool path is not a regular file")
    return source


def numeric(metadata, key, default):
    value = metadata.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{key} must be numeric")
    return value


def candidates(target: Path):
    yield target
    for number in range(1, 10001):
        yield target.with_name(f"{target.stem} ({number}){target.suffix}")


def main(_argv=None):
    action = "file-ingress"
    installed = False
    try:
        request = _envelope.read(known_fields=_REQUEST_FIELDS)
        metadata = request.value.get("metadata")
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        target = target_path(metadata)
        source = source_path(metadata)
        mode = numeric(metadata, "mode", 0o664)
        if mode > 0o7777:
            raise ValueError("mode is not admitted")
        parent_stat = target.parent.stat(follow_symlinks=False)
        uid = numeric(metadata, "uid", parent_stat.st_uid)
        gid = numeric(metadata, "gid", parent_stat.st_gid)
        planned = bool(metadata.get("planned", metadata.get("dryRun", False)))
        clobber = metadata.get("clobber", False)
        if not isinstance(clobber, bool):
            raise ValueError("clobber must be boolean")
        requested_filename = target.name
        final_target = target
        replaced = False
        if planned:
            if clobber:
                replaced = os.path.lexists(target)
            else:
                available = next((path for path in candidates(target) if not os.path.lexists(path)), None)
                if available is None:
                    raise ValueError("no free upload filename")
                final_target = available
        else:
            fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
            temp = Path(temporary)
            try:
                with os.fdopen(fd, "wb") as out, source.open("rb") as inp:
                    shutil.copyfileobj(inp, out)
                    out.flush()
                    os.fsync(out.fileno())
                os.chmod(temp, mode, follow_symlinks=False)
                os.chown(temp, uid, gid, follow_symlinks=False)
                if clobber:
                    if target.is_symlink():
                        raise ValueError("target must not be a symlink")
                    replaced = os.path.lexists(target)
                    rename(temp, target)
                    installed = True
                else:
                    for candidate in candidates(target):
                        try:
                            os.link(temp, candidate)
                            installed = True
                        except FileExistsError:
                            continue
                        final_target = candidate
                        break
                    else:
                        raise ValueError("no free upload filename")
            finally:
                try:
                    temp.unlink()
                except FileNotFoundError:
                    pass
            dirfd = os.open(target.parent, os.O_DIRECTORY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        commands = [["copy", str(source), str(final_target)], ["chmod", oct(mode), str(final_target)], ["chown", f"{uid}:{gid}", str(final_target)]]
        disposition = dict(target=str(final_target), filename=final_target.name,
                           requestedFilename=requested_filename,
                           renamed=final_target.name != requested_filename,
                           replaced=replaced, clobber=clobber)
        if planned:
            return receipt(True, action, True, False, commands, None, spoolPath=str(source), mode=oct(mode), uid=uid, gid=gid, **disposition)
        final = final_target.stat(follow_symlinks=False)
        if not stat.S_ISREG(final.st_mode) or stat.S_IMODE(final.st_mode) != mode or final.st_uid != uid or final.st_gid != gid:
            return receipt(False, action, False, True, commands, "file_ingress.readback_mismatch", mode=oct(stat.S_IMODE(final.st_mode)), uid=final.st_uid, gid=final.st_gid, **disposition)
        return receipt(True, action, False, True, commands, None, mode=oct(mode), uid=uid, gid=gid, size=final.st_size, **disposition)
    except _envelope.EnvelopeError as exc:
        error = "metadata must be an object" if str(exc) == "JSON object required" else str(exc.__cause__ or exc)
        return receipt(False, action, False, False, [], "file_ingress.validation", error=error)
    except (OSError, ValueError, TypeError) as exc:
        facts = {}
        if installed:
            facts = dict(target=str(final_target), filename=final_target.name,
                         requestedFilename=requested_filename,
                         renamed=final_target.name != requested_filename,
                         replaced=replaced, clobber=clobber)
        return receipt(False, action, False, installed, [], "file_ingress.validation", error=str(exc), **facts)


if __name__ == "__main__":
    raise SystemExit(main())
