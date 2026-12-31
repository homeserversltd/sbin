"""Receipt handling shared by settings families."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from agathodaimon import _deed
from agathodaimon._nidus.write import atomic_replace
from agathodaimon._nidus.receipt_fields import nullable_signal


class Receipt:
    def __init__(self, kind: str, fields: list[str]) -> None:
        self.kind = kind
        self.fields = fields
        self.backups: list[dict[str, Any]] = []
        self._saved: dict[Path, bytes | None] = {}
        self.commands: list[dict[str, Any]] = []
        self.changed = False
        self.timezone_command_performed = False
        self._finished = False

    def backup(self, path: Path) -> None:
        if path in self._saved:
            return
        existed = path.exists()
        original = path.read_bytes() if existed else None
        self._saved[path] = original
        stat_result = path.stat() if existed else None
        mode = (stat_result.st_mode & 0o777) if stat_result else None
        self.backups.append({"path": str(path), "bytes": len(original) if original is not None else 0, "mode": mode, "uid": stat_result.st_uid if stat_result else None, "gid": stat_result.st_gid if stat_result else None, "existed": existed})

    def replace(self, path: Path, payload: bytes) -> bool:
        if path.exists() and path.read_bytes() == payload:
            return False
        self.backup(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        atomic_replace(path, payload, mode, fsync_dir=True)
        self.changed = True
        return True

    def rollback(self, path: Path, payload: bytes) -> None:
        if path.exists() and path.read_bytes() == payload:
            return
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        atomic_replace(path, payload, mode, prefix=f".{path.name}.rollback.", fsync_dir=True)

    def restore_backups(self) -> None:
        for path, payload in reversed(list(self._saved.items())):
            if payload is None:
                path.unlink(missing_ok=True)
            else:
                self.rollback(path, payload)
                metadata = next(item for item in self.backups if item["path"] == str(path))
                if metadata["mode"] is not None: os.chmod(path, metadata["mode"])
                current = path.stat()
                if (current.st_uid, current.st_gid) != (metadata["uid"], metadata["gid"]):
                    os.chown(path, metadata["uid"], metadata["gid"])
        self.changed = False

    def finish(self, ok: bool, changed: bool = False, error: str | None = None) -> dict[str, Any]:
        metadata = {"ok": ok, "changed": bool(changed), "kind": self.kind, "fields": self.fields,
                    "backups": self.backups, "commands": self.commands}
        if not self._finished:
            self._finished = True
            if os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") != "1" and (changed or not ok):
                _deed.send("sbin", "settings-" + self.kind, ok,
                           outcome="changed" if ok else None,
                           signal=(error or "failure").split(":", 1)[0])
        if ok:
            result = {"ok": True, "changed": bool(changed), "receipt": metadata}
        else:
            result = {"ok": False, "first_missing_signal": nullable_signal(error or "failure"), "receipt": metadata}
        return result
