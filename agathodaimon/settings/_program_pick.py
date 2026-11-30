"""Pick and undo default programs through the owner-session readers."""
from __future__ import annotations

import grp
import pwd
import stat

from agathodaimon._nidus.write import WriteError, write
from agathodaimon.settings import _programs, _shared


def _section_edit(lines, section, changes):
    if not changes:
        return lines
    marker = b"[" + section.encode() + b"]"
    start = next((i for i, line in enumerate(lines) if line.strip() == marker), None)
    if start is None:
        if lines and not lines[-1].endswith(b"\n"):
            lines[-1] += b"\n"
        lines.append(marker + b"\n")
        start = len(lines) - 1
    end = start + 1
    while end < len(lines) and not lines[end].lstrip().startswith(b"["):
        end += 1
    pending = dict(changes)
    for i in range(start + 1, end):
        line = lines[i]
        text = line.strip()
        if text.startswith((b"#", b";")) or b"=" not in text:
            continue
        key = text.split(b"=", 1)[0].strip().decode("utf-8")
        if key in pending:
            lines[i] = key.encode() + b"=" + ";".join(pending.pop(key)).encode() + b";\n"
    additions = [key.encode() + b"=" + ";".join(value).encode() + b";\n" for key, value in pending.items()]
    if additions and end and not lines[end - 1].endswith(b"\n"):
        lines[end - 1] += b"\n"
    lines[end:end] = additions
    return lines


def _associations(lines, kind):
    active = False
    for line in lines:
        text = line.strip()
        if text.startswith(b"["):
            active = text == b"[Added Associations]"
        elif active and b"=" in text and not text.startswith((b"#", b";")):
            key, value = text.split(b"=", 1)
            if key.strip().decode("utf-8") == kind:
                return [item.strip() for item in value.decode("utf-8").split(";") if item.strip()]
    return []


def pick(row: str, program_id: str | None, receipt) -> None:
    spec = _programs.KINDS[row]
    primary = spec["primary"]
    if program_id is not None:
        app = _programs.probe("check", {"id": program_id})
        supported = set(app.get("types", []))
        if not app.get("loads") or (app.get("no_display") and not app.get("ours") and primary not in supported):
            raise ValueError("program-not-installed:" + row)
    else:
        supported = set()
    registered = []
    if spec["family"]:
        registered = _programs.probe("family", {"prefix": spec["family"]})["types"]
        kinds = sorted(set(registered) | {primary})
    else:
        kinds = list(spec["kinds"])
    kinds = [kind for kind in kinds if not kind.endswith("/*")]
    target = _shared.paths()["default-apps"]
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        metadata, original = None, None
    else:
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("target is not a regular file")
        original = target.read_bytes()
    current = _programs.current_lines()
    before = _programs.probe("effective", {"types": kinds})["gio"]
    changes = {}
    for kind in kinds:
        old = current.get(kind, [])
        if program_id is None:
            if len(old) >= 2:
                changes[kind] = old[1:]
        elif kind == primary or (kind in supported and (not spec["family"] or kind in registered)):
            if old and old[0] == program_id:
                continue
            own = old[-1] if old else before.get(kind)
            changes[kind] = [program_id] + ([own] if own and own != program_id else [])
    lines = (original or b"").splitlines(keepends=True)
    associations = {}
    if program_id is not None and primary not in supported:
        prior = _associations(lines, primary)
        if program_id not in prior:
            associations[primary] = [program_id, *prior]
    if not changes and not associations:
        return
    lines = _section_edit(lines, "Default Applications", changes)
    lines = _section_edit(lines, "Added Associations", associations)
    candidate = b"".join(lines)
    if candidate and not candidate.endswith(b"\n"):
        candidate += b"\n"
    account = pwd.getpwnam(_shared.OWNER_USER)
    owner = (account.pw_name, grp.getgrgid(account.pw_gid).gr_name)
    mode = stat.S_IMODE(metadata.st_mode) if metadata else 0o644
    # Select the primary and three evenly spaced other changed kinds.
    others = [kind for kind in changes if kind != primary]
    indexes = sorted({i * (len(others) - 1) // 2 for i in range(3)}) if others else []
    sample = [primary] + [others[i] for i in indexes]
    expected = {}
    for kind in sample:
        choices = changes.get(kind, current.get(kind, []))
        for desktop_id in choices:
            if _programs.probe("check", {"id": desktop_id}).get("loads"):
                expected[kind] = desktop_id
                break
        else:
            expected[kind] = before.get(kind) if not choices else None

    def verify():
        answers = _programs.probe("effective", {"types": sample})
        if any(answers[reader].get(kind) != expected[kind] for reader in ("gio", "xdg") for kind in sample):
            raise ValueError("verify-failed:" + row)

    if candidate != original or (metadata and (metadata.st_uid, metadata.st_gid) != (account.pw_uid, account.pw_gid)):
        first_backup = target not in receipt._saved
        receipt.backup(target)
        if first_backup and metadata is not None:
            receipt.backups[-1]["mode"] = stat.S_IMODE(metadata.st_mode)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        parts = write([{"path": target, "candidate": candidate, "mode": mode, "owner": owner}], verify=verify)
    except WriteError as error:
        if error.restore_errors:
            raise
        raise error.cause from error
    receipt.changed |= parts["changed"]


def restore(receipt) -> None:
    """Restore this receipt's original file through the same nidus walk."""
    edits = []
    for target, original in reversed(list(receipt._saved.items())):
        metadata = next(item for item in receipt.backups if item["path"] == str(target))
        edit = {"path": target, "candidate": original}
        if original is not None:
            edit.update(mode=metadata["mode"], owner=(pwd.getpwuid(metadata["uid"]).pw_name,
                                                       grp.getgrgid(metadata["gid"]).gr_name))
        edits.append(edit)
    if edits:
        write(edits)
        receipt._saved.clear()
    receipt.changed = False
