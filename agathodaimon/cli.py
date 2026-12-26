#!/usr/bin/env python3
from __future__ import annotations
import ast
import copy
import difflib
import importlib.util
import getpass
import contextlib
from contextvars import ContextVar
from datetime import datetime, timezone
import time
import json
import os
import re
import shlex
import signal as signal_module
import stat
import sys
import warnings
from pathlib import Path
from io import BytesIO, StringIO, TextIOWrapper
from typing import NamedTuple

class _EnvelopeStdin(StringIO):
    @property
    def buffer(self):
        return BytesIO(self.getvalue().encode("utf-8"))


ROOT = Path(__file__).resolve().parent
if str(ROOT.parent) not in sys.path: sys.path.insert(0, str(ROOT.parent))
STAFF_SITE_PACKAGES = (Path(os.environ.get("CADUCEUS_STAFF_VENV", "/var/lib/caduceus/venv"))
                       / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages")
if STAFF_SITE_PACKAGES.is_dir() and str(STAFF_SITE_PACKAGES) not in sys.path:
    sys.path.append(str(STAFF_SITE_PACKAGES))
from agathodaimon import _envelope
sys.modules["_envelope"] = _envelope
from agathodaimon._envelope import appliance_runtime_path
from agathodaimon._nidus.path import bridge_legacy_scratch_root
from agathodaimon.carapace import _load_feature_tree, _resolve_profile, normalize_profile
from agathodaimon import _load_trace
from agathodaimon._seat import ForeignSeat, dump_intent_projection, read_intent_seats, read_seats

bridge_legacy_scratch_root()

_stamp_target = None
_stamp_seat = None
_front_args = []
_front_dry_run = False
_front_intents = ContextVar("staff_front_intents", default=None)
_crossing_peer = ContextVar("staff_crossing_peer", default=None)
_output_limit = ContextVar("staff_output_limit", default=None)

def _stamp_receipt(receipt, target):
    if (not target or not isinstance(receipt, dict)
            or not isinstance(receipt.get("ok"), bool)
            or receipt.get("schema") == "caduceus.chord.receipt.v1"):
        return receipt
    receipt["schema"] = "caduceus.staff.receipt.v1"
    parts = target.split("/")
    receipt.setdefault("stop", {"noun": "/".join(parts[:-1]) if len(parts) > 1 else parts[0],
                                "verb": parts[-1] if len(parts) > 1 else ""})
    receipt.setdefault("observed", None)
    receipt.setdefault("could_change_to", None)
    receipt.setdefault("attempt", None)
    signal = receipt.get("firstMissingSignal", receipt.get("first_missing_signal"))
    receipt.setdefault("final_receipt", {"ok": receipt["ok"], "firstMissingSignal": signal})
    if _stamp_seat is not None:
        receipt.setdefault("seat", _stamp_seat)
    return receipt

ALIASES = {"cert": ("network", "cert"), "vault": ("storage", "vault"), "upload": ("storage", "upload"), "nas": ("storage", "nas"), "backup": ("storage", "backup"), "forgejo": ("storage", "backup", "forgejo"), "time": ("settings", "datetime")}
SERVICE_ALIASES = {
    "staff-daemon": ("python", "staff-daemon"),
    "ssh-exposure": ("settings", "ssh"),
    "desktop-cache": ("settings", "default-apps", "desktop-cache"),
}

def _index(path: Path) -> dict:
    index = path / "index.json"
    if not index.is_file(): return {}
    return json.loads(index.read_text(encoding="utf-8"))

def _intent_seat(path: Path) -> dict | None:
    try:
        intent = path.relative_to(ROOT).as_posix()
        snapshot = _front_intents.get()
        catalogue = snapshot[0] if snapshot is not None else read_intent_seats(appliance_runtime_path("seats"))
    except ValueError:
        return None
    return catalogue[0].get(intent) if catalogue is not None else None


def _boolean_word(declaration, name: str) -> bool | None:
    value = declaration.get(name) if isinstance(declaration, dict) else None
    return value if isinstance(value, bool) else None


def _seat_marked_value(declaration, seat, name):
    """Resolve a marker, distinguishing an unanswered seat from null."""
    if not isinstance(declaration, dict) or declaration.get(name) != "seat":
        return _intent_boolean_declaration(declaration, name)
    value = _intent_boolean_declaration(seat, name)
    return value if value is None or isinstance(value, bool) else "absent"


def _declares_dry_run(path: Path, index: dict) -> bool:
    # Until the sweep can identify a retired key, a missing key is not proof
    # that the installed stop honors dry-run. Never promote it from the seat.
    if index.get("dry-run") == "seat":
        return _seat_marked_value(index, _intent_seat(path), "dry-run") is True
    if index.get("dry-run") is not True:
        return False
    seat = _intent_seat(path)
    return seat is None or seat.get("dry-run") is True

def _children(path: Path) -> list[str]: return list(_index(path).get("children", []))

def _load(path: Path):
    rel = path.relative_to(ROOT); safe = "agathodaimon.face_" + "_".join(rel.parts[:-1])
    spec = importlib.util.spec_from_file_location(safe, path)
    if spec is None or spec.loader is None: raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec); module.__package__ = "agathodaimon"; sys.modules[safe] = module; spec.loader.exec_module(module); return module

def _intent_payload_fields(seat: dict) -> list[dict]:
    payload = seat.get("payload")
    if not isinstance(payload, dict) or not isinstance(payload.get("fields"), dict):
        return []
    required = payload.get("required")
    required = required if isinstance(required, list) else []
    rows = []
    for name, field in payload["fields"].items():
        if not isinstance(field, dict):
            continue
        row = {"name": name, "meaning": field.get("meaning"), "type": field.get("type"),
               "required": name in required}
        row.update((key, value) for key, value in field.items() if key not in row)
        rows.append(row)
    return rows


def _help_source(tree: ast.Module) -> ast.Module:
    """Read the same canonical source a legacy forwarder binds, without importing it."""
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "main"
                and isinstance(call := node.value, ast.Call)
                and isinstance(call.func, ast.Name) and call.func.id == "forward"
                and len(call.args) == 1 and isinstance(call.args[0], ast.Constant)
                and isinstance(module := call.args[0].value, str)):
            parts = module.split(".")
            if (len(parts) >= 3 and parts[0] == "agathodaimon" and parts[-1] == "index"
                    and all(part.isidentifier() for part in parts[1:-1])):
                return ast.parse(ROOT.joinpath(*parts[1:-1], "index.py").read_text(encoding="utf-8"))
    return tree


def _help_result(path: Path) -> dict:
    declaration = _index(path)
    seat = _intent_seat(path)
    source = path / "index.py"
    kind = "chord" if "serve" in declaration and not source.is_file() else "stop"
    doc = ""
    fields = []
    if source.is_file():
        tree = ast.parse(source.read_text(encoding="utf-8"))
        doc = (ast.get_docstring(tree) or "").split("\n\n", 1)[0]
        for node in (ast.walk(_help_source(tree)) if seat is None else ()):
            if not isinstance(node, ast.Call):
                continue
            callee = node.func.id if isinstance(node.func, ast.Name) else (
                node.func.attr if isinstance(node.func, ast.Attribute) else None
            )
            if callee == "read_fields":
                for argument in node.args:
                    if isinstance(argument, ast.Constant) and isinstance(argument.value, str) and argument.value not in fields:
                        fields.append(argument.value)
            for keyword in node.keywords:
                if keyword.arg != "known_fields":
                    continue
                try:
                    names = ast.literal_eval(keyword.value)
                except (ValueError, TypeError, SyntaxError):
                    continue
                if isinstance(names, (tuple, list)):
                    for name in names:
                        if isinstance(name, str) and name not in fields:
                            fields.append(name)
        if any(isinstance(node, (ast.Assign, ast.AnnAssign)) and
               any(isinstance(target, ast.Name) and target.id == "ACTIONS" for target in
                   (node.targets if isinstance(node, ast.Assign) else [node.target]))
               for node in tree.body):
            kind = "fused"
    result = {"schema": "agathodaimon.cli.help.v1", "path": path.relative_to(ROOT).as_posix(),
              "kind": kind, "description": doc, "ok": True, "mutationPerformed": False,
              "payload_fields": [{"name": name,
                                  "meaning": doc if re.search(r"\b" + re.escape(name) + r"\b", doc, re.IGNORECASE) else None}
                                 for name in fields]}
    if kind == "chord":
        stages = _chord_source(declaration, seat)
        result["stages"] = [stage.get("stage_id") for name in ("serve", "rescue", "finally")
                            if isinstance(stages.get(name), list)
                            for stage in stages[name] if isinstance(stage, dict)]
        if declaration.get("children"):
            result["children"] = _lit_children(path)
    if seat is not None:
        result.update({"payload_fields": _intent_payload_fields(seat),
                       "exousia": _boolean_word(seat, "exousia"),
                       "dry-run": _boolean_word(seat, "dry-run")})
    return result


def _help(path: Path) -> None:
    result = _help_result(path)
    encode = dump_intent_projection if "exousia" in result else json.dumps
    print(encode(result))

def _slash_target(raw_path: str) -> Path | None:
    parts = tuple(part for part in raw_path.split("/") if part)
    if not parts or any(part in {".", ".."} for part in parts):
        return None
    path = ROOT
    for part in parts:
        if part not in _children(path):
            return None
        path /= part
    target = path / "index.py"
    if target.is_file():
        return target
    return path if "serve" in _index(path) else None


def _shelf_version() -> str:
    for candidate in (ROOT.parent / "VERSION", ROOT / "VERSION"):
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            continue
    # The content seat is read-only. The override permits isolated observations.
    git_dir = Path(os.environ.get("AGATHODAIMON_CONTENT_SEAT", "/opt/sbin/source")) / ".git"
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref: "):
            ref = head[5:]
            if not ref.startswith("refs/") or any(part in {"", ".", ".."} for part in ref.split("/")):
                return "unknown"
            try:
                head = (git_dir / ref).read_text(encoding="utf-8").strip()
            except FileNotFoundError:
                head = ""
                try:
                    with (git_dir / "packed-refs").open(encoding="utf-8") as packed:
                        for line in packed:
                            fields = line.split()
                            if len(fields) == 2 and fields[1] == ref:
                                head = fields[0]
                                break
                except (OSError, UnicodeError):
                    pass
        if re.fullmatch(r"[0-9a-fA-F]{40}", head):
            return "sha-" + head.lower()
    except (OSError, UnicodeError, ValueError):
        pass
    return "unknown"


def _fresh_envelope(band: str) -> dict:
    stamp = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    version = _shelf_version()
    return {"schema": "caduceus.staff.v1", "intent_id": "agathodaimon-" + band.replace("/", "-") + "-" + stamp,
            "transition": band, "origin_of_intent": "near", "version": version, "timestamp": stamp, "payload": {}}


_HAND_SECRET_NAMES = {"pin", "oldPin", "newPin", "key", "password", "passphrase", "token", "secret", "oldPassword", "newPassword", "currentPassword", "vaultPassword", "devicePasswords"}


def _hand_options(words: list[str]) -> dict:
    result = {}
    repeated = set()
    i = 0
    while i < len(words):
        word = words[i]
        if not word.startswith("--") or len(word) == 2:
            raise ValueError("expected a long option")
        name, equal, value = word[2:].partition("=")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name) or name in {"action", "op", "operation", "verb", "command", "mode", "args"} or name in _HAND_SECRET_NAMES:
            raise ValueError("invalid or forbidden long option")
        if not equal:
            if name == "dry-run" or i + 1 >= len(words) or words[i + 1].startswith("--"):
                value = "true"
            else:
                i += 1
                value = words[i]
        try:
            typed = json.loads(value, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))
            if isinstance(typed, str):
                typed = value
        except (ValueError, json.JSONDecodeError):
            typed = value
        if name in result:
            if name not in repeated:
                result[name] = [result[name]]
                repeated.add(name)
            result[name].append(typed)
        else:
            result[name] = typed
        i += 1
    return result


def _refuse_undeclared_hand_option(path: Path, options: dict) -> bool:
    if not options:
        return False
    seat = _intent_seat(path)
    payload = seat.get("payload") if seat is not None else None
    fields = payload.get("fields") if isinstance(payload, dict) else None
    if isinstance(fields, dict):
        for name in options:
            if name != "dry-run" and name not in fields:
                _front_answer("option-undeclared", "options", path, word=name,
                              observed_extra={"word": name})
                return True
    return False


def _contains_secret_name(value):
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if not _HAND_SECRET_NAMES.isdisjoint(item):
                return True
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


# The part names are checked against the seat when help is requested.
_CHORD_PART_NAMES = frozenset({"serve", "rescue", "finally", "ouroboros"})


def _chord_source(declaration: dict, seat: dict | None) -> dict:
    # A seated serve selects the whole definition, including absent parts.
    return seat if seat is not None and "serve" in seat else declaration


def _native_chord_value(value):
    # Intent seats keep JSON numbers as lexemes for help; the validator and
    # stage envelopes expect the same Python values as an index.json read.
    return json.loads(dump_intent_projection(value))


class _ChordError(ValueError):
    pass


def _references(value):
    if isinstance(value, dict):
        if "$ref" in value:
            if len(value) != 1 or not isinstance(value["$ref"], str):
                raise _ChordError("chord-ref-unresolved")
            yield value["$ref"]
        else:
            for child in value.values():
                yield from _references(child)
    elif isinstance(value, list):
        for child in value:
            yield from _references(child)


def _validate_chord(declaration: dict):
    serve = declaration.get("serve")
    rescue = declaration.get("rescue", [])
    final = declaration.get("finally", [])
    if not all(isinstance(stages, list) for stages in (serve, rescue, final)):
        raise _ChordError("chord-stage-invalid")
    ring = declaration.get("ouroboros")
    if "ouroboros" in declaration:
        if not isinstance(ring, dict) or not isinstance(ring.get("observe"), str):
            raise _ChordError("chord-stage-invalid")
        target = _slash_target(ring["observe"])
        if target is None or not target.is_file():
            raise _ChordError("chord-stage-invalid")
        arguments = ring.get("arguments")
        if not isinstance(arguments, dict):
            raise _ChordError("chord-stage-invalid")
        for name in ("deadline_seconds", "reobserve_deadline_seconds"):
            deadline = ring.get(name)
            if isinstance(deadline, bool) or not isinstance(deadline, int) or not 1 <= deadline <= 600:
                raise _ChordError("chord-stage-deadline-invalid")
        for ref in _references(arguments):
            parts = ref.split(".")
            if parts[-1] in _HAND_SECRET_NAMES:
                raise _ChordError("chord-ref-secret")
            if len(parts) < 3 or parts[:2] != ["request", "payload"] or not all(parts[2:]):
                raise _ChordError("chord-ref-unresolved")
    seen = {"observe"} if ring is not None else set()
    serve_ids = set()
    settles_declared = False
    for phase, stages in (("serve", serve), ("rescue", rescue), ("finally", final)):
        for stage in stages:
            if not isinstance(stage, dict):
                raise _ChordError("chord-stage-invalid")
            if "rust" in stage or "native" in stage:
                raise _ChordError("chord-stage-not-snake")
            sid, snake = stage.get("stage_id"), stage.get("snake")
            target = _slash_target(snake) if isinstance(snake, str) and snake else None
            if not isinstance(sid, str) or not sid or sid in seen or (ring is not None and sid == "reobserve") or target is None or not target.is_file():
                raise _ChordError("chord-stage-invalid")
            if not isinstance(stage.get("arguments", {}), dict) or not isinstance(stage.get("required", True), bool):
                raise _ChordError("chord-stage-invalid")
            if "settles_on" in stage:
                settles_on = stage["settles_on"]
                if (phase != "serve" or settles_declared or not isinstance(settles_on, str)
                        or re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", settles_on) is None):
                    raise _ChordError("chord-stage-invalid")
                settles_declared = True
            deps = stage.get("depends_on", [])
            if not isinstance(deps, list) or any(not isinstance(dep, str) or dep not in (serve_ids if phase == "finally" else seen) for dep in deps):
                raise _ChordError("chord-stage-invalid")
            if phase == "rescue":
                targets = stage.get("on_refusal_of")
                if not isinstance(targets, list) or not targets or any(not isinstance(target, str) or target not in serve_ids for target in targets):
                    raise _ChordError("chord-stage-invalid")
            deadline = stage.get("deadline_seconds")
            if deadline is not None and (isinstance(deadline, bool) or not isinstance(deadline, (int, float)) or not 1 <= deadline <= 600):
                raise _ChordError("chord-stage-deadline-invalid")
            for ref in _references(stage.get("arguments", {})):
                parts = ref.split(".")
                if parts[-1] in _HAND_SECRET_NAMES:
                    raise _ChordError("chord-ref-secret")
                if len(parts) >= 3 and parts[:2] == ["request", "payload"] and all(parts[2:]):
                    continue
                if len(parts) >= 4 and parts[0] == "stages" and parts[2] == "receipt" and parts[1] in seen and all(parts[3:]):
                    continue
                raise _ChordError("chord-ref-unresolved")
            seen.add(sid)
            if phase == "serve":
                serve_ids.add(sid)
    return serve, rescue, final


def _resolve_arguments(value, request, completed, allow_unrun=False):
    if isinstance(value, dict):
        if "$ref" in value:
            parts = value["$ref"].split(".")
            if parts[0] == "request":
                current = {"request": request}
            else:
                if allow_unrun and (parts[1] not in completed or completed[parts[1]]["outcome"] == "stage-skipped"):
                    return None
                current = {"stages": completed}
            for part in parts:
                if not isinstance(current, dict) or part not in current:
                    raise _ChordError("chord-ref-unresolved")
                current = current[part]
            return copy.deepcopy(current)
        return {key: _resolve_arguments(child, request, completed, allow_unrun) for key, child in value.items()}
    if isinstance(value, list):
        return [_resolve_arguments(child, request, completed, allow_unrun) for child in value]
    return value


def _stage_changed(receipt):
    values = [receipt.get(key) for key in ("changed", "mutationPerformed", "mutation_performed")]
    booleans = [value for value in values if isinstance(value, bool)]
    return any(booleans) if booleans else None


def _deed_target(routine_id):
    target = routine_id.replace("/", ".")
    return target if re.fullmatch(r"[A-Za-z0-9_.-]{1,48}", target) else "chord"


def _stage_word(row):
    if row["outcome"] == "stage-skipped":
        return "skipped"
    if row["outcome"] == "stage-refused":
        return "refused"
    receipt = row.get("receipt")
    changed = _stage_changed(receipt) if isinstance(receipt, dict) else None
    if changed is None:
        return "completed"
    return "changed" if changed else "kept"


def _stage_deed(routine_id, row, word, signal, duration_ms):
    from agathodaimon._deed import send
    send("sbin", row["stage_id"], word != "refused", target=_deed_target(routine_id),
         duration_ms=duration_ms,
         signal=signal or "operation-failed", outcome=word)


def _chord_deed(routine_id, rows, ok, changed, signal, started):
    from agathodaimon._deed import send
    word = ("refused" if not ok else "completed" if changed is None
            else "changed" if changed else "kept")
    stages = [[row["stage_id"], _stage_word(row)] for row in rows]
    return send("sbin", "chord", ok, target=_deed_target(routine_id),
                duration_ms=int((time.monotonic() - started) * 1000),
                signal=signal, outcome=word, stages=stages)


def _walk_chord(path: Path, envelope: dict) -> int:
    interrupted = [False]
    def mark_interrupted(signum, frame):
        interrupted[0] = True
    previous = {sig: signal_module.getsignal(sig) for sig in (signal_module.SIGTERM, signal_module.SIGINT)}
    try:
        for sig in previous:
            signal_module.signal(sig, mark_interrupted)
        return _walk_chord_inner(path, envelope, interrupted)
    finally:
        for sig, handler in previous.items():
            signal_module.signal(sig, handler)


def _walk_chord_inner(path: Path, envelope: dict, interrupted: list[bool]) -> int:
    started = time.monotonic()
    routine_id = path.relative_to(ROOT).as_posix()
    rows = []
    stage_durations = []
    stage_refusals = []
    completed = {}
    failed = None
    signal = "none"
    # Keep confirmed changes for the deed-failure guard even if the aggregate is unknown.
    changed = False
    change_known = True
    payload = envelope.get("payload")
    dry_run = isinstance(payload, dict) and payload.get("dry-run") is True

    def preflight_refusal(reason):
        if not dry_run:
            _chord_deed(routine_id, [], False, False, reason, started)

    from agathodaimon._envelope import _pin_bearing_exousia, _redact_declared, _redact_pin_carriers
    echoed = _envelope.echo_undeclared(envelope)
    request = json.dumps(_redact_declared(_redact_pin_carriers(echoed), _HAND_SECRET_NAMES), separators=(",", ":"))
    if _pin_bearing_exousia(envelope):
        preflight_refusal("chord-secret-carrier-refused")
        print(json.dumps({"schema": "caduceus.chord.receipt.v1", "ok": False, "routine_id": routine_id,
                          "request": request, "stages": [], "failedStage": None, "firstMissingSignal": "chord-secret-carrier-refused"}))
        return 1
    try:
        index = _index(path)
        declaration = _chord_source(index, _intent_seat(path))
        if declaration is not index:
            declaration = _native_chord_value({name: value for name, value in declaration.items()
                                               if name in _CHORD_PART_NAMES})
        serve, rescue, final = _validate_chord(declaration)
        ring = declaration.get("ouroboros")
    except (OSError, ValueError, _ChordError) as exc:
        reason = str(exc) if isinstance(exc, _ChordError) else "chord-stage-invalid"
        preflight_refusal(reason)
        print(json.dumps({"schema": "caduceus.chord.receipt.v1", "ok": False, "routine_id": routine_id,
                          "request": request, "stages": [], "failedStage": None, "firstMissingSignal": reason}))
        return 1
    if dry_run:
        ring_stages = ([{"stage_id": "observe", "snake": ring["observe"]}] if ring is not None else [])
        for stage in ring_stages + serve + rescue + final:
            target = _slash_target(stage["snake"])
            if target is not None and _declares_dry_run(target.parent, _index(target.parent)):
                continue
            # A seat-only claim gets the same refusal as the direct stop.
            # Keep the old aggregate signal when there is no affirmative seat.
            seat = _intent_seat(target.parent) if target is not None else None
            reason = ("agathodaimon-dry-run-undeclared" if _boolean_word(seat, "dry-run") is True
                      else "chord-dry-run-undeclared-stage")
            print(json.dumps({"schema": "caduceus.chord.receipt.v1", "ok": False, "routine_id": routine_id,
                              "request": request, "stages": [], "failedStage": None,
                              "firstMissingSignal": reason, "firstMissingField": stage["stage_id"]}))
            return 1
    blocked = False
    settled_by = None
    last_executed = None

    def consume_between_stages():
        nonlocal blocked, failed, signal, settled_by
        if not interrupted[0] or last_executed is None:
            return
        interrupted[0] = False
        previous_row, previous_phase = last_executed
        previous_row["outcome"] = "stage-refused"
        previous_row["firstMissingSignal"] = "chord-interrupted"
        if settled_by == previous_row["stage_id"]:
            settled_by = None
        if failed is None:
            failed, signal = previous_row["stage_id"], "chord-interrupted"
        if previous_phase == "serve" or (ring is not None and previous_phase == "observe"):
            blocked = True

    phases = [("serve", serve), ("rescue", rescue), ("finally", final)]
    if ring is not None:
        def ring_stage(sid, settle, deadline):
            return {"stage_id": sid, "snake": ring["observe"],
                    "arguments": {**ring["arguments"], "settle": settle}, "deadline_seconds": deadline}
        phases = [("observe", [ring_stage("observe", False, ring["deadline_seconds"])]),
                  ("serve", serve), ("rescue", rescue),
                  ("reobserve", [ring_stage("reobserve", True, ring["reobserve_deadline_seconds"])]),
                  ("finally", final)]
    for phase, stages in phases:
        for stage in stages:
            consume_between_stages()
            sid, band = stage["stage_id"], stage["snake"]
            stage_started = time.monotonic()
            stage_durations.append(0)
            stage_refusals.append(None)
            row = {"stage_id": sid, "transition": band, "outcome": "stage-skipped", "arguments": {}, "receipt": None}
            rows.append(row)
            if phase == "serve" and settled_by is not None and not blocked:
                row["skipped_by"] = "settled"
                completed[sid] = row
                stage_durations[-1] = int((time.monotonic() - stage_started) * 1000)
                continue
            rescue_untriggered = phase == "rescue" and (settled_by is not None or not any(
                completed.get(dep, {}).get("outcome") == "stage-refused" for dep in stage["on_refusal_of"]
            ))
            dependency_blocked = any(
                completed.get(dep, {}).get("outcome") != "stage-completed"
                and not (phase == "finally" and completed.get(dep, {}).get("firstMissingSignal") == "chord-interrupted")
                for dep in stage.get("depends_on", [])
            )
            if (phase == "serve" and blocked) or rescue_untriggered or dependency_blocked:
                completed[sid] = row
                stage_durations[-1] = int((time.monotonic() - stage_started) * 1000)
                continue
            refusal = None
            stage_target = None
            answered_stop = None
            printed_stop = False
            try:
                arguments = _resolve_arguments(stage.get("arguments", {}), envelope, completed, phase != "serve")
                row["arguments"] = arguments
                stage_envelope = copy.deepcopy(envelope)
                payload = stage_envelope.get("payload")
                stage_envelope["payload"] = {**(payload if isinstance(payload, dict) else {}), **arguments}
                stage_envelope["routine"] = {"request": _redact_declared(envelope, _HAND_SECRET_NAMES), "routine_id": routine_id,
                                             "stage": {"stage_id": sid, "arguments": _redact_declared(arguments, _HAND_SECRET_NAMES)}}
                stdout = _capture_output()
                before = time.monotonic()
                stage_target = _slash_target(band)
                if stage_target is None:
                    raise _ChordError("chord-stage-invocation-failed")
                if interrupted[0] and last_executed is not None:
                    consume_between_stages()
                    if phase == "serve" and blocked:
                        completed[sid] = row
                        stage_durations[-1] = int((time.monotonic() - stage_started) * 1000)
                        continue
                if interrupted[0] and phase == "reobserve":
                    interrupted[0] = False
                if interrupted[0]:
                    raise _ChordError("chord-interrupted")
                last_executed = (row, phase)
                with contextlib.redirect_stdout(stdout):
                    try:
                        code = _invoke_envelope(stage_target, stage_envelope)
                    except SystemExit as exc:
                        code = exc.code if isinstance(exc.code, int) else 1
                elapsed = time.monotonic() - before
                try:
                    receipt = json.loads(stdout.getvalue())
                    if not isinstance(receipt, dict):
                        raise ValueError("not an object")
                    answered_stop = receipt.get("stop")
                    printed_stop = "stop" in receipt
                    receipt = _stamp_receipt(receipt, band)
                    row["receipt"] = receipt
                except (ValueError, json.JSONDecodeError):
                    receipt = None
                    refusal = "chord-stage-receipt-invalid"
                if stage.get("deadline_seconds") is not None and elapsed > stage["deadline_seconds"]:
                    refusal = "chord-stage-deadline-exceeded"
                if refusal is None and isinstance(receipt, dict):
                    parts = band.split("/")
                    matches = (not printed_stop or
                               (isinstance(answered_stop, dict)
                                and answered_stop.get("noun") == ("/".join(parts[:-1]) if len(parts) > 1 else parts[0])
                                and answered_stop.get("verb") == (parts[-1] if len(parts) > 1 else "")))
                    if not matches:
                        refusal = "chord-stage-receipt-schema-mismatch"
                if phase not in ("observe", "reobserve"):
                    stage_changed = _stage_changed(receipt) if isinstance(receipt, dict) else None
                    change_known = change_known and stage_changed is not None
                    changed = changed or stage_changed is True
                if refusal is None and (code != 0 or receipt.get("ok") is False):
                    refusal = receipt.get("firstMissingSignal") or "chord-stage-refused"
                if phase == "observe" and refusal is None:
                    result = receipt.get("result")
                    diff = result.get("diff") if isinstance(result, dict) else None
                    empty = diff.get("empty") if isinstance(diff, dict) else None
                    if not isinstance(empty, bool):
                        refusal = "ouroboros-observe-shape-invalid"
                    elif empty is True:
                        settled_by = sid
            except _ChordError as exc:
                refusal = str(exc)
            except Exception:
                refusal = "chord-stage-invocation-failed"
            was_interrupted = interrupted[0]
            if was_interrupted:
                interrupted[0] = False
                refusal = "chord-interrupted"
                row["firstMissingSignal"] = refusal
                if phase == "observe" and settled_by == sid:
                    settled_by = None
            row["outcome"] = "stage-refused" if refusal else "stage-completed"
            if phase == "serve" and not refusal and "settles_on" in stage:
                value = row["receipt"]
                for part in stage["settles_on"].split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if value is True:
                    settled_by = sid
            stage_durations[-1] = int((time.monotonic() - stage_started) * 1000)
            stage_refusals[-1] = refusal
            if refusal and (was_interrupted or phase == "finally" or stage.get("required", True)) and failed is None:
                failed, signal = sid, refusal
            if refusal and phase in ("serve", "observe") and (was_interrupted or stage.get("required", True)):
                blocked = True
            completed[sid] = row
            last_executed = (row, phase)
    consume_between_stages()
    if not dry_run:
        for row, duration_ms, refusal in zip(rows, stage_durations, stage_refusals):
            word = _stage_word(row)
            if word in ("changed", "refused"):
                _stage_deed(routine_id, row, word,
                            row.get("firstMissingSignal") or refusal, duration_ms)
    serve_offset = 1 if ring is not None else 0
    final_offset = serve_offset + len(serve) + len(rescue)
    ok = (failed is None and
          all(not stage.get("required", True) or row["outcome"] == "stage-completed"
              or (row["outcome"] == "stage-skipped" and row.get("skipped_by") == "settled")
              for stage, row in zip(serve, rows[serve_offset:serve_offset + len(serve)])) and
          all(row["outcome"] == "stage-completed" for row in rows[final_offset:]))
    if not dry_run and (not ok or changed):
        try:
            logged = _chord_deed(routine_id, rows, ok,
                                 changed if changed or change_known else None, signal, started)
        except (OSError, ValueError):
            logged = False
        if not logged and changed:
            ok = False
            if failed is None:
                signal = "chord-deed-log-unavailable"
    for row in rows:
        row["arguments"] = _redact_declared(row["arguments"], _HAND_SECRET_NAMES)
        if isinstance(row["receipt"], dict):
            row["receipt"] = _redact_declared({key: value for key, value in row["receipt"].items()
                                               if key not in {"raw_envelope", "envelope"}}, _HAND_SECRET_NAMES)
    answer = {"schema": "caduceus.chord.receipt.v1", "ok": ok, "routine_id": routine_id,
              "request": request, "stages": rows, "failedStage": failed, "firstMissingSignal": signal}
    if change_known or changed:
        answer["changed"] = changed
    if settled_by is not None:
        answer["settledBy"] = settled_by
    print(json.dumps(answer, separators=(",", ":")))
    return 0 if ok else 1


def _dry_run_admits(path: Path, envelope: dict | None, argv: list[str] | None = None) -> bool:
    global _front_dry_run
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    args = payload.get("args") if isinstance(payload, dict) else None
    candidates = (args if isinstance(args, list) else []) + (argv if isinstance(argv, list) else [])
    _front_dry_run = _front_dry_run or (isinstance(payload, dict) and payload.get("dry-run") is True) or any(
        arg in ("--dry-run", "--dry-run=true") for arg in candidates if isinstance(arg, str)
    )
    if not isinstance(payload, dict) or "dry-run" not in payload:
        args = payload.get("args") if isinstance(payload, dict) else None
        candidates = (args if isinstance(args, list) else []) + (argv if isinstance(argv, list) else [])
        if not any(
            isinstance(arg, str) and (arg == "--dry-run" or arg.startswith("--dry-run="))
            for arg in candidates
        ):
            return True
        stop = path if path.is_dir() else path.parent
        declaration = _index(stop)
        declared = _declares_dry_run(stop, declaration)
        if declared and declaration.get("hand") != "envelope":
            return True
        signal = ("agathodaimon-dry-run-invalid" if declared
                  else "agathodaimon-dry-run-undeclared")
        _front_answer(signal, "dry-run", path, error=signal)
        return False
    stop = path if path.is_dir() else path.parent
    declaration = _index(stop)
    if (path.is_dir() and "serve" in declaration and payload["dry-run"] is True
            and _intent_seat(stop) is None):
        return True
    if not _declares_dry_run(stop, declaration):
        signal = "agathodaimon-dry-run-undeclared"
    elif not isinstance(payload["dry-run"], bool):
        signal = "agathodaimon-dry-run-invalid"
    else:
        return True
    _front_answer(signal, "dry-run", path, error=signal)
    return False


def _dry_run_argv(envelope: dict | None, argv: list[str] | None) -> list[str] | None:
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    if not isinstance(payload, dict) or "dry-run" not in payload:
        return argv
    if argv is None:
        args = payload.get("args")
        argv = list(args) if isinstance(args, list) and all(isinstance(arg, str) for arg in args) else []
    else:
        argv = list(argv)
    argv = [arg for arg in argv if arg not in ("--dry-run=true", "--dry-run=false")]
    if payload["dry-run"] and "--dry-run" not in argv:
        argv.append("--dry-run")
    return argv


def _stop_has_no_act(path: Path, envelope: dict | None = None) -> int:
    answer = {"path": path.relative_to(ROOT).as_posix(), "ok": False,
              "firstMissingSignal": "agathodaimon-stop-has-no-act", "mutationPerformed": False}
    if envelope is not None:
        answer["envelope"] = _envelope.echo_undeclared(envelope)
    print(json.dumps(answer))
    return 2


def _stop_raised(exc: Exception, code: int = 1) -> int:
    # An exception does not tell us whether the stop had already acted.
    print(json.dumps({"ok": False, "firstMissingSignal": "agathodaimon-stop-raised",
                      "exceptionType": type(exc).__name__}))
    return code


def _invoke_envelope(path: Path, envelope: dict, raw_envelope: str | None = None, argv: list[str] | None = None) -> int:
    if not _dry_run_admits(path, envelope, argv):
        return 2
    if path.is_dir():
        return _walk_chord(path, envelope)
    if _index(path.parent).get("hand") == "envelope":
        original_stdin = sys.stdin
        output = _capture_output()
        try:
            sys.stdin = _EnvelopeStdin(raw_envelope if raw_envelope is not None else json.dumps(envelope))
            with contextlib.redirect_stdout(output):
                with _load_trace.span("agathodaimon.staff.import", source_state="dynamic-module"):
                    mod = _load(path)
                fn = getattr(mod, "main", None)
                code = None if fn is None else int(fn([]) or 0)
        except SystemExit:
            print(json.dumps({"ok": False,
                              "error": "agathodaimon-envelope-invocation-failed",
                              "firstMissingSignal": "agathodaimon-envelope-invocation-failed"}, separators=(",", ":")))
            return 2
        except Exception as exc:
            return _stop_raised(exc, 2)
        finally:
            sys.stdin = original_stdin
        if code is None:
            return _stop_has_no_act(path.parent, envelope)
        print(output.getvalue(), end="")
        return code
    argv = _dry_run_argv(envelope, argv)
    original_stdin = sys.stdin
    try:
        with _load_trace.span("agathodaimon.staff.import", source_state="dynamic-module"):
            mod = _load(path)
        fn = getattr(mod, "main", None)
        if fn is None:
            return _stop_has_no_act(path.parent, envelope)
        sys.stdin = _EnvelopeStdin(raw_envelope if raw_envelope is not None else json.dumps(envelope))
        if argv is not None:
            try:
                return int(fn(list(argv)) or 0)
            except TypeError as exc:
                if "positional argument" not in str(exc) and "positional arguments" not in str(exc):
                    raise
                return int(fn() or 0)
        payload = envelope.get("payload")
        args = payload.get("args") if isinstance(payload, dict) else None
        if isinstance(args, list) and all(isinstance(arg, str) for arg in args):
            return int(fn(list(args)) or 0)
        try:
            return int(fn([]) or 0)
        except SystemExit:
            transition = envelope.get("transition")
            if not isinstance(transition, str):
                raise
            command = transition.rstrip("/").rsplit("/", 1)[-1]
            return int(fn([command]) or 0)
    except Exception as exc:
        return _stop_raised(exc)
    finally:
        sys.stdin = original_stdin

_CROSSING_SCHEMA = "appliance.crossings.v1"
_CROSSING_PART = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
_CROSSING_ROUTE_SEGMENT = r"(?:[a-z0-9][a-z0-9_.-]*|:[a-z][a-z0-9_]*)"
_CROSSING_API_ROUTE = re.compile(
    rf"^/api/v1/{_CROSSING_ROUTE_SEGMENT}(?:/{_CROSSING_ROUTE_SEGMENT})*$"
)
_CROSSING_ADMIN_ROUTE_SEGMENT = rf"(?:{_CROSSING_ROUTE_SEGMENT}|[{{][a-z][a-z0-9_]*[}}])"
_CROSSING_ADMIN_API_ROUTE = re.compile(
    rf"^(?:POST|PUT|PATCH|DELETE) /api/v1/{_CROSSING_ADMIN_ROUTE_SEGMENT}(?:/{_CROSSING_ADMIN_ROUTE_SEGMENT})*$"
)
_CROSSING_JSON_LIMIT = 1024 * 1024


def _read_json_nofollow(path: Path):
    """Read one bounded regular JSON file without following path symlinks."""
    parts = path.parts
    if not path.is_absolute() or len(parts) < 2 or any(part in {".", ".."} for part in parts):
        raise OSError("unsafe JSON path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    directory_fd = os.open("/", directory_flags)
    file_fd = None
    try:
        for part in parts[1:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
    finally:
        os.close(directory_fd)
    try:
        metadata = os.fstat(file_fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _CROSSING_JSON_LIMIT:
            raise OSError("JSON source is not a bounded regular file")
        raw = bytearray()
        while len(raw) <= _CROSSING_JSON_LIMIT:
            block = os.read(file_fd, min(65536, _CROSSING_JSON_LIMIT + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        if len(raw) > _CROSSING_JSON_LIMIT:
            raise OSError("JSON source exceeds size limit")
        return json.loads(raw.decode("utf-8"))
    finally:
        os.close(file_fd)


def _profile_for_crossing() -> tuple[str, bool]:
    try:
        profile_path = appliance_runtime_path("profile")
    except ValueError:
        return "unknown", False
    try:
        value = _read_json_nofollow(profile_path)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return "specula", True
    if not isinstance(value, dict):
        return "specula", True
    profile = normalize_profile(value.get("profile"))
    if profile in ("homeserver", "homesi", "homeconsole", "hometv"):
        return profile, True
    return "specula", True


def _crossing_publication(
    profile: str,
) -> tuple[set[str], set[tuple[str, str]], set[str], set[tuple[str, str]], set[str]] | None:
    seat_profile = profile
    try:
        value = _read_json_nofollow(ROOT / "crossings" / f"{profile}.json")
    except FileNotFoundError:
        if profile == "specula":
            return None
        try:
            value = _read_json_nofollow(ROOT / "crossings" / "specula.json")
            seat_profile = "specula"
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            return None
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(value, dict) or value.get("schema") != _CROSSING_SCHEMA or value.get("profile") != seat_profile:
        return None
    bands = value.get("bands")
    verbs = value.get("verbs")
    if not isinstance(bands, list) or not isinstance(verbs, list):
        return None
    clean_bands: set[str] = set()
    for band in bands:
        if (
            not isinstance(band, str)
            or not band
            or band.startswith("/")
            or band.endswith("/")
            or any(not _CROSSING_PART.fullmatch(part) for part in band.split("/"))
        ):
            return None
        if band.split("/", 1)[0] == "lib":
            return None
        clean_bands.add(band)
    clean_verbs: set[tuple[str, str]] = set()
    for pair in verbs:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(part, str) and _CROSSING_PART.fullmatch(part) for part in pair)
        ):
            return None
        if pair[0] == "lib":
            return None
        clean_verbs.add((pair[0], pair[1]))
    published_routes = value.get("routes")
    if not isinstance(published_routes, list):
        return None
    clean_routes: set[str] = set()
    for route in published_routes:
        if not isinstance(route, str) or _CROSSING_API_ROUTE.fullmatch(route) is None:
            return None
        clean_routes.add(route)

    administrative = value.get("administrative")
    if not isinstance(administrative, dict) or set(administrative) != {"bands", "verbs", "routes"}:
        return None
    admin_bands = administrative.get("bands")
    admin_verbs = administrative.get("verbs")
    admin_routes = administrative.get("routes")
    if not isinstance(admin_bands, list) or not isinstance(admin_verbs, list) or not isinstance(admin_routes, list):
        return None

    clean_admin_bands: set[str] = set()
    for band in admin_bands:
        if (
            not isinstance(band, str)
            or not band
            or band.startswith("/")
            or band.endswith("/")
            or any(not _CROSSING_PART.fullmatch(part) for part in band.split("/"))
            or band.split("/", 1)[0] == "lib"
            or band not in clean_bands
        ):
            return None
        clean_admin_bands.add(band)

    clean_admin_verbs: set[tuple[str, str]] = set()
    for pair in admin_verbs:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(part, str) and _CROSSING_PART.fullmatch(part) for part in pair)
            or pair[0] == "lib"
        ):
            return None
        verb = (pair[0], pair[1])
        if verb not in clean_verbs:
            return None
        clean_admin_verbs.add(verb)

    clean_admin_routes: set[str] = set()
    for route in admin_routes:
        if not isinstance(route, str):
            return None
        if _CROSSING_API_ROUTE.fullmatch(route) is not None:
            if route not in clean_routes:
                return None
        elif _CROSSING_ADMIN_API_ROUTE.fullmatch(route) is None:
            return None
        clean_admin_routes.add(route)
    return clean_bands, clean_verbs, clean_admin_bands, clean_admin_verbs, clean_admin_routes


def _crossing_request(args: list[str]) -> tuple[str, str | tuple[str, str] | None, str, bool]:
    """Classify only the staff line's exact band or noun-verb forms."""
    if args and "/" in args[0]:
        raw = args[0]
        nonempty = [part for part in raw.split("/") if part]
        first_is_lib = bool(nonempty and nonempty[0] == "lib")
        canonical = (
            not raw.startswith("/")
            and not raw.endswith("/")
            and all(_CROSSING_PART.fullmatch(part) for part in raw.split("/"))
        )
        if not canonical:
            return "invalid", None, raw, first_is_lib
        if len(args) not in {1, 2} or (len(args) == 2 and not args[1].lstrip().startswith("{")):
            return "invalid", None, raw, first_is_lib
        return "band", raw, raw, first_is_lib
    if len(args) == 2 and all(_CROSSING_PART.fullmatch(part) for part in args):
        return "verb", (args[0], args[1]), f"{args[0]} {args[1]}", args[0] == "lib"
    if len(args) == 1 and _CROSSING_PART.fullmatch(args[0]):
        return "invalid", None, args[0], args[0] == "lib"
    if args == ["storage", "backup", "forgejo", "credential"]:
        return "band", "storage/backup/forgejo/credential", "storage/backup/forgejo/credential", False
    return "invalid", None, "invalid-request", bool(args and args[0] == "lib")


def _crossing_resolved_target(args: list[str]) -> str | None:
    """Resolve a legacy noun-verb pair through the same declared aliases as main."""
    if len(args) != 2 or not all(_CROSSING_PART.fullmatch(part) for part in args):
        return None
    service_alias = args[0] == "service" and args[1] in SERVICE_ALIASES
    alias = SERVICE_ALIASES[args[1]] if service_alias else ALIASES.get(args[0], (args[0],))
    remainder = [] if service_alias else args[1:]
    path = ROOT
    try:
        for part in alias:
            if part not in _children(path):
                return None
            path /= part
        while remainder and remainder[0] in _children(path):
            path /= remainder.pop(0)
    except (ValueError, OSError, json.JSONDecodeError):
        return None
    if remainder:
        return None
    return path.relative_to(ROOT).as_posix()


def _lit_children(path: Path) -> list[str]:
    """Project declared forks only when they lead to a published callable."""
    profile, profile_ok = _profile_for_crossing()
    publication = _crossing_publication(profile) if profile_ok else None
    if publication is None:
        return []
    bands, verbs, _, _, _ = publication
    targets = {band for band in bands if _slash_target(band) is not None}
    for pair in verbs:
        target = _crossing_resolved_target(list(pair))
        if target and _slash_target(target) is not None:
            targets.add(target)
    prefix = path.relative_to(ROOT).parts
    return [child for child in _children(path)
            if child != "lib" and any(
                tuple(target.split("/"))[:len(prefix) + 1] == (*prefix, child)
                for target in targets)]


def _refuse_crossing(profile: str, requested: str) -> int:
    resolved = False
    try:
        parts = requested.split()
        if len(parts) == 2:
            resolved = _crossing_resolved_target(parts) is not None
        elif len(parts) == 1:
            cursor = ROOT
            segments = parts[0].split("/")
            if all(segments):
                for segment in segments:
                    if segment not in _children(cursor):
                        break
                    cursor /= segment
                else:
                    resolved = True
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    _front_answer("agathodaimon-band-not-published", "crossing",
                  profile=profile, requested=requested if resolved else "<not-a-path>")
    return 1


def _admit_caduceus_crossing(args: list[str]) -> bool:
    # Both warm and cold crossings enter here exactly once.
    if _refuse_unlit_gateway_stop(args):
        return False
    profile, profile_ok = _profile_for_crossing()
    form, request_key, requested, first_is_lib = _crossing_request(args)
    resolved_target = _crossing_resolved_target(args) if form == "verb" else None
    resolved_is_lib = bool(resolved_target and resolved_target.split("/", 1)[0] == "lib")
    publication = _crossing_publication(profile) if profile_ok else None
    if not profile_ok or publication is None or first_is_lib or resolved_is_lib:
        _refuse_crossing(profile, requested)
        return False
    bands, verbs, _admin_bands, _admin_verbs, _admin_routes = publication
    published_verb_targets = {
        target
        for pair in verbs
        if (target := _crossing_resolved_target(list(pair))) is not None
    }
    admitted = (
        isinstance(request_key, str) and form == "band" and request_key in bands
    ) or (
        form == "verb"
        and resolved_target is not None
        and resolved_target in published_verb_targets
    )
    if not admitted:
        _refuse_crossing(profile, requested)
        return False
    return True


def _pin_required() -> bool | str:
    try:
        value = _read_json_nofollow(appliance_runtime_path("config"))
    except FileNotFoundError:
        return False
    except (OSError, UnicodeError, ValueError, RecursionError):
        return "untrusted"
    global_config = value.get("global") if isinstance(value, dict) else None
    admin = global_config.get("admin") if isinstance(global_config, dict) else None
    if not isinstance(admin, dict) or "pin_required" not in admin:
        return False
    required = admin["pin_required"]
    return required if isinstance(required, bool) else "untrusted"


def _take_envelope_pin(value: object) -> tuple[bool, object]:
    """Remove PIN carriers; the redaction marker protects echoes, not admission."""
    from agathodaimon._envelope import _REDACTED_PIN, mark_gate_pin_present

    if not isinstance(value, dict):
        return False, None
    found = False
    pin = None
    for container in (value.get("payload"), value):
        if not isinstance(container, dict):
            continue
        flags = container.get("flags")
        exousia = flags.get("exousia") if isinstance(flags, dict) else None
        if isinstance(exousia, dict) and "pin" in exousia:
            candidate = exousia.pop("pin")
            if candidate == _REDACTED_PIN:
                mark_gate_pin_present(True)
            elif not found:
                found, pin = True, candidate
    return found, pin


def _argv_envelope_has_pin(args: list[str]) -> bool:
    for argument in args:
        if not isinstance(argument, str) or not argument.lstrip().startswith("{"):
            continue
        try:
            envelope = json.loads(argument)
        except (TypeError, ValueError, RecursionError):
            continue
        found, _pin = _take_envelope_pin(envelope)
        if found:
            return True
    return False


def _capture_piped_envelope() -> tuple[dict | None, bool, object]:
    """Buffer piped stdin once, scrub a PIN, then restore the consumer stream."""
    try:
        if sys.stdin.isatty():
            return None, False, None
        raw = sys.stdin.read()
    except (AttributeError, OSError, UnicodeError):
        return None, False, None
    envelope = None
    pin_present = False
    pin = None
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        parsed = None
    except (ValueError, RecursionError):
        raise ValueError("invalid-envelope-json") from None
    if isinstance(parsed, dict):
        envelope, unwrapped = _unwrap_receipt(parsed)
        pin_present, pin = _take_envelope_pin(envelope)
        if pin_present or unwrapped or _envelope.sensitive_echo():
            raw = json.dumps(envelope, separators=(",", ":"))
    sys.stdin = _EnvelopeStdin(raw)
    return envelope, pin_present, pin


def _cli_target(args: list[str]) -> tuple[str | None, list[str]]:
    """Resolve slash, noun/verb, and declared service aliases to one band path."""
    if not args:
        return None, []
    if "/" in args[0]:
        raw = args[0]
        if (
            raw.startswith("/")
            or raw.endswith("/")
            or not all(_CROSSING_PART.fullmatch(part) for part in raw.split("/"))
            or len(args) not in {1, 2}
            or (len(args) == 2 and not args[1].lstrip().startswith("{"))
        ):
            return None, []
        return raw, []
    service_alias = args[0] == "service" and len(args) > 1 and args[1] in SERVICE_ALIASES
    alias = SERVICE_ALIASES[args[1]] if service_alias else ALIASES.get(args[0], (args[0],))
    remainder = args[2:] if service_alias else args[1:]
    path = ROOT
    try:
        for part in alias:
            if part not in _children(path):
                return None, []
            path /= part
        while remainder and remainder[0] in _children(path):
            path /= remainder.pop(0)
    except (OSError, json.JSONDecodeError, ValueError):
        return None, []
    return path.relative_to(ROOT).as_posix(), remainder


def _refuse_undeclared_hand_option_before_argv_guard(args: list[str]) -> bool:
    """Check parsed hand options before a JSON-shaped value is treated as an envelope."""
    try:
        target, words = _cli_target(args)
        if target is None or not words or not words[0].startswith("--"):
            return False
        path = ROOT / target
        if not (path / "index.py").is_file():
            return False
        options = _hand_options(words)
    except (OSError, TypeError, ValueError, RecursionError):
        return False
    return _refuse_undeclared_hand_option(path, options)


def _unlit_family_stop(args: list[str], family: str) -> Path | None:
    """Find a requested stop whose own feature requires the family and is unlit."""
    if not args or args[0].startswith("--"):
        return None
    slash = "/" in args[0]
    try:
        if slash:
            if len(args) > 2 or args[1:] == ["--help"]:
                return None
            target = _slash_target(args[0])
            if target is None:
                return None
            path = target.parent if target.is_file() else target
            remainder = []
        else:
            band, remainder = _cli_target(args)
            if band is None or remainder == ["--help"]:
                return None
            path = ROOT / band
        declaration = _index(path)
        if not isinstance(declaration, dict):
            return None
        has_index = (path / "index.py").is_file()
        if not has_index and "serve" not in declaration:
            return None
        sclerite = declaration.get("sclerite")
        feature = sclerite.get("name") if isinstance(sclerite, dict) else None
        if not isinstance(feature, str):
            return None
        profile, profile_ok = _profile_for_crossing()
        if not profile_ok or profile == "specula":
            return None
        tree = _load_feature_tree()
        features = tree["features"]
        if feature not in features:
            return None
        pending, visited = [feature], set()
        while pending:
            name = pending.pop()
            if name == family:
                break
            if name not in visited:
                visited.add(name)
                pending.extend(features[name]["requires"])
        else:
            return None
        if feature in _resolve_profile(profile, tree):
            return None
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        # An unreadable declaration is not evidence that the feature is unlit.
        return None
    if not slash and not remainder and has_index and declaration.get("children"):
        # A fused noun without an act request still lists its children. On
        # empty stdin there is nothing to consume; otherwise we answer here.
        try:
            if sys.stdin.isatty() or not sys.stdin.read(1):
                return None
        except (AttributeError, OSError, UnicodeError):
            return None
    return path


def _refuse_unlit_gateway_stop(args: list[str]) -> bool:
    path = _unlit_family_stop(args, "gateway")
    if path is None:
        return False
    _front_answer("not-the-gateway", "profile-feature", path)
    return True


def _transmission_keys_json_argv(args: list[str]) -> bool:
    try:
        target, _remainder = _cli_target(list(args))
    except Exception:
        return False
    names = {
        "network/transmission-service-keys/read-which-transmission-service-keys-are-present-without-their-values",
        "network/transmission-service-keys/set-the-username-and-password-of-a-transmission-service-other-than-the-daemon",
        "network/transmission-service-keys/rotate-the-transmission-daemon-login-password-to-a-newly-generated-one",
    }
    named = target in names or bool(args and args[0] in names)
    return (target == "transmission/keys" or named) and any(
        isinstance(argument, str) and argument.lstrip().startswith("{")
        for argument in args[1:]
    ) or named and any(argument == "--username" or argument.startswith("--username=") for argument in args[1:] if isinstance(argument, str))


def _administrative_target(target: str, publication) -> bool:
    if publication is None:
        return False
    _bands, _verbs, admin_bands, admin_verbs, _routes = publication
    targets = {
        resolved
        for pair in admin_verbs
        if (resolved := _crossing_resolved_target(list(pair))) is not None
    }
    return any(
        target == published or target.startswith(published + "/")
        for published in admin_bands | targets
    )


def _declares_administrative_band(target: str) -> bool:
    try:
        declaration = _index(ROOT / target)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return False
    sclerite = declaration.get("sclerite") if isinstance(declaration, dict) else None
    features = sclerite.get("features") if isinstance(sclerite, dict) else None
    if not isinstance(features, dict):
        return False
    for feature in features.values():
        administrative = feature.get("administrative") if isinstance(feature, dict) else None
        if isinstance(administrative, dict) and administrative.get("band") is True:
            return True
    return False


def _administrative_candidate(target: str | None) -> bool:
    if target is None:
        return False
    candidates = {
            "local-ai/slot",
            "appliance/sudo-passwordless",
            "storage/nas/attach",
            "storage/nas/detach",
            "storage/nas/setup",
            "storage/vault/open",
            "storage/vault/policy",
            "transmission/keys",
        }
    return (
        target in candidates
        or any(target.startswith(candidate + "/") for candidate in candidates)
        or target.startswith("settings/")
        or target in {"exousia/change", "exousia/reset-default"}
        or _declares_administrative_band(target)
    )


def _envelope_operation(envelope: dict | None, remainder: list[str]) -> str | None:
    if remainder:
        if remainder[0] == "whitelist" and len(remainder) > 1:
            return f"whitelist {remainder[1]}"
        if remainder[0] in {"resolver", "device-name", "alias"} and len(remainder) > 1:
            return remainder[1].lower()
        return remainder[0].lower()
    if not isinstance(envelope, dict):
        return None
    payload = envelope.get("payload")
    containers = [payload, envelope]
    for container in containers:
        if not isinstance(container, dict):
            continue
        metadata = container.get("metadata")
        if isinstance(metadata, dict):
            containers.append(metadata)
        for key in ("action", "op", "operation", "verb"):
            value = container.get(key)
            if isinstance(value, str) and value:
                return value.lower()
    transition = envelope.get("transition")
    if isinstance(transition, str) and transition:
        parts = [part for part in re.split(r"[./:]", transition) if part]
        if parts:
            return parts[-1].lower()
    return None


def _display_startup_reapplication_without_pin(
    target: str, remainder: list[str], envelope: dict | None,
) -> bool:
    flat_apply = target == "settings/display" and remainder == ["apply"]
    split_apply = target == "settings/display/apply" and not remainder
    if not (flat_apply or split_apply) or envelope is not None:
        return False
    try:
        module = _load(ROOT / "settings" / "display" / "_acts.py")
        allowed = getattr(module, "startup_apply_allowed", None)
        return bool(callable(allowed) and allowed())
    except Exception:
        return False


def _admin_mutation_request(target: str, remainder: list[str], envelope: dict | None) -> bool:
    if target == "local-ai/slot":
        # The systemd launcher reads config and must remain noninteractive.
        # All other actions (including malformed ones) retain the PIN gate.
        try:
            module = _load(ROOT / "local-ai" / "slot" / "index.py")
            return module.select_action(envelope=envelope, argv=remainder) != "run"
        except Exception:
            return True
    if target == "transmission/keys":
        try:
            module = _load(ROOT / "transmission" / "keys" / "index.py")
            action = module.select_action(envelope=envelope, argv=remainder)
        except Exception:
            return True
        return action in {"replace", "rotate"}
    operation = _envelope_operation(envelope, remainder)
    if _display_startup_reapplication_without_pin(target, remainder, envelope):
        return False
    if target == "appliance/sudo-passwordless":
        return operation not in {"read", "status", "get"}
    return True


def _prompt_administrative_pin() -> tuple[bool, str | None]:
    try:
        tty_fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
    except OSError:
        return False, None
    os.close(tty_fd)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return True, getpass.getpass("Appliance PIN: ")
    except (EOFError, OSError, getpass.GetPassWarning):
        return False, None


def _verify_administrative_pin(pin: object) -> bool:
    if not isinstance(pin, str):
        return False
    try:
        module = _load(ROOT / "lib" / "sacred_credential" / "index.py")
        verify = getattr(module, "verify_and_derive_caduceus", None)
        if not callable(verify):
            return False
        derived = verify(pin)
        close = getattr(derived, "close", None)
        if callable(close):
            close()
        return True
    except Exception:
        return False


def _refuse_administrative(signal: str) -> int:
    _front_answer(signal, "administrative-pin", sensitive=True)
    return 1


def _administrative_pin_admits(
    target: str | None,
    remainder: list[str],
    envelope: dict | None,
    pin_required: bool | str,
    caduceus_root: bool,
    pin_present: bool,
    pin: object,
    publication,
    startup_unenveloped: bool = False,
) -> bool:
    if not pin_required or caduceus_root or target is None:
        return True
    startup_envelope = None if startup_unenveloped else envelope
    if _display_startup_reapplication_without_pin(target, remainder, startup_envelope):
        return True
    if target in {"local-ai/slot", "transmission/keys",
                  "appliance/sudo-passwordless"}:
        if not _admin_mutation_request(target, remainder, envelope):
            return True
    if _boolean_word(_intent_seat(ROOT / target), "exousia") is False:
        return True
    if pin_required == "untrusted":
        _refuse_administrative("exousia-config-unreadable")
        return False
    if not pin_present:
        tty_available, pin = _prompt_administrative_pin()
        if not tty_available:
            # A failed prompt is not necessarily an absent controlling terminal.
            try:
                tty_fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
            except OSError:
                if os.geteuid() == 0 and _crossing_peer.get() is None:
                    return True
            else:
                os.close(tty_fd)
            _refuse_administrative("exousia-pin-required")
            return False
    if not _verify_administrative_pin(pin):
        pin = None
        _refuse_administrative("exousia-pin-wrong")
        return False
    pin = None
    return True


def _trace_operation(target: str | None, remainder: list[str]) -> str:
    """Name only declared static staff loci; never copy argv or payload values."""
    return "agathodaimon.staff.cli.operation"


def _unplaced(words: list[str], kind: str) -> str:
    def noun(segment: str) -> bool:
        return 1 <= len(segment) <= 128 and all(
            char.isalpha() or char.isdigit() or char in "-_" for char in segment
        )

    def echoable(word: str) -> bool:
        return all(noun(segment) for segment in word.split("/")) if kind != "noun" else noun(word)

    return " ".join(words) if all(echoable(word) for word in words) else f"<not-a-{kind}>"


def _front_answer(signal: str, step: str, path: Path | None = None,
                  word: str | None = None, observed_extra=None,
                  sensitive: bool = False, **extra) -> None:
    """Answer a front-door miss without copying payload or option values."""
    walked = []
    cursor = ROOT
    stopped = word
    try:
        if path is not None:
            cursor = path.parent if path.is_file() else path
            walked = list(cursor.relative_to(ROOT).parts)
        elif _front_args:
            first = _front_args[0]
            parts = (first.split("/") if "/" in first else
                     list(ALIASES.get(first, (first,))) + _front_args[1:])
            for part in parts:
                if part not in _children(cursor):
                    stopped = part
                    break
                cursor /= part
                walked.append(part)
        children = _lit_children(cursor)
        resolved = (cursor / "index.py").is_file() or "serve" in _index(cursor)
        help_result = _help_result(cursor) if resolved else {}
        fields = help_result.get("payload_fields")
    except (OSError, ValueError, TypeError, SyntaxError, RecursionError):
        children, fields, resolved, help_result = [], None, False, {}
    words = []
    depth = 0
    aligned = True
    option_value = False
    for index, item in enumerate(_front_args):
        if not isinstance(item, str):
            words.append("<not-a-word>")
            aligned = False
            continue
        if item.startswith("--") or option_value:
            words.append("<not-a-option>" if item.startswith("--") else "<not-a-value>")
            option_value = item.startswith("--") and "=" not in item
            aligned = False
            continue
        kind = "path" if index == 0 and "/" in item else "noun"
        segments = item.split("/") if kind == "path" else [item]
        placed = (aligned and all(segments) and
                  walked[depth:depth + len(segments)] == segments)
        if placed:
            words.append(item)
            depth += len(segments)
        else:
            words.append(f"<not-a-{kind}>")
            aligned = False
        option_value = False
    nearest = None
    if isinstance(stopped, str):
        matches = difflib.get_close_matches(stopped, children, n=1)
        nearest = matches[0] if matches else None
    noun = "/".join(walked[:-1] if resolved and len(walked) > 1 else walked)
    verb = walked[-1] if resolved and len(walked) > 1 else ""
    observed = {"words": words, "walked": walked, "stopped_at": step}
    if observed_extra:
        observed.update(observed_extra)
    choices = {"children": children, "nearest": nearest}
    if fields is not None:
        choices["payload_fields"] = fields
    result = {"schema": "caduceus.staff.receipt.v1", "ok": False,
              "firstMissingSignal": signal, "mutationPerformed": False,
              "stop": {"noun": noun, "verb": verb}, "observed": observed,
              "could_change_to": choices, "attempt": {"attempted": False, "step": step},
              "final_receipt": {"ok": False, "firstMissingSignal": signal}}
    command = "python3 " + shlex.quote(str(ROOT / "cli.py"))
    result["next_commands"] = [
        " ".join([command, *(shlex.quote(part) for part in walked), shlex.quote(child), "--help"])
        for child in children
    ] or [" ".join([command, *(shlex.quote(part) for part in walked), "--help"])
          if resolved else command + " --help"]
    result.update(extra)
    if _stamp_seat is not None:
        result["seat"] = _stamp_seat
    encode = dump_intent_projection if "exousia" in help_result else json.dumps
    print(encode(result, separators=(",", ":")))


def _unwrap_receipt(value):
    if isinstance(value, dict) and value.get("schema") == "caduceus.staff.receipt.v1":
        carried = value.get("envelope")
        if not isinstance(carried, dict) or carried.get("schema") != "caduceus.staff.v1":
            raise ValueError("receipt-carries-no-request")
        return carried, True
    return value, False


class CrossingOutputLimit(BaseException):
    """A stop exceeded the crossing's byte budget, not a stop exception."""


class _BoundedText(StringIO):
    def __init__(self, limit):
        super().__init__()
        self._limit = limit
        self._size = 0

    def write(self, text):
        size = len(text.encode("utf-8"))
        if self._size + size > self._limit:
            raise CrossingOutputLimit()
        self._size += size
        return super().write(text)

    @property
    def buffer(self):
        return _TextBuffer(self)


class _TextBuffer:
    def __init__(self, text):
        self._text = text

    def write(self, data):
        self._text.write(bytes(data).decode("utf-8"))
        return len(data)

    def flush(self):
        self._text.flush()


class _StampBytes(BytesIO):
    def __init__(self, limit):
        super().__init__()
        self._limit = limit
        self._size = 0

    def write(self, data):
        if self._limit is not None and self._size + memoryview(data).nbytes > self._limit:
            raise CrossingOutputLimit()
        written = super().write(data)
        self._size += written
        return written


class _StampOutput:
    def __init__(self, destination, limit=None):
        self._destination = destination
        self.buffer = _StampBytes(limit)
        self._text = TextIOWrapper(self.buffer, encoding=getattr(destination, "encoding", None) or "utf-8",
                                   errors=getattr(destination, "errors", None) or "strict", write_through=True)

    @property
    def encoding(self):
        return self._text.encoding

    @property
    def errors(self):
        return self._text.errors

    def write(self, text):
        return self._text.write(text)

    def flush(self):
        self._text.flush()

    def fileno(self):
        return self._destination.fileno()

    def isatty(self):
        return self._destination.isatty()

    def bytes(self):
        self.flush()
        return self.buffer.getvalue()

def _capture_output():
    limit = _output_limit.get()
    return StringIO() if limit is None else _BoundedText(limit)


def _emit_stamp_bytes(destination, data):
    destination.flush()
    view = memoryview(data)
    while view:
        written = destination.buffer.write(view)
        if written is None or written <= 0:
            raise OSError("stdout-write-failed")
        view = view[written:]


def main(argv=None):
    from agathodaimon._deed import debug_scope
    from agathodaimon._envelope import echo_scope

    process_argv = sys.argv
    args = list(process_argv[1:] if argv is None else argv)
    debug = argv is None and bool(args and args[0] == "--debug")
    if debug:
        del args[0]
    with echo_scope(), debug_scope(debug):
        if debug:
            # Some in-process stops read sys.argv rather than receiving argv.
            sys.argv = [process_argv[0], *args]
        try:
            return _scoped_main(args)
        finally:
            if debug:
                sys.argv = process_argv


class CrossingResult(NamedTuple):
    exit_code: int
    admitted: bool


class _CrossingNotAdmitted(Exception):
    pass


def execute_crossing(band: str, raw_envelope: str | bytes, peer_identity: str,
                     output_limit: int | None = None) -> CrossingResult:
    """Run a warm crossing for the daemon's already authenticated socket peer."""
    from agathodaimon._deed import debug_scope

    if peer_identity not in ("root", "owner", "caduceus"):
        raise PermissionError("crossing-peer-refused")
    stdin = _EnvelopeStdin(raw_envelope.decode("utf-8") if isinstance(raw_envelope, bytes) else raw_envelope)
    original_stdin = sys.stdin
    peer_token = _crossing_peer.set(peer_identity)
    limit_token = _output_limit.set(output_limit)
    try:
        with _envelope.echo_scope(), debug_scope(False):
            sys.stdin = stdin
            return CrossingResult(_scoped_main([band], warm_crossing=True), True)
    except _CrossingNotAdmitted:
        return CrossingResult(1, False)
    finally:
        sys.stdin = original_stdin
        _output_limit.reset(limit_token)
        _crossing_peer.reset(peer_token)


def _scoped_main(argv=None, *, warm_crossing=False):
    global _stamp_target, _stamp_seat, _front_args, _front_dry_run
    started = time.monotonic()
    _front_dry_run = False
    _front_args = list(sys.argv[1:] if argv is None else argv)
    _stamp_target = None
    _stamp_seat = None
    if warm_crossing and _crossing_peer.get() == "caduceus" and not _admit_caduceus_crossing(_front_args):
        raise _CrossingNotAdmitted()
    try:
        folder = appliance_runtime_path("seats")
        seats = read_seats(folder)
    except ForeignSeat as exc:
        _front_answer("agathodaimon-seat-foreign", "seat-read",
                      observed_extra={"id": exc.seat_id, "found": exc.found})
        return 2
    except (OSError, ValueError, UnicodeError, RecursionError):
        _front_answer("agathodaimon-seat-read-failed", "seat-read")
        return 2
    intents = read_intent_seats(folder)
    _stamp_target = None
    absent = [seat_id for seat_id, seat in seats.items() if seat["state"] == "absent"]
    _stamp_seat = {"folder": str(folder), "absent": absent} if absent else None
    token = _front_intents.set((intents,))
    try:
        return _dispatch_scoped(_front_args, folder, seats, intents, warm_crossing, started)
    finally:
        _front_intents.reset(token)


def _dispatch_scoped(args, folder, seats, intents, warm_crossing, started):
    try:
        stream_target = _slash_target(args[0]) if len(args) == 1 and "/" in args[0] else None
        stream = (stream_target is not None and stream_target.is_file()
                  and _index(stream_target.parent).get("envelope", {}).get("stdin") == "stream")
        raw_target = _slash_target(args[0]) if 1 <= len(args) <= 2 and "/" in args[0] else None
        raw_stdout = (raw_target is not None and raw_target.is_file()
                      and _index(raw_target.parent).get("envelope", {}).get("stdout") == "raw")
    except (OSError, ValueError, TypeError):
        stream = False
        raw_stdout = False
    if stream or raw_stdout:
        return _main(args, folder, seats, intents, warm_crossing=warm_crossing)
    destination = sys.stdout
    limit = _output_limit.get()
    output = _StampOutput(destination, limit)
    try:
        with contextlib.redirect_stdout(output):
            result = _main(args, folder, seats, intents, warm_crossing=warm_crossing)
    except BaseException:
        _emit_stamp_bytes(destination, output.bytes())
        raise
    captured = output.bytes()
    try:
        raw = captured.decode("utf-8")
    except UnicodeDecodeError:
        raw = ""
    answer = None
    if _stamp_target:
        try:
            answer = json.loads(raw)
        except (ValueError, TypeError):
            pass
    if (isinstance(answer, dict) and isinstance(answer.get("ok"), bool)
            and answer.get("schema") != "caduceus.chord.receipt.v1"
            and not _front_dry_run and isinstance(_stamp_target, str)
            and any(_stamp_target.startswith(prefix) for prefix in
                    ("network/dhcp/", "network/dns/", "network/identity/",
                     "network/kea-dhcp/", "network/unbound-dns-device-name/",
                     "network/unbound-dns-alias/", "network/unbound-dns-records/",
                     "network/unbound-resolver/", "network/unbound-dns-blocklist/",
                     "network/unbound-dns-drop-in/", "network/lan-device-identity/"))):
        try:
            target = _slash_target(_stamp_target)
            if target is not None and target.is_file() and (answer["ok"] is False or _stage_changed(answer) is True):
                from agathodaimon._deed import send
                changed = _stage_changed(answer)
                word = ("refused" if not answer["ok"] else "completed" if changed is None
                        else "changed" if changed else "kept")
                noun, leaf = _stamp_target.rsplit("/", 1)
                old_path = _stamp_target.startswith(("network/dhcp/", "network/dns/", "network/identity/"))
                send("sbin", leaf if old_path else leaf.split("-", 1)[0], answer["ok"],
                     target=(_stamp_target if old_path else noun).replace("/", "."), outcome=word,
                     signal=answer.get("firstMissingSignal") or "operation-failed",
                     duration_ms=int((time.monotonic() - started) * 1000))
        except Exception:
            print("caduceus-deed-post-failed", file=sys.stderr)
    if isinstance(answer, dict) and isinstance(answer.get("ok"), bool) and answer.get("schema") != "caduceus.chord.receipt.v1":
        stamped = json.dumps(_stamp_receipt(answer, _stamp_target)) + "\n"
    elif (isinstance(answer, dict) and answer.get("schema") == "caduceus.chord.receipt.v1"
          and _stamp_seat is not None and "seat" not in answer):
        compact = raw == json.dumps(answer, separators=(",", ":")) + "\n"
        answer.setdefault("seat", _stamp_seat)
        stamped = json.dumps(answer, separators=(",", ":") if compact else None) + "\n"
    else:
        _emit_stamp_bytes(destination, captured)
        return result
    if limit is not None and len(stamped.encode("utf-8")) > limit:
        raise CrossingOutputLimit()
    destination.write(stamped)
    return result


def _chord_part_names_drift(seat):
    if not isinstance(seat, dict):
        return None
    names = set()
    for key in ("required", "optional"):
        values = seat.get(key)
        if isinstance(values, list):
            names.update(value for value in values if isinstance(value, str))
    if names == _CHORD_PART_NAMES:
        return None
    return {"seat_only": sorted(names - _CHORD_PART_NAMES),
            "walker_only": sorted(_CHORD_PART_NAMES - names)}


def _intent_boolean_declaration(declaration: dict, name: str) -> bool | str | None:
    if not isinstance(declaration, dict) or name not in declaration:
        return "absent"
    value = declaration[name]
    return value if value is None or isinstance(value, bool) else "invalid"


def _chord_parts_drift(declaration: dict, seat: dict) -> list[str]:
    parts = []
    for name in sorted(_CHORD_PART_NAMES):
        if name in declaration and name in seat:
            try:
                # Ignore member order, but distinguish JSON types (True != 1).
                if (json.dumps(declaration[name], sort_keys=True)
                        == json.dumps(_native_chord_value(seat[name]), sort_keys=True)):
                    continue
            except (ValueError, RecursionError):
                pass  # An unreadable part is not the legacy part.
        if name in declaration or name in seat:
            parts.append(name)
    return parts


def _intent_declaration_drift(intents: dict) -> dict:
    # Include marked declarations whose seat is absent, not just loaded seats.
    intents = dict(intents or {})
    for index in ROOT.rglob("index.json"):
        try:
            declaration = _index(index.parent)
            if any(declaration.get(name) == "seat" for name in ("dry-run",)):
                intents.setdefault(index.parent.relative_to(ROOT).as_posix(), None)
        except (OSError, UnicodeError, ValueError, RecursionError):
            continue
    profile, profile_ok = _profile_for_crossing()
    publication = _crossing_publication(profile) if profile_ok else None
    drift = {}
    for intent, seat in sorted(intents.items()):
        try:
            target = _slash_target(intent)
            if target is None:
                continue
            declaration = _index(target.parent if target.is_file() else target)
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            continue
        if not isinstance(declaration, dict):
            continue
        differences = {}
        exousia = _boolean_word(seat, "exousia")
        if exousia is not None:
            administrative = (_administrative_candidate(intent) if publication is None
                              else _administrative_target(intent, publication))
            # Report the standing posture, not the switch or a live PIN check.
            if exousia != administrative:
                differences.update(exousia=exousia, administrative=administrative)
        for name in ("dry-run",):
            legacy = _intent_boolean_declaration(declaration, name)
            seated = _intent_boolean_declaration(seat, name)
            if declaration.get(name) == "seat":
                resolved = _seat_marked_value(declaration, seat, name)
                if resolved == "absent":
                    differences[name] = {"seat": "absent", "index": "seat"}
                continue
            if seated != legacy:
                differences[name] = {"seat": seated, "index": legacy}
        if seat is not None and not target.is_file():  # A directory denotes a chord.
            parts = _chord_parts_drift(declaration, seat)
            if parts:
                differences["chord"] = parts
        if differences:
            drift["intents/" + intent] = differences
    return drift


def _main(argv, folder, seats, intents, *, warm_crossing=False):
    global _stamp_target
    args=list(sys.argv[1:] if argv is None else argv)
    if args and args[-1] == "-h":
        args[-1] = "--help"
    wrapped_argv_pin = False
    if len(args) == 2 and "/" in args[0]:
        try:
            argv_envelope = json.loads(args[1])
        except RecursionError:
            _front_answer("invalid-envelope-json", "parse-envelope")
            return 2
        except (TypeError, ValueError):
            argv_envelope = None
        if isinstance(argv_envelope, dict):
            try:
                argv_envelope, unwrapped = _unwrap_receipt(argv_envelope)
            except ValueError:
                _front_answer("receipt-carries-no-request", "unwrap-receipt")
                return 2
            if unwrapped:
                wrapped_argv_pin, _pin = _take_envelope_pin(argv_envelope)
                _pin = None
            payload_check = argv_envelope.get("payload")
            if isinstance(payload_check, dict):
                from agathodaimon._envelope import _REDACTED_PIN
                flags = payload_check.get("flags")
                if isinstance(flags, dict):
                    exousia = flags.get("exousia")
                    if isinstance(exousia, dict) and exousia.get("pin") == _REDACTED_PIN:
                        # Copy only the carrier path: a deep copy would recurse before the walk.
                        carrier = dict(exousia)
                        carrier.pop("pin")
                        payload_check = {**payload_check, "flags": {**flags, "exousia": carrier}}
            if _contains_secret_name(payload_check):
                _front_answer("invalid-or-forbidden-long-option", "options")
                return 2
            if unwrapped:
                try:
                    args[1] = json.dumps(argv_envelope, separators=(",", ":"))
                except RecursionError:
                    _front_answer("invalid-envelope-json", "parse-envelope")
                    return 2
    cold_crossing = not warm_crossing and os.geteuid() == 0 and os.environ.get("SUDO_USER") == "caduceus"
    caduceus_root = cold_crossing or (warm_crossing and _crossing_peer.get() == "caduceus")
    if (args and args[0] in {
            "network/transmission-service-keys/read-which-transmission-service-keys-are-present-without-their-values",
            "network/transmission-service-keys/set-the-username-and-password-of-a-transmission-service-other-than-the-daemon",
            "network/transmission-service-keys/rotate-the-transmission-daemon-login-password-to-a-newly-generated-one",
        } and any(word == "--password" or word.startswith("--password=") for word in args[1:])):
        _front_answer("invalid-or-forbidden-long-option", "options")
        return 2
    if _transmission_keys_json_argv(args):
        if not caduceus_root and _refuse_undeclared_hand_option_before_argv_guard(args):
            return 2
        return _refuse_administrative("transmission-keys-stdin-required")
    if cold_crossing:
        if not _admit_caduceus_crossing(args):
            return 1
        for name in ("SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"):
            os.environ.pop(name, None)
    elif not caduceus_root and _refuse_unlit_gateway_stop(args):
        return 1
    # A JSON-argv request may carry a forbidden PIN and a dry-run field. Give
    # the target's dry-run refusal precedence without exposing either value.
    if len(args) == 2 and "/" in args[0] and args[1].lstrip().startswith("{"):
        preflight_envelope = None
        try:
            preflight_envelope = json.loads(args[1])
            preflight_target = _slash_target(args[0])
        except (ValueError, OSError):
            preflight_target = None
        if preflight_target is not None and not _dry_run_admits(preflight_target, preflight_envelope):
            return 2
    if (not wrapped_argv_pin
            and any(isinstance(word, str) and word.lstrip().startswith("{") for word in args[1:])
            and _refuse_undeclared_hand_option_before_argv_guard(args)):
        return 2
    if wrapped_argv_pin or _argv_envelope_has_pin(args):
        return _refuse_administrative("exousia-pin-required")
    if not args or args == ["--help"]:
        census = {"folder": str(folder),
                  "loaded": [{"id": seat_id, "schema_version": seat["schema_version"]}
                             for seat_id, seat in seats.items() if seat["state"] == "loaded"],
                  "absent": [seat_id for seat_id, seat in seats.items() if seat["state"] == "absent"]}
        drift = _chord_part_names_drift(seats.get("caduceus.chord.v1", {}).get("seat"))
        if drift is not None:
            for entry in census["loaded"]:
                if entry["id"] == "caduceus.chord.v1":
                    entry["drift"] = drift
        result = {"schema":"agathodaimon.cli.spine.v1","nouns":_lit_children(ROOT),"seats":census}
        loaded = intents[0] if intents is not None else {}
        result["intents"] = {"loaded_count": len(loaded)}
        print(json.dumps(result, separators=(",", ":"))); return 0
    if args == ["--version"]:
        print(_shelf_version()); return 0
    if len(args) == 2 and args[1] == "--help" and "/" in args[0]:
        parts = args[0].split("/")
        path = ROOT
        for part in parts:
            if not part or part not in _children(path):
                _front_answer("unknown-path", "walk-path")
                return 2
            path /= part
        children = _lit_children(path)
        if not (path / "index.py").is_file() and "serve" not in _index(path):
            print(json.dumps({"noun": " ".join(parts), "verbs": children})); return 0
        result = _help_result(path)
        if children:
            result["verbs"] = children
        encode = dump_intent_projection if "exousia" in result else json.dumps
        print(encode(result)); return 0
    pin_required = _pin_required()
    publication = None
    if pin_required:
        profile, profile_ok = _profile_for_crossing()
        publication = _crossing_publication(profile) if profile_ok else None
    if len(args) == 1 and "/" in args[0]:
        stream_target = _slash_target(args[0])
        if (stream_target is not None and stream_target.is_file()
                and _index(stream_target.parent).get("envelope", {}).get("stdin") == "stream"):
            cli_target, remainder = _cli_target(args)
            if cli_target is None:
                _front_answer("invalid-stream-path", "stream-path")
                return 2
            # A stream is not inspected here, so it cannot prove the absence
            # of input required for the display startup exception.
            gate_envelope = {} if cli_target == "settings/display/apply" else None
            if not _administrative_pin_admits(
                cli_target, remainder, gate_envelope, pin_required, caduceus_root,
                False, None, publication,
            ):
                return 1
            return int(_load(stream_target).main() or 0)
        raw_envelope = sys.stdin.read()
        try:
            envelope = json.loads(raw_envelope)
        except (TypeError, ValueError, RecursionError):
            _front_answer("invalid-envelope-json", "parse-envelope")
            return 2
        if not isinstance(envelope, dict):
            _front_answer("envelope-must-be-a-json-object", "parse-envelope")
            return 2
        try:
            envelope, unwrapped = _unwrap_receipt(envelope)
        except ValueError:
            _front_answer("receipt-carries-no-request", "unwrap-receipt")
            return 2
        pin_present, pin = _take_envelope_pin(envelope)
        from agathodaimon._envelope import mark_gate_pin_present
        mark_gate_pin_present(pin_present)
        if pin_present or unwrapped or _envelope.sensitive_echo():
            raw_envelope = json.dumps(envelope, separators=(",", ":"))
        target = _slash_target(args[0])
        if target is None:
            _front_answer("unknown-path", "walk-path")
            return 2
        cli_target, remainder = _cli_target(args)
        if not _dry_run_admits(target, envelope):
            return 2
        admitted = _administrative_pin_admits(
            cli_target, remainder, envelope, pin_required, caduceus_root,
            pin_present, pin, publication,
        )
        pin = None
        if not admitted:
            return 1
        _stamp_target = cli_target
        return _load_trace.run_cli(
            envelope, _trace_operation(cli_target, remainder),
            lambda: _invoke_envelope(target, envelope, raw_envelope),
        )
    if len(args) == 2 and "/" in args[0]:
        try:
            envelope = json.loads(args[1])
        except (TypeError, ValueError, RecursionError):
            _front_answer("invalid-envelope-json", "parse-envelope")
            return 2
        if not isinstance(envelope, dict):
            _front_answer("envelope-must-be-a-json-object", "parse-envelope")
            return 2
        if _envelope.sensitive_echo():
            _take_envelope_pin(envelope)
            raw_envelope = json.dumps(envelope, separators=(",", ":"))
        else:
            raw_envelope = args[1]
        target = _slash_target(args[0])
        if target is None:
            _front_answer("unknown-path", "walk-path")
            return 2
        cli_target, remainder = _cli_target(args)
        if not _dry_run_admits(target, envelope):
            return 2
        if not _administrative_pin_admits(
            cli_target, remainder, envelope, pin_required, caduceus_root,
            False, None, publication,
        ):
            return 1
        _stamp_target = cli_target
        return _load_trace.run_cli(
            envelope, _trace_operation(cli_target, remainder),
            lambda: _invoke_envelope(target, envelope, raw_envelope),
        )
    service_alias=args[0]=="service" and len(args)>1 and args[1] in SERVICE_ALIASES
    alias=SERVICE_ALIASES[args[1]] if service_alias else ALIASES.get(args[0],(args[0],))
    remainder=args[2:] if service_alias else args[1:]
    path=ROOT
    try:
        for part in alias:
            if part not in _children(path): raise ValueError(part)
            path/=part
        while remainder and remainder[0] in _children(path): path/=remainder.pop(0)
    except (ValueError,OSError,json.JSONDecodeError):
        if args[0] == "__caduceus_crossing_probe_nonexistent__":
            print(f"unknown noun: {args[0]}", file=sys.stderr)
        _front_answer("unknown-noun", "walk-noun")
        return 2
    declared_children = _children(path)
    children=_lit_children(path); has_index=(path/"index.py").is_file()
    chord = not has_index and "serve" in _index(path)
    if not has_index and not chord:
        if remainder == ["--help"]:
            print(json.dumps({"noun":" ".join(path.relative_to(ROOT).parts),"verbs":children},indent=2)); return 0
        if remainder or (not sys.stdin.isatty() and sys.stdin.read()):
            _front_answer("agathodaimon-noun-has-no-act", "walk-noun", path, remainder[0] if remainder else None); return 2
        print(json.dumps({"noun":" ".join(path.relative_to(ROOT).parts),"verbs":children},indent=2)); return 0
    if not chord and remainder == ["--help"] and declared_children:
        result = _help_result(path)
        result["verbs"] = children
        encode = dump_intent_projection if "exousia" in result else json.dumps
        print(encode(result))
        return 0
    if remainder == ["--help"]: _help(path); return 0
    try:
        envelope, pin_present, pin = _capture_piped_envelope()
        from agathodaimon._envelope import mark_gate_pin_present
        mark_gate_pin_present(pin_present)
    except ValueError as exc:
        if str(exc) == "invalid-envelope-json":
            _front_answer("invalid-envelope-json", "parse-envelope", path)
        else:
            _front_answer("receipt-carries-no-request", "unwrap-receipt", path)
        return 2
    if declared_children and has_index and not remainder and (not isinstance(sys.stdin, _EnvelopeStdin) or not sys.stdin.getvalue()):
        print(json.dumps({"noun":" ".join(path.relative_to(ROOT).parts),"verbs":children},indent=2)); return 0
    cli_target = path.relative_to(ROOT).as_posix()
    # Bare legacy objects belong to the module; schema-bearing envelopes,
    # long options, empty stdin, and chords retain the hand form.
    hand_form = (chord or (bool(remainder) and remainder[0].startswith("--"))
                 or (not remainder and (envelope is None or "schema" in envelope)))
    if hand_form:
        startup_unenveloped = envelope is None and not remainder
        if envelope is None:
            raw = sys.stdin.getvalue() if isinstance(sys.stdin, _EnvelopeStdin) else ""
            if raw.strip():
                try:
                    json.loads(raw)
                except (ValueError, TypeError, RecursionError):
                    _front_answer("invalid-envelope-json", "parse-envelope", path)
                else:
                    _front_answer("envelope-must-be-a-json-object", "parse-envelope", path)
                return 2
            envelope = _fresh_envelope(cli_target)
        elif "schema" not in envelope:
            stub = envelope
            envelope = _fresh_envelope(cli_target)
            for field in ("payload", "flags"):
                if isinstance(stub.get(field), dict):
                    envelope[field] = stub[field]
        try:
            options = _hand_options(remainder)
        except ValueError as exc:
            _front_answer(str(exc).replace(" ", "-"), "options", path); return 2
        if not chord and _refuse_undeclared_hand_option(path, options):
            return 2
        from agathodaimon._envelope import _pin_bearing_exousia
        if _pin_bearing_exousia({"payload": options}):
            return _refuse_administrative("exousia-pin-stdin-required")
        payload = envelope.get("payload")
        if payload is not None and not isinstance(payload, dict):
            _front_answer("envelope-payload-must-be-an-object", "payload", path); return 2
        envelope["payload"] = {**(payload or {}), **options}
        target = path if chord else path / "index.py"
        if not _dry_run_admits(target, envelope, remainder or None):
            return 2
        if chord and pin_required and not caduceus_root and publication is None:
            return _refuse_administrative("agathodaimon-crossings-unavailable")
        admitted = _administrative_pin_admits(cli_target, [], envelope, pin_required, caduceus_root, pin_present, pin, publication, startup_unenveloped)
        pin = None
        if not admitted:
            return 1
        _stamp_target = cli_target
        return _load_trace.run_cli(envelope, _trace_operation(cli_target, remainder), lambda: _invoke_envelope(target, envelope, argv=remainder or None))
    if not _dry_run_admits(path / "index.py", envelope, remainder):
        return 2
    if _index(path).get("hand") == "envelope":
        if remainder:
            _front_answer("unexpected-word", "walk-remainder", path, remainder[0])
            return 2
        if envelope is None:
            envelope = _fresh_envelope(cli_target)
        if not _administrative_pin_admits(cli_target, [], envelope, pin_required, caduceus_root, pin_present, pin, publication):
            return 1
        _stamp_target = cli_target
        return _load_trace.run_cli(envelope, _trace_operation(cli_target, remainder), lambda: _invoke_envelope(path / "index.py", envelope))
    remainder = _dry_run_argv(envelope, remainder) or []
    trace_present, _ = _load_trace.extract_load_context(envelope)
    mod = None
    fn = None
    if not trace_present:
        # Preserve the ordinary primitive path's eager import/refusal ordering.
        try:
            mod = _load(path / "index.py")
            fn = getattr(mod, "main", None)
        except Exception as exc:
            _stamp_target = cli_target
            return _stop_raised(exc)
        if fn is None:
            _stamp_target = cli_target
            return _stop_has_no_act(path)
    admitted = _administrative_pin_admits(
        cli_target, remainder, envelope, pin_required, caduceus_root,
        pin_present, pin, publication,
    )
    pin = None
    if not admitted:
        return 1

    def invoke_module() -> int:
        nonlocal mod, fn
        try:
            if mod is None:
                with _load_trace.span("agathodaimon.staff.import", source_state="dynamic-module"):
                    mod = _load(path / "index.py")
                fn = getattr(mod, "main", None)
            if fn is None:
                return _stop_has_no_act(path)
            try:
                return int(fn(remainder) or 0)
            except TypeError as exc:
                if "positional argument" not in str(exc) and "positional arguments" not in str(exc):
                    raise
                return int(fn() or 0)
        except Exception as exc:
            return _stop_raised(exc)

    _stamp_target = cli_target
    return _load_trace.run_cli(envelope, _trace_operation(cli_target, remainder), invoke_module)

if __name__ == "__main__": raise SystemExit(main())
