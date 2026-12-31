#!/usr/bin/env python3
from __future__ import annotations
import ast
import difflib
import importlib.util
import getpass
import contextlib
from contextvars import ContextVar
from datetime import datetime, timezone
import time
import json
import math
import os
import re
import shlex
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

    @property
    def staff_args(self) -> tuple[str, ...]:
        return _request_state.get().args


ROOT = Path(__file__).resolve().parent
if str(ROOT.parent) not in sys.path: sys.path.insert(0, str(ROOT.parent))
STAFF_SITE_PACKAGES = (Path(os.environ.get("CADUCEUS_STAFF_VENV", "/var/lib/caduceus/venv"))
                       / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages")
if STAFF_SITE_PACKAGES.is_dir() and str(STAFF_SITE_PACKAGES) not in sys.path:
    sys.path.append(str(STAFF_SITE_PACKAGES))
from agathodaimon import _chord, _deed, _envelope
from agathodaimon._chord import _stage_changed as _stage_changed
from agathodaimon._crossing_target import PART as _CROSSING_PART
from agathodaimon._crossing_target import children as _children, read_index as _index, resolve_verb_target, walk_target
sys.modules["_envelope"] = _envelope
from agathodaimon._envelope import appliance_runtime_path
from agathodaimon._nidus.path import bridge_legacy_scratch_root, shelf_version
from agathodaimon._nidus.receipt import stamp_receipt, stream_receipt_seat
from agathodaimon._nidus.receipt_fields import nullable_signal, receipt_signal
from agathodaimon.carapace import _load_feature_tree, _resolve_profile, normalize_profile
from agathodaimon import _load_trace
from agathodaimon._seat import InvalidIntentSeat, dump_intent_projection, read_intent_seat, read_intent_seats, read_seats

bridge_legacy_scratch_root()

class _RequestState(NamedTuple):
    args: tuple[str, ...] = ()
    stamp_target: str | None = None
    seat: dict | None = None
    dry_run: bool = False
    front_refused: bool = False


_request_state = ContextVar("staff_request_state", default=_RequestState())
_front_intents = ContextVar("staff_front_intents", default=None)
_crossing_peer = ContextVar("staff_crossing_peer", default=None)
_output_limit = ContextVar("staff_output_limit", default=None)

def _stamp_receipt(receipt, target):
    return stamp_receipt(receipt, target, seat=_request_state.get().seat)


_UNSET = object()
_MAX_PIPED_ENVELOPE_BYTES = 4 * 1024 * 1024


def _intent_seat(path: Path) -> dict | None:
    try:
        fallback = path.relative_to(ROOT).as_posix()
        snapshot = _front_intents.get()
        catalogue = snapshot[0] if snapshot is not None else read_intent_seats(appliance_runtime_path("seats"))
    except ValueError:
        return None
    if catalogue is None:
        return None
    try:
        pointer = _index(path).get("seat")
    except (OSError, json.JSONDecodeError, ValueError):
        pointer = None
    if isinstance(pointer, str) and pointer:
        seat = catalogue[0].get(pointer)
        if seat is not None:
            return seat
    return catalogue[0].get(fallback)


def _admitted_intent_seat(path: Path) -> dict | None:
    """Unlike help, an act must distinguish missing seats from failed reads."""
    fallback = path.relative_to(ROOT).as_posix()
    pointer = _index(path).get("seat")
    names = [pointer, fallback] if isinstance(pointer, str) and pointer and pointer != fallback else [fallback]
    snapshot = _front_intents.get()
    invalid = set(snapshot[0][1]) if snapshot is not None and snapshot[0] is not None else set()
    folder = appliance_runtime_path("seats")
    chosen = None
    for name in names:
        if "intents/" + name in invalid:
            raise InvalidIntentSeat(name)
        seat = read_intent_seat(folder, name, strict=True)
        if chosen is None:
            chosen = seat
    return chosen


def _is_chord(
    path: Path,
    declaration: dict | None = None,
    seat: object = _UNSET,
) -> bool:
    if (path / "index.py").is_file():
        return False
    decl = _index(path) if declaration is None else declaration
    if isinstance(decl, dict) and "serve" in decl:
        return True
    resolved_seat = _intent_seat(path) if seat is _UNSET else seat
    return isinstance(resolved_seat, dict) and "serve" in resolved_seat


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


def _static_cli_help(tree: ast.Module) -> dict:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "CLI_HELP" for target in node.targets
        ) and isinstance(node.value, ast.Dict):
            try:
                value = ast.literal_eval(node.value)
            except (TypeError, ValueError, SyntaxError):
                continue
            return {key: value[key] for key in ("invocation_mode", "usage", "argv", "requires") if key in value}
    return {}


def _help_result(path: Path) -> dict:
    declaration = _index(path)
    seat = _intent_seat(path)
    source = path / "index.py"
    kind = "chord" if _is_chord(path, declaration, seat) else "stop"
    doc = ""
    fields = []
    cli_help = {}
    if source.is_file():
        tree = ast.parse(source.read_text(encoding="utf-8"))
        doc = (ast.get_docstring(tree) or "").split("\n\n", 1)[0]
        if seat is None:
            cli_help = _static_cli_help(tree)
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
    if kind == "chord" and not doc:
        doc = declaration.get("description") or (seat.get("description") if seat is not None else "") or ""
    result = {"schema": "agathodaimon.cli.help.v1", "path": path.relative_to(ROOT).as_posix(),
              "kind": kind, "description": doc, "ok": True, "mutation_performed": False,
              "payload_fields": [{"name": name,
                                  "meaning": doc if re.search(r"\b" + re.escape(name) + r"\b", doc, re.IGNORECASE) else None}
                                 for name in fields]}
    if kind == "chord":
        stages = _chord._chord_source(declaration, seat)
        has_ouroboros = isinstance(stages.get("ouroboros"), dict)
        stage_ids = []
        for name in ("observe", "serve", "rescue", "reobserve", "finally"):
            if name in ("observe", "reobserve"):
                if has_ouroboros:
                    stage_ids.append(name)
            elif isinstance(stages.get(name), list):
                stage_ids.extend(stage.get("stage_id") for stage in stages[name] if isinstance(stage, dict))
        result["stages"] = stage_ids
        if declaration.get("children"):
            result["children"] = _lit_children(path)
    if seat is not None:
        result.update({"payload_fields": _intent_payload_fields(seat),
                       "exousia": _boolean_word(seat, "exousia"),
                       "dry-run": _boolean_word(seat, "dry-run")})
    if declaration.get("help_extra") is True and source.is_file():
        try:
            extra = _load(source).help_extra()
        except Exception:
            extra = None
        if isinstance(extra, dict):
            result.update(extra)
    if declaration.get("sclerite", {}).get("features") == {}:
        result["crossing"] = False
    result.update(cli_help)
    return result


def _help(path: Path) -> None:
    result = _help_result(path)
    encode = dump_intent_projection if "exousia" in result else json.dumps
    print(encode(result, indent=2))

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
    return path if _is_chord(path) else None


def _shelf_version() -> str:
    return shelf_version(ROOT)


def _fresh_envelope(band: str) -> dict:
    stamp = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    version = _shelf_version()
    return {"schema": "caduceus.staff.v1", "intent_id": "agathodaimon-" + band.replace("/", "-") + "-" + stamp,
            "transition": band, "version": version, "timestamp": stamp, "payload": {}}


_HAND_SECRET_NAMES = {"pin", "oldPin", "newPin", "key", "password", "passphrase", "token", "secret", "oldPassword", "newPassword", "currentPassword", "vaultPassword", "devicePasswords"}


def _normalize_bare_payload(stub: dict, cli_target: str) -> dict:
    if "schema" in stub:
        return stub
    envelope = _fresh_envelope(cli_target)
    payload = envelope["payload"]
    if "payload" in stub and not isinstance(stub["payload"], dict):
        raise ValueError("envelope-payload-must-be-an-object")
    if isinstance(stub.get("payload"), dict):
        payload.update(stub["payload"])
    if isinstance(stub.get("flags"), dict):
        envelope["flags"] = stub["flags"]
    seat = _intent_seat(ROOT / cli_target)
    definition = seat.get("payload") if seat is not None else None
    fields = definition.get("fields") if isinstance(definition, dict) else None
    for key, value in stub.items():
        if key in {"payload", "flags"} and isinstance(value, dict):
            continue
        if key in payload and (type(payload[key]) is not type(value) or payload[key] != value):
            raise ValueError("agathodaimon-dry-run-conflict" if key == "dry-run"
                             else "agathodaimon-payload-conflict")
        payload[key] = value
        if key != "dry-run" and key not in envelope and not (isinstance(fields, dict) and key in fields):
            envelope[key] = value
    return envelope


def _bad_json_constant(_value):
    raise ValueError("invalid JSON constant")


def _option_value(value: str, types: set[str]) -> object:
    if types == {"string"}:
        return value
    if types == {"string", "null"}:
        return None if value == "null" else value
    if types == {"boolean"}:
        if value not in ("true", "false"):
            raise ValueError("option-invalid-type")
        return value == "true"
    try:
        typed = json.loads(value, parse_constant=_bad_json_constant)
    except (ValueError, RecursionError):
        typed = value
    if types == {"integer"} and type(typed) is not int:
        raise ValueError("option-invalid-type")
    if types == {"number"} and not (type(typed) is int or (type(typed) is float and math.isfinite(typed))):
        raise ValueError("option-invalid-type")
    if (types == {"array"} and not isinstance(typed, list)) or (types == {"object"} and not isinstance(typed, dict)):
        raise ValueError("option-invalid-type")
    return value if isinstance(typed, str) else typed


def _hand_options(words: list[str], seat: dict | None = None) -> dict:
    secret_names = _envelope.secret_names(seat, _HAND_SECRET_NAMES)
    payload = seat.get("payload") if seat is not None else None
    fields = payload.get("fields") if isinstance(payload, dict) else None
    result = {}
    repeated = set()
    i = 0
    while i < len(words):
        word = words[i]
        if not word.startswith("--") or len(word) == 2:
            raise ValueError("expected a long option")
        name, equal, value = word[2:].partition("=")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name) or name in {"action", "op", "operation", "verb", "command", "mode", "args"} or name in secret_names:
            raise ValueError("invalid or forbidden long option")
        field = fields.get(name) if isinstance(fields, dict) else None
        declared = field.get("type") if isinstance(field, dict) else None
        types = ({"boolean"} if name == "dry-run" else {declared} if isinstance(declared, str)
                 else {kind for kind in declared if isinstance(kind, str)} if isinstance(declared, list) else set())
        if not equal and (i + 1 >= len(words) or words[i + 1].startswith("--")):
            if "boolean" not in types:
                raise ValueError("option-value-missing")
            typed = True
        else:
            if not equal:
                i += 1
                value = words[i]
            typed = _option_value(value, types)
        if _envelope.contains_secret(typed, secret_names):
            raise ValueError("invalid or forbidden long option")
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


def _walk_chord(path: Path, envelope: dict) -> int:
    runtime = _chord._ChordRuntime(
        root=ROOT,
        secret_names=_envelope.secret_names(_intent_seat(path), _HAND_SECRET_NAMES),
        index=_index,
        intent_seat=_admitted_intent_seat,
        boolean_word=_boolean_word,
        seat_marked_value=_seat_marked_value,
        declares_dry_run=_declares_dry_run,
        slash_target=_slash_target,
        invoke_envelope=_invoke_envelope,
        capture_output=_capture_output,
        stamp_receipt=_stamp_receipt,
    )
    return _chord._walk_chord(path, envelope, runtime)


def _dry_run_admits(path: Path, envelope: dict | None, argv: list[str] | None = None, *, hand_options=False) -> bool:
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    args = payload.get("args") if isinstance(payload, dict) else None
    candidates = (args if isinstance(args, list) else []) + (argv if isinstance(argv, list) else [])
    # Hand-form argv has already become typed payload fields. In particular,
    # the token pair `--dry-run false` must not suppress a live act's deed.
    if (isinstance(payload, dict) and payload.get("dry-run") is True) or (
            not hand_options and any(arg in ("--dry-run", "--dry-run=true") for arg in candidates)):
        _request_state.set(_request_state.get()._replace(dry_run=True))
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
    stop_seat = _intent_seat(stop)
    if (path.is_dir() and _is_chord(stop, declaration, stop_seat)
            and declaration.get("dry-run") is not False
            and _boolean_word(stop_seat, "dry-run") is not False):
        if not isinstance(payload["dry-run"], bool):
            _front_answer("agathodaimon-dry-run-invalid", "dry-run", path,
                          error="agathodaimon-dry-run-invalid")
            return False
        return True
    if not _declares_dry_run(stop, declaration):
        signal = "agathodaimon-dry-run-undeclared"
    elif not isinstance(payload["dry-run"], bool):
        signal = "agathodaimon-dry-run-invalid"
    else:
        return True
    _front_answer(signal, "dry-run", path, error=signal)
    return False


def _dry_run_argv(envelope: dict | None, argv: list[str] | None, *, hand_options=False) -> list[str] | None:
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    if not isinstance(payload, dict) or "dry-run" not in payload:
        return argv
    if argv is None:
        args = payload.get("args")
        argv = list(args) if isinstance(args, list) and all(isinstance(arg, str) for arg in args) else []
    else:
        argv = list(argv)
    remaining = []
    dry_run = payload["dry-run"] is True
    i = 0
    while i < len(argv):
        arg = argv[i]
        i += 1
        if arg == "--dry-run":
            if hand_options and i < len(argv) and argv[i] in ("true", "false"):
                dry_run = dry_run or argv[i] == "true"
                i += 1
            else:
                dry_run = True
        elif arg == "--dry-run=true":
            dry_run = True
        elif arg != "--dry-run=false":
            remaining.append(arg)
    if dry_run:
        remaining.insert(remaining.index("--") if "--" in remaining else len(remaining), "--dry-run")
    return remaining


def _stop_has_no_act(path: Path) -> int:
    answer = {"path": path.relative_to(ROOT).as_posix(), "ok": False,
              "first_missing_signal": "agathodaimon-stop-has-no-act", "mutation_performed": False}
    print(json.dumps(answer))
    return 2


def _stop_raised(exc: Exception, code: int = 1) -> int:
    # An exception does not tell us whether the stop had already acted.
    print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-stop-raised",
                      "exceptionType": type(exc).__name__}))
    return code


def _required_payload_admits(path: Path, envelope: dict | None) -> bool:
    seat = _intent_seat(path.parent if path.is_file() else path)
    payload_seat = seat.get("payload") if seat is not None else None
    required = payload_seat.get("required") if isinstance(payload_seat, dict) else None
    if isinstance(required, list):
        payload = envelope.get("payload") if envelope is not None else None
        for key in required:
            if not isinstance(payload, dict) or key not in payload:
                _front_answer("caduceus-one-name-required-field-missing", "payload", path,
                              observed_extra={"missing_field": key})
                return False
    return True


def _validate_admitted_envelope(path, envelope, seat, *, validate_fields=True):
    if "schema" in envelope:
        invalid = _envelope.invalid_kernel_fields(envelope)
        if invalid or envelope["schema"] != _envelope.SCHEMA:
            signal = "agathodaimon-envelope-kernel-invalid" if invalid else "agathodaimon-envelope-schema-foreign"
            _front_answer(signal, "kernel", path, observed_extra={"invalid_fields": invalid})
            return False
    if validate_fields and (failure := _envelope.invalid_intent_field(envelope, seat)):
        signal, room, field = failure
        label = "missing_field" if signal.endswith("-missing") else "invalid_field"
        _front_answer(signal, room, path, observed_extra={label: field})
        return False
    return True


def _invoke_envelope(path: Path, envelope: dict, raw_envelope: str | None = None, argv: list[str] | None = None) -> int:
    try:
        seat = _admitted_intent_seat(path.parent if path.is_file() else path)
    except InvalidIntentSeat:
        _front_answer("agathodaimon-intent-seat-invalid", "seat-read", path)
        return 2
    with _envelope.intent_scope(seat):
        return _invoke_seated_envelope(path, envelope, seat, raw_envelope, argv)


def _invoke_seated_envelope(path: Path, envelope: dict, seat: dict | None,
                           raw_envelope: str | None, argv: list[str] | None) -> int:
    if not _dry_run_admits(path, envelope, argv, hand_options=argv is not None):
        return 2
    if not _validate_admitted_envelope(path, envelope, seat, validate_fields=not path.is_dir()):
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
                              "first_missing_signal": "agathodaimon-envelope-invocation-failed"}, separators=(",", ":")))
            return 2
        except Exception as exc:
            return _stop_raised(exc, 2)
        finally:
            sys.stdin = original_stdin
        if code is None:
            return _stop_has_no_act(path.parent)
        print(output.getvalue(), end="")
        return code
    argv = _dry_run_argv(envelope, argv, hand_options=argv is not None)
    original_stdin = sys.stdin
    try:
        with _load_trace.span("agathodaimon.staff.import", source_state="dynamic-module"):
            mod = _load(path)
        fn = getattr(mod, "main", None)
        if fn is None:
            return _stop_has_no_act(path.parent)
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
    return "invalid", None, "invalid-request", bool(args and args[0] == "lib")


def _crossing_resolved_target(args: list[str]) -> str | None:
    """Resolve a legacy noun-verb pair through the same declared aliases as main."""
    return resolve_verb_target(ROOT, args)


def _lit_targets(*, include_local_cli: bool) -> set[tuple[str, ...]]:
    """Find discovery targets without changing the crossing admission catalogue."""
    profile, profile_ok = _profile_for_crossing()
    publication = _crossing_publication(profile) if profile_ok else None
    targets = set()
    if publication is not None:
        bands, verbs, _, _, _ = publication
        candidates = bands | {_crossing_resolved_target(list(pair)) for pair in verbs}
        targets.update(tuple(target.split("/")) for target in candidates
                       if target and _slash_target(target) is not None)

    active = set()
    if include_local_cli and profile_ok:
        try:
            active = _resolve_profile(profile, _load_feature_tree())
        except (OSError, ValueError):
            pass

    def collect(path: Path, parts: tuple[str, ...]) -> None:
        declaration = _index(path)
        children = declaration.get("children", [])
        sclerite = declaration.get("sclerite", {})
        if parts and sclerite.get("features") == {}:
            # Local noun shims have help, not an act; they light through their descendants.
            if not children and sclerite.get("name") in active and (path / "index.py").is_file():
                targets.add(parts)
        elif parts and publication is None and ((path / "index.py").is_file() or _is_chord(path, declaration)):
            targets.add(parts)
        for child in children:
            if child != "lib" and _CROSSING_PART.fullmatch(child):
                collect(path / child, (*parts, child))

    if active or publication is None:
        collect(ROOT, ())
    return targets


def _target_children(path: Path, targets: set[tuple[str, ...]]) -> list[str]:
    prefix = path.relative_to(ROOT).parts
    return [child for child in _children(path) if child != "lib" and any(
        target[:len(prefix) + 1] == (*prefix, child) for target in targets
    )]


def _lit_children(path: Path, *, include_local_cli: bool = True) -> list[str]:
    return _target_children(path, _lit_targets(include_local_cli=include_local_cli))


def _lit_aliases(targets: set[tuple[str, ...]]) -> tuple[dict, dict]:
    def filtered(aliases: dict) -> dict:
        return {name: parts for name, parts in aliases.items() if parts and any(
            target[:len(parts)] == tuple(parts) for target in targets
        )}

    declaration = _index(ROOT)
    return filtered(declaration.get("aliases", {})), filtered(declaration.get("service_aliases", {}))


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
    form, request_key, requested, first_is_lib = _crossing_request(args)
    resolved_target = _crossing_resolved_target(args) if form == "verb" else None
    resolved_is_lib = bool(resolved_target and resolved_target.split("/", 1)[0] == "lib")
    profile, profile_ok = _profile_for_crossing()
    if first_is_lib or resolved_is_lib:
        _refuse_crossing(profile, requested)
        return False
    if _refuse_unlit_gateway_stop(args):
        return False
    # The compiled Caduceus serve selects crossings; the JSON is a report.
    target = request_key if form == "band" else resolved_target
    admitted = (profile_ok and isinstance(target, str) and _slash_target(target) is not None)
    if not admitted:
        _refuse_crossing(profile, requested)
        return False
    return True


def _pin_required() -> bool | str:
    try:
        value = _read_json_nofollow(appliance_runtime_path("config"))
    except FileNotFoundError:
        return False
    except PermissionError:
        return "permission-denied"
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
    for prefix, container in ((("payload",), value.get("payload")), ((), value)):
        if not isinstance(container, dict):
            continue
        flags = container.get("flags")
        exousia = flags.get("exousia") if isinstance(flags, dict) else None
        if isinstance(exousia, dict) and "pin" in exousia:
            candidate = exousia["pin"]
            if candidate is None:
                continue
            del exousia["pin"]
            mark_gate_pin_present(True, candidate, carrier=(*prefix, "flags", "exousia"))
            if candidate != _REDACTED_PIN and not found:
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


def _capture_piped_envelope(*, strict=False, parse=True) -> tuple[dict | None, bool, object]:
    """Buffer piped stdin once, scrub a PIN, then restore the consumer stream."""
    data = bytearray()
    try:
        if not strict and sys.stdin.isatty():
            return None, False, None
        # Share the stop reader's byte accounting and single-byte lookahead.
        _envelope._read_bytes(data, _MAX_PIPED_ENVELOPE_BYTES)
        raw = data.decode(getattr(sys.stdin, "encoding", None) or "utf-8",
                          getattr(sys.stdin, "errors", None) or "strict")
    except (AttributeError, OSError, UnicodeError):
        raise ValueError("invalid-envelope-json") from None
    finally:
        _envelope.wipe_bytes(data)
    del data
    if not parse:
        sys.stdin = _EnvelopeStdin(raw)
        return None, False, None
    envelope = None
    pin_present = False
    pin = None
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        if strict:
            raise ValueError("invalid-envelope-json") from None
        parsed = None
    except (ValueError, RecursionError):
        raise ValueError("invalid-envelope-json") from None
    if isinstance(parsed, dict):
        envelope, unwrapped = _unwrap_receipt(parsed)
        pin_present, pin = _take_envelope_pin(envelope)
        if pin_present or unwrapped or _envelope.sensitive_echo():
            raw = json.dumps(envelope, separators=(",", ":"))
    elif strict:
        raise ValueError("envelope-must-be-a-json-object")
    sys.stdin = _EnvelopeStdin(raw)
    return envelope, pin_present, pin


def _cli_target(args: list[str]) -> tuple[str | None, list[str]]:
    """Resolve slash, noun/verb, and declared service aliases to one band path."""
    if not args:
        return None, []
    slash = "/" in args[0]
    if slash:
        raw = args[0]
        if (
            raw.startswith("/")
            or raw.endswith("/")
            or not all(_CROSSING_PART.fullmatch(part) for part in raw.split("/"))
            or len(args) not in {1, 2}
            or (len(args) == 2 and not args[1].lstrip().startswith("{"))
        ):
            return None, []
    try:
        path, remainder, complete = walk_target(ROOT, args)
    except (OSError, ValueError, TypeError, AttributeError):
        return None, []
    if not complete:
        return None, []
    return path.relative_to(ROOT).as_posix(), [] if slash else remainder


def _refuse_undeclared_hand_option_before_argv_guard(args: list[str]) -> bool:
    """Check parsed hand options before a JSON-shaped value is treated as an envelope."""
    try:
        target, words = _cli_target(args)
        if target is None or not words or not words[0].startswith("--"):
            return False
        path = ROOT / target
        if not ((path / "index.py").is_file() or _is_chord(path)):
            return False
        options = _hand_options(words, _intent_seat(path))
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
        if not has_index and not _is_chord(path, declaration):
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


def _stdin_required_signal(args: list[str]) -> str | None:
    """Refuse argv carriers named by a stop's stdin declaration."""
    if len(args) < 2:
        return None
    slash = "/" in args[0]
    try:
        target, remainder = _cli_target(args[:1] if slash else args)
        policy = _index(ROOT / target).get("envelope") if target is not None else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    if not isinstance(policy, dict) or policy.get("stdin") != "required":
        return None
    signal = policy.get("stdin_required_signal")
    if not isinstance(signal, str) or not signal:
        return None
    if any(word.lstrip().startswith("{") for word in (args[1:] if slash else remainder)):
        return signal
    forbidden = policy.get("forbid_argv_options")
    if not slash and isinstance(forbidden, list) and any(
        word.startswith("--") and word[2:].partition("=")[0] in forbidden for word in remainder
    ):
        return signal
    return None


def _requires_exousia(
    path: Path, remainder: list[str], envelope: dict | None,
    startup_unenveloped: bool,
) -> bool:
    try:
        declaration = _index(path)
        if "exousia_gate" not in declaration:
            return _boolean_word(_intent_seat(path), "exousia") is not False
        gate = declaration["exousia_gate"]
        if gate == "startup_unenveloped":
            startup_envelope = None if startup_unenveloped else envelope
            if startup_envelope is None and not remainder:
                fn = getattr(_load(path / "index.py"), "startup_apply_allowed", None)
                return not (callable(fn) and bool(fn()))
        elif gate == "stop":
            fn = getattr(_load(path / "index.py"), "requires_exousia", None)
            return not (callable(fn) and fn(envelope, remainder) is False)
    except Exception:
        return True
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
        from agathodaimon.lib.sacred_credential.index import verify_and_derive_caduceus

        derived = verify_and_derive_caduceus(pin)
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
    startup_unenveloped: bool = False,
) -> bool:
    if not pin_required or caduceus_root or target is None:
        return True
    if not _requires_exousia(ROOT / target, remainder, envelope, startup_unenveloped):
        return True
    if pin_required == "permission-denied":
        _front_answer("exousia-root-or-caduceus-required", "administrative-pin", ROOT / target,
                      sensitive=True, next_commands=[shlex.join(["caduceus", *target.split("/")])])
        return False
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
    _envelope.mark_gate_pin_present(True, pin)
    pin = None
    return True


def _trace_operation(target: str | None, remainder: list[str]) -> str:
    """Name only declared static staff loci; never copy argv or payload values."""
    return "agathodaimon.staff.cli.operation"


def _cli_prog() -> list[str]:
    source = ROOT / "cli.py"
    invoked = Path(sys.argv[0]) if sys.argv else source
    if invoked.name != source.name:
        try:
            if invoked.resolve() == source:
                return [invoked.name]
        except (OSError, RuntimeError):
            pass
    return ["python3", str(source)]


def _front_answer(signal: str, step: str, path: Path | None = None,
                  word: str | None = None, observed_extra=None,
                  sensitive: bool = False, **extra) -> None:
    """Answer a front-door miss without copying payload or option values."""
    request = _request_state.get()
    _request_state.set(request._replace(front_refused=True))
    walked = []
    cursor = ROOT
    stopped = word
    aliases = {}
    try:
        if path is not None:
            cursor = path.parent if path.is_file() else path
            walked = list(cursor.relative_to(ROOT).parts)
        elif request.args:
            cursor, remainder, complete = walk_target(ROOT, request.args)
            walked = list(cursor.relative_to(ROOT).parts)
            if remainder and (not complete or "/" not in request.args[0]):
                stopped = remainder[0]
        include_local_cli = step != "crossing" and _crossing_peer.get() is None
        targets = _lit_targets(include_local_cli=include_local_cli)
        children = _target_children(cursor, targets)
        if not walked:
            aliases, _ = _lit_aliases(targets)
        resolved = (cursor / "index.py").is_file() or _is_chord(cursor)
        help_result = _help_result(cursor) if resolved else {}
        fields = help_result.get("payload_fields")
    except (OSError, ValueError, TypeError, AttributeError, SyntaxError, RecursionError):
        children, fields, resolved, help_result = [], None, False, {}
    words = []
    depth = 0
    aligned = True
    option_value = False
    for index, item in enumerate(request.args):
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
        matches = difflib.get_close_matches(stopped, [*children, *aliases], n=1)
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
              "first_missing_signal": nullable_signal(signal), "mutation_performed": False,
              "stop": {"noun": noun, "verb": verb}, "observed": observed,
              "could_change_to": choices, "attempt": {"attempted": False, "step": step},
              "final_receipt": {"ok": False, "first_missing_signal": nullable_signal(signal)}}
    command = _cli_prog()
    if nearest is not None:
        result["next_commands"] = [shlex.join([*command, *walked, nearest, "--help"]),
                                   shlex.join([*command, *walked, "--help"])]
    else:
        result["next_commands"] = [shlex.join([*command, *walked, child, "--help"]) for child in children]
        if not result["next_commands"]:
            result["next_commands"] = [shlex.join([*command, *(walked if resolved else []), "--help"])]
    result.update(extra)
    if request.seat is not None:
        result["seat"] = request.seat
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
    original_stdin = sys.stdin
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
            sys.stdin = original_stdin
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
    args = list(sys.argv[1:] if argv is None else argv)
    token = _request_state.set(_RequestState(args=tuple(args)))
    try:
        return _run_request(args, warm_crossing=warm_crossing)
    finally:
        _request_state.reset(token)


def _run_request(args, *, warm_crossing):
    started = time.monotonic()
    try:
        folder = appliance_runtime_path("seats")
        seats = read_seats(folder, diagnostic=True)
    except (OSError, ValueError, UnicodeError, RecursionError):
        _front_answer("agathodaimon-seat-read-failed", "seat-read")
        return 2
    intents = read_intent_seats(folder)
    absent = [seat_id for seat_id, seat in seats.items() if seat["state"] == "absent"]
    if absent:
        _request_state.set(_request_state.get()._replace(seat={"folder": str(folder), "absent": absent}))
    token = _front_intents.set((intents,))
    try:
        band, remainder = _cli_target(args)
        help_words = {"--help", "-h"}
        scoped_help = ((band is not None and len(remainder) == 1 and remainder[0] in help_words)
                       or (len(args) == 2 and "/" in args[0] and args[1] in help_words))
        actuation = bool(args) and not scoped_help and not (
            len(args) == 1 and args[0] in (help_words | {"--version"}))
        if actuation and absent:
            _front_answer("agathodaimon-shared-seat-unavailable", "seat-read",
                          observed_extra={"absent": absent})
            return 2
        seat = None
        if actuation and band is not None:
            path = ROOT / band
            try:
                seat = _admitted_intent_seat(path)
            except InvalidIntentSeat:
                _front_answer("agathodaimon-intent-seat-invalid", "seat-read", path)
                return 2
        if warm_crossing and _crossing_peer.get() == "caduceus" and not _admit_caduceus_crossing(args):
            raise _CrossingNotAdmitted()
        with _envelope.intent_scope(seat):
            return _dispatch_scoped(args, folder, seats, intents, warm_crossing, started)
    finally:
        _front_intents.reset(token)


@_deed.deed_scope()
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
        with stream_receipt_seat(_request_state.get().seat):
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
    request = _request_state.get()
    stamp_target = request.stamp_target
    answer = None
    if stamp_target:
        try:
            answer = json.loads(raw)
        except (ValueError, TypeError):
            pass
    if (isinstance(answer, dict) and isinstance(answer.get("ok"), bool)
            and answer.get("schema") != "caduceus.chord.receipt.v1"
            and not request.dry_run and not request.front_refused and isinstance(stamp_target, str)
            and _deed.sent_count() == 0):
        try:
            target = _slash_target(stamp_target)
            deed = _index(target.parent).get("deed") if target is not None and target.is_file() else None
            if (isinstance(deed, dict)
                    and all(isinstance(deed.get(key), str) and deed[key] for key in ("verb", "target"))
                    and (answer["ok"] is False or _stage_changed(answer) is True)):
                _deed.send("sbin", deed["verb"], answer["ok"], target=deed["target"],
                           outcome="changed" if answer["ok"] else "refused",
                           signal=receipt_signal(answer) or "operation-failed",
                           duration_ms=int((time.monotonic() - started) * 1000))
        except Exception:
            print("caduceus-deed-post-failed", file=sys.stderr)
    if isinstance(answer, dict) and isinstance(answer.get("ok"), bool) and answer.get("schema") != "caduceus.chord.receipt.v1":
        if "envelope" not in answer:
            read_echo = _envelope.last_read_request()
            if read_echo is not None:
                answer = _envelope.attach(answer, read_echo)
        stamped = json.dumps(_stamp_receipt(answer, stamp_target)) + "\n"
    elif (isinstance(answer, dict) and answer.get("schema") == "caduceus.chord.receipt.v1"
          and request.seat is not None and "seat" not in answer):
        compact = raw == json.dumps(answer, separators=(",", ":")) + "\n"
        answer.setdefault("seat", request.seat)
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
    fields = seat.get("fields")
    if isinstance(fields, dict):
        names = set(fields)
    else:
        names = {value for key in ("required", "optional")
                 if isinstance(values := seat.get(key), list) for value in values if isinstance(value, str)}
    if names == _chord._CHORD_PART_NAMES:
        return None
    return {"seat_only": sorted(names - _chord._CHORD_PART_NAMES),
            "walker_only": sorted(_chord._CHORD_PART_NAMES - names)}


def _intent_boolean_declaration(declaration: dict, name: str) -> bool | str | None:
    if not isinstance(declaration, dict) or name not in declaration:
        return "absent"
    value = declaration[name]
    return value if value is None or isinstance(value, bool) else "invalid"


def _slash_options_next(args: list[str]) -> list[str]:
    parts = args[0].split("/")
    if not all(_CROSSING_PART.fullmatch(part) for part in parts):
        parts = []
    command = [*_cli_prog(), *parts]
    if not parts:
        return [shlex.join([*command, "--help"])]
    seat = _intent_seat(ROOT.joinpath(*parts))
    payload = seat.get("payload") if seat is not None else None
    fields = payload.get("fields") if isinstance(payload, dict) else None
    # A refusal must not paste PINs, secret fields, or arbitrary undeclared
    # values back into a receipt. Where safe replay is unclear, point at help.
    if _boolean_word(seat, "exousia") is not False:
        return [shlex.join([*command, "--help"])]
    names = _envelope.secret_names(seat, _HAND_SECRET_NAMES)
    normalized_names = {key.lower().replace("-", "").replace("_", "") for key in names}
    name = None
    for word in args[1:]:
        if word.startswith("--"):
            name, equal, value = word[2:].partition("=")
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name) or
                    name.lower().replace("-", "").replace("_", "") in normalized_names):
                break
            if not equal:
                continue
        else:
            value = word
        if (name != "dry-run" and (not isinstance(fields, dict) or name not in fields)
                or not re.fullmatch(r"[A-Za-z0-9_.:@/+\-]+", value)):
            break
        name = None
    else:
        return [shlex.join([*command, *args[1:]])]
    return [shlex.join([*command, "--help"])]


def _main(argv, folder, seats, intents, *, warm_crossing=False):
    args=list(sys.argv[1:] if argv is None else argv)
    if args and args[-1] == "-h" and not any(word.startswith("--") for word in args[:-1]):
        args[-1] = "--help"
    slash = bool(args and "/" in args[0])
    slash_help = slash and args[1:] == ["--help"]
    if slash and not slash_help and any(word.startswith("--") for word in args[1:]):
        _front_answer("agathodaimon-slash-form-rejects-options", "options",
                      next_commands=_slash_options_next(args))
        return 2
    wrapped_argv_pin = False
    argv_envelope = None
    argv_normalized = False
    if slash and len(args) == 2 and not slash_help:
        try:
            argv_envelope = json.loads(args[1])
        except (TypeError, ValueError, RecursionError):
            _front_answer("invalid-envelope-json", "parse-envelope")
            return 2
        if not isinstance(argv_envelope, dict):
            _front_answer("envelope-must-be-a-json-object", "parse-envelope")
            return 2
        try:
            argv_envelope, unwrapped = _unwrap_receipt(argv_envelope)
        except ValueError:
            _front_answer("receipt-carries-no-request", "unwrap-receipt")
            return 2
        if unwrapped:
            wrapped_argv_pin, _pin = _take_envelope_pin(argv_envelope)
            _pin = None
        argv_normalized = "schema" not in argv_envelope
        try:
            argv_envelope = _normalize_bare_payload(argv_envelope, args[0])
        except ValueError as exc:
            _front_answer(str(exc), "payload")
            return 2
        names = _envelope.secret_names(_intent_seat(ROOT / args[0]), _HAND_SECRET_NAMES)
        if _envelope.contains_secret(argv_envelope, names, allow_redacted_pin=True):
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
    if stdin_signal := _stdin_required_signal(args):
        if not caduceus_root and _refuse_undeclared_hand_option_before_argv_guard(args):
            return 2
        return _refuse_administrative(stdin_signal)
    if cold_crossing:
        if not _admit_caduceus_crossing(args):
            return 1
        for name in ("SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"):
            os.environ.pop(name, None)
    elif not caduceus_root and _refuse_unlit_gateway_stop(args):
        return 1
    # A JSON-argv request may carry a forbidden PIN and a dry-run field. Give
    # the target's dry-run refusal precedence without exposing either value.
    if argv_envelope is not None:
        preflight_target = _slash_target(args[0])
        if preflight_target is not None and not _dry_run_admits(preflight_target, argv_envelope):
            return 2
    if (not wrapped_argv_pin
            and any(isinstance(word, str) and word.lstrip().startswith("{") for word in args[1:])
            and _refuse_undeclared_hand_option_before_argv_guard(args)):
        return 2
    if wrapped_argv_pin or _argv_envelope_has_pin(args):
        return _refuse_administrative("exousia-pin-required")
    if not args or args == ["--help"]:
        census = {"loaded": [{"id": seat_id, "schema_version": seat["schema_version"]}
                             for seat_id, seat in seats.items() if seat["state"] == "loaded"],
                  "absent": [seat_id for seat_id, seat in seats.items() if seat["state"] == "absent"]}
        drift = _chord_part_names_drift(seats.get("caduceus.chord.v1", {}).get("seat"))
        if drift is not None:
            for entry in census["loaded"]:
                if entry["id"] == "caduceus.chord.v1":
                    entry["drift"] = drift
        targets = _lit_targets(include_local_cli=True)
        aliases, service_aliases = _lit_aliases(targets)
        result = {"schema": "agathodaimon.cli.spine.v1", "front_door": "caduceus",
                  "nouns": _target_children(ROOT, targets), "aliases": aliases,
                  "service_aliases": service_aliases, "seats": census}
        loaded = intents[0] if intents is not None else {}
        result["intents"] = {"loaded_count": len(loaded)}
        if intents is not None and intents[1]:
            result["intents"]["invalid"] = intents[1]
        print(json.dumps(result, indent=2) if args else json.dumps(result, separators=(",", ":"))); return 0
    if args == ["--version"]:
        print(_shelf_version()); return 0
    if slash_help:
        parts = args[0].split("/")
        path = ROOT
        for part in parts:
            if not part or part not in _children(path):
                _front_answer("unknown-path", "walk-path")
                return 2
            path /= part
        children = _lit_children(path)
        if not (path / "index.py").is_file() and not _is_chord(path):
            print(json.dumps({"noun": " ".join(parts), "verbs": children}, indent=2)); return 0
        result = _help_result(path)
        if children:
            result["verbs"] = children
        encode = dump_intent_projection if "exousia" in result else json.dumps
        print(encode(result, indent=2)); return 0
    if slash and len(args) == 1:
        stream_target = _slash_target(args[0])
        if (stream_target is not None and stream_target.is_file()
                and _index(stream_target.parent).get("envelope", {}).get("stdin") == "stream"):
            cli_target, remainder = _cli_target(args)
            if cli_target is None:
                _front_answer("invalid-stream-path", "stream-path")
                return 2
            # An unread stream cannot prove the absence of input.
            gate_envelope = {}
            if not _required_payload_admits(stream_target, gate_envelope):
                return 2
            if not _administrative_pin_admits(
                cli_target, remainder, gate_envelope, _pin_required(), caduceus_root,
                False, None,
            ):
                return 1
            return int(_load(stream_target).main() or 0)
        try:
            envelope, pin_present, pin = _capture_piped_envelope(strict=True)
        except ValueError as exc:
            signal = str(exc)
            _front_answer(signal, "unwrap-receipt" if signal == "receipt-carries-no-request" else "parse-envelope")
            return 2
        from agathodaimon._envelope import mark_gate_pin_present
        mark_gate_pin_present(pin_present)
        target = _slash_target(args[0])
        if target is None:
            _front_answer("unknown-path", "walk-path")
            return 2
        cli_target, remainder = _cli_target(args)
        try:
            normalized = _normalize_bare_payload(envelope, cli_target)
        except ValueError as exc:
            _front_answer(str(exc), "payload", target)
            return 2
        raw_envelope = sys.stdin.getvalue() if normalized is envelope else None
        envelope = normalized
        if not _dry_run_admits(target, envelope):
            return 2
        if not _required_payload_admits(target, envelope):
            return 2
        if not _validate_admitted_envelope(target, envelope, _intent_seat(target if target.is_dir() else target.parent),
                                            validate_fields=not target.is_dir()):
            return 2
        admitted = _administrative_pin_admits(
            cli_target, remainder, envelope, _pin_required(), caduceus_root,
            pin_present, pin,
        )
        pin = None
        if not admitted:
            return 1
        _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
        return _load_trace.run_cli(
            envelope, _trace_operation(cli_target, remainder),
            lambda: _invoke_envelope(target, envelope, raw_envelope),
        )
    if argv_envelope is not None:
        envelope = argv_envelope
        if _envelope.sensitive_echo():
            _take_envelope_pin(envelope)
            raw_envelope = json.dumps(envelope, separators=(",", ":"))
        else:
            raw_envelope = None if argv_normalized else args[1]
        target = _slash_target(args[0])
        if target is None:
            _front_answer("unknown-path", "walk-path")
            return 2
        cli_target, remainder = _cli_target(args)
        if not _required_payload_admits(target, envelope):
            return 2
        if not _validate_admitted_envelope(target, envelope, _intent_seat(target if target.is_dir() else target.parent),
                                            validate_fields=not target.is_dir()):
            return 2
        if not _administrative_pin_admits(
            cli_target, remainder, envelope, _pin_required(), caduceus_root,
            False, None,
        ):
            return 1
        _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
        return _load_trace.run_cli(
            envelope, _trace_operation(cli_target, remainder),
            lambda: _invoke_envelope(target, envelope, raw_envelope),
        )
    cli_target, remainder = (None, []) if slash else _cli_target(args)
    if cli_target is None:
        if args[0] == "__caduceus_crossing_probe_nonexistent__":
            print(f"unknown noun: {args[0]}", file=sys.stderr)
        _front_answer("unknown-noun", "walk-noun")
        return 2
    path = ROOT / cli_target
    declared_children = _children(path)
    has_index = (path / "index.py").is_file()
    chord = not has_index and _is_chord(path)
    if not has_index and not chord:
        def noun_help() -> int:
            print(json.dumps({"noun": " ".join(path.relative_to(ROOT).parts),
                              "verbs": _lit_children(path)}, indent=2))
            return 0
        if remainder == ["--help"]:
            return noun_help()
        if not remainder:
            try:
                _capture_piped_envelope(parse=False)
            except ValueError as exc:
                _front_answer(str(exc), "parse-envelope", path)
                return 2
        if remainder or (isinstance(sys.stdin, _EnvelopeStdin) and sys.stdin.getvalue()):
            _front_answer("agathodaimon-noun-has-no-act", "walk-noun", path, remainder[0] if remainder else None); return 2
        return noun_help()
    if not chord and remainder == ["--help"] and declared_children:
        result = _help_result(path)
        result["verbs"] = _lit_children(path)
        encode = dump_intent_projection if "exousia" in result else json.dumps
        print(encode(result, indent=2))
        return 0
    if remainder == ["--help"]: _help(path); return 0
    try:
        envelope, pin_present, pin = _capture_piped_envelope()
        from agathodaimon._envelope import mark_gate_pin_present
        mark_gate_pin_present(pin_present)
    except ValueError as exc:
        signal = str(exc)
        if signal in ("invalid-envelope-json", "agathodaimon-envelope-input-too-large"):
            _front_answer(signal, "parse-envelope", path)
        else:
            _front_answer("receipt-carries-no-request", "unwrap-receipt", path)
        return 2
    if declared_children and has_index and not remainder and (not isinstance(sys.stdin, _EnvelopeStdin) or not sys.stdin.getvalue()):
        print(json.dumps({"noun":" ".join(path.relative_to(ROOT).parts),"verbs":children},indent=2)); return 0
    # model-slot@.service supplies the slot as a single positional word.
    slot_word = (remainder[0] if cli_target == "local-ai/slot/run" and len(remainder) == 1
                 and not remainder[0].startswith("-") else None)
    if slot_word is not None:
        remainder = []
    # Choose the existing launch form before wrapping a legacy object.
    hand_form = (chord or slot_word is not None or (bool(remainder) and remainder[0].startswith("--"))
                 or (not remainder and (envelope is None or "schema" in envelope)))
    if envelope is not None:
        try:
            normalized = _normalize_bare_payload(envelope, cli_target)
        except ValueError as exc:
            _front_answer(str(exc), "payload", path)
            return 2
        if not hand_form and normalized is not envelope:
            try:
                sys.stdin = _EnvelopeStdin(json.dumps(normalized, separators=(",", ":")))
            except RecursionError:
                _front_answer("invalid-envelope-json", "parse-envelope", path)
                return 2
        envelope = normalized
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
        try:
            options = _hand_options(remainder, _intent_seat(path))
        except ValueError as exc:
            _front_answer(str(exc).replace(" ", "-"), "options", path); return 2
        if _refuse_undeclared_hand_option(path, options):
            return 2
        from agathodaimon._envelope import _pin_bearing_exousia
        if _pin_bearing_exousia({"payload": options}):
            return _refuse_administrative("exousia-pin-stdin-required")
        payload = envelope.get("payload")
        if payload is not None and not isinstance(payload, dict):
            _front_answer("envelope-payload-must-be-an-object", "payload", path); return 2
        if isinstance(payload, dict) and "dry-run" in payload and "dry-run" in options:
            if type(payload["dry-run"]) is not bool or type(options["dry-run"]) is not bool:
                _front_answer("agathodaimon-dry-run-invalid", "dry-run", path)
                return 2
            if payload["dry-run"] is True and options["dry-run"] is False:
                _front_answer("agathodaimon-dry-run-conflict", "dry-run", path)
                return 2
        positional = {"slot": slot_word} if slot_word is not None else {}
        envelope["payload"] = {**positional, **(payload or {}), **options}
        target = path if chord else path / "index.py"
        if not _dry_run_admits(target, envelope, remainder or None, hand_options=True):
            return 2
        if not _required_payload_admits(target, envelope):
            return 2
        if not _validate_admitted_envelope(target, envelope, _intent_seat(target if target.is_dir() else target.parent),
                                            validate_fields=not target.is_dir()):
            return 2
        admitted = _administrative_pin_admits(
            cli_target, [], envelope, _pin_required(), caduceus_root, pin_present, pin,
            startup_unenveloped=startup_unenveloped,
        )
        pin = None
        if not admitted:
            return 1
        _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
        return _load_trace.run_cli(envelope, _trace_operation(cli_target, remainder), lambda: _invoke_envelope(target, envelope, argv=remainder or None))
    target = path / "index.py"
    if not _dry_run_admits(target, envelope, remainder) or not _required_payload_admits(target, envelope):
        return 2
    if _index(path).get("hand") == "envelope":
        if remainder:
            _front_answer("unexpected-word", "walk-remainder", path, remainder[0])
            return 2
        if envelope is None:
            envelope = _fresh_envelope(cli_target)
        if not _administrative_pin_admits(cli_target, [], envelope, _pin_required(), caduceus_root, pin_present, pin):
            return 1
        _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
        return _load_trace.run_cli(envelope, _trace_operation(cli_target, remainder), lambda: _invoke_envelope(path / "index.py", envelope))
    if envelope is not None and "schema" in envelope and not _validate_admitted_envelope(
            path / "index.py", envelope, _intent_seat(path)):
        return 2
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
            _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
            return _stop_raised(exc)
        if fn is None:
            _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
            return _stop_has_no_act(path)
    admitted = _administrative_pin_admits(
        cli_target, remainder, envelope, _pin_required(), caduceus_root,
        pin_present, pin,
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

    _request_state.set(_request_state.get()._replace(stamp_target=cli_target))
    return _load_trace.run_cli(envelope, _trace_operation(cli_target, remainder), invoke_module)

if __name__ == "__main__": raise SystemExit(main())
