#!/usr/bin/env python3
from __future__ import annotations
import importlib.util
import json
import shlex
import sys
from pathlib import Path
from io import BytesIO, StringIO

class _EnvelopeStdin(StringIO):
    @property
    def buffer(self):
        return BytesIO(self.getvalue().encode("utf-8"))


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
def _index(path: Path) -> dict:
    index = path / "index.json"
    if not index.is_file(): return {}
    return json.loads(index.read_text(encoding="utf-8"))

def _children(path: Path) -> list[str]: return list(_index(path).get("children", []))

def _load(path: Path):
    rel = path.relative_to(ROOT); safe = "agathodaimon.face_" + "_".join(rel.parts[:-1])
    spec = importlib.util.spec_from_file_location(safe, path)
    if spec is None or spec.loader is None: raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec); module.__package__ = "agathodaimon"; sys.modules[safe] = module; spec.loader.exec_module(module); return module

def _help(path: Path) -> None:
    prefix = " ".join(shlex.quote(part) for part in path.relative_to(ROOT).parts)
    command = f"{shlex.quote(sys.executable)} {shlex.quote(str(ROOT / 'cli.py'))}"
    if prefix:
        command += f" {prefix}"
    children = _children(path)
    print(json.dumps({"schema":"agathodaimon.cli.help.v1", "path":str(path.relative_to(ROOT)),
                      "description":"Navigate the guest staff commands; help makes no changes.",
                      "ok":True, "verbs":children,
                      "next_commands":[f"{command} {shlex.quote(child)} --help" for child in children] or [f"{command} --help"],
                      "mutation_performed":False}))

def _refuse(signal: str, path: Path = ROOT, token: str | None = None) -> int:
    prefix = " ".join(shlex.quote(part) for part in path.relative_to(ROOT).parts)
    command = f"{shlex.quote(sys.executable)} {shlex.quote(str(ROOT / 'cli.py'))}"
    if prefix:
        command += f" {prefix}"
    print(json.dumps({"ok": False, "first_missing_signal": signal, "token": token,
                      "valid_verbs": _children(path), "next_commands": [f"{command} --help"],
                      "mutation_performed": False}))
    return 2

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
    return target if target.is_file() else None

def echo_undeclared(envelope: dict) -> dict:
    """A no-main guest declares no payload, flags or rooms of its own."""
    # The clone has its own two-file staff kit, not the host package.
    from _envelope import KERNEL_KEYS, redact_echo

    for container in (envelope, envelope.get("payload")):
        if not isinstance(container, dict):
            continue
        flags = container.get("flags")
        exousia = flags.get("exousia") if isinstance(flags, dict) else None
        if any(name in carrier for carrier in (container, flags, exousia)
               if isinstance(carrier, dict) for name in ("pin", "oldPin", "newPin")):
            projected = {key: {} if isinstance(envelope[key], (dict, list)) else envelope[key]
                         for key in KERNEL_KEYS if key in envelope}
            projected["flags"] = {"exousia": {"pin": "[REDACTED]"}}
            return projected
    return redact_echo(envelope)


def _invoke_envelope(path: Path, envelope: dict, raw_envelope: str | None = None) -> int:
    mod = _load(path)
    fn = getattr(mod, "main", None)
    if fn is None:
        print(json.dumps({"schema":"agathodaimon.cli.read.v1","path":str(path.parent.relative_to(ROOT)),"ok":True,"envelope":echo_undeclared(envelope),"mutation_performed":False}))
        return 0
    original_stdin = sys.stdin
    try:
        sys.stdin = _EnvelopeStdin(raw_envelope if raw_envelope is not None else json.dumps(envelope))
        try:
            return int(fn([]) or 0)
        except SystemExit:
            transition = envelope.get("transition")
            if not isinstance(transition, str):
                raise
            command = transition.rstrip("/").rsplit("/", 1)[-1]
            return int(fn([command]) or 0)
        except Exception as exc:
            print(json.dumps({"schema": "agathodaimon.cli.envelope.v1", "ok": False, "error": str(exc), "mutation_performed": False}))
            return 1
    finally:
        sys.stdin = original_stdin

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(json.dumps({"schema":"agathodaimon.cli.spine.v1","nouns":_children(ROOT)},indent=2)); return 0
    if args in (["--help"], ["-h"]):
        _help(ROOT); return 0
    if args[-1:] == ["-h"]:
        args[-1] = "--help"
    original=args[:]
    if len(args) == 2 and "/" in args[0] and args[1] == "--help":
        target = _slash_target(args[0])
        if target is None:
            return _refuse("unknown-path", token=args[0])
        _help(target.parent); return 0
    if len(args) == 1 and "/" in args[0]:
        raw_envelope = sys.stdin.read()
        try:
            envelope = json.loads(raw_envelope)
        except (TypeError, json.JSONDecodeError):
            return _refuse("invalid-envelope-json", token=args[0])
        if not isinstance(envelope, dict):
            return _refuse("envelope-must-be-a-json-object", token=args[0])
        target = _slash_target(args[0])
        if target is None:
            return _refuse("unknown-path", token=args[0])
        return _invoke_envelope(target, envelope, raw_envelope)
    if len(args) == 2 and "/" in args[0]:
        try:
            envelope = json.loads(args[1])
        except (TypeError, json.JSONDecodeError):
            return _refuse("invalid-envelope-json", token=args[0])
        if not isinstance(envelope, dict):
            return _refuse("envelope-must-be-a-json-object", token=args[0])
        raw_envelope = args[1]
        target = _slash_target(args[0])
        if target is None:
            return _refuse("unknown-path", token=args[0])
        return _invoke_envelope(target, envelope, raw_envelope)
    remainder=args[1:]
    path=ROOT
    try:
        if args[0] not in _children(path): raise ValueError(args[0])
        path/=args[0]
        while remainder and remainder[0] in _children(path): path/=remainder.pop(0)
    except (ValueError,OSError,json.JSONDecodeError):
        return _refuse("unknown-noun", token=args[0])
    children=_children(path); has_index=(path/"index.py").is_file()
    if not has_index:
        if remainder == ["--help"]:
            _help(path); return 0
        if remainder or (not sys.stdin.isatty() and sys.stdin.read()):
            return _refuse("agathodaimon-noun-has-no-act", path, remainder[0] if remainder else None)
        print(json.dumps({"noun":original[0],"verbs":children},indent=2)); return 0
    if children and remainder and remainder[0] != "--help":
        return _refuse("unknown-verb", path, remainder[0])
    if (remainder==["--help"] and children) or (not remainder and children):
        print(json.dumps({"noun":original[0],"verbs":children},indent=2)); return 0
    if "--help" in remainder: _help(path); return 0
    mod=_load(path/"index.py"); fn=getattr(mod,"main",None)
    if fn is None:
        print(json.dumps({"schema":"agathodaimon.read.v1","path":str(path.relative_to(ROOT)),"ok":True,"mutation_performed":False})); return 0
    try: return int(fn(remainder) or 0)
    except TypeError as exc:
        if "positional argument" not in str(exc) and "positional arguments" not in str(exc): raise
        return int(fn() or 0)

if __name__ == "__main__": raise SystemExit(main())
