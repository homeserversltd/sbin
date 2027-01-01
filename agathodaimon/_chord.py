"""Run the staff's declared chord and ouroboros stages."""
from __future__ import annotations

import contextlib
import copy
import json
import re
import signal as signal_module
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass
from io import StringIO
from pathlib import Path

from agathodaimon._envelope import (
    _pin_bearing_exousia, _redact_declared, contains_secret, invalid_intent_field, secret_names,
)
from agathodaimon._seat import InvalidIntentSeat, dump_intent_projection
from agathodaimon._nidus.receipt_fields import nullable_signal


@dataclass(frozen=True)
class _ChordRuntime:
    """The front door's shared resolution, invocation and receipt plumbing."""

    root: Path
    secret_names: Collection[str]
    index: Callable[[Path], dict]
    intent_seat: Callable[[Path], dict | None]
    boolean_word: Callable[[dict | None, str], bool | None]
    seat_marked_value: Callable[[dict, dict | None, str], object]
    declares_dry_run: Callable[[Path, dict], bool]
    slash_target: Callable[[str], Path | None]
    invoke_envelope: Callable[[Path, dict], int]
    capture_output: Callable[[], StringIO]
    stamp_receipt: Callable[[dict, str], dict]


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


def _validate_chord(declaration: dict, runtime: _ChordRuntime):
    serve = declaration.get("serve")
    rescue = declaration.get("rescue", [])
    final = declaration.get("finally", [])
    if not all(isinstance(stages, list) for stages in (serve, rescue, final)):
        raise _ChordError("chord-stage-invalid")
    ring = declaration.get("ouroboros")
    stage_secrets = {}
    if "ouroboros" in declaration:
        if not isinstance(ring, dict) or not isinstance(ring.get("observe"), str):
            raise _ChordError("chord-stage-invalid")
        target = runtime.slash_target(ring["observe"])
        if target is None or not target.is_file():
            raise _ChordError("chord-stage-invalid")
        seat = runtime.intent_seat(target.parent)
        stage_secrets["observe"] = secret_names(seat, runtime.secret_names)
        if runtime.seat_marked_value(runtime.index(target.parent), seat,
                                     "mutation_allowed") is not False:
            raise _ChordError("chord-stage-invalid")
        arguments = ring.get("arguments", {})
        if not isinstance(arguments, dict):
            raise _ChordError("chord-stage-invalid")
        for name in ("deadline_seconds", "reobserve_deadline_seconds"):
            deadline = ring.get(name)
            if isinstance(deadline, bool) or not isinstance(deadline, int) or not 1 <= deadline <= 600:
                raise _ChordError("chord-stage-deadline-invalid")
        for ref in _references(arguments):
            parts = ref.split(".")
            if any(part in runtime.secret_names for part in parts[2:]):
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
            target = runtime.slash_target(snake) if isinstance(snake, str) and snake else None
            if not isinstance(sid, str) or not sid or sid in seen or (ring is not None and sid == "reobserve") or target is None or not target.is_file():
                raise _ChordError("chord-stage-invalid")
            stage_secrets[sid] = secret_names(runtime.intent_seat(target.parent), runtime.secret_names)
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
                if len(parts) >= 3 and parts[:2] == ["request", "payload"] and all(parts[2:]):
                    if any(part in runtime.secret_names for part in parts[2:]):
                        raise _ChordError("chord-ref-secret")
                    continue
                if len(parts) >= 4 and parts[0] == "stages" and parts[2] == "receipt" and parts[1] in seen and all(parts[3:]):
                    if any(part in stage_secrets[parts[1]] for part in parts[3:]):
                        raise _ChordError("chord-ref-secret")
                    continue
                raise _ChordError("chord-ref-unresolved")
            seen.add(sid)
            if phase == "serve":
                serve_ids.add(sid)
    if ring is not None:
        stage_secrets["reobserve"] = stage_secrets["observe"]
    return serve, rescue, final, stage_secrets


def _resolve_arguments(value, request, completed, request_secrets, stage_secrets, allow_unrun=False):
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
            names = request_secrets if parts[0] == "request" else stage_secrets[parts[1]]
            if contains_secret(current, names):
                raise _ChordError("chord-ref-secret")
            return copy.deepcopy(current)
        return {key: _resolve_arguments(child, request, completed, request_secrets, stage_secrets, allow_unrun)
                for key, child in value.items()}
    if isinstance(value, list):
        return [_resolve_arguments(child, request, completed, request_secrets, stage_secrets, allow_unrun)
                for child in value]
    return value


def _stage_changed(receipt):
    values = (receipt.get("changed"), receipt.get("mutation_performed"))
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


def _walk_chord(path: Path, envelope: dict, runtime: _ChordRuntime) -> int:
    interrupted = [False]
    def mark_interrupted(signum, frame):
        interrupted[0] = True
    previous = {sig: signal_module.getsignal(sig) for sig in (signal_module.SIGTERM, signal_module.SIGINT)}
    try:
        for sig in previous:
            signal_module.signal(sig, mark_interrupted)
        return _walk_chord_inner(path, envelope, interrupted, runtime)
    finally:
        for sig, handler in previous.items():
            signal_module.signal(sig, handler)


def _walk_chord_inner(
    path: Path, envelope: dict, interrupted: list[bool], runtime: _ChordRuntime,
) -> int:
    started = time.monotonic()
    routine_id = path.relative_to(runtime.root).as_posix()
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

    could_change_to = None

    def chord_receipt(ok, signal, failed, *, executed=False):
        signal = nullable_signal(signal)
        return {"schema": "caduceus.chord.receipt.v1", "ok": ok, "routine_id": routine_id,
                "stages": rows, "failed_stage": failed, "first_missing_signal": signal,
                "observed": {"routine_id": routine_id, "stageCount": len(rows)} if executed else None,
                "could_change_to": could_change_to,
                "attempt": {"attempted": bool(rows),
                            "stages": [{"stage_id": row["stage_id"], "outcome": row["outcome"]}
                                       for row in rows]},
                "final_receipt": {"ok": ok, "first_missing_signal": signal, "failed_stage": failed}}

    def preflight_refusal(reason, *, log_deed=True, **extra):
        if log_deed and not dry_run:
            _chord_deed(routine_id, [], False, False, reason, started)
        print(json.dumps({**chord_receipt(False, reason, None), **extra}))
        return 2

    if _pin_bearing_exousia(envelope):
        return preflight_refusal("chord-secret-carrier-refused")
    try:
        index = runtime.index(path)
        seat = runtime.intent_seat(path)
        declaration = _chord_source(index, seat)
        if declaration is not index:
            declaration = _native_chord_value({name: value for name, value in declaration.items()
                                               if name in _CHORD_PART_NAMES})
        serve, rescue, final, stage_secrets = _validate_chord(declaration, runtime)
        ring = declaration.get("ouroboros")
    except InvalidIntentSeat:
        return preflight_refusal("agathodaimon-intent-seat-invalid", log_deed=False)
    except (OSError, ValueError, _ChordError) as exc:
        reason = str(exc) if isinstance(exc, _ChordError) else "chord-stage-invalid"
        return preflight_refusal(reason)

    phases = [("serve", serve), ("rescue", rescue), ("finally", final)]
    if ring is not None:
        def ring_stage(sid, settle, deadline):
            return {"stage_id": sid, "snake": ring["observe"],
                    "arguments": {**ring.get("arguments", {}), "settle": settle}, "deadline_seconds": deadline}
        phases = [("observe", [ring_stage("observe", False, ring["deadline_seconds"])]),
                  ("serve", serve), ("rescue", rescue),
                  ("reobserve", [ring_stage("reobserve", True, ring["reobserve_deadline_seconds"])]),
                  ("finally", final)]
    could_change_to = {"stages": [stage["stage_id"] for _, stages in phases for stage in stages]}

    if failure := invalid_intent_field(envelope, seat):
        reason, _, key = failure
        return preflight_refusal(reason, log_deed=False, first_missing_field=key)
    if isinstance(payload, dict) and "dry-run" in payload:
        ring_stages = ([{"stage_id": "observe", "snake": ring["observe"]}] if ring is not None else [])
        for stage in ring_stages + serve + rescue + final:
            target = runtime.slash_target(stage["snake"])
            if target is not None and runtime.declares_dry_run(target.parent, runtime.index(target.parent)):
                continue
            # A seat-only claim gets the same refusal as the direct stop.
            # Keep the old aggregate signal when there is no affirmative seat.
            seat = runtime.intent_seat(target.parent) if target is not None else None
            reason = ("agathodaimon-dry-run-undeclared" if runtime.boolean_word(seat, "dry-run") is True
                      else "chord-dry-run-undeclared-stage")
            return preflight_refusal(reason, log_deed=False, first_missing_field=stage["stage_id"])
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
        previous_row["first_missing_signal"] = "chord-interrupted"
        if settled_by == previous_row["stage_id"]:
            settled_by = None
        if failed is None:
            failed, signal = previous_row["stage_id"], "chord-interrupted"
        if previous_phase == "serve" or (ring is not None and previous_phase == "observe"):
            blocked = True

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
                and not (phase == "finally" and nullable_signal(completed.get(dep, {}).get("first_missing_signal")) == "chord-interrupted")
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
                arguments = _resolve_arguments(stage.get("arguments", {}), envelope, completed,
                                               runtime.secret_names, stage_secrets, phase != "serve")
                row["arguments"] = arguments
                stage_envelope = copy.deepcopy(envelope)
                payload = stage_envelope.get("payload")
                stage_envelope["payload"] = {**(payload if isinstance(payload, dict) else {}), **arguments}
                stage_envelope["routine"] = {"request": _redact_declared(envelope, stage_secrets[sid]), "routine_id": routine_id,
                                             "stage": {"stage_id": sid, "arguments": _redact_declared(arguments, stage_secrets[sid])}}
                stdout = runtime.capture_output()
                before = time.monotonic()
                stage_target = runtime.slash_target(band)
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
                        code = runtime.invoke_envelope(stage_target, stage_envelope)
                    except SystemExit as exc:
                        code = exc.code if isinstance(exc.code, int) else 1
                elapsed = time.monotonic() - before
                try:
                    receipt = json.loads(stdout.getvalue())
                    if not isinstance(receipt, dict):
                        raise ValueError("not an object")
                    answered_stop = receipt.get("stop")
                    printed_stop = "stop" in receipt
                    receipt = runtime.stamp_receipt(receipt, band)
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
                    refusal = nullable_signal(receipt.get("first_missing_signal")) or "chord-stage-refused"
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
                if phase not in ("rescue", "finally") or refusal is not None:
                    refusal = "chord-interrupted"
                    row["first_missing_signal"] = nullable_signal(refusal)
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
    for row, duration_ms, refusal in zip(rows, stage_durations, stage_refusals):
        word = _stage_word(row)
        if word == "changed" or (word == "refused" and not dry_run):
            _stage_deed(routine_id, row, word,
                        nullable_signal(row.get("first_missing_signal")) or refusal, duration_ms)
    serve_offset = 1 if ring is not None else 0
    final_offset = serve_offset + len(serve) + len(rescue)
    serve_ok = all(not stage.get("required", True) or row["outcome"] == "stage-completed"
                   or (row["outcome"] == "stage-skipped" and row.get("skipped_by") == "settled")
                   for stage, row in zip(serve, rows[serve_offset:serve_offset + len(serve)]))
    final_rows = rows[final_offset:]
    ok = failed is None and serve_ok and all(row["outcome"] == "stage-completed" for row in final_rows)
    if not ok and failed is None and serve_ok and signal == "none" and any(
        row["outcome"] == "stage-skipped" for row in final_rows
    ):
        signal = "chord-finally-dependency-not-completed"
    if changed or (not dry_run and not ok):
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
        names = stage_secrets[row["stage_id"]]
        row["arguments"] = _redact_declared(row["arguments"], names)
        if isinstance(row["receipt"], dict):
            row["receipt"] = _redact_declared({key: value for key, value in row["receipt"].items()
                                               if key not in {"raw_envelope", "envelope"}}, names)
    answer = chord_receipt(ok, signal, failed, executed=True)
    if change_known or changed:
        answer["changed"] = changed
    if settled_by is not None:
        answer["settledBy"] = settled_by
    print(json.dumps(answer, separators=(",", ":")))
    return 0 if ok else 1
