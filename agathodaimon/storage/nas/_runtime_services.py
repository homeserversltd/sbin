"""NAS dependent service discovery, lifecycle, and readback."""
from __future__ import annotations

import subprocess
import time
from typing import Any, Callable, NoReturn

from ._runtime_core import _fail, _record, Refusal, _systemctl
from ._runtime_mounts import (
    _read_regular_nofollow,
    _SAFE_UNIT,
    _systemctl_state,
    _unit_declares_mountpoint,
)

_SERVICE_SETTLE_BOUND_SECONDS = 15.0
_SERVICE_POLL_INTERVAL_SECONDS = 0.1
_SERVICE_TRANSITIONAL_STATES = frozenset({
    "activating", "deactivating", "reloading", "refreshing",
})
_SERVICE_STATE_RETURN_CODES = {
    "active": frozenset({0}),
    "inactive": frozenset({3}),
    "activating": frozenset({0, 3}),
    "deactivating": frozenset({0, 3}),
    "reloading": frozenset({0, 3}),
    "refreshing": frozenset({0, 3}),
    "failed": frozenset({3}),
}


def _update_services_not_running(receipt: dict[str, Any], unit: str, state: str,
                                 state_rc: int | None, *, start_rc: int | None = None,
                                 signal_name: str | None = None) -> None:
    """Keep the latest literal nonrunning dependent state, keyed by unit."""
    observations = receipt.setdefault("servicesNotRunning", [])
    if state == "active":
        receipt["servicesNotRunning"] = [
            item for item in observations
            if not isinstance(item, dict) or item.get("unit") != unit
        ]
        return
    if state not in {"inactive", "failed"}:
        return

    prior = next((item for item in observations
                  if isinstance(item, dict) and item.get("unit") == unit), None)
    item: dict[str, Any] = dict(prior) if prior is not None else {}
    item.update({
        "unit": unit, "state": state, "stateRc": state_rc,
        "rc": state_rc, "startAttempted": False,
    })
    if prior is not None and prior.get("startAttempted") is True:
        item.update({
            "rc": prior.get("startRc"), "startRc": prior.get("startRc"),
            "signal": prior.get("signal"), "startAttempted": True,
        })
    if start_rc is not None:
        item.update({
            "rc": start_rc, "startRc": start_rc, "startAttempted": True,
            "signal": signal_name,
        })
    if prior is None:
        observations.append(item)
    else:
        prior_index = observations.index(prior)
        observations[prior_index] = item
        receipt["servicesNotRunning"] = [
            value for index, value in enumerate(observations)
            if not isinstance(value, dict) or value.get("unit") != unit or index == prior_index
        ]


def _list_enabled_nas_services(receipt: dict[str, Any], mountpoint: str) -> list[dict[str, Any]]:
    """Census readable concrete NAS dependents, skipping unrelated unreadable rows."""
    result = _systemctl("list-unit-files", "--type=service", "--no-legend", "--no-pager",
                        step="service-census")
    if result.returncode != 0:
        _fail(receipt, "agathodaimon-nas-service-census-failed", "service-census",
              result.returncode)
    try:
        lines = result.stdout.decode("utf-8").splitlines()
    except UnicodeError:
        _fail(receipt, "agathodaimon-nas-service-census-invalid", "service-census",
              observed="invalid")
    receipt["servicesNotRunning"] = []
    services: list[dict[str, Any]] = []
    skipped_units: list[str] = []
    excluded_units: list[str] = []
    active_before_deadline: float | None = None
    for line in lines:
        fields = line.split()
        if len(fields) < 2 or not fields[0].endswith(".service"):
            continue
        unit, enabled_state = fields[0], fields[1]
        if unit in {"sdc1.service", "sdb1.service"}:
            excluded_units.append(unit)
            continue
        if (unit.endswith("@.service")
                or enabled_state in {"alias", "bad", "masked", "masked-runtime", "not-found"}):
            continue
        enabled = enabled_state in {"enabled", "enabled-runtime"}
        fragment: subprocess.CompletedProcess[bytes] | None = None
        fragment_failure: Refusal | None = None
        try:
            fragment = _systemctl("show", unit, "--property=FragmentPath", "--value",
                                  step="service-fragment-readback")
        except Refusal as failure:
            fragment_failure = failure
        cat: subprocess.CompletedProcess[bytes] | None = None
        cat_failure: Refusal | None = None
        try:
            cat = _systemctl("cat", unit, "--no-pager", step="service-unit-readback")
        except Refusal as failure:
            cat_failure = failure
        failed: subprocess.CompletedProcess[bytes] | Refusal | None = None
        if cat is not None and cat.returncode != 0:
            failed = cat
        elif cat_failure is not None:
            failed = cat_failure
        elif fragment is not None and fragment.returncode != 0:
            failed = fragment
        elif fragment_failure is not None:
            failed = fragment_failure

        fragment_path: str | None = None
        fragment_path_unreadable = fragment is None
        if fragment is not None:
            try:
                candidate = fragment.stdout.decode("utf-8").strip()
                if candidate and candidate != "/dev/null":
                    fragment_path = candidate
                else:
                    fragment_path_unreadable = True
            except UnicodeError:
                fragment_path_unreadable = True

        text: str | None = None
        cat_unreadable = cat is None
        if cat is not None:
            try:
                candidate = cat.stdout.decode("utf-8")
                if candidate.strip():
                    text = candidate
                else:
                    cat_unreadable = True
            except UnicodeError:
                cat_unreadable = True
                candidate = cat.stdout.decode("utf-8", "replace")
                if candidate.strip():
                    text = candidate
        if (text is None or cat_unreadable or (cat is not None and cat.returncode != 0)) and fragment_path is not None:
            try:
                raw, _metadata = _read_regular_nofollow(fragment_path, maximum=1024 * 1024)
            except (OSError, Refusal):
                cat_unreadable = True
            else:
                try:
                    fragment_text = raw.decode("utf-8")
                except UnicodeError:
                    cat_unreadable = True
                    fragment_text = raw.decode("utf-8", "replace")
                text = fragment_text if text is None else fragment_text + "\n" + text

        matches = text is not None and _unit_declares_mountpoint(text, mountpoint)
        unreadable = fragment_path_unreadable or cat_unreadable
        if failed is not None or unreadable:
            if isinstance(failed, subprocess.CompletedProcess):
                failed_rc = failed.returncode
            elif isinstance(failed, Refusal):
                failed_rc = failed.return_code
            else:
                failed_rc = None
            if matches:
                _fail(receipt, "agathodaimon-nas-service-unit-unreadable", "service-condition-readback",
                      failed_rc, unit=unit, mountpoint=mountpoint, observed="nas-dependent")
            skipped_units.append(unit)
            _record(receipt, "service-unit-skipped", True, unit=unit, rc=failed_rc,
                    reason="unit-readback-failed" if failed is not None else "declaration-unreadable",
                    observed="unreadable")
            continue
        if not matches:
            continue
        if active_before_deadline is None:
            active_before_deadline = time.monotonic() + _SERVICE_SETTLE_BOUND_SECONDS
        before_observation: dict[str, Any] = {}

        def capture_before(state: str, rc: int) -> None:
            before_observation.update(state=state, rc=rc)

        try:
            active = _service_active(unit, deadline=active_before_deadline, receipt=receipt,
                                     on_state=capture_before,
                                     step="service-active-preflight")
        except Refusal as failure:
            raise Refusal(failure.signal_name, failure.step, failure.return_code, receipt) from None
        before_state = before_observation.get("state")
        before_rc = before_observation.get("rc")
        if before_state is None:
            _fail(receipt, "agathodaimon-nas-service-state-unreadable",
                  "service-active-preflight", unit=unit)
        services.append({
            "unit": unit,
            "enabled": enabled,
            "activeBefore": active,
            "activeBeforeState": before_state,
            "activeBeforeRc": before_rc,
            "condition": mountpoint,
            "fragment": fragment_path,
        })
    receipt["services"] = [dict(service) for service in services]
    receipt["excludedServices"] = excluded_units
    _record(receipt, "service-census", True, nasDependentCount=len(services),
            units=[service["unit"] for service in services],
            skippedUnits=skipped_units, skippedUnitCount=len(skipped_units))
    return services


def _service_state_once(unit: str, *, timeout: float,
                        step: str = "service-state-readback") -> tuple[str, int]:
    if not _SAFE_UNIT.fullmatch(unit):
        raise Refusal("agathodaimon-nas-service-state-unreadable", step)
    result = _systemctl("is-active", unit, step=step, timeout=timeout)
    try:
        state = result.stdout.strip().decode("utf-8").strip()[:64]
    except UnicodeDecodeError:
        state = ""
    return state, result.returncode


def _service_active(unit: str, *, deadline: float | None = None,
                    receipt: dict[str, Any] | None = None,
                    on_state: Callable[[str, int], None] | None = None,
                    step: str = "service-state-readback") -> bool:
    """Read a settled service state; callers may share one batch deadline."""
    settle_deadline = (time.monotonic() + _SERVICE_SETTLE_BOUND_SECONDS
                       if deadline is None else deadline)
    last_state = "unknown"
    last_rc: int | None = None
    while True:
        remaining = settle_deadline - time.monotonic()
        timeout = min(1.0, remaining) if remaining > 0 else 0.1
        try:
            last_state, last_rc = _service_state_once(unit, timeout=max(0.001, timeout), step=step)
        except Refusal as failure:
            if (failure.signal_name == "agathodaimon-nas-command-timeout"
                    and last_state in _SERVICE_TRANSITIONAL_STATES
                    and time.monotonic() >= settle_deadline):
                settle_receipt = receipt if receipt is not None else {}
                _record(settle_receipt, step, False, unit=unit,
                        state=last_state, active=None, rc=failure.return_code)
                _record(settle_receipt, "service-state-settle", False, unit=unit,
                        lastState=last_state, boundSeconds=_SERVICE_SETTLE_BOUND_SECONDS,
                        rc=failure.return_code)
                raise Refusal("agathodaimon-nas-service-state-settle-timeout",
                              "service-state-settle", failure.return_code, settle_receipt) from None
            if receipt is not None:
                _record(receipt, step, False, unit=unit,
                        state=last_state, active=None, rc=failure.return_code)
            raise Refusal(failure.signal_name, failure.step, failure.return_code, receipt) from None
        valid_return_codes = _SERVICE_STATE_RETURN_CODES.get(last_state)
        if valid_return_codes is None or last_rc not in valid_return_codes:
            if receipt is not None:
                _record(receipt, step, False, unit=unit,
                        state=last_state, active=None, rc=last_rc)
            raise Refusal("agathodaimon-nas-service-state-unreadable", step,
                          last_rc, receipt)
        if on_state is not None:
            on_state(last_state, last_rc)
        if last_rc == 0 and last_state == "active":
            if receipt is not None:
                _update_services_not_running(receipt, unit, last_state, last_rc)
            return True
        if last_rc == 3 and last_state in {"inactive", "failed"}:
            if receipt is not None:
                _update_services_not_running(receipt, unit, last_state, last_rc)
            return False
        if last_state not in _SERVICE_TRANSITIONAL_STATES:
            if receipt is not None:
                _record(receipt, step, False, unit=unit,
                        state=last_state, active=None, rc=last_rc)
            raise Refusal("agathodaimon-nas-service-state-unreadable", step,
                          last_rc, receipt)
        remaining = settle_deadline - time.monotonic()
        if remaining <= 0:
            settle_receipt = receipt if receipt is not None else {}
            _record(settle_receipt, step, False, unit=unit,
                    state=last_state, active=None, rc=last_rc)
            _record(settle_receipt, "service-state-settle", False, unit=unit,
                    lastState=last_state, boundSeconds=_SERVICE_SETTLE_BOUND_SECONDS,
                    rc=last_rc)
            raise Refusal("agathodaimon-nas-service-state-settle-timeout",
                          "service-state-settle", last_rc, settle_receipt)
        time.sleep(min(_SERVICE_POLL_INTERVAL_SECONDS, remaining))


def _track_started_service(state: str, *, current: dict[str, Any], unit: str,
                           started: list[str]) -> None:
    if current.get("activeBefore"):
        return
    moved_to_running = state == "active" or state in _SERVICE_TRANSITIONAL_STATES
    moved_from_inactive_to_failed = (
        state == "failed" and current.get("activeBeforeState") == "inactive"
    )
    if (moved_to_running or moved_from_inactive_to_failed) and unit not in started:
        started.append(unit)


def _start_nas_services(receipt: dict[str, Any], info: dict[str, Any]) -> None:
    services = info.get("services", [])
    deadline = time.monotonic() + _SERVICE_SETTLE_BOUND_SECONDS
    _observe_nas_services(receipt, info, deadline=deadline)
    started = info.setdefault("servicesStarted", [])

    def refuse_after_observing_all(failure: Refusal) -> NoReturn:
        try:
            _observe_nas_services(receipt, info, deadline=deadline)
        except Refusal:
            pass
        raise Refusal(failure.signal_name, failure.step, failure.return_code, receipt) from None

    for service in services:
        unit = service["unit"]
        observation: dict[str, Any] = {}

        def on_state(state: str, state_rc: int, *, current: dict[str, Any] = service,
                     current_unit: str = unit) -> None:
            observation.update(state=state, rc=state_rc)
            _track_started_service(state, current=current, unit=current_unit, started=started)

        try:
            active = _service_active(unit, deadline=deadline, receipt=receipt, on_state=on_state)
        except Refusal as failure:
            refuse_after_observing_all(failure)
        before_state = observation.get("state")
        before_rc = observation.get("rc")
        if before_state is None:
            refuse_after_observing_all(Refusal(
                "agathodaimon-nas-service-state-unreadable", "service-state-readback", receipt=receipt))
        if service["activeBefore"] and not active:
            _record(receipt, "service-state-readback", False, unit=unit, state=before_state,
                    rc=before_rc, active=False,
                    enabled=service["enabled"], activeBefore=True, startAttempted=True)
            refuse_after_observing_all(Refusal(
                "agathodaimon-nas-preactive-service-stopped", "service-state-readback", receipt=receipt))
        if active:
            if not service["activeBefore"]:
                _record(receipt, "service-start-readback", True, unit=unit, state=before_state,
                        rc=before_rc, active=True,
                        enabled=service["enabled"], startAttempted=False)
            continue
        if not service["enabled"]:
            continue
        command_failure: Refusal | None = None
        try:
            command = _systemctl("start", unit, step="service-start", timeout=180)
        except Refusal as failure:
            command = None
            command_failure = failure
        observation.clear()
        try:
            after = _service_active(unit, deadline=deadline, receipt=receipt, on_state=on_state)
        except Refusal as failure:
            if command_failure is not None:
                refuse_after_observing_all(command_failure)
            refuse_after_observing_all(failure)
        after_state = observation.get("state")
        after_state_rc = observation.get("rc")
        if after_state is None:
            refuse_after_observing_all(Refusal(
                "agathodaimon-nas-service-state-unreadable", "service-state-readback", receipt=receipt))
        rc = (command_failure.return_code if command_failure is not None else
              command.returncode if command is not None else None)
        okay = command is not None and rc == 0 and after
        _record(receipt, "service-start", okay, unit=unit, enabled=True, state=after_state,
                active=after, rc=rc, stateRc=after_state_rc)
        if not okay:
            if command_failure is not None:
                refuse_after_observing_all(command_failure)
            if after_state in {"inactive", "failed"}:
                _update_services_not_running(
                    receipt, unit, after_state, after_state_rc,
                    start_rc=rc, signal_name="agathodaimon-nas-service-start-failed")
                continue
            refuse_after_observing_all(Refusal(
                "agathodaimon-nas-service-start-failed", "service-start", rc, receipt))


def _observe_nas_services(receipt: dict[str, Any], info: dict[str, Any], *,
                          track_started: bool = True,
                          deadline: float | None = None) -> dict[str, bool]:
    """Observe every dependent unit under one settle deadline, then refuse."""
    started = info.setdefault("servicesStarted", [])
    deadline = time.monotonic() + _SERVICE_SETTLE_BOUND_SECONDS if deadline is None else deadline
    states: dict[str, bool] = {}
    first_failure: Refusal | None = None
    for service in info.get("services", []):
        unit = service["unit"]
        observation: dict[str, Any] = {}

        def own_observation(state: str, state_rc: int, *, current: dict[str, Any] = service,
                            current_unit: str = unit) -> None:
            observation.update(state=state, rc=state_rc)
            if track_started:
                _track_started_service(state, current=current, unit=current_unit, started=started)

        try:
            active = _service_active(unit, deadline=deadline, receipt=receipt,
                                     on_state=own_observation)
        except Refusal as failure:
            if first_failure is None:
                first_failure = Refusal(failure.signal_name, failure.step,
                                        failure.return_code, receipt)
            continue
        state = observation.get("state")
        state_rc = observation.get("rc")
        if state is None:
            if first_failure is None:
                first_failure = Refusal("agathodaimon-nas-service-state-unreadable",
                                        "service-state-readback", receipt=receipt)
            continue
        if service["activeBefore"] and not active:
            _record(receipt, "service-state-readback", False, unit=unit, state=state,
                    rc=state_rc, active=False,
                    enabled=service["enabled"], activeBefore=True,
                    startAttempted=track_started)
            if first_failure is None:
                first_failure = Refusal("agathodaimon-nas-preactive-service-stopped",
                                        "service-state-readback", receipt=receipt)
            continue
        states[unit] = active
        _record(receipt, "service-state-readback", True, unit=unit, state=state,
                rc=state_rc, active=active,
                enabled=service["enabled"], activeBefore=service["activeBefore"],
                startAttempted=track_started)
    if first_failure is not None:
        raise Refusal(first_failure.signal_name, first_failure.step,
                      first_failure.return_code, receipt)
    return states


def _snapshot_after_start(receipt: dict[str, Any], info: dict[str, str],
                          before: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    after: dict[str, dict[str, Any]] = {}
    unreadable: list[Refusal] = []
    for name, unit in (("opener", info["open_unit"]), ("mount", info["mount_unit"])):
        try:
            rc, state = _systemctl_state(receipt, "is-active", unit, {0, 3})
        except Refusal as failure:
            unreadable.append(failure)
            after[name] = {"unit": unit, "state": "unknown", "active": None,
                           "rc": failure.return_code}
            continue
        valid = (rc == 0 and state == "active") or (rc == 3 and state == "inactive")
        if not valid:
            _record(receipt, "systemd-state-readback", False, unit=unit,
                    state=state[:64], rc=rc)
            unreadable.append(Refusal("agathodaimon-nas-unit-state-unreadable",
                                      "systemd-state-readback", rc, receipt))
            after[name] = {"unit": unit, "state": state[:64], "active": None, "rc": rc}
            continue
        after[name] = {"unit": unit, "state": state, "active": state == "active", "rc": rc}
        if not before[name]["active"] and state == "active":
            if unit not in receipt["unitsStarted"]:
                receipt["unitsStarted"].append(unit)
    receipt["unitStatesAfter"] = {name: dict(value) for name, value in after.items()}
    if unreadable:
        first = unreadable[0]
        raise Refusal(first.signal_name, first.step, first.return_code, receipt)
    return after


def _stop_service(receipt: dict[str, Any], unit: str) -> None:
    try:
        active = _service_active(unit, receipt=receipt)
    except Refusal as failure:
        raise Refusal(failure.signal_name, failure.step, failure.return_code, receipt) from None
    if not active:
        return
    try:
        result = _systemctl("stop", unit, step="service-stop", timeout=180)
    except Refusal as failure:
        raise Refusal(failure.signal_name, "service-stop", failure.return_code, receipt) from None
    try:
        after = _service_active(unit, receipt=receipt)
    except Refusal as failure:
        raise Refusal(failure.signal_name, failure.step, failure.return_code, receipt) from None
    okay = result.returncode == 0 and not after
    _record(receipt, "service-stop", okay, unit=unit, rc=result.returncode, inactive=not after)
    if not okay:
        signal_name = "agathodaimon-nas-service-stop-failed"
        if result.returncode != 0 and after:
            signal_name = "agathodaimon-nas-service-stop-busy"
        raise Refusal(signal_name, "service-stop", result.returncode, receipt)
    if unit not in receipt["servicesStopped"]:
        receipt["servicesStopped"].append(unit)


def _stop_fixed_unit(receipt: dict[str, Any], unit: str, step: str,
                     *, attempt_if_inactive: bool = False) -> None:
    rc, state = _systemctl_state(receipt, "is-active", unit, {0, 3})
    if (rc == 0 and state != "active") or (rc == 3 and state != "inactive"):
        _fail(receipt, "agathodaimon-nas-unit-state-unreadable", step + "-preflight", unit=unit)
    was_active = state == "active"
    if not was_active and not attempt_if_inactive:
        return
    try:
        result = _systemctl("stop", unit, step=step, timeout=180)
    except Refusal as failure:
        raise Refusal(failure.signal_name, step, failure.return_code, receipt) from None
    rc_after, after = _systemctl_state(receipt, "is-active", unit, {0, 3})
    inactive = rc_after == 3 and after == "inactive"
    okay = result.returncode == 0 and inactive
    _record(receipt, step, okay, unit=unit, rc=result.returncode,
            stateAfter=after[:64], inactive=inactive)
    if not okay:
        raise Refusal("agathodaimon-nas-systemd-stop-failed", step,
                      result.returncode, receipt)
    if was_active and unit not in receipt["unitsStopped"]:
        receipt["unitsStopped"].append(unit)
