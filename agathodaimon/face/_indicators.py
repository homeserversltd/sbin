"""Desktop volume, meter, and badge operations."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from agathodaimon._nidus.run import run as nidus_run

from agathodaimon.face._session import (
    FaceError, _benchmark_call, _owner_utility, _require_string, owner_run,
    owner_session_environment,
)


def volume(payload: dict[str, Any]) -> Mapping[str, Any]:
    step = _require_string(payload, "step", "face-volume-step-required")
    if step not in {"+5", "-5", "mute"}:
        raise FaceError("face-volume-step-invalid")
    environment, socket_source = owner_session_environment(discover=True, enter_owner=True)
    pactl = _owner_utility("pactl")
    if pactl is None:
        raise FaceError("face-volume-pactl-unavailable", socket_source=socket_source)
    default = owner_run([pactl, "get-default-sink"], environment)
    sink = default.stdout.strip() if default.returncode == 0 else ""
    if not sink:
        listed = owner_run([pactl, "list", "short", "sinks"], environment)
        if listed.returncode == 0:
            for line in listed.stdout.splitlines():
                columns = line.split()
                if len(columns) > 1 and "hdmi" in line:
                    sink = columns[1]
                    break
    if not sink:
        raise FaceError("face-volume-sink-unavailable", socket_source=socket_source)
    commands = []
    if step == "+5":
        commands = [[pactl, "set-sink-mute", sink, "0"], [pactl, "set-sink-volume", sink, "+5%"]]
    elif step == "-5":
        commands = [[pactl, "set-sink-volume", sink, "-5%"]]
    else:
        commands = [[pactl, "set-sink-mute", sink, "toggle"]]
    for command in commands:
        result = owner_run(command, environment)
        if result.returncode != 0:
            raise FaceError("face-volume-change-failed", sink=sink, socket_source=socket_source)
    observed = owner_run([pactl, "list", "sinks"], environment)
    if observed.returncode != 0:
        raise FaceError("face-volume-readback-failed", sink=sink, socket_source=socket_source)
    in_sink = False
    mute: bool | None = None
    level: int | None = None
    for line in observed.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("Name:"):
            in_sink = stripped.split(":", 1)[1].strip() == sink
            continue
        if not in_sink:
            continue
        if stripped.startswith("Mute:") and mute is None:
            mute_value = stripped.split(":", 1)[1].strip().lower()
            if mute_value not in {"yes", "no"}:
                raise FaceError("face-volume-mute-readback-invalid", sink=sink, socket_source=socket_source)
            mute = mute_value == "yes"
        if stripped.startswith("Volume:") and level is None:
            match = re.search(r"(\d+)%", stripped)
            if match:
                level = int(match.group(1))
        if stripped.startswith("Formats:"):
            break
    if mute is None or level is None:
        raise FaceError("face-volume-readback-invalid", sink=sink, socket_source=socket_source)
    notify = {"available": False, "ok": None}
    dunstify = _owner_utility("dunstify")
    if dunstify is not None:
        notify_value = 0 if mute else level
        notify_text = "Muted" if mute else f"{level}%"
        notified = _benchmark_call(
            "staff.notify",
            lambda: owner_run([
                # Short flags and the stack-tag hint: dunst 1.12 (Debian) and 1.13 (Arch) both accept these.
                dunstify, "-a", "volume", "-r", "91190", "-u", "low", "-t", "1200",
                "-h", f"int:value:{notify_value}", "-h", "string:x-dunst-stack-tag:volume",
                "Volume", notify_text,
            ], environment, timeout=5),
            success=lambda result: isinstance(result, subprocess.CompletedProcess) and result.returncode == 0,
        )
        notify = {"available": True, "ok": notified.returncode == 0}
    return {"ok": True, "firstMissingSignal": "none", "sink": sink, "level": level, "mute": mute, "notification": notify, "socket_source": socket_source}


def _bars(pct: int) -> str:
    filled = max(0, min(4, (int(pct) + 24) // 25))
    return "▰" * filled + "▱" * (4 - filled)


def _class_for(pct: int) -> str:
    if pct >= 85:
        return "high"
    if pct >= 60:
        return "medium"
    return "low"


def _cpu_percent() -> int:
    def sample() -> tuple[int, int]:
        try:
            fields = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0].split()
            values = [int(item) for item in fields[1:9]]
        except (OSError, IndexError, ValueError):
            raise FaceError("face-meter-cpu-observation-failed")
        if len(values) != 8:
            raise FaceError("face-meter-cpu-observation-invalid")
        user, nice, system, idle, iowait, irq, softirq, steal = values
        return sum(values), idle + iowait
    total1, idle1 = sample()
    time.sleep(0.25)
    total2, idle2 = sample()
    delta_total = total2 - total1
    delta_idle = idle2 - idle1
    return (100 * (delta_total - delta_idle) // delta_total) if delta_total > 0 else 0


def _run_text(argv: Sequence[str], signal: str) -> str:
    try:
        result = nidus_run(list(argv), timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise FaceError(signal)
    if result.returncode != 0:
        raise FaceError(signal)
    return result.stdout


def _memory_values() -> tuple[int, int]:
    text = _run_text(["free", "-m"], "face-meter-ram-command-failed")
    row = next((line.split() for line in text.splitlines() if line.strip().startswith("Mem:")), None)
    if row is None or len(row) < 3:
        raise FaceError("face-meter-ram-observation-invalid")
    try:
        return int(row[1]), int(row[2])
    except ValueError:
        raise FaceError("face-meter-ram-observation-invalid")


def _disk_values() -> tuple[int, int, int]:
    text = _run_text(["df", "-Pm", "/"], "face-meter-disk-command-failed")
    rows = [line.split() for line in text.splitlines() if line.strip()]
    if len(rows) < 2 or len(rows[1]) < 6:
        raise FaceError("face-meter-disk-observation-invalid")
    try:
        used, total = int(rows[1][2]), int(rows[1][1])
        percent = int(rows[1][4].rstrip("%"))
    except ValueError:
        raise FaceError("face-meter-disk-observation-invalid")
    return used, total, percent


def _temp_c() -> int | None:
    for hwmon in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        try:
            if (hwmon / "name").read_text(encoding="utf-8").strip() != "coretemp":
                continue
        except OSError:
            continue
        for label in sorted(hwmon.glob("temp*_label")):
            try:
                if label.read_text(encoding="utf-8").strip() == "Package id 0":
                    input_path = Path(str(label)[:-6] + "_input")
                    return (int(input_path.read_text(encoding="ascii").strip()) + 500) // 1000
            except (OSError, ValueError):
                continue
        try:
            return (int((hwmon / "temp1_input").read_text(encoding="ascii").strip()) + 500) // 1000
        except (OSError, ValueError):
            continue
    for zone in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
        try:
            zone_type = (zone / "type").read_text(encoding="utf-8").strip()
            if zone_type not in {"x86_pkg_temp", "acpitz"}:
                continue
            raw = int((zone / "temp").read_text(encoding="ascii").strip())
            return (raw + 500) // 1000
        except (OSError, ValueError):
            continue
    return None


def meter(payload: dict[str, Any]) -> Mapping[str, Any]:
    kind = _require_string(payload, "kind", "face-meter-kind-required")
    if kind not in {"cpu", "ram", "disk"}:
        raise FaceError("face-meter-kind-invalid")
    if kind == "cpu":
        pct = _cpu_percent()
        text = f"CPU {_bars(pct)}"
        class_name = _class_for(pct)
        tooltip = f"CPU: {pct}%"
        celsius = _temp_c()
        if celsius is not None:
            tooltip += f" · {celsius}°C"
        return {"ok": True, "firstMissingSignal": "none", "text": text, "tooltip": tooltip, "class": class_name, "value": pct}
    if kind == "ram":
        total, used = _memory_values()
        if total <= 0:
            raise FaceError("face-meter-ram-total-invalid")
        pct = used * 100 // total
        return {"ok": True, "firstMissingSignal": "none", "text": f"RAM {_bars(pct)}", "tooltip": f"RAM: {pct}% ({used}/{total} MiB)", "class": _class_for(pct), "value": pct}
    if kind == "disk":
        used, total, pct = _disk_values()
        if total <= 0:
            raise FaceError("face-meter-disk-total-invalid")
        return {"ok": True, "firstMissingSignal": "none", "text": f"DSK {_bars(pct)}", "tooltip": f"Disk /: {pct}% ({used}/{total} MiB)", "class": _class_for(pct), "value": pct}


def _load_optional_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
        return None


def _item_name(value: Any, fallback: str) -> str:
    if not isinstance(value, dict):
        return fallback
    return str(value.get("description") or value.get("name") or value.get("hotfix_id") or value.get("id") or fallback)


def badge(payload: dict[str, Any]) -> Mapping[str, Any]:
    feed_path = os.environ.get("HARMONIA_FEED_PATH")
    receipt_override = os.environ.get("HARMONIA_RECEIPT_DIR")
    receipt_dir = Path(receipt_override) if receipt_override is not None else Path("/var/lib/harmonia/receipts/hometv-update-latest")
    if receipt_override is None and not receipt_dir.exists():
        receipt_dir = receipt_dir.parent / "tv-update-latest"
    subscription_path = Path(os.environ.get("HARMONIA_SUBSCRIPTION_PATH", "/var/lib/harmonia/subscription.json"))
    try:
        if feed_path is not None:
            feed_text = Path(feed_path).read_text(encoding="utf-8")
        else:
            argv = ["/usr/local/bin/harmonia", "interactable", "list", "--json"]
            if os.geteuid() != 0:
                argv = ["sudo", "-n", *argv]
            feed_text = nidus_run(argv, check=True, timeout=None).stdout
        feed = json.loads(feed_text)
    except (OSError, UnicodeError, ValueError, RecursionError, subprocess.SubprocessError):
        raise FaceError("harmonia-feed-observation-failed")
    if not isinstance(feed, dict):
        raise FaceError("harmonia-feed-object-required")
    if feed.get("schema") == "harmonia.receipt.v1":
        if feed.get("ok") is False:
            raise FaceError("harmonia-feed-observation-failed")
        payload = feed.get("payload")
        if not isinstance(payload, dict):
            raise FaceError("harmonia-feed-object-required")
        rows = payload.get("interactables", [])
    else:
        rows = feed.get("interactables", [])
    pending = [
        row["target_path"].strip()
        for row in rows
        if isinstance(row, dict)
        and isinstance(row.get("target_path"), str)
        and row["target_path"].strip()
        and not row.get("silenced")
        and not row.get("has_run")
    ] if isinstance(rows, list) else []
    subscription = _load_optional_json(subscription_path)
    hotfix_ledger = subscription.get("hotfix_ledger", {}) if isinstance(subscription, dict) else {}
    if not isinstance(hotfix_ledger, dict):
        hotfix_ledger = {}
    hotfixes: list[str] = []
    hotfix_dir = receipt_dir / "hotfixes"
    try:
        receipt_paths = sorted(hotfix_dir.glob("*.json")) if hotfix_dir.is_dir() else []
    except OSError:
        receipt_paths = []
    for path in receipt_paths:
        item = _load_optional_json(path)
        if not isinstance(item, dict):
            continue
        hotfix_id = str(item.get("hotfix_id") or path.stem)
        unresolved = item.get("lifecycle") == "blocked" or (
            item.get("eligibility_comparison") == "nonempty" and hotfix_id not in hotfix_ledger
        )
        if unresolved:
            hotfixes.append(_item_name(item, hotfix_id))
    ledger_path = receipt_dir.parent / "hometv-ledger.jsonl"
    if not ledger_path.exists():
        ledger_path = receipt_dir.parent / "tv-ledger.jsonl"
    entries: list[dict[str, Any]] = []
    try:
        for line in ledger_path.read_text(encoding="utf-8").splitlines():
            try:
                value = json.loads(line)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if isinstance(value, dict) and isinstance(value.get("run_id"), str):
                entries.append(value)
    except (OSError, UnicodeError):
        pass
    latest_run_id = entries[-1]["run_id"] if entries else None
    failed_modules = [
        str(entry.get("module_id") or "unnamed module")
        for entry in entries
        if entry.get("run_id") == latest_run_id and entry.get("ok") is False
    ]
    if hotfixes:
        state = "bad"
        tooltip = "An update needs attention"
    elif failed_modules:
        state = "bad"
        tooltip = "Last update failed"
    elif pending:
        state = "medium"
        waiting = "1 update waiting" if len(pending) == 1 else f"{len(pending)} updates waiting"
        tooltip = waiting + "\n" + "\n".join(f"• {path}" for path in pending)
    else:
        state = "good"
        tooltip = "Up to date"
    return {
        "ok": True, "firstMissingSignal": "none", "text": "󰚰", "class": state,
        "tooltip": tooltip, "pending_count": len(pending),
        "hotfix_count": len(hotfixes), "failed_module_count": len(failed_modules),
    }
