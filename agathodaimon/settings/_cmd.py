"""Command helpers for desktop settings."""
from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import subprocess
from typing import Sequence

from agathodaimon._nidus.privilege import account_switch_prefix


def owner_session_command(argv: Sequence[str]) -> tuple[list[str], dict[str, str] | None]:
    command_argv = list(argv)
    if os.geteuid() != 0 or not command_argv or command_argv[0] not in OWNER_SESSION_TOOLS:
        return command_argv, None
    account = pwd.getpwnam(OWNER_USER)
    if os.geteuid() == account.pw_uid:
        return command_argv, None
    owner_uid = account.pw_uid
    environment = os.environ.copy()
    environment["XDG_RUNTIME_DIR"] = f"/run/user/{owner_uid}"
    environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/run/user/{owner_uid}/bus"
    environment["HOME"] = str(OWNER_HOME)
    environment.update(USER=account.pw_name, LOGNAME=account.pw_name, SHELL=account.pw_shell)
    return [*account_switch_prefix(account, runuser="runuser"), *command_argv], environment


def run_command(argv: Sequence[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    command_argv, environment = owner_session_command(argv)
    try:
        return subprocess.run(command_argv, input=input_text, capture_output=True, text=True, timeout=8, check=False, env=environment)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(command_argv, 127, "", str(exc))


def _default_card() -> tuple[str | None, str | None]:
    ok, sink_name, _ = command(["pactl", "get-default-sink"])
    good, text, _ = command(["pactl", "-f", "json", "list", "sinks"])
    cards_ok, cards_text, _ = command(["pactl", "-f", "json", "list", "cards"])
    if not ok or not good or not cards_ok:
        return None, None
    try:
        sinks, cards = json.loads(text), json.loads(cards_text)
        sink = next(item for item in sinks if isinstance(item, dict) and item.get("name") == sink_name)
        props = sink.get("properties") if isinstance(sink.get("properties"), dict) else {}
        card = None
        for card_id in (sink.get("card"), props.get("device.id")):
            card = next((item for item in cards if isinstance(item, dict) and card_id is not None
                         and str(item.get("index")) == str(card_id)), None)
            if card is not None:
                break
        if card is None and props.get("alsa.card") is not None:
            card = next((item for item in cards if isinstance(item, dict)
                         and isinstance(item.get("properties"), dict)
                         and str(item["properties"].get("alsa.card")) == str(props["alsa.card"])), None)
        if card is None:
            return None, None
        active = card.get("active_profile")
        profile = active.get("name") if isinstance(active, dict) else active
        return (card.get("name") if isinstance(card.get("name"), str) else None,
                profile if isinstance(profile, str) else None)
    except (ValueError, TypeError, StopIteration):
        return None, None


def pipewire_available() -> bool:
    return bool(shutil.which("pw-dump") and shutil.which("wpctl"))


def pipewire_dump() -> list:
    ok, text, _ = command(["pw-dump"])
    if not ok:
        return []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    return data if isinstance(data, list) else []


def pipewire_props(item: dict) -> dict:
    info = item.get("info")
    props = info.get("props") if isinstance(info, dict) else None
    if not isinstance(props, dict):
        props = item.get("props")
    return props if isinstance(props, dict) else {}


def pipewire_nodes(data: list, media_class: str) -> list:
    return [item for item in data if isinstance(item, dict)
            and item.get("type") == "PipeWire:Interface:Node"
            and pipewire_props(item).get("media.class") == media_class]


def pipewire_default(data: list, direction: str) -> str | None:
    nodes = pipewire_nodes(data, "Audio/Sink" if direction == "sink" else "Audio/Source")
    metadata = []
    for item in data:
        if (isinstance(item, dict) and item.get("type") == "PipeWire:Interface:Metadata"
                and pipewire_props(item).get("metadata.name") == "default"):
            rows = item.get("metadata")
            if isinstance(rows, list):
                metadata.extend(row for row in rows if isinstance(row, dict))
    for key in (f"default.audio.{direction}", f"default.configured.audio.{direction}"):
        for row in metadata:
            if row.get("key") != key:
                continue
            value = row.get("value")
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except ValueError:
                    continue
            name = value.get("name") if isinstance(value, dict) else None
            if isinstance(name, str) and name:
                return name
    target = "@DEFAULT_AUDIO_SINK@" if direction == "sink" else "@DEFAULT_AUDIO_SOURCE@"
    ok, text, _ = command(["wpctl", "inspect", target])
    match = re.search(r'^\s*\*?\s*node\.name\s*=\s*"([^"\n]+)"', text, re.MULTILINE) if ok else None
    if match:
        return match.group(1)
    if len(nodes) == 1:
        return pipewire_props(nodes[0]).get("node.name")
    return None


def pipewire_card(data: list, sink_name: str | None) -> dict | None:
    sink = next((item for item in pipewire_nodes(data, "Audio/Sink")
                 if pipewire_props(item).get("node.name") == sink_name), None)
    device_id = pipewire_props(sink).get("device.id") if sink else None
    devices = [item for item in data if isinstance(item, dict)
               and item.get("type") == "PipeWire:Interface:Device"
               and pipewire_props(item).get("media.class") == "Audio/Device"]
    if device_id is not None:
        return next((item for item in devices if str(item.get("id")) == str(device_id)), None)
    return next((item for item in devices if pipewire_profiles(item, "Profile")), None)


def pipewire_profiles(card: dict | None, kind: str) -> list:
    info = card.get("info") if isinstance(card, dict) else None
    params = info.get("params") if isinstance(info, dict) else None
    profiles = params.get(kind) if isinstance(params, dict) else None
    return [item for item in profiles if isinstance(item, dict)] if isinstance(profiles, list) else []


def command(argv: Sequence[str]):
    return _shared.command(argv)


from agathodaimon.settings import _shared
OWNER_USER = _shared.OWNER_USER
OWNER_HOME = _shared.OWNER_HOME
OWNER_SESSION_TOOLS = _shared.OWNER_SESSION_TOOLS
