"""Run the configured Sway screen-off timer in the owner session."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def read_config(home: Path) -> tuple[int, int]:
    path = home / ".config/sway/screen-idle.json"
    try:
        with path.open(encoding="utf-8") as source:
            config = json.load(source)
    except FileNotFoundError:
        return 0, 0
    except (OSError, ValueError) as error:
        raise ValueError("screen-idle-config-unreadable") from error
    if not isinstance(config, dict):
        raise ValueError("invalid:screen_off_seconds")
    values = []
    for field in ("screen_off_seconds", "sleep_seconds"):
        value = config.get(field, 0)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 86400:
            raise ValueError("invalid:" + field)
        values.append(value)
    return values[0], values[1]


def read_seconds(home: Path) -> int:
    return read_config(home)[0]


def main() -> int:
    try:
        screen_off, sleep_sec = read_config(Path.home())
        if not screen_off and not sleep_sec:
            return 0
        argv = ["swayidle", "-w"]
        if screen_off > 0:
            argv.extend(["timeout", str(screen_off), 'swaymsg "output * power off"',
                         "resume", 'swaymsg "output * power on"'])
        if sleep_sec > 0:
            argv.extend(["timeout", str(sleep_sec), "systemctl suspend"])
        if os.environ.get("CADUCEUS_SCREEN_IDLE_DRY_RUN") == "1":
            print(json.dumps({"argv": argv}))
            return 0
        os.execvp(argv[0], argv)
    except (ValueError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
