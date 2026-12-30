"""Keyman noun help and verb registration."""
from __future__ import annotations
import json
from pathlib import Path


def _verbs():
    return json.loads(Path(__file__).with_name("index.json").read_text(encoding="utf-8"))["children"]


def main(argv=None):
    args = list(argv or [])
    verbs = _verbs()
    if args and args not in (["--help"], ["-h"]):
        print(json.dumps({"ok": False,
                          "firstMissingSignal": "keyman-verb-unknown",
                          "valid_verbs": verbs,
                          "next_commands": ["sudo -n /vault/keyman/keyman --help", "caduceus --help"],
                          "mutationPerformed": False}, separators=(",", ":")))
        return 2
    print(json.dumps({"ok": True,
                      "firstMissingSignal": "none", "noun": "keyman", "verbs": verbs,
                      "mutationPerformed": False}, separators=(",", ":")))
    return 0


CLI_HELP = {
    "invocation_mode": "argv",
    "usage": "agathodaimon keyman --help",
    "argv": [],
    "requires": [],
}
