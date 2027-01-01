"""Read the journal's disk usage without changing it."""
import importlib
import json
import os
from pathlib import Path
import re
import subprocess
from decimal import Decimal, InvalidOperation

from agathodaimon import _envelope
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.receipt_fields import nullable_signal

_band = importlib.import_module('agathodaimon.appliance.journal-vacuum.index')
_USAGE = re.compile(r'take up\s+([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]?i?B?)\b', re.IGNORECASE)
_LIMIT = 300 * 1024**2


def main(argv=None):
    del argv
    try:
        request = _envelope.read(max_input_bytes=4 * _band._MAX_REQUEST)
        payload = request.value.get('payload') if request.envelope else request.value
        if payload is not None and not isinstance(payload, dict):
            raise ValueError
    except ValueError:
        print(json.dumps({'ok': False, 'outcome': 'over', 'usageBytes': None, 'first_missing_signal': 'journal-vacuum-payload-invalid'}))
        return 1

    usage = None

    def consume(line):
        nonlocal usage
        match = _USAGE.search(line)
        if match:
            try:
                factor = _band._SIZE_FACTORS.get(match.group(2).upper())
                if factor is not None:
                    usage = int(Decimal(match.group(1)) * factor)
            except (InvalidOperation, ValueError, OverflowError):
                pass

    try:
        executable = '/usr/bin/journalctl'
        scratch = runtime_root()
        if scratch != Path('/') and os.environ.get('AGATHODAIMON_JOURNALCTL'):
            root = os.path.realpath(scratch)
            candidate = os.path.realpath(os.environ['AGATHODAIMON_JOURNALCTL'])
            if root == '/' or os.path.commonpath([root, candidate]) != root or candidate == root:
                raise OSError('journalctl stand-in outside scratch root')
            executable = candidate
        command = [executable, '--disk-usage']
        code = _band._run_bounded(command, consume)
        if code != 0:
            usage = None
    except (OSError, ValueError, subprocess.SubprocessError):
        usage = None
    observed = usage is not None
    current = observed and usage <= _LIMIT
    signal = 'none' if observed else 'journal-vacuum-usage-unread'
    print(json.dumps({'ok': observed, 'outcome': 'current' if current else 'over', 'usageBytes': usage, 'first_missing_signal': nullable_signal(signal)}))
    return 0 if observed else 1
