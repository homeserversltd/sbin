"""Envelope door for the Hermes Kanban management beat.

The runner answers only after its detached child has acquired the beat lock;
dry runs remain synchronous.
"""
from __future__ import annotations

import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

from agathodaimon import _envelope
from agathodaimon._nidus.receipt import emit
from agathodaimon.hermes.kanban import runner


def main(arguments=None):
    try:
        request = _envelope.read(known_fields=('board', 'cause', 'dry-run', 'dry_run'))
        for field in ('dry-run', 'dry_run'):
            value = request.payload.get(field)
            if value is not None and not isinstance(value, bool):
                raise ValueError(f'{field} must be a boolean or null')
        user = os.environ.get('CADUCEUS_HERMES_USER', 'hermes')
        if pwd.getpwuid(os.geteuid()).pw_name == user:
            receipt = runner.run(request.payload)
        else:
            env_names = ('CADUCEUS_HERMES_USER', 'CADUCEUS_HERMES_HOME', 'CADUCEUS_HERMES_CLI', 'CADUCEUS_HERMES_KANBAN_HOME')
            assignments = [f'{key}={os.environ[key]}' for key in env_names if key in os.environ]
            runner_path = Path(runner.__file__).resolve()
            pythonpath = os.pathsep.join(
                part for part in (str(runner_path.parents[3]), os.environ.get('PYTHONPATH')) if part
            )
            assignments.append(f'PYTHONPATH={pythonpath}')
            cmd = ['sudo', '-n', '-u', user, 'env', *assignments, sys.executable, '-B', str(runner_path)]
            proc = subprocess.run(cmd, input=json.dumps(request.payload), text=True, capture_output=True)
            receipt = json.loads(proc.stdout)
        return emit(_envelope.attach(receipt, request))
    except (OSError, KeyError, ValueError, _envelope.EnvelopeError, subprocess.SubprocessError):
        return emit({'ok': False, 'boards': [], 'beats': 0, 'event_through': None,
                     'mutation_performed': False, 'first_missing_signal': 'hermes-kanban-beat-failed'})
