"""Run the kanban beat in the Hermes account, not the staff caller's account."""
from __future__ import annotations

import json
import os
import re
import select
import sqlite3
import subprocess
import sys
from pathlib import Path

from agathodaimon.hermes.kanban import decision
from agathodaimon._deed import send
from agathodaimon._nidus import run as nidus_run
from agathodaimon._nidus.lock import LockUnavailable, acquire_fd

NO_ACTION = {'hold-record-state', 'noop', 'skip', 'inspect-running-do-not-steal-pan', 'hold-blocked'}


def _cli(*args, profile='default', on_start=None):
    home = decision.hermes_home()
    env = {'HOME': str(home.parent), 'HERMES_HOME': str(home),
           'HERMES_KANBAN_HOME': str(decision.kanban_home()),
           'PATH': '/usr/local/bin:/usr/bin:/bin',
           'HERMES_PROFILE': profile, 'PYTHONDONTWRITEBYTECODE': '1'}
    command = [decision.hermes_cli(), '-p', profile, *args]
    if on_start is None:
        return nidus_run.run(command, timeout=None, text=True, env=env)
    proc = nidus_run.popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        on_start()
    except Exception:
        proc.terminate()
        proc.communicate()
        raise
    stdout, stderr = proc.communicate()
    return subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)


def _read_boards(home):
    """Read Hermes board identity markers without starting its writable CLI."""
    root = home / 'kanban' / 'boards'
    items = [('default', root / 'default' / 'board.json')]
    if root.is_dir():
        items.extend((child.name, child / 'board.json') for child in sorted(root.iterdir(), key=lambda p: p.name.lower())
                     if child.is_dir() and child.name != 'default' and (child / 'board.json').is_file())
    found = []
    for slug, marker in items:
        try:
            meta = json.loads(marker.read_text(encoding='utf-8-sig')) if marker.is_file() else {}
        except (OSError, ValueError):
            meta = {}
        if not isinstance(meta, dict) or not meta.get('archived'):
            found.append(slug)
    return found


def _board_available(home, board):
    if not isinstance(board, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', board):
        return False
    root = home / 'kanban' / 'boards' / board
    marker = root / 'board.json'
    database = home / 'kanban.db' if board == 'default' else root / 'kanban.db'
    if not database.is_file() or (board != 'default' and not marker.is_file()):
        return False
    if marker.is_file():
        try:
            meta = json.loads(marker.read_text(encoding='utf-8-sig'))
            if not isinstance(meta, dict) or meta.get('archived'):
                return False
        except (OSError, ValueError):
            return False
    return True


def _failure_count(board, ok):
    path = decision.kanban_home() / 'kanban' / 'beat.sqlite3'
    with sqlite3.connect(path) as con:
        con.execute('create table if not exists beat_failures (board text primary key, consecutive integer not null)')
        previous = con.execute('select consecutive from beat_failures where board = ?', (board,)).fetchone()
        count = 0 if ok else (previous[0] if previous else 0) + 1
        con.execute('insert or replace into beat_failures(board, consecutive) values (?, ?)', (board, count))
    if count == 2:
        send('sbin', 'kanban-beat-repeated-failure', False, target=board,
             signal='kanban-beat-repeated-failure')


def _mentor(board, snapshot):
    path = decision.kanban_home() / 'kanban' / 'beat.sqlite3'
    running = {t['id']: int(t.get('started_at') or t.get('created_at') or 0)
               for t in snapshot['active_tasks'] if t.get('status') == 'running'}
    if not path.exists() and not running:
        return
    with sqlite3.connect(path) as con:
        con.execute('create table if not exists running (board text not null, task_id text not null, started_at integer not null, primary key(board, task_id))')
        prior = dict(con.execute('select task_id, started_at from running where board = ?', (board,)))
        for task_id in prior.keys() - running.keys():
            con.execute('delete from running where board = ? and task_id = ?', (board, task_id))
        for task_id, started in running.items():
            if prior.get(task_id) != started:
                con.execute('insert or replace into running(board, task_id, started_at) values (?, ?, ?)', (board, task_id, started))


def _state_changed_since(board, task_id, state, event_through):
    """Read state-transition events, not comments or other card activity."""
    if event_through is None:
        return False
    status, assignee = state
    target_status = {
        'claimed': 'running', 'completed': 'done', 'archived': 'archived',
        'scheduled': 'scheduled', 'promoted_manual': 'ready', 'specified': 'todo',
        'descendant_invalidated': 'todo', 'block_loop_detected': 'triage',
        'review_requested': 'review',
    }
    with sqlite3.connect(decision.board_db_path(board).as_uri() + '?mode=ro', uri=True) as source:
        for kind, raw in source.execute('select kind, payload from task_events where task_id = ? and id > ? order by id',
                                        (task_id, event_through)):
            try:
                payload = json.loads(raw) if raw else {}
            except (ValueError, TypeError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            if kind == 'assigned':
                if payload.get('from') != payload.get('assignee'):
                    return True
            elif kind == 'claim_rejected':
                # The producer emits this even if its ready-only UPDATE
                # matched no row; only a saved ready state could be demoted.
                if status == 'ready':
                    return True
            elif kind == 'dependency_wait':
                if (payload.get('demoted') or payload.get('source_status')) and status != 'todo':
                    return True
            elif kind in ('status', 'promoted', 'unblocked', 'review_reopened', 'changes_requested'):
                if payload.get('status', 'ready') != status:
                    return True
            elif kind == 'blocked':
                if not payload.get('classified_in_place') and status != 'blocked':
                    return True
            elif kind in target_status and target_status[kind] != status:
                return True
    return False


def _summon_candidates(board, snapshot, dry):
    """Forget stale launch rows and hide only already-summoned candidates."""
    path = decision.kanban_home() / 'kanban' / 'beat.sqlite3'
    if not path.is_file():
        return snapshot
    uri = path.as_uri() + ('?mode=ro' if dry else '?mode=rw')
    with sqlite3.connect(uri, uri=True) as con:
        if not con.execute("select 1 from sqlite_master where type='table' and name='summoned'").fetchone():
            return snapshot
        columns = {row[1] for row in con.execute('pragma table_info(summoned)')}
        if 'event_through' not in columns and not dry:
            con.execute('alter table summoned add column event_through integer')
        event_column = 'event_through' if 'event_through' in columns or not dry else 'NULL'
        saved = {row[0]: ((row[1], row[2]), row[3]) for row in con.execute(
            f'select task_id, status, assignee, {event_column} from summoned where board = ?', (board,))}
        active = {task['id']: (task.get('status'), task.get('assignee')) for task in snapshot['active_tasks']}
        stale = [task_id for task_id, (state, event) in saved.items()
                 if active.get(task_id) != state or _state_changed_since(board, task_id, state, event)]
        if not dry:
            con.executemany('delete from summoned where board = ? and task_id = ?',
                            ((board, task_id) for task_id in stale))
        matching = saved.keys() - set(stale)
    result = dict(snapshot)
    result['active_tasks'] = [task for task in snapshot['active_tasks']
                              if not (task['id'] in matching and (
                                  task.get('recommended_action') == 'summon-orchestrator' or
                                  (task.get('status') == 'blocked' and task.get('assignee') and
                                   task.get('assignee') != decision.DEFAULT_HERMES_PROFILE)))]
    return result


def _remember_summon(board, task, event_through):
    path = decision.kanban_home() / 'kanban' / 'beat.sqlite3'
    with sqlite3.connect(path) as con:
        con.execute('create table if not exists summoned (board text not null, task_id text not null, status text not null, assignee text, event_through integer, primary key(board, task_id))')
        con.execute('insert or replace into summoned(board, task_id, status, assignee, event_through) values (?, ?, ?, ?, ?)',
                    (board, task['id'], task['status'], task.get('assignee'), event_through))


def _forget_archived_boards(active_boards):
    path = decision.kanban_home() / 'kanban' / 'beat.sqlite3'
    if not path.is_file():
        return
    with sqlite3.connect(path.as_uri() + '?mode=rw', uri=True) as con:
        if not con.execute("select 1 from sqlite_master where type='table' and name='summoned'").fetchone():
            return
        for (board,) in con.execute('select distinct board from summoned').fetchall():
            if board in active_boards or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', board):
                continue
            marker = decision.kanban_home() / 'kanban' / 'boards' / board / 'board.json'
            try:
                meta = json.loads(marker.read_text(encoding='utf-8-sig'))
            except (OSError, ValueError):
                continue
            if isinstance(meta, dict) and meta.get('archived'):
                con.execute('delete from summoned where board = ?', (board,))


def _beat(board, dry):
    snapshot = decision.fetch_assignment_snapshot(board)
    candidates = _summon_candidates(board, snapshot, dry)
    choice = decision.decide_next_management_beat(candidates, revisit_blocked=True)
    action = choice['action']
    result = {'board': board, 'ok': True, 'actions': [], 'event_through': snapshot['event_through'], 'changed': False}
    if action not in NO_ACTION:
        result['actions'].append({'action': action, 'task_id': choice.get('target_task_id')})
    if dry:
        return result
    _mentor(board, snapshot)
    proc = None
    if action == 'request-orchestrator-assignment-receipt':
        prompt = decision.build_orchestrator_prompt(board, choice.get('target_task_id'))
        config = _cli('config', 'get', 'kanban.orchestrator_profile')
        if config.returncode:
            proc = config
        else:
            profile = config.stdout.strip() or 'default'
            target = next(task for task in snapshot['active_tasks'] if task['id'] == choice.get('target_task_id'))
            proc = _cli('chat', '-q', prompt, '--max-turns', '20', profile=profile,
                        on_start=lambda: _remember_summon(board, target, snapshot['event_through']))
    elif action == 'reclaim-stale-running':
        proc = _cli('kanban', '--board', board, 'reclaim', str(choice.get('target_task_id')))
    elif action in ('run-native-recompute', 'release-ready-one-child', 'launch-assigned-ready'):
        proc = _cli('kanban', '--board', board, 'dispatch')
    # Revisit is observation only; today's sweep does not grant unblock.
    if proc is not None:
        result['ok'] = proc.returncode == 0
        send('sbin', 'hermes-kanban-beat', result['ok'], target=board,
             signal='hermes-kanban-beat-failed', ref=action)
        after = decision.fetch_assignment_snapshot(board)
        result['event_through'] = max((x for x in (snapshot['event_through'], after['event_through']) if x is not None), default=None)
        result['changed'] = snapshot['event_through'] != after['event_through']
        _mentor(board, after)

    return result


def run(payload, *, locked=False):
    home = decision.hermes_home()
    kanban_home = decision.kanban_home()
    response = {'ok': True, 'boards': [], 'beats': 0, 'event_through': None,
                'mutation_performed': False, 'first_missing_signal': None}
    if not home.is_dir() or not (home / 'config.yaml').is_file() or not Path(decision.hermes_cli()).is_file() or not kanban_home.is_dir():
        response.update(ok=False, first_missing_signal='hermes-kanban-hermes-absent')
        return response
    dry = payload.get('dry-run') is True or payload.get('dry_run') is True
    board = payload.get('board')
    if board is not None and not _board_available(kanban_home, board):
        response.update(ok=False, first_missing_signal='hermes-kanban-board-list-failed')
        return response
    if not dry and not locked:
        return _launch(payload)
    lock = kanban_home / 'kanban' / 'beat.lock'
    handle = None
    try:
        if dry:
            if lock.exists():
                handle = lock.open('rb')
        if handle is not None:
            try:
                acquire_fd(handle.fileno(), blocking=False)
            except LockUnavailable:
                response['first_missing_signal'] = 'hermes-kanban-busy'
                return response
        if board is not None:
            boards = [board]
        elif dry:
            boards = _read_boards(kanban_home)
        else:
            p = _cli('kanban', 'boards', 'list', '--json')
            try:
                listing = json.loads(p.stdout)
                if p.returncode or not isinstance(listing, list):
                    raise ValueError('invalid list')
                boards = [b['slug'] for b in listing if not b.get('archived')]
                _forget_archived_boards(boards)
            except (ValueError, KeyError, TypeError):
                response.update(ok=False, first_missing_signal='hermes-kanban-board-list-failed')
                return response
        for board in boards:
            try:
                if not isinstance(board, str):
                    raise ValueError('invalid board')
                snapshot = decision.fetch_assignment_snapshot(board)
                response['event_through'] = max((x for x in (response['event_through'], snapshot['event_through']) if x is not None), default=None)
                active = snapshot['active_tasks']
                # Reconcile even an otherwise idle board: its last card may
                # have left the active set since the previous beat.
                _summon_candidates(board, snapshot, dry)
                if payload.get('board') is None and (not active or all(t['status'] == 'blocked' for t in active)):
                    continue
                if not dry and (len(active) > 45 or sum(t['status'] == 'running' for t in active) > 10):
                    send('sbin', 'kanban-runaway', False, target=board, signal='kanban-runaway')
                result = _beat(board, dry)
                if not dry:
                    _failure_count(board, result['ok'])
                response['beats'] += 1
                response['event_through'] = max((x for x in (response['event_through'], result.pop('event_through')) if x is not None), default=None)
                response['mutation_performed'] |= result.pop('changed')
                response['boards'].append(result)
                if not result['ok']:
                    response.update(ok=False, first_missing_signal='hermes-kanban-beat-failed')
            except (OSError, sqlite3.Error, ValueError, subprocess.SubprocessError):
                if not dry:
                    _failure_count(board, False)
                response['boards'].append({'board': board, 'ok': False, 'actions': []})
                response.update(ok=False, first_missing_signal='hermes-kanban-beat-failed')
        return response
    finally:
        if handle is not None:
            handle.close()


def _event(board):
    path = decision.board_db_path(board)
    if not path.is_file():
        return None
    with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as con:
        return con.execute('select max(id) from task_events').fetchone()[0]


def _events(payload):
    boards = [payload['board']] if payload.get('board') is not None else _read_boards(decision.kanban_home())
    return {board: _event(board) for board in boards if _board_available(decision.kanban_home(), board)}


def _launch(payload):
    failed = {'ok': False, 'boards': [], 'beats': 0, 'event_through': None,
              'mutation_performed': False, 'first_missing_signal': 'hermes-kanban-beat-failed'}
    proc = nidus_run.popen(
        [sys.executable, '-E', '-s', '-B', '-m', 'agathodaimon.hermes.kanban.runner', '--background'],
        cwd=Path(__file__).resolve().parents[3], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, start_new_session=True,
    )
    try:
        proc.stdin.write(json.dumps(payload))
        proc.stdin.close()
        if not select.select([proc.stdout], [], [], 0.8)[0]:
            proc.terminate()
            return failed
        receipt = json.loads(proc.stdout.readline())
        return receipt if isinstance(receipt, dict) else failed
    except (OSError, ValueError):
        proc.terminate()
        return failed
    finally:
        proc.stdout.close()


def _background(payload):
    response = {'ok': True, 'boards': [], 'beats': 0, 'event_through': None,
                'mutation_performed': False, 'first_missing_signal': None}
    lock = decision.kanban_home() / 'kanban' / 'beat.lock'
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open('a+b') as handle:
        try:
            acquire_fd(handle.fileno(), blocking=False)
        except LockUnavailable:
            response['first_missing_signal'] = 'hermes-kanban-busy'
            print(json.dumps(response), flush=True)
            return
        before = _events(payload)
        response['event_through'] = max((v for v in before.values() if v is not None), default=None)
        print(json.dumps(response), flush=True)
        # Do not retain the crossing's output pipe while the detached work runs.
        with open(os.devnull, 'w') as null:
            os.dup2(null.fileno(), sys.stdout.fileno())
        for _ in range(10):
            before = _events(payload)
            run(payload, locked=True)
            # Include boards observed at the start even if the sweep skipped
            # them as idle or blocked, and check events after failed actions.
            if not any(_event(board) != event for board, event in before.items()):
                break


if __name__ == '__main__':
    try:
        payload = json.load(sys.stdin)
        if sys.argv[1:] == ['--background']:
            _background(payload)
        else:
            print(json.dumps(run(payload)))
    except Exception:
        print(json.dumps({'ok': False, 'boards': [], 'beats': 0, 'event_through': None,
                          'mutation_performed': False, 'first_missing_signal': 'hermes-kanban-beat-failed'}), flush=True)
