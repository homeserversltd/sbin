"""Switch existing Restic repositories to an owner-derived unlock credential."""
import json
import os
import re
import sys
import time
from contextlib import contextmanager

from agathodaimon._nidus.lock import LockUnavailable, acquire_fd
from agathodaimon.storage.backup.backblaze import _keyman, _restic, _store


LIST_KEYS = ['--no-lock', 'key', 'list', '--json']
KEY_ID = re.compile(r'[0-9a-f]{64}')
RESTIC_TIMEOUT = 90
REQUEST_LIMIT = 16384
NOT_REACHABLE = 'backblaze-rekey-bucket-unreachable'
AUTH_FAILED = 'backblaze-rekey-auth-failed'


class BucketFailure(Exception):
    def __init__(self, signal, bucket=None):
        self.signal = signal
        self.bucket = bucket


@contextmanager
def bucket_environment(row):
    env, key = _restic.restic_environment(row, record_deed=False)
    try:
        yield env
    finally:
        key[:] = b'\0' * len(key)


def keys(env, password):
    result = _restic.invoke_restic(LIST_KEYS, env, timeout=RESTIC_TIMEOUT, password=password)
    if result.returncode:
        diagnostic = result.stderr.lower()
        if result.returncode == 12 or b'wrong password or no key found' in diagnostic:
            return None
        if any(word in diagnostic for word in (b'unauthorized', b'bad_auth_token', b'invalid authorization')):
            raise BucketFailure(AUTH_FAILED)
        raise BucketFailure(NOT_REACHABLE)
    records = json.loads(result.stdout)
    if not isinstance(records, list) or not records:
        raise BucketFailure(NOT_REACHABLE)
    current, others, seen = [], [], set()
    for record in records:
        if not isinstance(record, dict):
            raise BucketFailure(NOT_REACHABLE)
        key_id = record.get('id')
        active = record.get('current', False)
        if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id) or key_id in seen or type(active) is not bool:
            raise BucketFailure(NOT_REACHABLE)
        seen.add(key_id)
        (current if active else others).append(key_id)
    if len(current) != 1:
        raise BucketFailure(NOT_REACHABLE)
    return others


def configured_rows():
    data = _store.load()
    return [_store.row_for(data, _store.bucket_name(row.get('bucket'))) for row in _store.rows(data)]


def preflight(rows):
    # The persisted key is authoritative on Stage 3 resume as well as after
    # success. Never substitute caller material for a failed custody lookup.
    password = _keyman.restic_password(record_deed=False)
    for row in rows:
        bucket = row['bucket']
        try:
            with bucket_environment(row) as env:
                if keys(env, password) is None:
                    raise BucketFailure(AUTH_FAILED)
        except BucketFailure as error:
            raise BucketFailure(error.signal, bucket) from None
        except (_store.Refusal, OSError, ValueError):
            raise BucketFailure(NOT_REACHABLE, bucket) from None
    return {'ok': True, 'status': 'ready', 'buckets': len(rows)}


def apply(rows, owner_password):
    if not owner_password:
        raise BucketFailure('backblaze-rekey-password-required')
    new = _keyman.owner_restic_password(owner_password)
    try:
        current = _keyman.restic_password(record_deed=False)
    except _store.Refusal:
        raise BucketFailure('backblaze-rekey-keyman-failed') from None

    # Stage 1: the old credential remains usable on every bucket even if we
    # fail after an add, including a lost or inconclusive add response.
    for row in rows:
        try:
            with bucket_environment(row) as env:
                if keys(env, new) is None:
                    result = _restic.invoke_restic(['key', 'add'], env, timeout=RESTIC_TIMEOUT,
                                                   password=current, new_password=new)
                    if result.returncode or keys(env, new) is None:
                        raise BucketFailure(AUTH_FAILED)
        except (BucketFailure, _store.Refusal, OSError, ValueError):
            raise BucketFailure('backblaze-rekey-stage-failed', row['bucket']) from None

    # Stage 2: only a verified write (or matching prior record) permits retire.
    try:
        _keyman.seed_restic_key(new)
    except (_store.Refusal, OSError, ValueError):
        raise BucketFailure('backblaze-rekey-keyman-failed') from None

    # Stage 3: interrogate each repo with the surviving password. Restic will
    # also refuse removal of the key currently authorizing a remove command.
    for row in rows:
        bucket = row['bucket']
        started = time.monotonic()
        try:
            with bucket_environment(row) as env:
                prior = keys(env, new)
                if prior is None:
                    raise BucketFailure(AUTH_FAILED)
                for key_id in prior:
                    if _restic.invoke_restic(['key', 'remove', key_id], env, timeout=RESTIC_TIMEOUT,
                                              password=new).returncode:
                        raise BucketFailure(NOT_REACHABLE)
                if prior and keys(env, new) != []:
                    raise BucketFailure(NOT_REACHABLE)
        except (BucketFailure, _store.Refusal, OSError, ValueError):
            _store.deed('backblaze-restic-rekey', bucket, 'failed', started, 'backblaze-rekey-retire-failed')
            raise BucketFailure('backblaze-rekey-retire-failed', bucket) from None
        if prior:
            _store.deed('backblaze-restic-rekey', bucket, 'ok', started)
    return {'ok': True, 'status': 'rekeyed', 'buckets': len(rows), 'rekeyed': [row['bucket'] for row in rows]}


@contextmanager
def apply_lock():
    fd = os.open(_store.config_lock_path(), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        acquire_fd(fd, blocking=False)
        yield
    finally:
        os.close(fd)


def act(phase, owner_password):
    if phase == 'apply':
        try:
            with apply_lock():
                rows = configured_rows()
                if rows:
                    return apply(rows, owner_password)
        except LockUnavailable:
            raise BucketFailure('backblaze-rekey-config-update-active') from None
    else:
        rows = configured_rows()
        if rows:
            return preflight(rows)
    return {'ok': True, 'status': 'absent', 'buckets': 0, 'rekeyed': []}


def main(argv=None):
    password = bytearray()
    try:
        raw = sys.stdin.buffer.read(REQUEST_LIMIT + 1)
        if len(raw) > REQUEST_LIMIT:
            raise ValueError('request length')
        request = json.loads(raw)
        del raw
        if not isinstance(request, dict) or request.get('phase') not in ('preflight', 'apply'):
            raise ValueError('phase')
        supplied = request.pop('owner_password', '')
        if not isinstance(supplied, str):
            raise ValueError('password shape')
        password = bytearray(supplied, 'utf-8')
        del supplied
        result = act(request['phase'], password)
    except BucketFailure as error:
        result = {'ok': False, 'first_missing_signal': error.signal}
        if error.bucket is not None:
            result['bucket'] = error.bucket
    except (ValueError, UnicodeError):
        result = {'ok': False, 'first_missing_signal': 'backblaze-rekey-request-invalid'}
    except (_store.Refusal, OSError):
        result = {'ok': False, 'first_missing_signal': 'backblaze-rekey-unavailable'}
    finally:
        password[:] = b'\0' * len(password)
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())