"""Format a satellite backup disk after local skeleton-key authorization."""
import errno
import hashlib
import hmac
import json
import os
import stat
from importlib import import_module
from pathlib import Path

from agathodaimon import _envelope
from agathodaimon.storage.nas import runtime
from agathodaimon._nidus.receipt_fields import nullable_signal

verify = import_module('agathodaimon.storage.backup.drive.verify-legitimacy.index')
unlock = import_module('agathodaimon.storage.backup.drive.unlock.index')
skeleton = import_module('agathodaimon.storage.vault.skeleton.verify.index')


class Refusal(Exception):
    pass


def fail(signal):
    raise Refusal(signal)


def command(argv, signal, **kwargs):
    try:
        result = runtime._run(argv, **kwargs)
    except (runtime.Refusal, OSError):
        fail(signal)
    if result.returncode:
        fail(signal)
    return result


def census(device):
    result = command([verify.LSBLK, '--all', '--json', '--tree', '--paths', '--output',
                      'PATH,TYPE,MAJ:MIN,PARTLABEL'], 'backup-drive-format-failed',
                     timeout=10, step='backup-format-census')
    rows = json.loads(result.stdout)['blockdevices']
    if not isinstance(rows, list):
        fail('backup-drive-format-failed')
    matches = [row for row, _ in verify._walk(rows) if row.get('path') == device]
    if len(matches) != 1 or matches[0].get('type') != 'disk':
        fail('backup-drive-format-request-invalid')
    disk = matches[0]
    st = os.stat(device, follow_symlinks=False)
    identity = f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}'
    if not stat.S_ISBLK(st.st_mode) or disk['maj:min'] != identity:
        fail('backup-drive-format-failed')
    descendants = list(verify._walk([disk]))
    ids = {row['maj:min'] for row, _ in descendants}
    mounts = []
    for line in verify.MOUNTINFO.read_text(encoding='utf-8', errors='surrogateescape').splitlines():
        before, separator, after = line.partition(' - ')
        fields = before.split(' ')
        if not separator or len(fields) < 6 or not verify.DEVICE_ID.fullmatch(fields[2]) or len(after.split(' ')) != 3:
            fail('backup-drive-format-failed')
        mounts.append((fields[2], fields[4]))
    if any(dev in ids and mount in ('/', '/vault') for dev, mount in mounts):
        fail('backup-drive-format-refused-os-disk')
    if any(dev in ids for dev, _ in mounts):
        fail('backup-drive-format-refused-mounted')
    for row, _ in descendants:
        if row['type'] in ('disk', 'part'):
            holders = Path('/sys/dev/block') / row['maj:min'] / 'holders'
            if any(holders.iterdir()):
                fail('backup-drive-format-refused-mounted')
    if any(mount == unlock.MOUNT for _, mount in mounts) or os.path.lexists(unlock.MAPPER):
        fail('backup-drive-mount-failed')
    return st.st_rdev


def exclusive(device, expected):
    try:
        fd = os.open(device, os.O_RDONLY | os.O_EXCL | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        fail('backup-drive-format-refused-mounted' if error.errno == errno.EBUSY else 'backup-drive-format-failed')
    try:
        info = os.fstat(fd)
        if not stat.S_ISBLK(info.st_mode) or info.st_rdev != expected:
            fail('backup-drive-format-failed')
    finally:
        os.close(fd)


def partition_for(device, expected):
    result = command([verify.LSBLK, '--json', '--tree', '--paths', '--output',
                      'PATH,TYPE,MAJ:MIN,PARTLABEL', '--', device],
                     'backup-drive-format-failed', timeout=10, step='backup-format-partition')
    roots = json.loads(result.stdout)['blockdevices']
    if not isinstance(roots, list) or len(roots) != 1:
        fail('backup-drive-format-failed')
    root = roots[0]
    expected_id = f'{os.major(expected)}:{os.minor(expected)}'
    if root.get('type') != 'disk' or root.get('maj:min') != expected_id:
        fail('backup-drive-format-failed')
    parts = [row for row, parent in verify._walk(roots)
             if parent is root and row.get('type') == 'part' and row.get('partlabel') == unlock.ROLE]
    if len(parts) != 1 or verify._device(parts[0].get('path')) is None:
        fail('backup-drive-format-failed')
    info = os.stat(parts[0]['path'], follow_symlinks=False)
    if not stat.S_ISBLK(info.st_mode) or f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}' != parts[0]['maj:min']:
        fail('backup-drive-format-failed')
    return parts[0]['path']


def format_drive(device, key, result):
    expected = census(device)
    try:
        with runtime.drive_guard():
            if census(device) != expected:
                fail('backup-drive-format-failed')
            result['device'] = device
            exclusive(device, expected)
            command(['/usr/sbin/wipefs', '-a', '--', device], 'backup-drive-format-failed',
                    timeout=60, step='backup-format-wipe')
            exclusive(device, expected)
            command(['/usr/sbin/sgdisk', '--zap-all', '--new=1:0:0', '--typecode=1:8309',
                     '--change-name=1:' + unlock.ROLE, '--', device], 'backup-drive-format-failed',
                    timeout=60, step='backup-format-gpt')
            command(['/usr/bin/udevadm', 'settle', '--timeout=30'], 'backup-drive-format-failed',
                    timeout=35, step='backup-format-settle')
            part = partition_for(device, expected)
            result['partition'] = part
            command([runtime.CRYPTSETUP, 'luksFormat', '--type', 'luks2', '--batch-mode', '--key-file', '-', '--', part],
                    'backup-drive-format-failed', input_data=key, timeout=180,
                    step='backup-format-luks', suppress_output=True)
            try:
                unlock._store(key)
            except unlock.Refusal:
                fail('backup-drive-key-store-failed')
            result['keyStored'] = True
            command([runtime.CRYPTSETUP, 'open', '--type', 'luks2', '--key-file', '-', '--', part, unlock.ROLE],
                    'backup-drive-open-failed', input_data=key, timeout=120,
                    step='backup-format-open', suppress_output=True)
            result['mapper'] = unlock.MAPPER
            try:
                state = runtime._mapper_state({}, {'mapper': unlock.ROLE, 'partition': part})
                if not state.get('exists') or not state.get('backingMatches'):
                    fail('backup-drive-open-failed')
            except runtime.Refusal:
                fail('backup-drive-open-failed')
            command(['/usr/sbin/mkfs.xfs', '-f', unlock.MAPPER], 'backup-drive-format-failed',
                    timeout=180, step='backup-format-xfs')
            os.makedirs(unlock.MOUNT, exist_ok=True)
            if not stat.S_ISDIR(os.lstat(unlock.MOUNT).st_mode):
                fail('backup-drive-mount-failed')
            command(['/usr/bin/mount', '-t', 'xfs', '-o', 'rw', '--', unlock.MAPPER, unlock.MOUNT],
                    'backup-drive-mount-failed', timeout=30, step='backup-format-mount')
            result['mountpoint'] = unlock.MOUNT
            try:
                unlock._routine()
            except unlock.Refusal:
                fail('backup-drive-automount-failed')
            observed = verify.observe()
            if not observed.get('legit') or observed.get('partition') != part or observed.get('device') != device:
                fail('backup-drive-format-failed')
            result.update(ok=True, legit=True, first_missing_signal=None)
    except runtime.Refusal as error:
        if error.signal_name in ('sync-hold-refused-running', 'agathodaimon-nas-drive-operation-running'):
            fail('backup-drive-format-busy')
        fail('backup-drive-format-failed')


def main(argv=None):
    del argv
    result = {'ok': False, 'legit': False, 'keyStored': False, 'device': None, 'partition': None,
              'mapper': None, 'mountpoint': None, 'first_missing_signal': 'backup-drive-format-failed'}
    candidate = key = None
    try:
        request = _envelope.read(known_fields=('device', 'confirmErase'),
                                 secret_bytes=('skeletonPassphrase',), max_input_bytes=65536)
        candidate = request.secret_bytes.get('skeletonPassphrase')
        device = request.payload.get('device')
        if (request.payload.get('confirmErase') is not True or verify._device(device) is None
                or candidate is None or not 1 <= len(candidate) <= 511):
            fail('backup-drive-format-request-invalid')
        if os.geteuid() != 0:
            fail('backup-drive-format-unavailable')
        matched, signal = skeleton.verify_skeleton_passphrase(bytearray(candidate))
        if not matched:
            fail(signal)
        try:
            key = skeleton.read_skeleton()
        except skeleton.KeyUnavailable:
            fail('skeleton-key-unavailable')
        if not hmac.compare_digest(hashlib.sha256(candidate).digest(), hashlib.sha256(key).digest()):
            fail('skeleton-key-unavailable')
        if any(byte in key for byte in (0, 10, 13, 34)):
            fail('backup-drive-key-store-failed')
        format_drive(device, key, result)
    except Refusal as error:
        result['first_missing_signal'] = nullable_signal(str(error))
    except _envelope.EnvelopeError:
        result['first_missing_signal'] = 'backup-drive-format-request-invalid'
    except Exception:
        pass
    finally:
        if candidate is not None:
            _envelope.wipe_bytes(candidate)
        if key is not None:
            _envelope.wipe_bytes(key)
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
