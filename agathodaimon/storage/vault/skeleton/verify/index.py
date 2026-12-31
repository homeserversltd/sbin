"""Verify a vault passphrase without opening the vault."""
import hashlib
import hmac
import json
import os
import stat
import subprocess

from agathodaimon import _envelope
from agathodaimon._nidus.receipt_fields import nullable_signal


_CONFIG = '/etc/appliance/config.json'
_CRYPTSETUP = '/usr/sbin/cryptsetup'


class KeyUnavailable(Exception):
    pass


def read_skeleton():
    if os.geteuid() != 0:
        raise KeyUnavailable()
    material = bytearray()
    fd = None
    try:
        fd = os.open('/root/key/skeleton.key', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise KeyUnavailable()
        while len(material) < 513:
            chunk = os.read(fd, 513 - len(material))
            if not chunk:
                break
            material.extend(chunk)
        if material.endswith(b'\n'):
            del material[-1:]
        if not material or len(material) > 511:
            raise KeyUnavailable()
        return material
    except (OSError, KeyUnavailable):
        _envelope.wipe_bytes(material)
        raise KeyUnavailable() from None
    finally:
        if fd is not None:
            os.close(fd)


def verify_skeleton_passphrase(candidate: bytearray) -> tuple[bool, str]:
    skeleton = None
    try:
        if not isinstance(candidate, bytearray) or not 1 <= len(candidate) <= 511:
            return False, 'skeleton-key-request-invalid'
        skeleton = read_skeleton()
        matched = hmac.compare_digest(hashlib.sha256(candidate).digest(), hashlib.sha256(skeleton).digest())
        return matched, 'none' if matched else 'skeleton-key-mismatch'
    except KeyUnavailable:
        return False, 'skeleton-key-unavailable'
    finally:
        if isinstance(candidate, bytearray):
            _envelope.wipe_bytes(candidate)
        if skeleton is not None:
            _envelope.wipe_bytes(skeleton)


def _vault_config():
    """Return the encrypted vault stanza, or None for legacy verification."""
    try:
        with open(_CONFIG, encoding='utf-8') as config:
            value = json.load(config)
    except FileNotFoundError:
        return None
    for key in ('global', 'mounts', 'vault'):
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    if isinstance(value, dict) and value.get('encrypted') is True:
        return value
    return None


def _resolve_vault_device(device):
    if not isinstance(device, str) or '\x00' in device:
        raise KeyUnavailable()
    if device.startswith('/dev/'):
        if any(part in ('', '.', '..') for part in device[5:].split('/')):
            raise KeyUnavailable()
        path = device
    else:
        if '/' in device or device in ('', '.', '..'):
            raise KeyUnavailable()
        path = f'/dev/disk/by-partlabel/{device}'
        try:
            os.lstat(path)
        except FileNotFoundError:
            path = f'/dev/{device}'
    return os.path.realpath(path, strict=True)


def _verify_luks_passphrase(device, candidate):
    from agathodaimon.storage.vault.open._core import _open_block_device

    device_fd = _open_block_device(_resolve_vault_device(device))
    if device_fd is None:
        raise KeyUnavailable()
    try:
        # The pin is O_PATH. Reopen that exact inode to detect unreadable media
        # before interpreting cryptsetup's exit status as a verdict.
        read_fd = os.open(f'/proc/self/fd/{device_fd}', os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            result = subprocess.run(
                [_CRYPTSETUP, 'open', '--test-passphrase', '--batch-mode', '--key-file', '-',
                 f'/proc/self/fd/{read_fd}'],
                input=bytes(candidate), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=30, pass_fds=(read_fd,),
            )
            return result.returncode == 0
        finally:
            os.close(read_fd)
    finally:
        os.close(device_fd)


def _verify_vault_passphrase(candidate):
    try:
        if not 1 <= len(candidate) <= 511:
            return False, 'skeleton-key-request-invalid'
        if os.geteuid() != 0:
            raise KeyUnavailable()
        vault = _vault_config()
        if vault is None:
            return verify_skeleton_passphrase(candidate)
        matched = _verify_luks_passphrase(vault.get('device'), candidate)
        return matched, 'none' if matched else 'skeleton-key-mismatch'
    except (KeyUnavailable, ImportError, OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return False, 'skeleton-key-unavailable'


def main(argv=None):
    del argv
    candidate = None
    matched, signal = False, 'skeleton-key-request-invalid'
    try:
        request = _envelope.read(known_fields=(), secret_bytes=('passphrase',), max_input_bytes=65536)
        candidate = request.secret_bytes.get('passphrase')
        if candidate is not None:
            matched, signal = _verify_vault_passphrase(candidate)
    except (ValueError, RecursionError):
        pass
    finally:
        if candidate is not None:
            _envelope.wipe_bytes(candidate)
    print(json.dumps({'ok': matched, 'matched': matched, 'first_missing_signal': nullable_signal(signal)}, separators=(',', ':')))
    return 0 if matched else 1


if __name__ == '__main__':
    raise SystemExit(main())
