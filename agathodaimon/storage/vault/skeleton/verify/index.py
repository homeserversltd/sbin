"""Verify a candidate against this body's local skeleton key."""
import hashlib
import hmac
import json
import os
import stat

from agathodaimon import _envelope
from agathodaimon._nidus.receipt_fields import nullable_signal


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


def main(argv=None):
    del argv
    candidate = None
    matched, signal = False, 'skeleton-key-request-invalid'
    try:
        request = _envelope.read(known_fields=(), secret_bytes=('passphrase',), max_input_bytes=65536)
        candidate = request.secret_bytes.get('passphrase')
        if candidate is not None:
            matched, signal = verify_skeleton_passphrase(candidate)
    except (ValueError, RecursionError):
        pass
    finally:
        if candidate is not None:
            _envelope.wipe_bytes(candidate)
    print(json.dumps({'ok': matched, 'matched': matched, 'first_missing_signal': nullable_signal(signal)}, separators=(',', ':')))
    return 0 if matched else 1


if __name__ == '__main__':
    raise SystemExit(main())
