from __future__ import annotations
from ._store import base64, hashlib, subprocess, json, urllib, KEYMAN, KeymanExportError, export_credential, Refusal, fail, skeleton_path, keyman_service, scratch_root, atomic_replace
from agathodaimon.lib.keyman_custody import call as custody_call, keyman_receipt_ok
from agathodaimon.lib.keyman_export.index import BACKBLAZE_RESTIC_KEY as RESTIC_KEYMAN_SERVICE, MISSING_KEY
from agathodaimon._nidus.run import run as nidus_run

SEED_ATTEMPTED = False
RESTIC_SALT = b'homeserver_backblaze_restic_v2'

def derivation(raw, salt):
    return base64.b64encode(hashlib.pbkdf2_hmac('sha256', raw, salt, 100000, 32)).decode('ascii')

def owner_restic_password(owner_password: bytes) -> str:
    return derivation(owner_password, RESTIC_SALT)

def skeleton_password():
    try:
        secret = bytearray(skeleton_path().read_bytes())
    except OSError:
        fail('skeleton', 'skeleton-key-unavailable')
    try:
        if secret.endswith(b'\n'):
            del secret[-1:]
        if not secret:
            fail('skeleton', 'skeleton-key-empty')
        return derivation(secret, RESTIC_SALT)
    finally:
        secret[:] = b'\0' * len(secret)

def stored_restic_password(*, record_deed=True) -> str | None:
    root = scratch_root()
    if root is not None:
        try:
            value = (root / RESTIC_KEYMAN_SERVICE).read_text(encoding='ascii')
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError):
            fail('keyman', 'restic-key-unavailable')
    else:
        try:
            username, password = export_credential(RESTIC_KEYMAN_SERVICE, record_deed=record_deed)
        except KeymanExportError as error:
            if error.signal == MISSING_KEY:
                return None
            fail('keyman', 'keyman-' + error.signal)
        try:
            if username != RESTIC_KEYMAN_SERVICE.encode('ascii'):
                fail('keyman', 'restic-key-invalid')
            value = password.decode('ascii')
        except UnicodeError:
            fail('keyman', 'restic-key-invalid')
        finally:
            username[:] = b'\0' * len(username)
            password[:] = b'\0' * len(password)
    if not value or any(ch in value for ch in '\0\r\n'):
        fail('keyman', 'restic-key-invalid')
    return value

def restic_password(*, record_deed=True) -> str:
    value = stored_restic_password(record_deed=record_deed)
    return skeleton_password() if value is None else value

def seed_restic_key(derived_password: str) -> None:
    # A Stage 3 retry should not replace an already verified record.
    if stored_restic_password() == derived_password:
        return
    root = scratch_root()
    service = RESTIC_KEYMAN_SERVICE
    material = bytearray()
    try:
        if root is not None:
            atomic_replace(root / service, derived_password.encode('ascii'), 0o600, fsync_dir=True)
        else:
            material.extend(f'username="{service}"\npassword="{derived_password}"\n'.encode('ascii'))
            proc = custody_call('newkey', nidus_run, [KEYMAN, 'newkey', '--stdin', '--replace', service],
                                input=material, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=12, check=False, text=False, deed_target=service)
            if proc.returncode != 0 or not keyman_receipt_ok(proc.stdout, 'newkey', service):
                fail('keyman', 'restic-key-seed-refused')
    except (OSError, ValueError, subprocess.SubprocessError):
        fail('keyman', 'restic-key-seed-unavailable')
    finally:
        material[:] = b'\0' * len(material)
    if stored_restic_password() != derived_password:
        fail('keyman', 'restic-key-readback-mismatch')

def credentials(bucket, *, record_deed=True):
    try:
        return export_credential(keyman_service(bucket), record_deed=record_deed)
    except KeymanExportError as error:
        fail('keyman', 'keyman-' + error.signal)

def seed(bucket, key_id, application_key):
    global SEED_ATTEMPTED
    values = [key_id.encode('utf-8'), application_key.encode('utf-8')]
    if any(not x or len(x) > 511 or any(c in x for c in (0,10,13,34)) for x in values):
        fail('keyman', 'credential-invalid')
    material = bytearray(b'username="' + values[0] + b'"\npassword="' + values[1] + b'"\n')
    service = keyman_service(bucket)
    try:
        SEED_ATTEMPTED = True
        proc = custody_call('newkey', nidus_run, [KEYMAN, 'newkey', '--stdin', '--replace', service], input=bytes(material),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=12, check=False, text=False,
                              deed_target=service)
        if proc.returncode != 0 or not keyman_receipt_ok(proc.stdout, 'newkey', service):
            fail('keyman', 'keyman-seed-refused')
    except subprocess.TimeoutExpired:
        fail('keyman', 'keyman-seed-deadline-may-have-committed-retry-replace')
    except (OSError, ValueError, subprocess.SubprocessError):
        fail('keyman', 'keyman-seed-unavailable')
    finally:
        material[:] = b'\0' * len(material)
    return service

def authorize(bucket, key_id, application_key, *, mutating=False):
    try:
        basic = base64.b64encode((key_id + ':' + application_key).encode()).decode('ascii')
        request = urllib.request.Request('https://api.backblazeb2.com/b2api/v2/b2_authorize_account', headers={'Authorization':'Basic '+basic})
        with urllib.request.urlopen(request, timeout=6) as response:
            auth = json.load(response)
        api = auth['apiUrl']
        token = auth['authorizationToken']
        account = auth['accountId']
        if (not isinstance(api, str) or urllib.parse.urlsplit(api).scheme != 'https' or
                not urllib.parse.urlsplit(api).hostname or
                not isinstance(token, str) or not token.strip() or token != token.strip() or
                not isinstance(account, str) or not account.strip() or account != account.strip()):
            fail('verify', 'b2-authorization-invalid')
        request = urllib.request.Request(api.rstrip('/')+'/b2api/v2/b2_list_buckets',
             data=json.dumps({'accountId':account,'bucketName':bucket}).encode(),
             headers={'Authorization':token,'Content-Type':'application/json'}, method='POST')
        with urllib.request.urlopen(request, timeout=6) as response:
            listing = json.load(response)
        if (not isinstance(listing, dict) or not isinstance(listing.get('buckets'), list) or
                any(not isinstance(item, dict) or not isinstance(item.get('bucketName'), str)
                    for item in listing['buckets'])):
            fail('verify', 'b2-listing-invalid')
        return any(item['bucketName'] == bucket for item in listing['buckets'])
    except urllib.error.HTTPError as error:
        if error.code in (401, 403) and not mutating:
            return False
        fail('verify', 'b2-check-unavailable')
    except Refusal:
        raise
    except (OSError, ValueError, KeyError, TypeError):
        fail('verify', 'b2-check-unavailable')


