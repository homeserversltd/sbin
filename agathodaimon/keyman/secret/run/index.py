"""Run a local command with a user-managed key and scrub its output."""
import base64
import os
import pwd
import re
import subprocess
import sys
from urllib.parse import quote_from_bytes

from agathodaimon._envelope import byte_redactor, wipe_bytes
from agathodaimon._nidus.lock import held
from agathodaimon.lib.identity_lock import identity_lock_path
from agathodaimon.keyman.secret.list.index import (
    config_directory, keyman_scratch_root, read_register, user_entry,
)
from agathodaimon.lib.keyman_custody.secrets import Refusal, SECRET_NAME
from agathodaimon.lib.keyman_export.index import KEYMAN, MISSING_KEY, KeymanExportError, _export

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RESERVED = frozenset({
    "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH",
    "PYTHONSTARTUP", "PYTHONHOME", "HOME", "USER", "LOGNAME", "SHELL",
    "IFS", "ENV", "BASH_ENV", "SUDO_USER", "SUDO_UID", "SUDO_GID",
    "SUDO_COMMAND",
})


def _child_identity(root, env):
    if root is not None or os.geteuid() != 0 or not (
        "SUDO_UID" in os.environ or "SUDO_USER" in os.environ
    ):
        return {}
    try:
        uid_text, gid_text = os.environ["SUDO_UID"], os.environ["SUDO_GID"]
        if not re.fullmatch(r"[0-9]+", uid_text) or not re.fullmatch(r"[0-9]+", gid_text):
            raise ValueError
        uid, gid = int(uid_text), int(gid_text)
        if uid <= 0 or gid <= 0:
            raise ValueError
        account = pwd.getpwuid(uid)
        groups = os.getgrouplist(account.pw_name, gid)
    except (KeyError, ValueError, OverflowError, OSError):
        raise Refusal("sudo-identity-invalid") from None
    for key in list(env):
        if key.startswith("SUDO_"):
            del env[key]
    env.update(USER=account.pw_name, LOGNAME=account.pw_name, HOME=account.pw_dir)
    return {"user": uid, "group": gid, "extra_groups": groups}


def _redactor(secret):
    raw = bytes(secret)
    variants = {raw, base64.b64encode(raw), quote_from_bytes(raw, safe="").encode("ascii")}
    return byte_redactor(variants)


def main(argv=None):
    args = list(argv or ())
    secret = None
    try:
        root = keyman_scratch_root()
        if root is None and os.geteuid() != 0:
            raise Refusal("vault-root-required")
        if (sys.argv[1:] != ["keyman", "secret", "run", *args] or
                sys.stdout.fileno() != sys.__stdout__.fileno()):
            raise Refusal("local-cli-required")
        if len(args) < 4 or args[2] != "--" or not SECRET_NAME.fullmatch(args[0]):
            raise Refusal("request-invalid")
        if not _ENV_NAME.fullmatch(args[1]) or args[1] in _RESERVED:
            raise Refusal("env-invalid")
        child_env = os.environ.copy()
        identity = _child_identity(root, child_env)
        with held("keyman-secret-put", path=identity_lock_path().parent / "keyman-secret-put.lock"):
            with config_directory() as (fd, filename):
                _, _, entries = read_register(fd, filename)
            canonical = entries[user_entry(entries, args[0])]["name"]
            exporter = root / KEYMAN.lstrip("/") if root is not None else None
            secret = _export(canonical, root, exporter, None)
        child_env[args[1]] = secret.decode("utf-8")
        scrub = _redactor(secret)
        proc = subprocess.run(args[3:], shell=False, env=child_env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, **identity)
        sys.__stdout__.buffer.write(scrub(proc.stdout))
        sys.__stdout__.buffer.flush()
        sys.__stderr__.buffer.write(scrub(proc.stderr))
        sys.__stderr__.buffer.flush()
        return proc.returncode
    except Refusal as error:
        signal = str(error)
    except KeymanExportError as error:
        signal = "not-found" if error.signal == MISSING_KEY else "vault-" + error.signal
    except Exception:
        signal = "error"
    finally:
        if secret is not None:
            wipe_bytes(secret)
    print("keyman-secret-" + signal, file=sys.stderr)
    return 1


CLI_HELP = {
    "invocation_mode": "argv",
    "usage": "agathodaimon keyman secret run NAME ENV -- COMMAND [ARG ...]",
    "argv": ["NAME", "ENV", "--", "COMMAND", "[ARG ...]"],
    "requires": ["local root", "registered user-managed key"],
}
