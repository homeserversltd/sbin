"""Remove a user-managed key: keyman secret delete --name NAME (or NAME)."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from agathodaimon._deed import send
from agathodaimon._nidus.json_splice import _skip_ws, object_members
from agathodaimon._nidus.lock import held, household_config_held
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon.lib.identity_lock import identity_lock_path
from agathodaimon.keyman.secret.list.index import (
    answer, config_directory, keyman_scratch_root, read_register, request_payload, user_entry,
)
from agathodaimon.lib.keyman_custody.secrets import Refusal, SECRET_NAME, replace_config
from agathodaimon.lib.keyman_export.index import KEYMAN, KeymanExportError, _open_dir


def _name(argv):
    if argv and sys.argv[1:] == ["keyman", "secret", "delete", *argv]:
        # The front door also projects long options into an envelope; use
        # literal argv here so a name like 123 or true is not coerced by JSON.
        if len(argv) == 2 and argv[0] == "--name":
            return argv[1]
        if len(argv) == 1:
            return argv[0].split("=", 1)[1] if argv[0].startswith("--name=") else argv[0]
        raise Refusal("request-invalid")
    payload = request_payload("name")
    if "name" not in payload:
        raise Refusal("request-invalid")
    return payload["name"]


def _without_entry(raw, index):
    # Keep the bytes of the surviving entries, including built-in metadata.
    _, _, members = object_members(raw)
    _, _, secrets = object_members(raw, members["secrets"][0])
    cursor = secrets["entries"][0] + 1
    decode = json.JSONDecoder().raw_decode
    for i in range(index + 1):
        start = _skip_ws(raw, cursor)
        _, end = decode(raw, start)
        following = _skip_ws(raw, end)
        if i < index:
            cursor = following + 1
    if raw[following] == ",":
        end = following + 1
    elif index:
        start = cursor - 1  # Remove the preceding comma for the last entry.
    return (raw[:start] + raw[end:]).encode("utf-8")


def _delete_file(root, name, fields):
    try:
        vault = _open_dir(str(root / "vault" / ".keys"))
    except (OSError, KeymanExportError):
        raise Refusal("vault-backend-unavailable") from None
    try:
        try:
            meta = os.stat(name + ".key", dir_fd=vault, follow_symlinks=False)
        except FileNotFoundError:
            return  # Already absent at the registered, case-sensitive coordinate.
        except OSError:
            raise Refusal("vault-backend-unavailable") from None
        if not stat.S_ISREG(meta.st_mode):
            raise Refusal("refused")
    finally:
        os.close(vault)

    env = os.environ.copy()
    if root != Path("/"):
        env["KEYMAN_ROOT"] = str(root)
    fields["mutation_performed"] = None
    try:
        result = nidus_run(
            [root / KEYMAN.lstrip("/"), "delete", name], env=env,
            stdin=subprocess.DEVNULL, discard_stdout=True, discard_stderr=True,
            timeout=10, check=False, text=False,
        )
    except OSError:
        fields["mutation_performed"] = False
        raise Refusal("vault-backend-unavailable") from None
    except subprocess.TimeoutExpired:
        raise Refusal("vault-backend-failed") from None
    if result.returncode != 0:
        raise Refusal("vault-backend-failed")
    fields["mutation_performed"] = True


def _delete(name, fields):
    root = keyman_scratch_root() or Path("/")
    if os.geteuid() != 0:
        raise Refusal("vault-root-required")
    with held("keyman-secret-put", path=identity_lock_path().parent / "keyman-secret-put.lock"):
        # Native Keyman delete does not take the household config lock. Hold it
        # from authorization to CAS so a cooperating writer cannot relabel the
        # entry while custody is changing. The native call has a fixed deadline.
        with config_directory() as (fd, filename), household_config_held():
            raw, meta, entries = read_register(fd, filename)
            index = user_entry(entries, name)
            canonical = entries[index]["name"]
            fields["name"] = canonical
            updated = _without_entry(raw, index)
            _delete_file(root, canonical, fields)
            previous_mutation = fields["mutation_performed"]
            if previous_mutation is False:
                fields["mutation_performed"] = None
            try:
                replace_config(fd, filename, raw, meta, updated)
            except Refusal:
                # A CAS refusal occurs before replacement. Vault custody may
                # already have changed; don't report this as an untouched key.
                fields["mutation_performed"] = previous_mutation
                raise
            except (OSError, ValueError):
                raise Refusal("config-unavailable") from None
            fields.update(deleted=True, mutation_performed=True)


def main(argv=None):
    started = time.monotonic()
    fields = {"name": None, "deleted": False, "mutation_performed": False}
    signal = "none"
    try:
        name = _name(argv)
        if not isinstance(name, str) or not SECRET_NAME.fullmatch(name):
            raise Refusal("name-invalid")
        _delete(name, fields)
    except Refusal as error:
        signal = "keyman-secret-" + str(error)
    except Exception:
        signal = "keyman-secret-error"
    # Refused delete requests are failed changes, not reads. The deed carries
    # only the outcome and a fixed signal, never the requested label or body.
    send("keyman", "secret-delete", signal == "none", signal=signal,
         duration_ms=int((time.monotonic() - started) * 1000))
    return answer("delete", signal, **fields)
