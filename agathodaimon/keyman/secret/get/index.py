"""Local root only: write keyman secret get NAME bytes without a newline."""
import os
import sys

from agathodaimon._envelope import wipe_bytes
from agathodaimon._nidus.lock import held
from agathodaimon.lib.identity_lock import identity_lock_path
from agathodaimon.keyman.secret.list.index import (
    config_directory, keyman_scratch_root, read_register, user_entry,
)
from agathodaimon.lib.keyman_custody.secrets import Refusal, SECRET_NAME
from agathodaimon.lib.keyman_export.index import KEYMAN, MISSING_KEY, KeymanExportError, _export


def main(argv=None):
    args = list(argv or ())
    secret = None
    try:
        root = keyman_scratch_root()
        if root is None and os.geteuid() != 0:
            raise Refusal("vault-root-required")
        # An envelope or chord can supply payload.args to a stop. Only the
        # actual local, spaced CLI invocation may deliver these bytes.
        if sys.argv[1:] != ["keyman", "secret", "get", *args]:
            raise Refusal("local-cli-required")
        if len(args) != 1:
            raise Refusal("request-invalid")
        if not SECRET_NAME.fullmatch(args[0]):
            raise Refusal("name-invalid")
        # Use the real stdout buffer, not the staff receipt stamper's capture.
        # Refuse a substituted stream rather than routing around it.
        if sys.stdout.fileno() != sys.__stdout__.fileno():
            raise Refusal("local-cli-required")
        output = sys.__stdout__.buffer
        with held("keyman-secret-put", path=identity_lock_path().parent / "keyman-secret-put.lock"):
            with config_directory() as (fd, filename):
                _, _, entries = read_register(fd, filename)
            canonical = entries[user_entry(entries, args[0])]["name"]
            exporter = root / KEYMAN.lstrip("/") if root is not None else None
            # The public export wrappers accept fixed services or lowercase
            # credential labels. This boundary already validated the full
            # Keyman name grammar and ownership; use the same exchange core's
            # password-only projection without narrowing or changing the case.
            secret = _export(canonical, root, exporter, None)
        output.write(secret)
        output.flush()
        return 0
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
    "usage": "agathodaimon keyman secret get NAME",
    "argv": ["NAME"],
    "requires": ["local root", "registered user-managed key"],
}
