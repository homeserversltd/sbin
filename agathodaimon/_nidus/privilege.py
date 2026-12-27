"""Build the argv prefix for an already authorized account switch."""
from __future__ import annotations

import os
import pwd

SETPRIV = "/usr/bin/setpriv"


def setpriv_prefix(account: pwd.struct_passwd) -> list[str] | None:
    """Return None only if setpriv is absent, not if it fails to run."""
    try:
        os.stat(SETPRIV)
    except FileNotFoundError:
        return None
    return [SETPRIV, f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}",
            "--init-groups", "--"]


def account_switch_prefix(account: pwd.struct_passwd, *, runuser: str = "/usr/sbin/runuser") -> list[str]:
    return setpriv_prefix(account) or [runuser, "-u", account.pw_name, "--"]