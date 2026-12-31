"""Read public metadata from the user-managed Keyman register."""
from contextlib import contextmanager
import json
import os
from pathlib import Path

from agathodaimon._envelope import EnvelopeError, read
from agathodaimon._nidus.json_splice import load
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon.lib.keyman_custody.secrets import Refusal, SECRET_NAME, config_snapshot
from agathodaimon._nidus.receipt_fields import nullable_signal


@contextmanager
def config_directory():
    try:
        path = appliance_runtime_path("config")
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, ValueError):
        raise Refusal("config-unavailable") from None
    try:
        yield fd, path.name
    finally:
        os.close(fd)


def read_register(directory, filename):
    try:
        raw, meta = config_snapshot(directory, filename)
        document = load(raw)
    except OSError:
        raise Refusal("config-unavailable") from None
    except (ValueError, RecursionError):
        raise Refusal("config-invalid") from None
    if "secrets" not in document:
        return raw, meta, []
    section = document["secrets"]
    entries = section.get("entries") if isinstance(section, dict) else None
    if not isinstance(entries, list):
        raise Refusal("register-invalid")
    for entry in entries:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not SECRET_NAME.fullmatch(name):
            raise Refusal("register-invalid")
    return raw, meta, entries


def user_entry(entries, name):
    matches = [i for i, entry in enumerate(entries) if entry["name"].lower() == name.lower()]
    if not matches:
        raise Refusal("not-found")
    if any(entries[i].get("builtin") is not False for i in matches):
        raise Refusal("name-builtin")
    if len(matches) != 1:
        raise Refusal("register-invalid")
    return matches[0]


def keyman_scratch_root():
    try:
        root = runtime_root()
    except ValueError:
        raise Refusal("config-unavailable") from None
    # Only the appliance root selects custody. An independent Keyman override
    # must not redirect a live operation or pair a scratch register with a live vault.
    override = os.environ.get("KEYMAN_ROOT")
    if override is not None and (root == Path("/") or override != str(root)):
        raise Refusal("refused")
    return None if root == Path("/") else root


def request_payload(*fields):
    try:
        request = read(known_fields=fields, max_input_bytes=16384, quiet_on_tty=True)
    except EnvelopeError as error:
        cause = error.__cause__
        if isinstance(cause, json.JSONDecodeError) and not cause.doc.strip():
            return {}
        raise Refusal("request-invalid") from None
    if request.envelope and not isinstance(request.value.get("payload"), dict):
        raise Refusal("request-invalid")
    return request.payload


def answer(verb, signal, **fields):
    from agathodaimon._nidus.receipt import stamp_receipt

    ok = signal == "none"
    print(json.dumps(stamp_receipt({"ok": ok, **fields, "first_missing_signal": nullable_signal(signal)},
                                    "keyman/secret/" + verb), separators=(",", ":")))
    return 0 if ok else 1


def main(argv=None):
    entries = []
    signal = "none"
    try:
        request_payload()
        with config_directory() as (fd, filename):
            _, _, registered = read_register(fd, filename)
        if len({entry["name"].lower() for entry in registered}) != len(registered):
            raise Refusal("register-invalid")
        projected = []
        for entry in registered:
            if entry.get("builtin") is not False:
                continue
            about = entry.get("about")
            if about is not None and not isinstance(about, str):
                raise Refusal("register-invalid")
            projected.append({"name": entry["name"], "about": about})
        entries = projected
    except Refusal as error:
        reason = str(error)
        signal = "keyman-secret-" + {
            "config-changed": "config-unavailable", "request-invalid": "error",
        }.get(reason, reason)
    except Exception:
        signal = "keyman-secret-error"
    return answer("list", signal, entries=entries)
