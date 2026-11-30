"""Set one field through the existing display policy."""
import importlib
import json
import re
import stat
import time
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon._nidus.lock import household_config_held
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.write import atomic_replace
from agathodaimon.settings import _family
from agathodaimon.settings.display import backends, policy, _acts as display

FIELDS = ("output", "resolution", "refresh_rate", "scale", "orientation")


def _apply_change(selected, changes):
    if selected is None:
        return _family.set_family("display", changes)
    return display._apply(selected, "set", changes, display._display_settings(selected))


def _config_change(selected, changes):
    field, value = next(iter(changes.items()))
    policy.validate_settings(changes)
    if field == "resolution" and value != "auto" and not re.fullmatch(r"[0-9]{3,5}x[0-9]{3,5}", value):
        raise ValueError("invalid:resolution")
    if field == "refresh_rate" and value > 500:
        raise ValueError("invalid:refresh_rate")

    # The module-toggle stop already owns the byte-preserving JSON splicer.
    splice = importlib.import_module("agathodaimon.update.module-toggle.index")
    path = appliance_runtime_path("config")
    try:
        with household_config_held():
            try:
                original = path.read_bytes()
                raw = original.decode("utf-8")
                document = splice._load(raw)
                root_start, root_end, root_members = splice._object_members(raw)
                rendered = json.dumps(value, ensure_ascii=False, allow_nan=False)
                if "display" not in root_members:
                    updated = splice._insert_member(raw, root_start, root_end, "display", json.dumps({field: value}, ensure_ascii=False))
                else:
                    if not isinstance(document["display"], dict):
                        raise ValueError("display-object-required")
                    start, end = root_members["display"]
                    nested_start, nested_end, members = splice._object_members(raw, start)
                    if end != nested_end + 1:
                        raise ValueError("display-object-required")
                    if field in members:
                        first, last = members[field]
                        updated = raw[:first] + rendered + raw[last:]
                    else:
                        updated = splice._insert_member(raw, nested_start, nested_end, field, rendered)
                metadata = path.stat()
                mode = stat.S_IMODE(metadata.st_mode)
                owner = (metadata.st_uid, metadata.st_gid)
                if updated.encode("utf-8") != original:
                    atomic_replace(path, updated.encode("utf-8"), mode, owner)
            except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
                return {"ok": False, "firstMissingSignal": "display-config-write-failed", "mutationPerformed": False}

            try:
                result = _apply_change(selected, changes)
                if result.get("ok") is not True:
                    signal = str(result.get("firstMissingSignal", "display-apply-failed"))
                else:
                    try:
                        observed = json.loads(path.read_text(encoding="utf-8"))
                        observed = observed.get("display") if isinstance(observed, dict) else None
                        if not isinstance(observed, dict):
                            raise ValueError("display-object-required")
                    except (OSError, ValueError, UnicodeError, RecursionError):
                        result = {"ok": False, "firstMissingSignal": "display-config-unobserved", "mutationPerformed": True}
                        signal = "display-config-unobserved"
                    else:
                        result["display"] = observed
                        return result
            except Exception as error:
                signal = str(error) or "display-apply-failed"
                result = {"ok": False, "firstMissingSignal": signal, "mutationPerformed": False}
            try:
                atomic_replace(path, original, mode, owner)
            except OSError:
                result["firstMissingSignal"] = signal + ":display-config-rollback-failed"
            return result
    except OSError:
        return {"ok": False, "firstMissingSignal": "display-config-write-failed", "mutationPerformed": False}


def run(request, fields):
    try:
        source = request.value.get("payload", {}) if request.envelope else request.value
        if not isinstance(source, dict):
            source = {}
        rejected = next((field for field in source if field not in fields), None)
        changes = {field: request.payload[field] for field in fields if field in request.payload}
        started = time.monotonic()
        if rejected is not None:
            result = {"ok": False, "firstMissingSignal": "unknown-field:" + rejected, "mutationPerformed": False}
        elif not changes:
            result = {"ok": False, "firstMissingSignal": "no-fields-supplied", "mutationPerformed": False}
        elif len(changes) != 1:
            result = {"ok": False, "firstMissingSignal": "mixed-display-fields", "mutationPerformed": False}
        else:
            selected = backends.select_backend()
            if next(iter(changes)) in ("resolution", "refresh_rate") and "dry-run" not in source:
                result = _config_change(selected, changes)
            else:
                result = _apply_change(selected, changes)
        display._log_mutation("set", result, started)
        result = attach(result, request)
    except (EnvelopeError, ValueError, OSError, TypeError) as error:
        result = {"ok": False, "firstMissingSignal": str(error), "mutationPerformed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1


def main(argv=None):
    try:
        request = read(known_fields=("output", "resolution", "refresh_rate", "scale", "orientation"))
    except (EnvelopeError, ValueError) as error:
        print(json.dumps({"ok": False, "firstMissingSignal": str(error), "mutationPerformed": False}, sort_keys=True))
        return 1
    return run(request, FIELDS)
