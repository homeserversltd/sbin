"""Set appearance settings."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings import _shared
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=('color_scheme', 'theme', 'theme_color', 'wallpaper', 'icon_theme', 'cursor_theme', 'font', 'cursor_size', 'font_size', 'text_scale'))
        source = request.value.get("payload", {}) if request.envelope else request.value
        if not isinstance(source, dict):
            source = {}
        changes = {field: request.payload[field] for field in source if field in request.payload}
        if not changes:
            result = {"ok": False, "first_missing_signal": "no-fields-supplied", "mutation_performed": False}
        else:
            receipt = _shared.Receipt("appearance", list(changes))
            try:
                theme_fields = _shared.APPEARANCE_THEME_FIELDS
                theme_changes = {field: value for field, value in changes.items() if field in theme_fields}
                if theme_changes:
                    icon_theme = changes.get("icon_theme")
                    if "icon_theme" in changes and not isinstance(icon_theme, str):
                        raise ValueError("invalid:icon_theme")
                    _shared.apply_appearance_theme(theme_changes, receipt, icon_theme=icon_theme)
                for field, value in changes.items():
                    if field in theme_fields or (theme_changes and field == "icon_theme"):
                        continue
                    _shared.set_value("appearance", field, value, receipt)
                result = receipt.finish(True, receipt.changed)
            except Exception as error:
                external_changed = bool(getattr(receipt, "external_changed", False))
                receipt.restore_backups()
                receipt.changed = external_changed
                result = receipt.finish(False, external_changed, str(error))
                result["mutation_performed"] = external_changed
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
