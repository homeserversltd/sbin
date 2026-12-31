"""List installed font families, styles, and folders reported by Fontconfig."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
import os
import shlex
import subprocess
from pathlib import Path
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.receipt_fields import nullable_signal

FontGroups = dict[Path, dict[str, tuple[set[str], set[Path]]]]

def _font_roots(data_home: Path) -> dict[Path, str]:
    home = Path.home()
    roots = {
        Path("/usr/share/fonts"): "System fonts",
        Path("/usr/local/share/fonts"): "Added fonts",
        home / ".local/share/fonts": "Your fonts",
    }
    for root in (data_home / "fonts", home / ".fonts"):
        roots.setdefault(root, f"Your fonts ({root})")
    return roots


def _configured_roots() -> set[Path]:
    """Read Fontconfig's active config files, without scanning or loading fonts."""
    from ctypes import CDLL, c_char_p, c_void_p

    try:
        fc = CDLL("libfontconfig.so.1")  # The same library fc-list already needs.
    except OSError:
        return set()

    fc.FcInitLoadConfig.argtypes, fc.FcInitLoadConfig.restype = [], c_void_p
    fc.FcConfigGetFontDirs.argtypes, fc.FcConfigGetFontDirs.restype = [c_void_p], c_void_p
    fc.FcStrListNext.argtypes, fc.FcStrListNext.restype = [c_void_p], c_char_p
    fc.FcStrListDone.argtypes, fc.FcStrListDone.restype = [c_void_p], None
    fc.FcConfigDestroy.argtypes, fc.FcConfigDestroy.restype = [c_void_p], None

    config = fc.FcInitLoadConfig()
    if not config:
        return set()
    try:
        # The config-only handle has the declared roots, but not their scanned subdirectories.
        dirs = fc.FcConfigGetFontDirs(config)
        if not dirs:
            return set()
        try:
            return {Path(raw.decode("utf-8", errors="replace"))
                    for raw in iter(lambda: fc.FcStrListNext(dirs), None) if raw}
        finally:
            fc.FcStrListDone(dirs)
    finally:
        fc.FcConfigDestroy(config)


def _installed_fonts(roots: dict[Path, str]) -> FontGroups:
    # Use primary names, not their aliases or localized spellings. Unquote data
    # with shlex, never a shell, so spaces and punctuation in paths stay intact.
    fmt = "%{file|shescape} %{family[0]|shescape} %{style[0]|shescape}\n"
    result = nidus_run(
        ["fc-list", "-f", fmt, ":", "file", "family", "style"],
        check=True, encoding="utf-8", errors="replace", timeout=10,
    )
    fields = iter(shlex.split(result.stdout))
    configured: set[Path] | None = None
    groups: FontGroups = {}
    for filename, family, style in zip(fields, fields, fields, strict=True):
        if not filename or not family:
            continue
        folder = Path(filename).parent
        # Keep the standard groups together. Otherwise match the nearest declared
        # root, or show the file's containing folder when no declaration covers it.
        ancestors = (folder, *folder.parents)
        root = next((path for path in ancestors if path in roots), None)
        if root is None:
            if configured is None:
                configured = _configured_roots()
            root = next((path for path in ancestors if path in configured), folder)
        styles, folders = groups.setdefault(root, {}).setdefault(family, (set(), set()))
        if style:
            styles.add(style)
        folders.add(folder)
    return groups


def collect():
    data_home = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local/share"))
    roots = _font_roots(data_home)
    try:
        groups = _installed_fonts(roots)
        value = {str(root): {family: {"styles": sorted(styles), "folders": sorted(map(str, folders))}
                             for family, (styles, folders) in families.items()}
                 for root, families in groups.items()}
    except (OSError, subprocess.SubprocessError, ValueError):
        value = None
    return {"groups": value}


def main(argv=None):
    try:
        request = read(known_fields=())
        result = attach({"ok": True, **collect(), "first_missing_signal": None, "mutation_performed": False}, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
