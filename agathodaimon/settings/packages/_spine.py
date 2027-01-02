"""The server-side OS spine and Harmonia purge wall."""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.run import run as nidus_run

_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]+\Z")
_DEPENDENCY = re.compile(r"\s*([a-z0-9][a-z0-9+.-]+)(?::[a-z0-9-]+)?\s*(?:\([^()]+\)\s*)?")
_SPINE = frozenset("""
sway swaybg swayidle waybar dunst wofi fuzzel sddm sddm-theme-maldives
xdg-desktop-portal xdg-desktop-portal-wlr xdg-desktop-portal-gtk
xdg-desktop-portal-kde xdg-user-dirs desktop-file-utils appstream apt-config-icons
pipewire wireplumber pipewire-pulse pipewire-alsa rtkit alsa-utils pulseaudio-utils bluez blueman
network-manager network-manager-gnome gir1.2-gtk-4.0 gir1.2-adw-1 libgtk-4-1
libadwaita-1-0 libgtk-3-bin libglib2.0-bin libnotify-bin python3-gi breeze
breeze-icon-theme breeze-cursor-theme breeze-gtk-theme kde-style-breeze
plasma-integration qt6-wayland kwallet6 polkit-kde-agent-1 power-profiles-daemon
openssh-server openssl ca-certificates curl git sudo python3 python3-apt apt
apt-utils dpkg eatmydata systemd systemd-sysv systemd-timesyncd systemd-resolved udev dbus dbus-bin
dbus-user-session xwayland xfsprogs rsync util-linux procps wayvnc wl-clipboard
wtype autotiling playerctl libgl1-mesa-dri mesa-vulkan-drivers libvulkan1 libva2
libva-drm2 intel-media-va-driver-non-free grub-efi-amd64 grub-pc grub2-common
initramfs-tools locales zsh bash zoxide
""".split())
_HOMESI = frozenset("""
nginx nftables avahi-daemon wsdd2 smartmontools python3-yaml fontconfig
fonts-dejavu-core fonts-noto-core fonts-noto-cjk fonts-noto-color-emoji
""".split())
_CORE_CONFIG = frozenset(("/etc/apt/sources.list", "/etc/systemd/system/caduceus.service",
                          "/etc/sudoers.d/caduceus-staff"))
_CONSTANT_REF = re.compile(r"\$constants\.([A-Za-z0-9_.-]+)")
_HARMONIA_ROOT = Path("/etc/harmonia")
_MANIFEST_LIMIT = 2 * 1024 * 1024
_GENERIC_PACKAGE_ROOTS = frozenset((
    "/", "/etc", "/etc/systemd", "/etc/systemd/system", "/etc/xdg",
    "/etc/xdg/menus", "/etc/sudoers.d", "/usr", "/usr/share", "/usr/lib", "/usr/libexec",
    "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/var", "/var/lib",
    "/home", "/home/owner", "/home/owner/.config",
))


def validate_package(name):
    if not isinstance(name, str) or len(name) > 128 or not _NAME.fullmatch(name):
        raise ValueError("invalid-package-name")
    return name


def _profile():
    data = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
    name = data.get("profile") if isinstance(data, dict) else None
    if not isinstance(name, str) or not name:
        raise ValueError("appliance-profile-unavailable")
    return name.lower()


def _wall_error():
    return ValueError("harmonia-conflict-wall-unavailable")


def _wall_fail():
    raise _wall_error()


def _within(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _read_json_object(path):
    try:
        if not path.is_file() or path.stat().st_size > _MANIFEST_LIMIT:
            _wall_fail()
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        _wall_fail()
    if not isinstance(value, dict):
        _wall_fail()
    return value


def _expand_constants(value, constants, chain=()):
    def resolve(key):
        if key not in constants or key in chain:
            _wall_fail()
        return _expand_constants(constants[key], constants, chain + (key,))

    if isinstance(value, str):
        exact = re.fullmatch(r"\$constants\.([A-Za-z0-9_.-]+)", value)
        if exact:
            return resolve(exact.group(1))

        def substitute(match):
            replacement = resolve(match.group(1))
            if not isinstance(replacement, str):
                _wall_fail()
            return replacement

        expanded = _CONSTANT_REF.sub(substitute, value)
        if "$constants." in expanded:
            _wall_fail()
        return expanded
    if isinstance(value, list):
        return [_expand_constants(item, constants, chain) for item in value]
    if isinstance(value, dict):
        return {key: _expand_constants(item, constants, chain) for key, item in value.items()}
    return value


def _checked_path(value, absolute):
    if (not isinstance(value, str) or not value or "\x00" in value
            or "\\" in value or ".." in value.split("/")):
        _wall_fail()
    if value.startswith("/") != absolute:
        _wall_fail()
    path = PurePosixPath(value)
    if absolute:
        if not path.is_absolute():
            _wall_fail()
    elif path.is_absolute() or str(path) in ("", "."):
        _wall_fail()
    return path


def _absolute_path(value, constants):
    return str(_checked_path(_expand_constants(value, constants), True))


def _relative_path(value, constants):
    return _checked_path(_expand_constants(value, constants), False)


def _join_target(root, relative):
    return str(PurePosixPath(root).joinpath(relative))


def _string_paths(value, constants):
    expanded = _expand_constants(value, constants)
    if isinstance(expanded, list):
        result = []
        for item in expanded:
            result.extend(_string_paths(item, constants))
        return result
    if not isinstance(expanded, str):
        _wall_fail()
    return [expanded]


def _module_files_root(module_dir, manifest, constants):
    if "files_root" not in manifest:
        _wall_fail()
    raw = _expand_constants(manifest["files_root"], constants)
    if not isinstance(raw, str):
        _wall_fail()
    declared = _checked_path(raw, raw.startswith("/"))
    module_real = module_dir.resolve(strict=True)
    candidate = Path(str(declared)) if declared.is_absolute() else module_real.joinpath(*declared.parts)
    try:
        root = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        _wall_fail()
    if not _within(root, module_real) or not root.is_dir():
        _wall_fail()
    return root


def _module_source_root(module_dir, raw, constants):
    value = _expand_constants(raw, constants)
    if not isinstance(value, str):
        _wall_fail()
    declared = _checked_path(value, value.startswith("/"))
    module_real = module_dir.resolve(strict=True)
    candidate = Path(str(declared)) if declared.is_absolute() else module_real.joinpath(*declared.parts)
    try:
        root = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        _wall_fail()
    if not _within(root, module_real) or not root.is_dir():
        _wall_fail()
    return root


def _source_files(root):
    if not root.is_dir():
        _wall_fail()
    files = []
    for current, directories, names in os.walk(
            root, followlinks=False, onerror=lambda _error: _wall_fail()):
        base = Path(current)
        directories[:] = sorted(name for name in directories if not (base / name).is_symlink())
        for name in names:
            candidate = base / name
            if candidate.is_file() or candidate.is_symlink():
                relative = candidate.relative_to(root).as_posix()
                files.append(_checked_path(relative, False))
    return sorted(files, key=str)


def _module_roots(profile):
    if (not isinstance(profile, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", profile)
            or profile in (".", "..")):
        _wall_fail()
    profiles_root = _HARMONIA_ROOT / "profiles"
    profile_root = profiles_root / profile
    try:
        profiles_real = profiles_root.resolve(strict=True)
        profile_real = profile_root.resolve(strict=True)
    except (OSError, RuntimeError):
        _wall_fail()
    if not _within(profile_real, profiles_real):
        _wall_fail()
    profile_root = profile_real
    index_path = profile_root / "index.json"
    try:
        index_real = index_path.resolve(strict=True)
    except (OSError, RuntimeError):
        _wall_fail()
    if not _within(index_real, profile_root):
        _wall_fail()
    index = _read_json_object(index_real)
    if index.get("schema") != "harmonia.profile.v1" or index.get("id") != profile:
        _wall_fail()
    modules = index.get("modules")
    if (not isinstance(modules, list)
            or any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name)
                   or name in (".", "..") for name in modules)
            or len(set(modules)) != len(modules)):
        _wall_fail()

    profile_modules = profile_root / "modules"
    shared_modules = _HARMONIA_ROOT / "shared" / "modules"
    try:
        shared_real = shared_modules.resolve(strict=True)
        profile_modules_real = profile_modules.resolve(strict=False)
    except (OSError, RuntimeError):
        _wall_fail()
    if (not _within(profile_modules_real, profile_root)
            and not _within(profile_modules_real, shared_real)):
        _wall_fail()
    if os.path.lexists(profile_modules) and not profile_modules.is_dir():
        _wall_fail()

    result = []
    for name in modules:
        candidate = profile_modules / name
        if os.path.lexists(candidate):
            if not candidate.is_dir():
                _wall_fail()
            try:
                module_dir = candidate.resolve(strict=True)
            except (OSError, RuntimeError):
                _wall_fail()
            if not (_within(module_dir, profile_modules_real) or _within(module_dir, shared_real)):
                _wall_fail()
        else:
            candidate = shared_modules / name
            if not candidate.is_dir():
                _wall_fail()
            try:
                module_dir = candidate.resolve(strict=True)
            except (OSError, RuntimeError):
                _wall_fail()
            if not _within(module_dir, shared_real):
                _wall_fail()
        manifest_path = module_dir / "manifest.json"
        try:
            manifest_real = manifest_path.resolve(strict=True)
        except (OSError, RuntimeError):
            _wall_fail()
        if not _within(manifest_real, module_dir):
            _wall_fail()
        manifest = _read_json_object(manifest_real)
        if (manifest.get("schema") != "harmonia.module.ladder.v1"
                or manifest.get("id") != name):
            _wall_fail()
        constants = manifest.get("constants", {})
        ladder = manifest.get("ladder")
        if not isinstance(constants, dict) or not isinstance(ladder, list):
            _wall_fail()
        result.append((module_dir, manifest, constants, ladder))
    return result


def _profile_fragment(module_dir, manifest, profile, constants):
    profile_input = manifest.get("profile_input")
    if profile_input is None:
        return None
    if not isinstance(profile_input, dict):
        _wall_fail()
    axis = _expand_constants(profile_input.get("axis", "profile"), constants)
    if axis != "profile":
        _wall_fail()
    fragment = _expand_constants(profile_input.get("fragment"), constants)
    if not isinstance(fragment, str):
        _wall_fail()
    relative = _checked_path(fragment, False)
    fallback = profile_input.get("fallback")
    if fallback is not None:
        fallback = _expand_constants(fallback, constants)
        if not isinstance(fallback, str):
            _wall_fail()
        fallback_path = _checked_path(fallback, False)
    else:
        fallback_path = None
    files_root = _module_files_root(module_dir, manifest, constants)
    candidates = [files_root / profile / Path(*relative.parts)]
    if fallback_path is not None:
        candidates.append(files_root / Path(*fallback_path.parts) / Path(*relative.parts))
    for candidate in candidates:
        if not os.path.lexists(candidate):
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            _wall_fail()
        if not _within(resolved, files_root) or not resolved.is_file():
            _wall_fail()
        return _read_json_object(resolved)
    _wall_fail()


def _add_managed_file_paths(paths, declarations, constants):
    expanded = _expand_constants(declarations, constants)
    if expanded is None:
        return 0
    if isinstance(expanded, list):
        count = 0
        for item in expanded:
            count += _add_managed_file_paths(paths, item, constants)
        return count
    if not isinstance(expanded, dict) or "path" not in expanded:
        _wall_fail()
    paths.add(_absolute_path(expanded["path"], constants))
    return 1


def _step_args(step, constants):
    args = step.get("args")
    if not isinstance(args, dict):
        _wall_fail()
    return args


def _managed_paths(profile):
    paths = set(_CORE_CONFIG)
    for module_dir, manifest, constants, ladder in _module_roots(profile):
        for step in ladder:
            if not isinstance(step, dict) or not isinstance(step.get("tool"), str):
                _wall_fail()
            tool = step["tool"]
            permutation = step.get("permutation")
            if tool == "files":
                if not isinstance(permutation, str):
                    _wall_fail()
                if permutation == "remove":
                    continue
                args = _step_args(step, constants)
                if permutation == "converge":
                    root = _absolute_path(args.get("target_root"), constants)
                    if "files" not in args:
                        _wall_fail()
                    for relative in _string_paths(args["files"], constants):
                        paths.add(_join_target(root, str(_checked_path(relative, False))))
                elif permutation == "compile-fragments":
                    paths.add(_absolute_path(args.get("target_path"), constants))
                elif permutation == "symlink-converge":
                    paths.add(_absolute_path(args.get("target"), constants))
                elif permutation == "source-shelf-sweep":
                    paths.add(_absolute_path(args.get("target_shelf"), constants))
                elif permutation == "validated-sudoers-converge":
                    target_root = _absolute_path(args.get("target_root"), constants)
                    paths.add(target_root)
                    if "source_root" not in args:
                        _wall_fail()
                    source_root = _module_source_root(module_dir, args["source_root"], constants)
                    for source_file in _source_files(source_root):
                        paths.add(_join_target(target_root, PurePosixPath(source_file.name)))
                elif permutation == "managed-files":
                    direct_count = 0
                    for key in ("files", "managed_files"):
                        if key in args:
                            direct_count += _add_managed_file_paths(paths, args[key], constants)
                    profile_input = manifest.get("profile_input")
                    if profile_input is not None:
                        fragment = _profile_fragment(module_dir, manifest, profile, constants)
                        direct_count += _add_managed_file_paths(
                            paths, fragment.get("managed_files"), constants)
                    elif "files_root" in manifest:
                        files_root = _module_files_root(module_dir, manifest, constants)
                        source_files = _source_files(files_root)
                        for source_file in source_files:
                            paths.add(_join_target("/", source_file))
                        direct_count += len(source_files)
                    if direct_count == 0:
                        _wall_fail()
                else:
                    _wall_fail()
            elif tool == "service-runtime":
                if permutation != "converge":
                    _wall_fail()
                args = _step_args(step, constants)
                if "install_bin" not in args:
                    _wall_fail()
                paths.add(_absolute_path(args["install_bin"], constants))
                if "managed_files" in args:
                    _add_managed_file_paths(paths, args["managed_files"], constants)
                if manifest.get("profile_input") is not None:
                    fragment = _profile_fragment(module_dir, manifest, profile, constants)
                    _add_managed_file_paths(paths, fragment.get("managed_files"), constants)
            elif tool in ("release-binary", "git-artifact"):
                expected = "install" if tool == "release-binary" else "sync"
                if permutation != expected:
                    _wall_fail()
                args = _step_args(step, constants)
                if "path" not in args:
                    _wall_fail()
                paths.add(_absolute_path(args["path"], constants))
            elif tool == "grub":
                if permutation != "apply-theme":
                    _wall_fail()
                args = _step_args(step, constants)
                target_root = _absolute_path(args.get("target_root"), constants)
                if "theme_name" in args and args["theme_name"] is not None:
                    theme_name = _relative_path(args["theme_name"], constants)
                    paths.add(_join_target(target_root, str(theme_name)))
                else:
                    paths.add(target_root)
    return paths


def _purge_conflict(package, managed):
    listed = nidus_run(["dpkg-query", "-L", package], timeout=15, kill_group=True,
                       stdin=subprocess.DEVNULL)
    conffiles = nidus_run(["dpkg-query", "-W", "-f=${Conffiles}\\n", package], timeout=15,
                          kill_group=True, stdin=subprocess.DEVNULL)
    # Conffiles can exist even when dpkg's file list is empty.  Never treat an
    # unavailable conffile inventory as evidence of no overlap.
    if conffiles.returncode:
        raise ValueError("purge-file-inspection-unavailable")
    if listed.returncode:
        # For residual-config packages dpkg may no longer have a file list;
        # only their conffiles remain.  Establish that state rather than
        # assuming a partial inventory belongs to an rc package.
        status = nidus_run(["dpkg-query", "-W", "-f=${db:Status-Status}", package],
                           timeout=15, kill_group=True, stdin=subprocess.DEVNULL)
        if status.returncode or status.stdout.strip() != "config-files":
            raise ValueError("purge-file-inspection-unavailable")

    owned = set()
    if not listed.returncode:
        if not isinstance(listed.stdout, str):
            raise ValueError("purge-file-inspection-unavailable")
        for item in listed.stdout.splitlines():
            if not item:
                continue
            try:
                owned.add(str(_checked_path(item, True)))
            except ValueError:
                raise ValueError("purge-file-inspection-unavailable") from None
    if not conffiles.returncode:
        if not isinstance(conffiles.stdout, str):
            raise ValueError("purge-file-inspection-unavailable")
        for line in conffiles.stdout.splitlines():
            fields = line.split()
            if not fields:
                continue
            try:
                owned.add(str(_checked_path(fields[0], True)))
            except ValueError:
                raise ValueError("purge-file-inspection-unavailable") from None

    if not owned:
        raise ValueError("purge-file-inspection-unavailable")

    targets = set()
    try:
        for item in managed:
            targets.add(_checked_path(item, True))
    except (TypeError, ValueError):
        raise ValueError("purge-file-inspection-unavailable") from None
    for item in owned:
        package_path = PurePosixPath(item)
        if package_path in targets or any(parent in targets for parent in package_path.parents):
            return True

    ancestors = {str(parent) for target in targets for parent in target.parents}
    candidates = (owned & ancestors) - _GENERIC_PACKAGE_ROOTS
    if not candidates:
        return False

    search = nidus_run(["dpkg-query", "-S", *sorted(candidates)], timeout=15,
                       kill_group=True, stdin=subprocess.DEVNULL)
    if search.returncode or not isinstance(search.stdout, str):
        raise ValueError("purge-file-inspection-unavailable")
    owners = {}
    for line in search.stdout.splitlines():
        names, _, path = line.partition(": ")
        try:
            directory = str(_checked_path(path, True))
        except ValueError:
            raise ValueError("purge-file-inspection-unavailable") from None
        for owner in names.split(","):
            name = owner.strip().split(":", 1)[0]
            if not _NAME.fullmatch(name):
                raise ValueError("purge-file-inspection-unavailable")
            owners.setdefault(directory, set()).add(name)
    if not candidates.issubset(owners):
        raise ValueError("purge-file-inspection-unavailable")
    return any(len(owners[item]) <= 1 for item in candidates)


def _yes(value):
    return value is True or (isinstance(value, str) and value.lower() == "yes")


def _direct_protection(name, record, spine, kernel):
    if _yes(record.get("Essential", record.get("essential"))):
        return "essential", "Debian marks this package Essential."
    if (_yes(record.get("Protected", record.get("protected")))
            or _yes(record.get("Important", record.get("important")))
            or str(record.get("Priority", record.get("priority", ""))).lower() == "required"):
        return "protected", "Debian marks this package protected or required."
    if name == kernel or name in spine:
        return "os-spine", "This package is part of the active OS or desktop spine."
    return None


def _dependency_names(record):
    for field, normalized in (("Pre-Depends", "pre_depends"), ("Depends", "depends")):
        values = record.get(field, record.get(normalized, ()))
        if isinstance(values, str):
            values = re.split(r"[,|]", values) if values.strip() else ()
        if not isinstance(values, (list, tuple)):
            raise ValueError("package-metadata-unavailable")
        for value in values:
            match = _DEPENDENCY.fullmatch(value) if isinstance(value, str) else None
            if match is None:
                raise ValueError("package-metadata-unavailable")
            yield match.group(1)


def _protected_closure(metadata, providers, roots):
    protected = set(roots)
    pending = list(roots)
    while pending:
        record = metadata[pending.pop()]
        if not isinstance(record, dict):
            raise ValueError("package-metadata-unavailable")
        for dependency in _dependency_names(record):
            # The metadata producers flatten alternatives and strip versions.
            # Protect every installed match, including providers, rather than
            # guessing which match the protected package currently relies on.
            provided_by = providers.get(dependency, ())
            if not isinstance(provided_by, (list, tuple)):
                raise ValueError("package-metadata-unavailable")
            for name in (dependency, *provided_by):
                validate_package(name)
                if name in metadata and name not in protected:
                    protected.add(name)
                    pending.append(name)
    return protected


def evaluate_plan(action, remove_pkgs, downgrade_pkgs, purge_pkgs, dpkg_meta):
    """Evaluate the solver's complete removal and downgrade result, not input alone."""
    del action
    for group in (remove_pkgs, downgrade_pkgs, purge_pkgs):
        if not isinstance(group, (list, tuple, set)):
            raise ValueError("package-plan-invalid")
        for name in group:
            validate_package(name)
    try:
        profile = _profile()
    except (OSError, ValueError, UnicodeError):
        return True, "The appliance profile could not be read safely.", [], "appliance-profile-unavailable"
    affected = set(remove_pkgs) | set(downgrade_pkgs) | set(purge_pkgs)
    metadata = dpkg_meta.get("packages", dpkg_meta) if isinstance(dpkg_meta, dict) else {}
    providers = dpkg_meta.get("providers", {}) if isinstance(dpkg_meta, dict) and "packages" in dpkg_meta else {}
    if (not isinstance(metadata, dict) or not isinstance(providers, dict)
            or any(not isinstance(metadata.get(name), dict) for name in affected)):
        return True, "Package metadata could not be read safely.", [], "package-metadata-unavailable"
    if affected:
        spine = _SPINE | (_HOMESI if profile == "homesi" else frozenset())
        kernel = "linux-image-" + os.uname().release
        direct = {}
        for name, record in metadata.items():
            if isinstance(record, dict):
                protection = _direct_protection(name, record, spine, kernel)
                if protection is not None:
                    direct[name] = protection
        try:
            protected = _protected_closure(metadata, providers, direct)
        except ValueError:
            return True, "Package metadata could not be read safely.", [], "package-metadata-unavailable"
        hits = []
        for name in sorted(affected & protected):
            layer, reason = direct.get(name, ("os-spine-dependency", "Protected system software depends on this package."))
            hits.append({"name": name, "layer": layer, "reason": reason})
        if hits:
            return True, "The transaction would remove or downgrade protected OS packages.", hits, "protected-os-spine-refused"
    if purge_pkgs:
        try:
            managed = _managed_paths(profile)
            conflicts = [name for name in sorted(set(purge_pkgs)) if _purge_conflict(name, managed)]
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            return True, "Harmonia-managed files could not be inspected safely.", [], "harmonia-conflict-wall-unavailable"
        if conflicts:
            hits = [{"name": name, "layer": "harmonia", "reason": "Contains Harmonia-managed configuration."} for name in conflicts]
            return True, "The purge overlaps Harmonia-managed configuration.", hits, "harmonia-conflict-wall-refused"
    return False, None, [], "none"
