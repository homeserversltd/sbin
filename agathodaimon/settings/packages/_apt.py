"""Read-only Debian package-plan simulation and safety projection."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from typing import Any

from ._spine import evaluate_plan, validate_package
from agathodaimon._nidus.receipt_fields import nullable_signal

_ACTIONS = frozenset({"install", "remove", "purge", "autoremove", "repair"})
_SUMMARY = re.compile(
    r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\."
)
_INST = re.compile(r"^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\((\S+)")
_CHANGE = re.compile(r"^(Remv|Purg)\s+(\S+)")
_DEP_NAME = re.compile(r"^\s*([a-z0-9][a-z0-9+.-]+)(?::[a-z0-9-]+)?")

_EMPTY_PLAN = {
    "install": [], "upgrade": [], "downgrade": [], "remove": [], "purge": [],
    "download_bytes": 0, "disk_delta_bytes": 0, "broken_count": 0,
    "broken_details": [],
}

# The helper runs under the distro's Python, where python3-apt is installed.
# Keeping apt/apt_pkg out of this module lets callers run under any interpreter.
_APT_HELPER = r'''
import json
import os
import re
import subprocess
import sys


def emit(value, code=0):
    sys.stdout.write(json.dumps(value, separators=(",", ":"), sort_keys=True))
    sys.stdout.write("\n")
    raise SystemExit(code)


try:
    import apt
    import apt_pkg
except Exception:
    emit({"ok": False, "first_missing_signal": "apt-not-available"})

try:
    request = json.load(sys.stdin)
    action = request["action"]
    names = request["packages"]
    install_recommends = request["install_recommends"]
    if not isinstance(names, list) or type(install_recommends) is not bool:
        emit({"ok": False, "first_missing_signal": "package-request-invalid"})
    apt_pkg.config.set("APT::Install-Recommends", "true" if install_recommends else "false")
    cache = apt.Cache()
    requested_purge = set(names) if action == "purge" else set()

    if action in ("install", "remove", "purge"):
        for name in names:
            try:
                package = cache[name]
            except KeyError:
                emit({"ok": False, "first_missing_signal": "package-not-found"})
            if action == "install":
                package.mark_install(auto_fix=True, auto_inst=True, from_user=True)
            else:
                config_files_only = (
                    getattr(package, "_pkg", None) is not None
                    and package._pkg.current_state == apt_pkg.CURSTATE_CONFIG_FILES
                )
                if not package.is_installed and not (action == "purge" and config_files_only):
                    emit({"ok": False, "first_missing_signal": "apt-package-not-installed"})
                package.mark_delete(auto_fix=True, purge=(action == "purge"))
    elif action == "autoremove":
        for package in cache:
            if package.is_installed and package.is_auto_removable:
                package.mark_delete(auto_fix=True)
    else:
        emit({"ok": False, "first_missing_signal": "invalid-action"})

    planned = {"install": [], "upgrade": [], "downgrade": [], "remove": [], "purge": []}
    selected_versions = {}
    for package in cache.get_changes():
        name = package.name
        if getattr(package, "marked_delete", False):
            lane = "purge" if name in requested_purge else "remove"
            planned[lane].append(name)
            continue
        if package.is_installed:
            installed = package.installed
            candidate = package.candidate
            if candidate is None:
                emit({"ok": False, "first_missing_signal": "apt-candidate-unavailable"})
            comparison = apt_pkg.version_compare(candidate.version, installed.version)
            if comparison > 0:
                planned["upgrade"].append(name)
                selected_versions[name] = candidate
            elif comparison < 0:
                planned["downgrade"].append(name)
                selected_versions[name] = candidate
            else:
                emit({"ok": False, "first_missing_signal": "apt-plan-unclassifiable"})
        else:
            candidate = package.candidate
            if candidate is None:
                emit({"ok": False, "first_missing_signal": "apt-candidate-unavailable"})
            planned["install"].append(name)
            selected_versions[name] = candidate

    for lane in planned:
        planned[lane] = sorted(set(planned[lane]))
    if action == "purge" and not requested_purge.issubset(set(planned["purge"])):
        emit({"ok": False, "first_missing_signal": "apt-plan-unclassifiable"})

    download_bytes = 0
    disk_delta_bytes = 0
    for name in planned["install"] + planned["upgrade"] + planned["downgrade"]:
        candidate = selected_versions[name]
        try:
            download_bytes += int(candidate.size)
            disk_delta_bytes += int(candidate.installed_size)
        except (AttributeError, TypeError, ValueError):
            emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
        try:
            old = cache[name].installed
            if old is not None:
                disk_delta_bytes -= int(old.installed_size)
        except (AttributeError, TypeError, ValueError):
            emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
    for name in planned["remove"] + planned["purge"]:
        installed = cache[name].installed
        if installed is not None:
            try:
                installed_size = int(installed.installed_size)
                if installed_size < 0:
                    raise ValueError
            except (AttributeError, TypeError, ValueError):
                emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
            disk_delta_bytes -= installed_size
            continue
        if (name not in requested_purge
                or cache[name]._pkg.current_state != apt_pkg.CURSTATE_CONFIG_FILES):
            emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
        try:
            size_result = subprocess.run(
                ["dpkg-query", "-W", "-f=${Installed-Size}\\t${Status}\\n", name],
                capture_output=True, text=True, encoding="utf-8", errors="strict",
                timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError, UnicodeError):
            emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
        fields = size_result.stdout.rstrip("\n").split("\t")
        if (size_result.returncode != 0 or len(fields) != 2
                or not fields[1].endswith(" config-files")):
            emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
        try:
            installed_size = int(fields[0])
            if installed_size < 0:
                raise ValueError
        except ValueError:
            emit({"ok": False, "first_missing_signal": "apt-size-metadata-unavailable"})
        disk_delta_bytes -= installed_size * 1024

    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    broken_details = sorted({package.name for package in cache
                             if package.is_inst_broken or package.is_now_broken})
    try:
        broken_count = int(cache.broken_count)
    except (TypeError, ValueError):
        broken_count = len(broken_details)
    broken_count = max(broken_count, len(broken_details))
    if broken_count and not broken_details:
        broken_details = ["apt-get -s -f install reported unresolved dependencies"]
    plan = dict(planned)
    plan.update(download_bytes=download_bytes, disk_delta_bytes=disk_delta_bytes,
                broken_count=broken_count, broken_details=broken_details)

    packages = {}
    providers = {}
    def dependency_names(raw):
        if not raw:
            return []
        groups = apt_pkg.parse_depends(raw, strip_multi_arch=True)
        return [alternative[0] for group in groups for alternative in group]

    for package in cache:
        if not package.is_installed:
            continue
        name = package.name
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,127}", name):
            emit({"ok": False, "first_missing_signal": "apt-package-metadata-unclassifiable"})
        installed = package.installed
        record = installed.record
        try:
            depends = dependency_names(record.get("Depends", ""))
            pre_depends = dependency_names(record.get("Pre-Depends", ""))
            provided = dependency_names(record.get("Provides", ""))
        except Exception:
            emit({"ok": False, "first_missing_signal": "apt-dependency-metadata-unavailable"})
        current = {
            "essential": bool(package.essential) or str(record.get("Essential", "")).lower() == "yes",
            "protected": str(record.get("Protected", "")).lower() == "yes",
            "important": str(record.get("Important", "")).lower() == "yes",
            "priority": str(record.get("Priority", "")),
            "depends": depends,
            "pre_depends": pre_depends,
            "installed_size_bytes": int(installed.installed_size),
        }
        if name in packages:
            prior = packages[name]
            current["essential"] = current["essential"] or prior["essential"]
            current["protected"] = current["protected"] or prior["protected"]
            current["depends"] = sorted(set(current["depends"]) | set(prior["depends"]))
            current["pre_depends"] = sorted(set(current["pre_depends"]) | set(prior["pre_depends"]))
            current["installed_size_bytes"] = max(current["installed_size_bytes"], prior["installed_size_bytes"])
        packages[name] = current
        for virtual in provided:
            providers.setdefault(virtual, []).append(name)

    emit({"ok": True, "plan": plan, "dpkg_meta": {"packages": packages, "providers": providers}})
except SystemExit:
    raise
except Exception:
    emit({"ok": False, "first_missing_signal": "apt-simulation-failed"})
'''


def _result(action: str | None, *, ok: bool, plan: Mapping[str, Any] | None = None,
            blocked: bool = False, reason: str | None = None,
            hits: list[str] | None = None, signal: str = "none") -> dict[str, Any]:
    return {
        "ok": ok,
        "action": action,
        "clean_leaf": False,
        "blocked": blocked,
        "blocked_reason": reason,
        "protected_hits": list(hits or []),
        "plan": dict(plan or _EMPTY_PLAN),
        "first_missing_signal": nullable_signal(signal),
    }


def _validated_request(action: Any, packages: Any,
                       install_recommends: Any) -> tuple[tuple[str, list[str], bool] | None, str | None]:
    if not isinstance(action, str) or action not in _ACTIONS:
        return None, "invalid-action"
    if not isinstance(packages, (list, tuple)) or type(install_recommends) is not bool:
        return None, "invalid-package-request"
    names: list[str] = []
    for item in packages:
        try:
            name = validate_package(item)
        except (TypeError, ValueError):
            return None, "invalid-package-name"
        if name in names:
            return None, "invalid-package-request"
        names.append(name)
    if action in {"install", "remove", "purge"} and not names:
        return None, "packages-required"
    return (action, names, install_recommends), None


def _plan_valid(plan: Any) -> bool:
    if not isinstance(plan, Mapping):
        return False
    for lane in ("install", "upgrade", "downgrade", "remove", "purge"):
        values = plan.get(lane)
        if not isinstance(values, list):
            return False
        try:
            if any(validate_package(name) != name for name in values):
                return False
        except (TypeError, ValueError):
            return False
    for field in ("download_bytes", "disk_delta_bytes", "broken_count"):
        if type(plan.get(field)) is not int:
            return False
    if plan["download_bytes"] < 0 or plan["broken_count"] < 0:
        return False
    return isinstance(plan.get("broken_details"), list) and all(
        isinstance(detail, str) for detail in plan["broken_details"]
    )


def _call_python_apt(action: str, packages: list[str],
                     install_recommends: bool) -> dict[str, Any] | None:
    request = json.dumps({"action": action, "packages": packages,
                          "install_recommends": install_recommends}, separators=(",", ":"))
    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    try:
        result = subprocess.run(
            ["/usr/bin/python3", "-c", _APT_HELPER], input=request,
            capture_output=True, text=True, encoding="utf-8", errors="strict",
            timeout=120, check=False, env=environment,
        )
    except FileNotFoundError:
        return {"ok": False, "first_missing_signal": "apt-not-available"}
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return {"ok": False, "first_missing_signal": "apt-helper-failed"}
    try:
        value = json.loads(result.stdout)
    except (ValueError, TypeError):
        return {"ok": False, "first_missing_signal": "apt-helper-output-unclassifiable"}
    if not isinstance(value, dict):
        return {"ok": False, "first_missing_signal": "apt-helper-output-unclassifiable"}
    if result.returncode != 0 and nullable_signal(value.get("first_missing_signal")) != "apt-not-available":
        return {"ok": False, "first_missing_signal": "apt-helper-failed"}
    return value


def _base_name(value: str) -> str | None:
    name = value.split(":", 1)[0]
    try:
        return validate_package(name)
    except (TypeError, ValueError):
        return None


def _dep_names(field: str) -> list[str] | None:
    if not isinstance(field, str):
        return None
    names: list[str] = []
    for clause in field.split(",") if field else ():
        if not clause.strip():
            return None
        for alternative in clause.split("|"):
            match = _DEP_NAME.match(alternative)
            if not match:
                return None
            name = _base_name(match.group(1))
            if name is None:
                return None
            names.append(name)
    return list(dict.fromkeys(names))


def _fallback_metadata(include_config_files: list[str] | tuple[str, ...] = ()) -> dict[str, Any] | None:
    config_file_names = set(include_config_files)
    fmt = "${Package}\\t${Essential}\\t${Protected}\\t${Important}\\t${Priority}\\t${Status}\\t${Pre-Depends}\\t${Depends}\\t${Provides}\\t${Installed-Size}\\t${Version}\\n"
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=" + fmt], capture_output=True,
            text=True, encoding="utf-8", errors="strict", timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if result.returncode != 0:
        return None
    packages: dict[str, dict[str, Any]] = {}
    providers: dict[str, list[str]] = {}
    try:
        for row in result.stdout.splitlines():
            columns = row.split("\t")
            if len(columns) != 11:
                return None
            raw_name, essential, protected, important, priority, status, pre_depends, depends, provides, installed_size, version = columns
            name = _base_name(raw_name)
            if name is None:
                if status.endswith(" installed") or status == "deinstall ok config-files":
                    return None
                continue
            is_installed = status.endswith(" installed")
            is_requested_config_files = (
                status == "deinstall ok config-files" and name in config_file_names
            )
            if not is_installed and not is_requested_config_files:
                continue
            try:
                size_kib = int(installed_size)
                if size_kib < 0:
                    return None
            except ValueError:
                return None
            depends_names = _dep_names(depends)
            pre_depends_names = _dep_names(pre_depends)
            provided_names = _dep_names(provides)
            if depends_names is None or pre_depends_names is None or provided_names is None:
                return None
            record = {
                "essential": essential.strip().lower() == "yes",
                "protected": protected.strip().lower() == "yes",
                "important": important.strip().lower() == "yes",
                "priority": priority.strip().lower(),
                "depends": depends_names,
                "pre_depends": pre_depends_names,
                "installed_size_bytes": size_kib * 1024,
                "version": version,
            }
            if name in packages:
                # Multi-arch records merge their safety closure conservatively.
                prior = packages[name]
                prior["essential"] = prior["essential"] or record["essential"]
                prior["protected"] = prior["protected"] or record["protected"]
                prior["depends"] = list(dict.fromkeys(prior["depends"] + record["depends"]))
                prior["pre_depends"] = list(dict.fromkeys(prior["pre_depends"] + record["pre_depends"]))
                prior["installed_size_bytes"] = max(prior["installed_size_bytes"], record["installed_size_bytes"])
            else:
                packages[name] = record
            for virtual in provided_names:
                providers.setdefault(virtual, []).append(name)
    except (IndexError, TypeError, ValueError):
        return None
    return {"packages": packages, "providers": providers}


def _complete_plan_metadata(dpkg_meta: Any, plan: Mapping[str, Any]) -> dict[str, Any] | None:
    if not isinstance(dpkg_meta, dict):
        return None
    source_packages = dpkg_meta.get("packages")
    source_providers = dpkg_meta.get("providers")
    if not isinstance(source_packages, dict) or not isinstance(source_providers, dict):
        return None
    packages = dict(source_packages)
    providers: dict[str, list[str]] = {}
    for virtual, names in source_providers.items():
        if (not isinstance(virtual, str) or not isinstance(names, list)
                or any(not isinstance(name, str) for name in names)):
            return None
        providers[virtual] = list(names)
    affected = sorted(set(plan["remove"] + plan["downgrade"] + plan["purge"]))
    missing = [name for name in affected if not isinstance(packages.get(name), dict)]
    if missing:
        config_files_only = [name for name in missing if name in plan["purge"]]
        supplemental = _fallback_metadata(include_config_files=config_files_only)
        if supplemental is None:
            return None
        extra_packages = supplemental.get("packages")
        extra_providers = supplemental.get("providers")
        if not isinstance(extra_packages, dict) or not isinstance(extra_providers, dict):
            return None
        for name in missing:
            record = extra_packages.get(name)
            if not isinstance(record, dict):
                return None
            packages[name] = record
        for virtual, names in extra_providers.items():
            if not isinstance(virtual, str) or not isinstance(names, list):
                return None
            selected = [name for name in names if name in missing]
            if selected:
                existing = providers.get(virtual, [])
                if (not isinstance(existing, list)
                        or any(not isinstance(name, str) for name in existing)):
                    return None
                providers[virtual] = sorted(set(existing) | set(selected))
    return {**dpkg_meta, "packages": packages, "providers": providers}


def _apt_get_command(action: str, packages: list[str],
                     install_recommends: bool) -> list[str]:
    command = ["apt-get", "-s", "-o", "APT::Install-Recommends=" +
               ("true" if install_recommends else "false")]
    if action == "repair":
        command.extend(["-f", "install"])
    else:
        command.append(action)
        command.extend(packages)
    return command


def _compare_versions(old: str, new: str) -> int | None:
    for relation, result in (("lt", -1), ("gt", 1), ("eq", 0)):
        try:
            checked = subprocess.run(
                ["dpkg", "--compare-versions", old, relation, new],
                capture_output=True, text=True, timeout=8, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if checked.returncode == 0:
            return result
        if checked.returncode != 1:
            return None
    return None


def _parse_apt_plan(text: str) -> dict[str, Any] | None:
    plan = {"install": [], "upgrade": [], "downgrade": [], "remove": [], "purge": []}
    summary: tuple[int, int, int, int] | None = None
    for line in text.splitlines():
        if line.startswith("E:"):
            return None
        match = _SUMMARY.match(line.strip())
        if match:
            summary = tuple(int(item) for item in match.groups())
            continue
        if line.startswith("Inst "):
            match = _INST.match(line)
            if not match:
                return None
            raw_name, old, new = match.groups()
            name = _base_name(raw_name)
            if name is None:
                return None
            if old is None:
                lane = "install"
            else:
                comparison = _compare_versions(old, new)
                if comparison is None or comparison == 0:
                    return None
                lane = "upgrade" if comparison < 0 else "downgrade"
            plan[lane].append(name)
            continue
        if line.startswith("Conf "):
            parts = line.split()
            if len(parts) < 2 or _base_name(parts[1]) is None:
                return None
            continue
        match = _CHANGE.match(line)
        if match:
            verb, raw_name = match.groups()
            name = _base_name(raw_name)
            if name is None:
                return None
            plan["purge" if verb == "Purg" else "remove"].append(name)
            continue
        if line.startswith(("Remv ", "Purg ", "Inst ")):
            return None
    if summary is None:
        return None
    upgraded, newly_installed, removed, _not_upgraded = summary
    if upgraded != len(plan["upgrade"]) + len(plan["downgrade"]):
        return None
    if newly_installed != len(plan["install"]):
        return None
    if removed != len(plan["remove"]) + len(plan["purge"]):
        return None
    seen: set[str] = set()
    for lane in plan:
        plan[lane] = sorted(plan[lane])
        if seen.intersection(plan[lane]) or len(plan[lane]) != len(set(plan[lane])):
            return None
        seen.update(plan[lane])
    return plan


def _apt_cache_sizes(lane_names: list[str], candidates: Mapping[str, str],
                     *, installed: bool = False) -> dict[str, tuple[int, int]] | None:
    result: dict[str, tuple[int, int]] = {}
    for name in lane_names:
        if installed:
            fmt = "${Installed-Size}\\t${Version}\\t${Status}\\n"
            command = ["dpkg-query", "-W", "-f=" + fmt, name]
            try:
                proc = subprocess.run(command, capture_output=True, text=True,
                                      encoding="utf-8", errors="strict", timeout=8, check=False)
            except (OSError, subprocess.SubprocessError, UnicodeError):
                return None
            if proc.returncode != 0:
                return None
            fields = proc.stdout.rstrip("\n").split("\t")
            if (len(fields) != 3 or not fields[2].endswith((" installed", " config-files"))):
                return None
            try:
                installed_size = int(fields[0])
                if installed_size < 0:
                    return None
                result[name] = (0, installed_size * 1024)
            except ValueError:
                return None
            continue
        version = candidates.get(name)
        if not isinstance(version, str) or not version:
            return None
        try:
            proc = subprocess.run(
                ["apt-cache", "show", f"{name}={version}"], capture_output=True,
                text=True, encoding="utf-8", errors="strict", timeout=20, check=False,
            )
        except (OSError, subprocess.SubprocessError, UnicodeError):
            return None
        if proc.returncode != 0:
            return None
        matching: dict[str, str] | None = None
        for paragraph in re.split(r"\n\s*\n", proc.stdout):
            fields: dict[str, str] = {}
            for line in paragraph.splitlines():
                if line[:1].isspace() or ":" not in line:
                    continue
                key, value = line.split(":", 1)
                fields[key] = value.strip()
            if fields.get("Package") == name and fields.get("Version") == version:
                matching = fields
                break
        if matching is None:
            return None
        try:
            result[name] = (int(matching["Size"]), int(matching["Installed-Size"]) * 1024)
        except (KeyError, ValueError):
            return None
    return result


def _fallback_plan(action: str, packages: list[str],
                   install_recommends: bool) -> tuple[dict[str, Any], dict[str, Any]] | None:
    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    environment["LANG"] = "C"
    try:
        result = subprocess.run(
            _apt_get_command(action, packages, install_recommends),
            capture_output=True, text=True, encoding="utf-8", errors="strict",
            timeout=120, check=False, env=environment,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if result.returncode != 0:
        return None
    plan = _parse_apt_plan(result.stdout)
    if plan is None:
        return None
    if action == "purge" and not set(packages).issubset(set(plan["purge"])):
        return None
    metadata = _fallback_metadata(include_config_files=packages if action == "purge" else ())
    if metadata is None:
        return None

    candidates: dict[str, str] = {}
    for line in result.stdout.splitlines():
        match = _INST.match(line)
        if match:
            name = _base_name(match.group(1))
            if name is None:
                return None
            candidates[name] = match.group(3)
    downloads = 0
    delta = 0
    candidate_sizes = _apt_cache_sizes(plan["install"] + plan["upgrade"] + plan["downgrade"], candidates)
    old_sizes = _apt_cache_sizes(plan["upgrade"] + plan["downgrade"] + plan["remove"] + plan["purge"], {}, installed=True)
    if candidate_sizes is None or old_sizes is None:
        return None
    for name, (download, installed_size) in candidate_sizes.items():
        downloads += download
        delta += installed_size - old_sizes.get(name, (0, 0))[1]
    for name in plan["remove"] + plan["purge"]:
        delta -= old_sizes[name][1]
    environment["LC_ALL"] = "C"
    try:
        repair = subprocess.run(
            ["apt-get", "-s", "-f", "install"], capture_output=True,
            text=True, encoding="utf-8", errors="strict", timeout=60,
            check=False, env=environment,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if repair.returncode != 0:
        return None
    repair_plan = _parse_apt_plan(repair.stdout)
    if repair_plan is None:
        return None
    # Successful repair can still propose changes without a "Broken" line.
    if action != "repair" and any(repair_plan[lane] for lane in ("install", "upgrade", "downgrade", "remove", "purge")):
        return None
    broken_details = [line.strip()[:512] for line in repair.stdout.splitlines()
                      if line.startswith("Broken ") or "unmet dependencies" in line.lower()]
    broken_count = len(broken_details)
    plan.update(download_bytes=downloads, disk_delta_bytes=delta,
                broken_count=broken_count, broken_details=broken_details)
    return plan, metadata


def simulate(action: Any, packages: Any, install_recommends: Any = True) -> dict[str, Any]:
    """Simulate a package action and apply the transitive spine/purge walls."""
    request, request_signal = _validated_request(action, packages, install_recommends)
    if request is None:
        signal = request_signal or "invalid-package-request"
        return _result(action if isinstance(action, str) else None, ok=False,
                       blocked=True, reason=signal, signal=signal)
    action, names, install_recommends = request
    if shutil.which("apt-get") is None:
        return _result(action, ok=False, signal="apt-not-available", reason="APT is unavailable.")
    helper = None if action == "repair" else _call_python_apt(action, names, install_recommends)
    if helper is None or nullable_signal(helper.get("first_missing_signal")) == "apt-not-available":
        fallback = _fallback_plan(action, names, install_recommends)
        if fallback is None:
            signal = "apt-not-available" if shutil.which("apt-get") is None else "apt-fallback-unavailable-or-unclassifiable"
            return _result(action, ok=False, blocked=True, reason=signal, signal=signal)
        plan, dpkg_meta = fallback
    else:
        if helper.get("ok") is not True:
            signal = nullable_signal(helper.get("first_missing_signal"))
            if not isinstance(signal, str) or not signal:
                signal = "apt-helper-failed"
            return _result(action, ok=False, blocked=True, reason=signal, signal=signal)
        plan = helper.get("plan")
        dpkg_meta = helper.get("dpkg_meta")
    if not _plan_valid(plan):
        signal = "apt-plan-unclassifiable"
        return _result(action, ok=False, blocked=True, reason=signal, signal=signal)
    dpkg_meta = _complete_plan_metadata(dpkg_meta, plan)
    if dpkg_meta is None:
        signal = "package-metadata-unavailable"
        return _result(action, ok=False, blocked=True, reason=signal, signal=signal)

    blocked, reason, hits, signal = evaluate_plan(
        action, plan["remove"], plan["downgrade"], plan["purge"], dpkg_meta,
    )
    if not blocked and plan["broken_count"]:
        blocked, reason, hits, signal = True, "The simulated transaction has broken dependencies.", [], "apt-simulation-broken"
    clean_leaf = bool(
        action == "install" and plan["broken_count"] == 0
        and not plan["remove"] and not plan["downgrade"] and not blocked
    )
    return {
        "ok": not blocked,
        "action": action,
        "clean_leaf": clean_leaf,
        "blocked": blocked,
        "blocked_reason": reason,
        "protected_hits": hits,
        "plan": dict(plan),
        "first_missing_signal": nullable_signal(signal),
    }
