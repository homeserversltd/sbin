"""Collect the hardware and software facts shown on the appliance About page."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
import os
import platform
import re
import socket
import subprocess
from pathlib import Path
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon.carapace import normalize_profile
from agathodaimon._nidus.receipt_fields import nullable_signal


def _read(path):
    try:
        return Path(os.path.expanduser(path)).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def _command(*args):
    try:
        return nidus_run(args, timeout=3).stdout.strip()
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


PRODUCTS = {"hometv": "HomeTV", "homesi": "HomeSI", "homeconsole": "HomeConsole", "homeserver": "HomeServer"}

_PCI_ADDRESS = re.compile(r"(?:[0-9a-f]{4,8}:)?[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", re.IGNORECASE)
_DISPLAY_CLASSES = {"vga compatible controller", "xga compatible controller", "3d controller", "display controller"}


def _os_release() -> dict[str, str]:
    fields = {}
    for line in _read("/etc/os-release").splitlines():
        key, _, value = line.partition("=")
        if value:
            fields[key] = value.strip().strip('"')
    return fields


def _uptime() -> str:
    try:
        seconds = int(float(_read("/proc/uptime").split()[0]))
    except (IndexError, ValueError):
        return ""
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    return ", ".join(
        f"{count} {unit}{'' if count == 1 else 's'}"
        for count, unit in ((days, "day"), (hours, "hour"), (minutes, "min"))
        if count or unit == "min"
    )


def _meminfo() -> str:
    fields = {}
    for line in _read("/proc/meminfo").splitlines():
        key, _, value = line.partition(":")
        if value.split():
            fields[key] = int(value.split()[0])
    if "MemTotal" not in fields or "MemAvailable" not in fields:
        return ""
    total = fields["MemTotal"] // 1024
    return f"{total - fields['MemAvailable'] // 1024}MiB / {total}MiB"


def _disk() -> str:
    try:
        stat = os.statvfs("/")
    except OSError:
        return ""
    total = stat.f_blocks * stat.f_frsize / 2**30
    used = (stat.f_blocks - stat.f_bfree) * stat.f_frsize / 2**30
    return f"{used:.3f}GiB / {total:.3f}GiB"


def _packages() -> str:
    for manager, args in (("pacman", ("pacman", "-Qq")), ("dpkg", ("dpkg-query", "-f", ".\n", "-W"))):
        listing = _command(*args)
        if listing:
            return f"{len(listing.splitlines())} ({manager})"
    return ""


def _host() -> str:
    name = _read("/sys/class/dmi/id/product_name").strip()
    version = _read("/sys/class/dmi/id/product_version").strip()
    if version and version.casefold() not in {"default string", "to be filled by o.e.m.", "none"}:
        name = f"{name} {version}"
    return name


def _cpu() -> str:
    for line in _read("/proc/cpuinfo").splitlines():
        if line.startswith("model name"):
            model = line.partition(":")[2].replace("(R)", "").replace("(TM)", "").strip()
            return f"{model} ({os.cpu_count()})"
    return platform.processor()


def _graphics_title(device: str) -> str:
    # A PCI display class says what the device does, not how it is fitted.
    # Use positive model/family evidence; vendors (and drivers) can span both kinds.
    model = device.casefold()
    if model.startswith("nvidia corporation "):
        if re.search(r"\b(?:geforce (?:rtx|gtx|gt)|rtx [a-z]?\d{3,4})\b", model):
            return "Graphics card"
    elif model.startswith("intel corporation "):
        if re.search(r"\b(?:dg[12]|battlemage|arc [ab]\d{3}m?|iris xe max)\b", model):
            return "Graphics card"
        if re.search(r"\b(?:u?hd graphics|iris (?:plus|xe) graphics)\b", model):
            return "Integrated graphics"
    elif model.startswith("advanced micro devices, inc."):
        if re.search(r"\b(?:raphael|raven ridge|picasso|renoir|cezanne|rembrandt|phoenix|radeon 610m)\b", model):
            return "Integrated graphics"
        if re.search(r"\bradeon rx \d{3,4}m?\b", model):
            return "Graphics card"
    return "Graphics"


def _graphics() -> list[tuple[str, str]]:
    controllers = []
    for line in _command("lspci", "-Dnn").splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) != 2 or not _PCI_ADDRESS.fullmatch(fields[0]):
            continue
        address, description = fields
        pci_class, separator, device = description.partition(":")
        if not separator:
            continue
        pci_class = pci_class.strip().casefold()
        # Class 03 is display. Accept plain class names when IDs are omitted.
        code = re.search(r"\[([0-9a-f]{4})\]$", pci_class)
        if not (code[1].startswith("03") if code else pci_class in _DISPLAY_CLASSES):
            continue
        if address.count(":") == 1:
            address = f"0000:{address}"
        slot = tuple(int(part, 16) for part in re.split(r"[:.]", address))
        device = device.strip()
        if not re.search(r"\bDevice \[", device):
            device = re.sub(r" \[[0-9a-f]{4}:[0-9a-f]{4}\](?= \(rev |$)", "", device)
        controllers.append((slot, device))
    return [(_graphics_title(device), device) for _, device in sorted(controllers)] or [("Graphics", "")]
def _local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))
            return probe.getsockname()[0]
    except OSError:
        return ""


def collect():
    release = _os_release()
    try:
        profile = json.loads(_read(appliance_runtime_path("profile")))
        if not isinstance(profile, dict):
            profile = {}
    except (ValueError, TypeError):
        profile = {}
    born = profile.get("born_at")
    return {"product": PRODUCTS.get(normalize_profile(profile.get("profile")), str(profile.get("profile") or "")),
            "born": born.strip()[:10] if isinstance(born, str) else "",
            "hostname": socket.gethostname(), "local_ip": _local_ip(),
            "operating_system": f"{release.get('PRETTY_NAME', platform.system())} {platform.machine()}",
            "kernel": platform.release(), "packages": _packages(), "uptime": _uptime(),
            "model": _host(), "processor": _cpu(), "graphics": _graphics(),
            "memory": _meminfo(), "disk": _disk()}


def main(argv=None):
    try:
        request = read(known_fields=())
        result = attach({"ok": True, **collect(), "first_missing_signal": None, "mutation_performed": False}, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
