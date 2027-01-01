"""Household root and leaf certificates, CSR signing, and platform bundles."""
from __future__ import annotations

import base64
import ipaddress
import json
import socket
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Sequence

from agathodaimon._nidus import write as nidus_write
from agathodaimon._nidus.run import run as nidus_run

from agathodaimon.lib.house_ca._core import (
    CSR_MAX_BYTES, PLATFORMS, _fingerprint, _leaf_stem, _not_after, _path, _profile_path, _receipt,
    _run, cert_dir,
)


BUNDLE_METADATA = {
    platform: {
        "filename": f"homeserver-house-ca-{platform}{'.cer' if platform == 'windows' else '.crt'}",
        "mime_type": "application/x-x509-ca-cert",
        "encoding": "der" if platform == "windows" else "pem",
    }
    for platform in PLATFORMS
}


def _csr_identity() -> tuple[str, list[str]]:
    """Read this body's CSR claim from its appliance declaration."""
    profile: dict[str, Any] = {}
    path = _profile_path()
    if path.is_file():
        try:
            value = json.loads(path.read_text())
            if isinstance(value, dict):
                profile = value
        except (OSError, json.JSONDecodeError):
            pass

    identity = next(
        (
            value.strip()
            for key in ("fqdn", "hostname")
            if isinstance(value := profile.get(key), str) and value.strip()
        ),
        "",
    )
    if not identity:
        hostname = _path("CADUCEUS_HOSTNAME_PATH", "/etc/hostname")
        if hostname.is_file():
            identity = hostname.read_text().strip()
    if not identity:
        identity = socket.getfqdn().strip()

    ip = next(
        (
            value.strip()
            for key in ("ip", "ip_address", "lan_ip")
            if isinstance(value := profile.get(key), str) and value.strip()
        ),
        "",
    )
    return identity, [ip] if ip else []


def _root_valid(ca: Path, key: Path) -> bool:
    try:
        _run(["openssl", "x509", "-in", str(ca), "-noout"])
        _run(["openssl", "pkey", "-in", str(key), "-noout"])
        ca_pub = _run(["openssl", "x509", "-in", str(ca), "-pubkey", "-noout"]).stdout
        key_pub = _run(["openssl", "pkey", "-in", str(key), "-pubout"]).stdout
        basic = _run(["openssl", "x509", "-in", str(ca), "-noout", "-text"]).stdout
        return ca_pub == key_pub and "CA:TRUE" in basic
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False


def _make_root(directory: Path, ca: Path, key: Path) -> None:
    with tempfile.NamedTemporaryFile("w", dir=directory, delete=False) as stream:
        stream.write("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\nO=HomeServer\nCN=HomeServer House CA\n[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
        config = Path(stream.name)
    temporary_key = directory / ".ca.key.pem.new"
    temporary_ca = directory / ".ca.pem.new"
    try:
        _run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", str(temporary_key), "-out", str(temporary_ca), "-days", "3650", "-sha256", "-config", str(config)])
        temporary_key.chmod(0o600)
        temporary_ca.chmod(0o644)
        nidus_write.atomic_replace(key, temporary_key.read_bytes(), 0o600)
        nidus_write.atomic_replace(ca, temporary_ca.read_bytes(), 0o644)
    finally:
        config.unlink(missing_ok=True)
        temporary_key.unlink(missing_ok=True)
        temporary_ca.unlink(missing_ok=True)


def ensure_root(*, dry_run: bool = False, renewal_authority: str | None = None) -> dict[str, Any]:
    """Converge a valid stable root; replacement needs explicit renewal authority."""
    directory = cert_dir()
    ca = directory / "ca.pem"
    key = directory / "ca.key.pem"
    exists = ca.exists() or key.exists()
    valid = ca.is_file() and key.is_file() and _root_valid(ca, key)
    if not valid and exists and not renewal_authority:
        raise RuntimeError("agathodaimon-house-ca-ring-replacement-refused")
    if not valid and dry_run:
        plan = ["renew-house-root"] if exists else ["create-house-root"]
        return _receipt("ensure_root", changed=False, dry_run=True, renewal_authority=bool(renewal_authority), plan=plan)
    if not valid:
        directory.mkdir(parents=True, exist_ok=True)
        _make_root(directory, ca, key)
    fingerprint = _assert_ca_only(ca)
    changed = not valid
    if not dry_run:
        for platform in sorted(PLATFORMS):
            bundle = _bundle_path(platform)
            try:
                current = _assert_ca_only(bundle, _bundle_metadata(platform)["encoding"])
            except (FileNotFoundError, ValueError, RuntimeError, subprocess.CalledProcessError):
                current = None
            if current != fingerprint:
                _export_bundle_file(ca, platform)
                changed = True
    if valid:
        return _receipt("ensure_root", changed=changed, dry_run=dry_run, ca_fingerprint=fingerprint, ca_not_after=_not_after(ca), proof="existing-valid-ring")
    return _receipt("ensure_root", changed=changed, renewed=exists, ca_fingerprint=fingerprint, ca_not_after=_not_after(ca), proof="root-readback")


def _split_sans(values: Sequence[str]) -> tuple[list[str], list[str]]:
    dns, ips = [], []
    for value in values:
        value = value.strip()
        if not value:
            continue
        try:
            ips.append(str(ipaddress.ip_address(value)))
        except ValueError:
            if any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-*._" for char in value):
                raise ValueError("agathodaimon-cert-san-invalid")
            dns.append(value.lower())
    return list(dict.fromkeys(dns)), list(dict.fromkeys(ips))


def _bundle_fingerprint_if_present() -> str | None:
    bundle = _bundle_path("linux")
    if not bundle.is_file():
        return None
    return _fingerprint(bundle)


def _standing_leaf(leaf: Path, key: Path, ca: Path, dns: list[str], ips: list[str], *, exact: bool) -> list[str] | None:
    """Read and validate a leaf without changing any certificate material."""
    try:
        if not leaf.is_file() or not key.is_file():
            return None
        _run(["openssl", "verify", "-CAfile", str(ca), str(leaf)])
        _run(["openssl", "x509", "-in", str(leaf), "-noout", "-checkend", "2592000"])
        leaf_pub = _run(["openssl", "x509", "-in", str(leaf), "-pubkey", "-noout"]).stdout
        key_pub = _run(["openssl", "pkey", "-in", str(key), "-pubout"]).stdout
        if not leaf_pub or leaf_pub != key_pub:
            return None
        extension = _run(["openssl", "x509", "-in", str(leaf), "-noout", "-ext", "subjectAltName"]).stdout
        lines = extension.splitlines()
        if len(lines) < 2 or not lines[0].startswith("X509v3 Subject Alternative Name:"):
            return None
        found_dns, found_ips = [], []
        for item in " ".join(lines[1:]).split(","):
            item = item.strip()
            if item.startswith("DNS:") and item[4:]:
                found_dns.append(item[4:])
            elif item.startswith("IP Address:"):
                found_ips.append(str(ipaddress.ip_address(item[11:])))
            else:
                return None
        found = ({name.lower() for name in found_dns}, {ipaddress.ip_address(ip) for ip in found_ips})
        asked = (set(dns), {ipaddress.ip_address(ip) for ip in ips})
        if any(not wanted.issubset(actual) or (exact and wanted != actual) for wanted, actual in zip(asked, found)):
            return None
        return found_dns + found_ips
    except (OSError, ValueError, UnicodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def issue_leaf(identity: str = "home.arpa", dns_names: Sequence[str] = (), ip_addresses: Sequence[str] = (), *, dry_run: bool = False, exact: bool = False) -> dict[str, Any]:
    root = ensure_root(dry_run=dry_run)
    dns, ips = _split_sans([identity, *dns_names, *ip_addresses])
    bundle_before = _bundle_fingerprint_if_present()
    directory = cert_dir()
    safe = _leaf_stem(identity)
    leaf = directory / f"{safe}.pem"
    key = directory / f"{safe}.key.pem"
    standing_sans = _standing_leaf(leaf, key, directory / "ca.pem", dns, ips, exact=exact)
    if standing_sans is not None:
        fields = dict(identity=identity, sans=standing_sans, ca_fingerprint=root.get("ca_fingerprint"), leaf_fingerprint=_fingerprint(leaf), leaf_not_after=_not_after(leaf), bundle_fingerprint=bundle_before, bundle_preserved=True, proof="leaf-standing")
        if dry_run:
            fields["plan"] = ["ensure_root"]
        return _receipt("issue_leaf", changed=False, dry_run=dry_run, **fields)
    if dry_run:
        return _receipt("issue_leaf", changed=False, dry_run=True, identity=identity, sans=dns + ips, ca_fingerprint=root.get("ca_fingerprint"), bundle_fingerprint=bundle_before, plan=["ensure_root", "issue-leaf"])
    csr = directory / f"{safe}.csr.pem"
    alt = [*(f"DNS.{index}={value}" for index, value in enumerate(dns, 1)), *(f"IP.{index}={value}" for index, value in enumerate(ips, 1))]
    config = directory / f".{safe}.cnf"
    config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nreq_extensions=ext\n[dn]\nO=HomeServer\nCN=" + identity + "\n[ext]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=@alt\n[alt]\n" + "\n".join(alt) + "\n")
    try:
        _run(["openssl", "req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", str(key), "-out", str(csr), "-config", str(config)])
        _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key.pem"), "-CAcreateserial", "-out", str(leaf), "-days", "397", "-sha256", "-extfile", str(config), "-extensions", "ext"])
        _run(["openssl", "verify", "-CAfile", str(directory / "ca.pem"), str(leaf)])
    finally:
        csr.unlink(missing_ok=True)
        config.unlink(missing_ok=True)
    key.chmod(0o600)
    leaf.chmod(0o644)
    bundle_after = _bundle_fingerprint_if_present()
    if bundle_before != bundle_after:
        raise RuntimeError("agathodaimon-cert-bundle-changed-by-leaf")
    return _receipt("issue_leaf", changed=True, identity=identity, sans=dns + ips, ca_fingerprint=_fingerprint(directory / "ca.pem"), leaf_fingerprint=_fingerprint(leaf), leaf_not_after=_not_after(leaf), bundle_fingerprint=bundle_after, bundle_preserved=True, proof="leaf-chain-verified")


def _csr_sans(text: str) -> list[str]:
    marker = "X509v3 Subject Alternative Name:"
    try:
        start = text.splitlines().index(next(line for line in text.splitlines() if marker in line)) + 1
    except (StopIteration, ValueError):
        raise ValueError("agathodaimon-cert-csr-san-missing") from None
    sans: list[str] = []
    for line in text.splitlines()[start:]:
        line = line.strip()
        if not line or line.startswith("Signature Algorithm"):
            break
        if line.startswith("DNS:") or line.startswith("IP Address:"):
            sans.extend(item.strip().lower() for item in line.split(","))
    if not sans:
        raise ValueError("agathodaimon-cert-csr-san-missing")
    return sans


def sign_csr(csr_pem: Any) -> dict[str, Any]:
    """Auxiliary CSR signer; household private material remains in staff custody."""
    if not isinstance(csr_pem, str) or len(csr_pem.encode()) > CSR_MAX_BYTES:
        raise ValueError("agathodaimon-cert-csr-too-large")
    if "PRIVATE KEY" in csr_pem or any(ord(char) < 32 and char not in "\n\t" for char in csr_pem):
        raise ValueError("agathodaimon-cert-csr-private-key-or-control")
    identity, declared_ips = _csr_identity()
    dns, ips = _split_sans([identity, *declared_ips])
    requested = [*(f"dns:{name}" for name in dns), *(f"ip address:{ip}" for ip in ips)]
    directory = cert_dir()
    if not (directory / "ca.pem").is_file() or not (directory / "ca.key.pem").is_file():
        raise RuntimeError("agathodaimon-house-ca-unavailable")
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        csr, leaf, config = Path(temporary) / "request.pem", Path(temporary) / "leaf.pem", Path(temporary) / "sign.cnf"
        csr.write_text(csr_pem)
        try:
            verified = _run(["openssl", "req", "-in", str(csr), "-noout", "-verify", "-subject", "-text", "-nameopt", "RFC2253"]).stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ValueError("agathodaimon-cert-csr-invalid") from error
        subject = next((line.split("subject=", 1)[1] for line in verified.splitlines() if line.startswith("subject=")), "")
        if subject.lower() != f"cn={identity}":
            raise ValueError("agathodaimon-cert-csr-identity-mismatch")
        actual = _csr_sans(verified)
        if actual != requested or len(set(actual)) != len(actual):
            raise ValueError("agathodaimon-cert-csr-san-mismatch")
        config.write_text("[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join(item.replace("dns:", "DNS:").replace("ip address:", "IP:") for item in requested) + "\n")
        _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key.pem"), "-CAcreateserial", "-out", str(leaf), "-days", "397", "-sha256", "-extfile", str(config), "-extensions", "ext"])
        _run(["openssl", "verify", "-CAfile", str(directory / "ca.pem"), str(leaf)])
        return _receipt("csr_sign", changed=True, identity=identity, sans=dns + ips, leaf_pem=leaf.read_text(), ca_pem=(directory / "ca.pem").read_text(), ca_fingerprint=_fingerprint(directory / "ca.pem"), leaf_fingerprint=_fingerprint(leaf), leaf_expiry=_not_after(leaf), proof="csr-chain-verified")


def _bundle_metadata(platform: str) -> dict[str, str]:
    try:
        return BUNDLE_METADATA[platform]
    except (KeyError, TypeError):
        raise ValueError("agathodaimon-cert-platform-invalid") from None


def _bundle_path(platform: str) -> Path:
    return _path("CADUCEUS_CERT_BUNDLE_DIR", "/var/lib/caduceus/certs/bundles") / _bundle_metadata(platform)["filename"]


def _assert_ca_only(path: Path, encoding: str = "pem") -> str:
    content = path.read_bytes()
    if b"PRIVATE KEY" in content:
        raise RuntimeError("agathodaimon-cert-private-key-leaked")
    command = ["openssl", "x509"]
    if encoding == "der":
        command.extend(["-inform", "DER"])
    command.extend(["-in", str(path), "-noout", "-text"])
    text = _run(command).stdout
    if "CA:TRUE" not in text:
        raise ValueError("agathodaimon-cert-bundle-not-ca")
    return _fingerprint(path, encoding)


def _assert_trust_install_ca_only(path: Path, encoding: str = "pem") -> str:
    """Validate the whole trust-install PEM, not just OpenSSL's first cert."""
    if encoding == "pem":
        content = path.read_bytes()
        if b"PRIVATE KEY" in content:
            raise RuntimeError("agathodaimon-cert-private-key-leaked")
        stripped = content.strip()
        begin = b"-----BEGIN CERTIFICATE-----"
        end = b"-----END CERTIFICATE-----"
        if (
            stripped.count(begin) != 1
            or stripped.count(end) != 1
            or not stripped.startswith(begin)
            or not stripped.endswith(end)
        ):
            raise ValueError("agathodaimon-cert-bundle-not-single-ca")
        encoded = b"".join(stripped[len(begin):-len(end)].split())
        if not encoded:
            raise ValueError("agathodaimon-cert-bundle-not-single-ca")
        try:
            base64.b64decode(encoded, validate=True)
        except ValueError:
            raise ValueError("agathodaimon-cert-bundle-not-single-ca") from None
    return _assert_ca_only(path, encoding)


def _ca_bytes_fingerprint(content: bytes, encoding: str) -> str:
    if b"PRIVATE KEY" in content:
        raise RuntimeError("agathodaimon-cert-private-key-leaked")
    command = ["openssl", "x509", "-inform", encoding.upper(), "-noout", "-text", "-fingerprint", "-sha256"]
    result = nidus_run(command, input=content, text=False, check=True).stdout.decode("ascii")
    if "CA:TRUE" not in result:
        raise ValueError("agathodaimon-cert-bundle-not-ca")
    return result.splitlines()[-1].split("=", 1)[-1]


def _bundle_bytes(source: Path, encoding: str) -> tuple[bytes, str]:
    content = source.read_bytes()
    fingerprint = _ca_bytes_fingerprint(content, "pem")
    if encoding == "der":
        content = nidus_run(["openssl", "x509", "-outform", "DER"], input=content, text=False, check=True).stdout
    if _ca_bytes_fingerprint(content, encoding) != fingerprint:
        raise RuntimeError("agathodaimon-cert-bundle-fingerprint-mismatch")
    return content, fingerprint


def _export_bundle_file(source: Path, platform: str) -> str:
    metadata = _bundle_metadata(platform)
    content, fingerprint = _bundle_bytes(source, metadata["encoding"])
    out = _bundle_path(platform)
    out.parent.mkdir(parents=True, exist_ok=True)
    nidus_write.atomic_replace(out, content, 0o644)
    return fingerprint


def bundle_export(platform: str = "linux", *, dry_run: bool = False) -> dict[str, Any]:
    metadata = _bundle_metadata(platform)
    root = ensure_root(dry_run=dry_run)
    out = _bundle_path(platform)
    if dry_run:
        return _receipt("bundle_export", changed=False, dry_run=True, platform=platform, ca_fingerprint=root.get("ca_fingerprint"), plan=["verify-root-ca", "export-ca-only"])
    source = cert_dir() / "ca.pem"
    content, fingerprint = _bundle_bytes(source, metadata["encoding"])
    try:
        mode = out.lstat().st_mode
        current = stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o644 and out.read_bytes() == content
    except OSError:
        current = False
    if current:
        return _receipt("bundle_export", changed=bool(root.get("changed", False)), platform=platform, path=str(out), ca_fingerprint=fingerprint, bundle_fingerprint=fingerprint, ca_only=True, proof="bundle-already-current")
    out.parent.mkdir(parents=True, exist_ok=True)
    nidus_write.atomic_replace(out, content, 0o644)
    return _receipt("bundle_export", changed=True, platform=platform, path=str(out), ca_fingerprint=fingerprint, bundle_fingerprint=fingerprint, ca_only=True, proof="openssl-ca-readback")


def bundle_read(platform: str) -> dict[str, Any]:
    """Auxiliary public bundle reader."""
    metadata = _bundle_metadata(platform)
    bundle = _bundle_path(platform)
    source = cert_dir() / "ca.pem"
    try:
        root_fp = _assert_ca_only(source)
    except (FileNotFoundError, ValueError, RuntimeError, subprocess.CalledProcessError):
        root_fp = None
    try:
        content = bundle.read_bytes()
        fingerprint = _ca_bytes_fingerprint(content, metadata["encoding"])
    except (FileNotFoundError, ValueError, RuntimeError, subprocess.CalledProcessError):
        fingerprint = None
    if fingerprint is None or (root_fp is not None and fingerprint != root_fp):
        if root_fp is None:
            raise ValueError("agathodaimon-cert-bundle-missing")
        content, fingerprint = _bundle_bytes(source, metadata["encoding"])
        if fingerprint != root_fp:
            raise RuntimeError("agathodaimon-cert-bundle-fingerprint-mismatch")
    return _receipt("bundle_read", changed=False, platform=platform, filename=metadata["filename"], mime_type=metadata["mime_type"], fingerprint=fingerprint, content_base64=base64.b64encode(content).decode("ascii"), proof="ca-only-readback")
