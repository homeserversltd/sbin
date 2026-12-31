"""Child CA request, signing, and local certificate installation."""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from agathodaimon._nidus import write as nidus_write
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.refusal import Refusal
from agathodaimon._nidus.run import run as nidus_run

from agathodaimon.lib.house_ca._core import (
    CSR_MAX_BYTES, _fingerprint, _generation, _not_after, _profile, _reload_nginx, _run, cert_dir,
    house_ca_lock,
)
from agathodaimon.lib.house_ca._nginx import _render_hestia_tls
from agathodaimon._nidus.receipt_fields import nullable_signal


_CHILD_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_CHILD_DNS_SUFFIX = ".home.arpa"
_CHILD_ROLES = {"homesi", "hometv", "homeconsole", "specula"}
_CHILD_RSA_BITS = 3072
_CHILD_CA_DN = "/O=HomeServer/OU=Child CA"
_CHILD_SUB_CA_EXTENSIONS = (
    "basicConstraints=critical,CA:TRUE,pathlen:0\n"
    "keyUsage=critical,keyCertSign,cRLSign\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always,issuer\n"
)
_CHILD_LEAF_EXTENSIONS = (
    "basicConstraints=critical,CA:FALSE\n"
    "keyUsage=critical,digitalSignature,keyEncipherment\n"
    "extendedKeyUsage=serverAuth\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always,issuer\n"
)


def _child_dns(value: Any) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        raise Refusal("child-dns-invalid")
    name = value.lower()
    labels = name.split(".")
    if (len(labels) < 2 or labels[-1].isdigit() or name == "home.arpa"
            or not all(_CHILD_DNS_LABEL.fullmatch(label) for label in labels)):
        raise Refusal("child-dns-invalid")
    return name


def _child_bounds(fqdn: Any, lan_ip: Any, aliases: Any) -> tuple[list[str], str]:
    name = _child_dns(fqdn)
    if not name.endswith(_CHILD_DNS_SUFFIX):
        raise Refusal("child-fqdn-outside-home-arpa")
    if not isinstance(lan_ip, str):
        raise Refusal("child-lan-ipv4-invalid")
    try:
        address = str(ipaddress.IPv4Address(lan_ip))
    except ValueError:
        raise Refusal("child-lan-ipv4-invalid") from None
    if aliases is None:
        aliases = ()
    if not isinstance(aliases, (tuple, list)):
        raise Refusal("child-aliases-invalid")
    alias_names = [_child_dns(alias) for alias in aliases]
    if any(not alias.endswith(_CHILD_DNS_SUFFIX) for alias in alias_names):
        raise Refusal("child-alias-outside-home-arpa")
    return list(dict.fromkeys([name, *alias_names])), address


def _public_pem(value: Any, *labels: str) -> str:
    # OpenSSL can otherwise consume just the first object in a mixed PEM input.
    if not isinstance(value, str) or len(value) > CSR_MAX_BYTES or not value.isascii() or "PRIVATE KEY" in value:
        raise Refusal("public-pem-invalid")
    pem = value.replace("\r\n", "\n").strip(" \t\n")
    label_choices = "|".join(map(re.escape, labels))
    if not re.fullmatch(rf"-----BEGIN ({label_choices})-----\n(?:[A-Za-z0-9+/=]+\n)+-----END \1-----", pem):
        raise Refusal("public-pem-invalid")
    return pem + "\n"


def _child_ssl(command: str, *args: str | Path, input: str | None = None) -> str:
    return nidus_run(["openssl", command, *map(str, args)], check=True, input=input,
                     stdin=subprocess.DEVNULL if input is None else None).stdout


def _child_ca_pathlen(certificate: Path) -> int | None:
    extension = _child_ssl("x509", "-in", certificate, "-noout", "-ext", "basicConstraints")
    match = re.fullmatch(r"X509v3 Basic Constraints: critical\s+CA:TRUE(?:, pathlen:([0-9]+))?\s*", extension)
    if match is None:
        raise Refusal("issuing-ca-basic-constraints-invalid")
    return int(match[1]) if match[1] is not None else None


def _verify_child_chain(root_ca: Path, certificate: Path, *options: str | Path) -> None:
    _child_ssl("verify", "-x509_strict", "-check_ss_sig", "-CAfile", root_ca,
               "-no-CApath", "-no-CAstore", *options, certificate)


def _child_subject(fqdn: str) -> str:
    # The full name always goes in the SAN or CA constraint. A DN's CN is capped at 64.
    return "/CN=" + (fqdn if len(fqdn) <= 64 else "child-" + hashlib.sha256(fqdn.encode()).hexdigest()[:32])


def _child_sans(names: list[str], address: str) -> str:
    return ",".join([*(f"DNS:{name}" for name in names), f"IP:{address}"])


def _child_expiry(certificate: Path) -> datetime:
    deadline = _child_ssl("x509", "-in", certificate, "-noout", "-enddate").strip()
    timestamp = deadline.removeprefix("notAfter=").strip()
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(timestamp), timezone.utc)


def _child_issue(csr: str, issuer: Path, key: Path, output: Path, extensions: str, days: int,
                 *, subject: str) -> None:
    issuer_expiry = _child_expiry(issuer)
    remaining_days = int((issuer_expiry - datetime.now(timezone.utc)).total_seconds() // 86400)
    if remaining_days < 1:
        raise Refusal("issuer-certificate-expired")
    effective_days = min(days, remaining_days)
    config = output.with_suffix(".cnf")
    nidus_write.atomic_replace(config, ("[ext]\n" + extensions).encode(), 0o600)
    # Own the serial instead of reading or changing the legacy CA's .srl file.
    _child_ssl("x509", "-req", "-sha256", "-copy_extensions", "none", "-subj", subject,
               "-CA", issuer, "-CAkey", key, "-set_serial",
               f"0x{secrets.randbits(159) or 1:x}", "-days", str(effective_days),
               "-extfile", config, "-extensions", "ext", "-out", output, input=csr)
    # OpenSSL starts its -days clock at signing, which can cross our rounded bound.
    if _child_expiry(output) > issuer_expiry:
        raise Refusal("child-certificate-exceeds-issuer-expiry")


def _require_child_rsa3072(public_key: str) -> None:
    # Inspect only the public modulus; the RSA reader also rejects other key types.
    try:
        info = _child_ssl("rsa", "-pubin", "-noout", "-modulus", input=public_key)
    except subprocess.CalledProcessError:
        raise Refusal("child-sub-ca-key-not-rsa-3072") from None
    modulus = re.fullmatch(r"Modulus=([0-9A-Fa-f]+)", info.strip())
    if modulus is None or int(modulus[1], 16).bit_length() != _CHILD_RSA_BITS:
        raise Refusal("child-sub-ca-key-not-rsa-3072")


def _child_existing_public_key(path: Path) -> str | None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
        raise Refusal("local-sub-ca-key-not-private-regular-file")
    public_key = _child_ssl("pkey", "-in", path, "-pubout")
    _require_child_rsa3072(public_key)
    return public_key


def _child_generate_key(path: Path) -> None:
    # OpenSSL only writes to a private staging directory, never to stdout.
    _child_ssl("genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{_CHILD_RSA_BITS}", "-out", path)


def _child_request(key: Path, subject: str, names: list[str], address: str) -> str:
    return _child_ssl("req", "-new", "-sha256", "-batch", "-key", key, "-subj", subject,
                      "-addext", "subjectAltName=" + _child_sans(names, address))


def _child_receipt(primitive: str, *, proof: str, dry_run: bool = False, changed: bool = False,
                   signal: str = "none", **fields: Any) -> dict[str, Any]:
    role = _profile()
    return {"schema": "caduceus.staff.receipt.v1", "primitive": primitive,
            "role": role if role == "homeserver" or role in _CHILD_ROLES else "unknown",
            "ok": signal == "none", "changed": changed,
            "dry_run": dry_run, "proof": proof, "first_missing_signal": nullable_signal(signal), **fields}


def sign_child_sub_ca(csr_pem: str, fqdn: str, lan_ip: str, aliases: Sequence[str] | None = (),
                      owner_mac: str | None = None, *, dry_run: bool = False) -> dict[str, Any]:
    """Sign one verified PKCS#10 public key with the standing HomeServer root."""
    names, address = _child_bounds(fqdn, lan_ip, aliases)
    csr = _public_pem(csr_pem, "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST")
    if _profile() != "homeserver":
        raise Refusal("child-sub-ca-sign-requires-homeserver")
    if owner_mac is not None and (not isinstance(owner_mac, str) or not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", owner_mac)):
        raise Refusal("child-owner-mac-invalid")
    _child_ssl("req", "-noout", "-verify", input=csr)
    _require_child_rsa3072(_child_ssl("req", "-noout", "-pubkey", input=csr))
    with contextlib.nullcontext() if dry_run else house_ca_lock():
        directory = cert_dir()
        root_ca, root_key = directory / "ca.pem", directory / "ca.key.pem"
        ca_pem = _public_pem(root_ca.read_text(), "CERTIFICATE")
        if _child_ca_pathlen(root_ca) == 0:
            raise Refusal("standing-root-pathlen-zero")
        _verify_child_chain(root_ca, root_ca)
        fields: dict[str, Any] = dict(
            fqdn=names[0], lan_ip=address, permitted_dns=names, permitted_ip=address + "/32",
            sub_ca_pem="", ca_pem=ca_pem, ca_fingerprint=_fingerprint(root_ca),
            sub_ca_fingerprint="", sub_ca_not_after="", state_generation=_generation(), client_reinstall_required=False,
        )
        if dry_run:
            if (_child_ssl("x509", "-in", root_ca, "-noout", "-pubkey")
                    != _child_ssl("pkey", "-in", root_key, "-pubout")):
                raise Refusal("standing-root-key-mismatch")
            return _child_receipt("sign_child_sub_ca", dry_run=True, proof="child-sub-ca-sign-plan", **fields)
        constraints = ",".join([*(f"permitted;DNS:{name}" for name in names),
                                f"permitted;IP:{address}/255.255.255.255"])
        with tempfile.TemporaryDirectory(dir=directory) as staging:
            sub_ca = Path(staging) / "sub-ca.pem"
            # The signing command supplies the subject and extensions itself;
            # no CSR extensions are copied into the issued authority.
            config = _CHILD_SUB_CA_EXTENSIONS + "nameConstraints=critical," + constraints + "\n"
            _child_issue(csr, root_ca, root_key, sub_ca, config, 1825, subject=_CHILD_CA_DN + _child_subject(names[0]))
            _verify_child_chain(root_ca, sub_ca)
            fields.update(sub_ca_pem=sub_ca.read_text(), sub_ca_fingerprint=_fingerprint(sub_ca),
                          sub_ca_not_after=_not_after(sub_ca))
        return _child_receipt("sign_child_sub_ca", changed=True, proof="child-sub-ca-chain-verified", **fields)


def prepare_child_sub_ca_csr(fqdn: str, lan_ip: str, aliases: Sequence[str] | None = (), *,
                             dry_run: bool = False) -> dict[str, Any]:
    """Keep the child key local and return only its signed public request."""
    names, address = _child_bounds(fqdn, lan_ip, aliases)
    if _profile() not in _CHILD_ROLES:
        raise Refusal("child-sub-ca-prepare-requires-child")
    with contextlib.nullcontext() if dry_run else house_ca_lock():
        key = cert_dir() / "sub-ca.key.pem"
        present = _child_existing_public_key(key) is not None
        if dry_run:
            return _child_receipt("prepare_child_sub_ca_csr", dry_run=True, fqdn=names[0], lan_ip=address,
                                  csr_pem="", key_present=present, proof="child-sub-ca-csr-plan")
        with tempfile.TemporaryDirectory() as staging:
            local = key if present else Path(staging) / key.name
            if not present:
                _child_generate_key(local)
            csr = _child_request(local, _CHILD_CA_DN + _child_subject(names[0]), names, address)
            _child_ssl("req", "-noout", "-verify", input=csr)
            if not present:
                key.parent.mkdir(parents=True, exist_ok=True)
                nidus_write.atomic_replace(key, local.read_bytes(), 0o600, fsync_dir=True)
        return _child_receipt("prepare_child_sub_ca_csr", changed=not present, fqdn=names[0], lan_ip=address,
                              csr_pem=csr, key_present=True, proof="child-sub-ca-csr-verified")


def _validate_child_sub_ca(sub_ca: Path, root_ca: Path, public_key: str, names: list[str], address: str) -> None:
    if _child_ca_pathlen(root_ca) == 0 or _child_ca_pathlen(sub_ca) != 0:
        raise Refusal("child-sub-ca-pathlen-invalid")
    _verify_child_chain(root_ca, sub_ca)
    if _child_ssl("x509", "-in", sub_ca, "-noout", "-pubkey") != public_key:
        raise Refusal("local-sub-ca-key-mismatch")
    raw = _child_ssl("x509", "-in", sub_ca, "-noout", "-ext", "nameConstraints")
    lines = [line.strip() for line in raw.splitlines()]
    bounds = lines[2:]
    dns = [item.removeprefix("DNS:") for item in bounds if item.startswith("DNS:")]
    other = [item for item in bounds if not item.startswith("DNS:")]
    if (lines[:2] != ["X509v3 Name Constraints: critical", "Permitted:"]
            or other != [f"IP:{address}/255.255.255.255"]
            or any(_child_dns(name) != name or not name.endswith(_CHILD_DNS_SUFFIX) for name in dns)
            or not set(names).issubset(dns)):
        raise Refusal("child-sub-ca-name-bounds-mismatch")


_CHILD_SITE_HEADER = re.compile(
    r"\A(?P<preamble>(?:[ \t]*(?:#[^\n]*)?\n)*)[ \t]*server[ \t]*\{[ \t]*\n"
    r"(?P<listeners>(?:[ \t]*listen[ \t]+(?:80|\[::\]:80)(?:[ \t]+default_server)?[ \t]*;[ \t]*\n)+)"
    r"[ \t]*server_name[ \t]+[^;{}\n]+;[ \t]*\n"
)
_CHILD_SITE_BODY = "    # Hestia child HTTPS: retained site directives follow\n"
_CHILD_TLS_SNIPPET = "etc/nginx/snippets/hestia/tls.conf"


def _child_site(names: list[str], address: str, fullchain: Path, key: Path, *, role: str) -> tuple[Path, bytes] | None:
    root = runtime_root().resolve()
    nginx = root / "etc/nginx"
    named_site = nginx / "sites-enabled/homesi-face"
    site = named_site.resolve()
    if not site.is_relative_to(nginx) or not site.is_relative_to(root):
        raise Refusal("child-nginx-site-outside-root")
    try:
        if not stat.S_ISREG(site.stat().st_mode):
            raise Refusal("child-nginx-site-not-regular")
        source = site.read_bytes().decode("utf-8")
    except FileNotFoundError:
        if named_site.is_symlink():
            raise Refusal("child-nginx-site-unseated") from None
        if root != Path("/") or not shutil.which("nginx"):
            return None
        if role != "homesi":
            # No authority to choose or replace a different profile's nginx site.
            raise Refusal("child-nginx-site-unseated") from None
        # A HomeSI nginx without a standing site still has the Noesis loopback face.
        source = ("server {\n    listen 80;\n    server_name _;\n"
                  "    location / {\n        proxy_pass http://127.0.0.1:3015;\n"
                  "        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n}\n")
    header = _CHILD_SITE_HEADER.match(source)
    if header is None or not all(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) for path in (fullchain, key)):
        raise Refusal("child-nginx-site-layout-unsupported")
    body = source.split(_CHILD_SITE_BODY, 1)[1] if _CHILD_SITE_BODY in source else source[header.end():]
    if re.search(r"(?m)^[ \t]*server[ \t]*\{", body):
        raise Refusal("child-nginx-site-layout-unsupported")
    body = re.sub(r"(?m)^[ \t]*listen[ \t]+\[::\](?=[: \t;])[^;\n]*;[ \t]*(?:#[^\n]*)?\n", "", body)
    # Accept old dual-stack headers, but retain only the IPv4 default setting.
    default = " default_server" if re.search(r"(?m)^[ \t]*listen[ \t]+80[ \t]+default_server\b", header["listeners"]) else ""
    names_line = "    server_name " + " ".join([*names, address]) + ";\n"
    redirect = f"server {{\n    listen 80{default};\n" + names_line + "    return 301 https://$host$request_uri;\n}\n\n"
    https = ("server {\n    listen 443 ssl;\n" + names_line + f"    ssl_certificate {fullchain};\n"
             f"    ssl_certificate_key {key};\n    http2 on;\n"
             f"    include {root / _CHILD_TLS_SNIPPET};\n" + _CHILD_SITE_BODY + body)
    return site, (header["preamble"] + redirect + https).encode()


def _child_nginx_validation() -> list[str]:
    root = runtime_root()
    if root == Path("/"):
        return ["nginx", "-t"]
    # Do not signal the host service from a scratch-root invocation. The bench
    # can name a reload actuator inside its own root via the shared unit seam.
    reload_bin = os.environ.get("CADUCEUS_SYSTEMCTL_BIN")
    if not reload_bin or not Path(reload_bin).is_absolute() or not Path(reload_bin).resolve().is_relative_to(root.resolve()):
        raise Refusal("child-nginx-scratch-reload-unseated")
    nginx = root / "etc/nginx"
    return ["nginx", "-t", "-p", str(nginx), "-c", str(nginx / "nginx.conf")]


def _child_file_digest(path: Path) -> bytes | None:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise Refusal("child-install-target-not-regular")
        return hashlib.sha256(path.read_bytes()).digest()
    except FileNotFoundError:
        return None


def install_child_sub_ca_and_leaf(fqdn: str, lan_ip: str, sub_ca_pem: str, ca_pem: str,
                                 aliases: Sequence[str] | None = (), *, dry_run: bool = False) -> dict[str, Any]:
    """Bind the constrained authority to its child key, then issue local HTTPS."""
    names, address = _child_bounds(fqdn, lan_ip, aliases)
    sub_pem = _public_pem(sub_ca_pem, "CERTIFICATE")
    root_pem = _public_pem(ca_pem, "CERTIFICATE")
    role = _profile()
    if role not in _CHILD_ROLES:
        raise Refusal("child-sub-ca-install-requires-child")
    primitive = "install_child_sub_ca_and_leaf"
    with contextlib.nullcontext() if dry_run else house_ca_lock(), tempfile.TemporaryDirectory() as staging:
        directory = cert_dir()
        if os.path.lexists(directory / "ca.key.pem"):
            raise Refusal("child-install-would-overwrite-signing-root")
        sub_key = directory / "sub-ca.key.pem"
        public_key = _child_existing_public_key(sub_key)
        if public_key is None:
            raise Refusal("local-sub-ca-key-missing")
        scratch = Path(staging)
        sub_ca, root_ca = scratch / "sub-ca.pem", scratch / "ca.pem"
        for path, pem in ((sub_ca, sub_pem), (root_ca, root_pem)):
            nidus_write.atomic_replace(path, pem.encode(), 0o600)
        _validate_child_sub_ca(sub_ca, root_ca, public_key, names, address)
        fields: dict[str, Any] = dict(fqdn=names[0], lan_ip=address, sub_ca_fingerprint=_fingerprint(sub_ca),
                                      leaf_fingerprint="", leaf_not_after="", nginx_reloaded=False)
        leaves = directory / "leaves"
        leaf, key, fullchain = (leaves / (names[0] + suffix) for suffix in (".pem", ".key.pem", ".fullchain.pem"))
        site = _child_site(names, address, fullchain, key, role=role)
        if dry_run:
            return _child_receipt(primitive, dry_run=True, proof="child-sub-ca-install-plan", **fields)
        check_nginx = _child_nginx_validation() if site is not None else None
        staged_leaf, staged_key = scratch / "leaf.pem", scratch / "leaf.key.pem"
        _child_generate_key(staged_key)
        subject = _child_subject(names[0])
        csr = _child_request(staged_key, subject, names, address)
        _child_issue(csr, sub_ca, sub_key, staged_leaf, _CHILD_LEAF_EXTENSIONS +
                     "subjectAltName=" + _child_sans(names, address) + "\n", 397, subject=subject)
        leaf_pem = staged_leaf.read_bytes()
        candidate = [(directory / root_ca.name, root_pem.encode(), 0o644),
                     (directory / sub_ca.name, sub_pem.encode(), 0o644),
                     (key, staged_key.read_bytes(), 0o600), (leaf, leaf_pem, 0o644),
                     (fullchain, leaf_pem + sub_pem.encode(), 0o644)]
        if site is not None:
            root = runtime_root().resolve()
            tls_snippet = root / _CHILD_TLS_SNIPPET
            if not tls_snippet.parent.resolve().is_relative_to(root / "etc/nginx"):
                raise Refusal("child-nginx-tls-snippet-outside-root")
            tls_snippet.parent.mkdir(parents=True, exist_ok=True)
            candidate.append((tls_snippet, _render_hestia_tls().encode(), 0o644))
            candidate.append((*site, 0o644))
        before = {path: _child_file_digest(path) for path, _, _ in candidate} if check_nginx else {}
        fingerprint, not_after = _fingerprint(staged_leaf), _not_after(staged_leaf)
        leaves.mkdir(parents=True, exist_ok=True)
        validated = reload_attempted = False

        def verify():
            nonlocal validated
            _verify_child_chain(directory / root_ca.name, leaf, "-untrusted", directory / sub_ca.name,
                                "-purpose", "sslserver")
            if check_nginx:
                _run(check_nginx, timeout=30)
                validated = True

        def reload():
            nonlocal reload_attempted
            if not validated or check_nginx is None:  # Verification failed before any service action.
                return
            if reload_attempted:  # Nidus restored the files after a failed activation.
                if any(_child_file_digest(path) != digest for path, digest in before.items()):
                    raise Refusal("child-nginx-rollback-incomplete")
                _run(check_nginx, timeout=30)
            reload_attempted = True
            _reload_nginx()

        try:
            parts = nidus_write.write([dict(path=path, candidate=data, mode=mode) for path, data, mode in candidate],
                                      verify=verify, reload=reload if check_nginx else None)
        except nidus_write.WriteError as error:
            phase = error.parts["final_receipt"]["first_missing_signal"]
            return _child_receipt(primitive, changed=bool(error.restore_errors), signal=_child_failure(error.cause),
                                  proof="child-install-" + phase, **fields)
        fields.update(leaf_fingerprint=fingerprint, leaf_not_after=not_after, nginx_reloaded=reload_attempted)
        return _child_receipt(primitive, changed=parts["changed"], proof="child-https-chain-verified", **fields)


def _child_failure(error: Exception) -> str:
    if isinstance(error, subprocess.TimeoutExpired):
        return "agathodaimon-house-ca-timeout"
    if isinstance(error, RuntimeError) and str(error) == "agathodaimon-house-ca-busy":
        return "agathodaimon-house-ca-busy"
    return "agathodaimon-house-ca-refused"


def child_sub_ca_stop(operation: Callable[..., dict[str, Any]], *, fields: dict[str, str] | None = None) -> int:
    """Read the three stops' public inputs and return through the shared envelope."""
    from agathodaimon import _envelope

    fields = fields or {}
    request, dry_run = None, False
    try:
        request = _envelope.read_fields("fqdn", "lan_ip", "aliases", "dry-run", *fields.values(),
                                        secret=("csrPem", "subCaPem", "caPem"), max_input_bytes=4 * CSR_MAX_BYTES)
        payload = request.payload
        preview = payload.get("dry-run", False)
        if type(preview) is not bool:
            raise Refusal("child-dry-run-invalid")
        dry_run = preview
        receipt = operation(fqdn=payload.get("fqdn"), lan_ip=payload.get("lan_ip"), aliases=payload.get("aliases"),
                            dry_run=dry_run, **{arg: payload.get(name) for arg, name in fields.items()})
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        proof = error.signal if isinstance(error, Refusal) else type(error).__name__
        receipt = _child_receipt(getattr(operation, "__name__", "child_sub_ca"), dry_run=dry_run,
                                 proof=proof, signal=_child_failure(error))
    attached = _envelope.attach(receipt, request) if request is not None else receipt
    answer = json.dumps(attached, separators=(",", ":"))
    # Even a marker in an unrelated caller field must not escape in custody.
    print(json.dumps(receipt, separators=(",", ":")) if "PRIVATE KEY" in answer else answer)
    return 0 if receipt["ok"] else 1
