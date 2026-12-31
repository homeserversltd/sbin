"""Household Woodpecker API stops. Only bounded observations leave this band."""
from __future__ import annotations

from contextlib import contextmanager
import http.client
import json
import os
import re
import time
from urllib.parse import quote, urlsplit

from agathodaimon import _envelope
from agathodaimon._deed import send
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon.carapace import normalize_profile
from agathodaimon.lib.keyman_custody import store_key
from agathodaimon.lib.keyman_export.index import KeymanExportError, MISSING_KEY, export_credential
from agathodaimon._nidus.receipt_fields import nullable_signal

CI = "ci.home.arpa"
FORGE = "git.home.arpa"
WOODPECKER_KEY = "woodpecker_token"
FORGEJO_KEY = "forgejo_token"
HOME_SERVER = frozenset(("homeserver", "test-homeserver"))
HOME_SI = frozenset(("homesi", "test-homesi"))
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,38}[a-z0-9]")
OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
MAX_RESPONSE = 256 * 1024
PIPELINE_STATES = frozenset(("pending", "running", "success", "failure", "error", "killed",
                            "blocked", "declined", "skipped", "canceled", "cancelled"))
PIPELINE_EVENTS = frozenset(("push", "pull_request", "pull_request_closed", "tag", "deployment",
                            "deploy", "manual", "cron", "release"))


class Refusal(Exception):
    def __init__(self, signal, status=None):
        super().__init__(signal)
        self.signal = signal
        self.status = status


def _profile():
    try:
        with appliance_runtime_path("profile").open(encoding="utf-8") as stream:
            profile = normalize_profile(json.load(stream).get("profile"))
        return profile if isinstance(profile, str) else None
    except (OSError, ValueError, AttributeError):
        return None


def _require_profile(profile, *, read=False):
    if profile not in HOME_SERVER and (not read or profile not in HOME_SI):
        raise Refusal("woodpecker-profile-unsupported")


def _request(fields, *, secret=False):
    try:
        return _envelope.read(known_fields=fields, secret_bytes=("token",) if secret else (),
                              max_input_bytes=65536, quiet_on_tty=not secret)
    except _envelope.EnvelopeError as error:
        signal = str(error)
        if signal == "agathodaimon-envelope-input-too-large":
            raise Refusal("woodpecker-request-too-large") from None
        if signal == _envelope.SECRET_FIELD_INVALID:
            raise Refusal("woodpecker-token-invalid") from None
        raise Refusal("woodpecker-request-invalid") from None


def valid_token(token):
    if not token or len(token) > 511 or 34 in token:
        return False
    try:
        text = token.decode("utf-8")
        return text.isprintable() and not any(char.isspace() for char in text)
    except UnicodeError:
        return False


def _set_token(receipt):
    token = _request(("token",), secret=True).secret_bytes.get("token")
    try:
        if not valid_token(token):
            raise Refusal("woodpecker-token-invalid")
        # store_key has no relocated writer. Never let a scratch invocation use the live vault.
        if runtime_root().as_posix() != "/" or not os.path.ismount("/vault"):
            raise Refusal("woodpecker-vault-locked")
        result = store_key(WOODPECKER_KEY, token, username="owner", replace=True)
        receipt["mutation_performed"] = result.mutation
        if not result.ok:
            signal = ("woodpecker-vault-locked" if result.signal.endswith("root-required")
                      else "woodpecker-operation-failed")
            raise Refusal(signal)
    finally:
        if token is not None:
            _envelope.wipe_bytes(token)


def _missing(service):
    return "woodpecker-token-absent" if service == WOODPECKER_KEY else "woodpecker-forgejo-token-absent"


@contextmanager
def credential(service):
    username = token = None
    try:
        # No injectable exporter or live-vault fallback from a relocated staff root.
        if runtime_root().as_posix() != "/":
            raise Refusal(_missing(service))
        try:
            username, token = export_credential(service)
        except KeymanExportError as error:
            if error.signal == MISSING_KEY:
                raise Refusal(_missing(service)) from None
            raise Refusal("woodpecker-vault-locked") from None
        try:
            owner = username.decode("ascii")
        except UnicodeError:
            raise Refusal("woodpecker-credential-invalid") from None
        if not OWNER.fullmatch(owner) or not valid_token(token):
            raise Refusal("woodpecker-credential-invalid")
        yield owner, token
    finally:
        for buffer in (username, token):
            if buffer is not None:
                _envelope.wipe_bytes(buffer)


def _id(value):
    return value if type(value) is int and 0 < value < 2**63 else None


def _sha(value, token):
    if isinstance(value, str) and SHA.fullmatch(value) and value.encode("ascii") != token:
        return value
    return None


def _choice(value, allowed):
    return value if isinstance(value, str) and value in allowed else None


def _target(owner, tab):
    return owner + "/cartridge-" + tab


def _forge_path(target):
    return "/api/v1/repos/" + quote(target, safe="/")


def _lookup(target):
    return "/api/repos/lookup/" + quote(target, safe="/")


def _call(host, token, method, path, *, payload=None, accepted=(), response_type=dict):
    """No proxies/redirects or external error text; responses are bounded."""
    prefix = "woodpecker-forgejo" if host == FORGE else "woodpecker-api"
    connection = http.client.HTTPSConnection(host, timeout=5)
    auth = bytearray(b"token " if host == FORGE else b"Bearer ")
    auth.extend(token)
    body = None
    status = None
    try:
        if payload is not None:
            body = bytearray(json.dumps(payload, separators=(",", ":")), "utf-8")
        headers = {"Accept": "application/json", "Authorization": auth}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        with connection.getresponse() as response:
            status = response.status
            if status in accepted:
                return status, None
            if not 200 <= status < 300:
                raise Refusal(prefix + "-refused", status)
            if response_type is None:
                return status, None
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise Refusal(prefix + "-invalid-reply", status)
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                raise Refusal(prefix + "-invalid-reply", status) from None
            if not isinstance(data, response_type):
                raise Refusal(prefix + "-invalid-reply", status)
            return status, data
    except (OSError, http.client.HTTPException, UnicodeError):
        raise Refusal(prefix + "-unreachable", status) from None
    finally:
        connection.close()
        _envelope.wipe_bytes(auth)
        if body is not None:
            _envelope.wipe_bytes(body)


def _ci_repo(data, target, remote_id=None):
    repo_id = _id(data.get("id"))
    if (data.get("full_name") != target or repo_id is None or
            (remote_id is not None and data.get("forge_remote_id") != str(remote_id))):
        raise Refusal("woodpecker-repo-mismatch")
    return repo_id


def _write_ci(token, method, path, receipt, **options):
    before = receipt["mutation_performed"]
    receipt["mutation_performed"] = True if before is True else None
    try:
        status, data = _call(CI, token, method, path, **options)
    except Refusal as error:
        # A 5xx or lost reply cannot prove that the upstream left no effect.
        if error.status is not None and 400 <= error.status < 500:
            receipt["mutation_performed"] = before
        elif error.status is not None and 200 <= error.status < 300:
            receipt["mutation_performed"] = True
        raise
    receipt["mutation_performed"] = before if status in options.get("accepted", ()) else True
    return status, data


def _ensure(tab, supplied, expected_owner, receipt, *, redeliver_push):
    with credential(WOODPECKER_KEY) as (_, ci_token), credential(FORGEJO_KEY) as (owner, forge_token):
        if expected_owner is not None and owner != expected_owner:
            raise Refusal("woodpecker-repo-mismatch")
        _ensure_bound_repo(_target(owner, tab), supplied, ci_token, forge_token, receipt,
                           redeliver_push=redeliver_push)


def _ensure_bound_repo(target, supplied, ci_token, forge_token, receipt, *, redeliver_push):
    receipt["repository"] = target
    _, forge_repo = _call(FORGE, forge_token, "GET", _forge_path(target))
    remote_id = _id(forge_repo.get("id"))
    if (remote_id is None or forge_repo.get("full_name") != target or
            (supplied is not None and remote_id != supplied)):
        raise Refusal("woodpecker-repo-mismatch")
    try:
        status, repo = _write_ci(ci_token, "POST", f"/api/repos?forge_remote_id={remote_id}",
                                 receipt, accepted=(409,))
    except Refusal as error:
        if forge_repo.get("empty") is True and error.signal == "woodpecker-api-refused" and error.status in (
                400, 404, 422, 500):
            raise Refusal("woodpecker-empty-repo-activation-refused") from None
        raise
    if status == 409:
        _, repo = _call(CI, ci_token, "GET", _lookup(target))
    repo_id = _ci_repo(repo, target, remote_id)
    receipt["repo_id"] = repo_id
    if repo.get("active") is not True:
        raise Refusal("woodpecker-activation-unconfirmed")
    receipt["activated"] = True
    secrets = f"/api/repos/{repo_id}/secrets"
    named = secrets + "/FORGEJO_TOKEN"
    exists, _ = _call(CI, ci_token, "GET", named, accepted=(404,), response_type=None)
    if exists not in (200, 404):
        raise Refusal("woodpecker-api-invalid-reply")
    payload = {"name": "FORGEJO_TOKEN", "value": forge_token.decode("utf-8"), "events": ["push"]}
    if exists == 404:
        try:
            _write_ci(ci_token, "POST", secrets, receipt, payload=payload, response_type=None)
        except Refusal as error:
            # Another writer may have won after the GET. Reconcile only on
            # a fresh observation of this repository's named secret.
            if error.status not in (409, 500):
                raise
            exists, _ = _call(CI, ci_token, "GET", named, accepted=(404,), response_type=None)
            if exists != 200:
                raise
    if exists == 200:
        _write_ci(ci_token, "PATCH", named, receipt, payload=payload, response_type=None)
    receipt["secret_seeded"] = True
    if redeliver_push:
        _redeliver_bound_push(target, remote_id, forge_token)
        receipt["initial_build_triggered"] = True


def ensure_cartridge_for_tab(tab, forge_remote_id, *, profile, expected_owner=None, redeliver_push=False):
    """Also used by new-tab; the enclosing stop owns its own deed."""
    receipt = _receipt()
    receipt.update(cartridge_id=None, repository=None, repo_id=None, activated=False, secret_seeded=False,
                   initial_build_triggered=False)
    try:
        _require_profile(profile)
        if not isinstance(tab, str) or not SLUG.fullmatch(tab):
            raise Refusal("woodpecker-arguments-invalid")
        receipt["cartridge_id"] = tab
        if forge_remote_id is not None and _id(forge_remote_id) is None:
            raise Refusal("woodpecker-arguments-invalid")
        if redeliver_push is not None and type(redeliver_push) is not bool:
            raise Refusal("woodpecker-arguments-invalid")
        _ensure(tab, forge_remote_id, expected_owner, receipt, redeliver_push=redeliver_push is True)
        receipt["ok"] = True
    except Refusal as error:
        receipt["first_missing_signal"] = nullable_signal(error.signal)
    except (OSError, ValueError, RecursionError):
        receipt["first_missing_signal"] = "woodpecker-operation-failed"
    return _final(receipt)


def _redeliver_bound_push(target, forge_remote_id, token):
    """Queue only the named repo's active Woodpecker push hook, never a manual event."""
    path = _forge_path(target)
    _, repo = _call(FORGE, token, "GET", path)
    if repo.get("id") != forge_remote_id or repo.get("full_name") != target:
        raise Refusal("woodpecker-repo-mismatch")
    _, hooks = _call(FORGE, token, "GET", path + "/hooks", response_type=list)
    matches = []
    for hook in hooks:
        if not isinstance(hook, dict):
            continue
        config = hook.get("config")
        url = config.get("url") if isinstance(config, dict) else None
        hook_id = _id(hook.get("id"))
        if (hook_id is None or hook.get("active") is not True or not isinstance(url, str)
                or not isinstance(hook.get("events"), list) or "push" not in hook["events"]):
            continue
        try:
            parsed = urlsplit(url)
            if parsed.scheme == "https" and parsed.netloc == CI and parsed.path == "/api/hook":
                matches.append(hook_id)
        except ValueError:
            continue
    if len(matches) != 1:
        raise Refusal("woodpecker-push-hook-unconfirmed")
    status, _ = _call(FORGE, token, "POST", f"{path}/hooks/{matches[0]}/tests?ref=refs/heads/main",
                      response_type=None)
    if status != 204:
        raise Refusal("woodpecker-push-hook-unconfirmed")


def _project_pipeline(row, token):
    if not isinstance(row, dict):
        raise Refusal("woodpecker-api-invalid-reply")
    ref = row.get("ref")
    return {"number": _id(row.get("number")), "commit": _sha(row.get("commit"), token),
            "status": _choice(row.get("status"), PIPELINE_STATES),
            "event": _choice(row.get("event"), PIPELINE_EVENTS),
            "ref": "refs/heads/main" if ref == "refs/heads/main" else None}


def _status_ci(tab, owner, token, receipt):
    target = _target(owner, tab)
    receipt.update(repository=target, source="woodpecker", degraded=False)
    status, repo = _call(CI, token, "GET", _lookup(target), accepted=(404,))
    if status == 404:
        # Missing from Woodpecker's store is not evidence that Forgejo lacks the repo.
        receipt.update(activation="inactive", reason="woodpecker-repository-not-registered")
        return
    repo_id = _ci_repo(repo, target)
    active = repo.get("active")
    activation = "active" if active is True else "inactive" if active is False else "unknown"
    _, rows = _call(CI, token, "GET", f"/api/repos/{repo_id}/pipelines?page=1&perPage=5", response_type=list)
    pipelines = [_project_pipeline(row, token) for row in rows[:5]]
    head = next((row["commit"] for row in pipelines if row["ref"] == "refs/heads/main" and row["commit"]), None)
    receipt.update(activation=activation, head_sha=head, recent_pipelines=pipelines,
                   latest_pipeline=pipelines[0] if pipelines else None,
                   reason="woodpecker-observed-main-pipeline" if head else "woodpecker-no-observed-main-pipeline")


def _status(tab, profile, receipt):
    if profile in HOME_SERVER:
        try:
            with credential(WOODPECKER_KEY) as (owner, token):
                _status_ci(tab, owner, token, receipt)
            return
        except Refusal as error:
            if error.signal != _missing(WOODPECKER_KEY):
                raise
    reason = "homesi-forgejo-status" if profile in HOME_SI else "woodpecker-token-absent"
    receipt.update(source="forgejo", degraded=True, reason=reason)
    with credential(FORGEJO_KEY) as (owner, token):
        target = _target(owner, tab)
        receipt["repository"] = target
        path = _forge_path(target)
        _, branch = _call(FORGE, token, "GET", path + "/branches/main")
        commit = branch.get("commit")
        sha = _sha(commit.get("id"), token) if isinstance(commit, dict) else None
        if sha is None:
            raise Refusal("woodpecker-forgejo-invalid-reply")
        _, status = _call(FORGE, token, "GET", path + f"/commits/{sha}/status")
        count = status.get("total_count")
        receipt.update(head_sha=sha, commit_status={
            "state": _choice(status.get("state"), frozenset(("pending", "success", "failure", "error", "warning"))),
            "total_count": count if type(count) is int and 0 <= count < 2**63 else None,
        })


def _receipt():
    return {"ok": False, "first_missing_signal": None, "mutation_performed": False}


def _final(receipt):
    unconfirmed = receipt["mutation_performed"] is None
    if unconfirmed:
        # The declared field is boolean; a timeout does not confirm a write.
        receipt["mutation_performed"] = False
    receipt["final"] = {"ok": receipt["ok"], "signal": receipt["first_missing_signal"] or "none",
                        "mutation_performed": receipt["mutation_performed"]}
    if unconfirmed:
        receipt["final"]["mutationUnconfirmed"] = True
    return receipt


def run(verb, arguments=None):
    started = time.monotonic()
    receipt = _receipt()
    if verb == "ensure-cartridge":
        receipt.update(cartridge_id=None, repository=None, repo_id=None, activated=False, secret_seeded=False,
                       initial_build_triggered=False)
    elif verb == "status":
        receipt.update(cartridge_id=None, repository=None, source=None, activation="unknown", head_sha=None,
                       latest_pipeline=None, recent_pipelines=[], commit_status=None, degraded=False, reason=None)
    try:
        profile = _profile()
        _require_profile(profile, read=verb == "status")
        if arguments:
            raise Refusal("woodpecker-arguments-invalid")
        if verb == "api-token":
            _set_token(receipt)
        else:
            fields = ("id", "forge_remote_id", "redeliver_push") if verb == "ensure-cartridge" else ("id",)
            payload = _request(fields).payload
            tab = payload.get("id")
            if not isinstance(tab, str) or not SLUG.fullmatch(tab):
                raise Refusal("woodpecker-arguments-invalid")
            receipt["cartridge_id"] = tab
            if verb == "ensure-cartridge":
                receipt = ensure_cartridge_for_tab(tab, payload.get("forge_remote_id"), profile=profile,
                                                   redeliver_push=payload.get("redeliver_push"))
            else:
                _status(tab, profile, receipt)
        if receipt["first_missing_signal"] is None:
            receipt["ok"] = True
    except Refusal as error:
        receipt["first_missing_signal"] = nullable_signal(error.signal)
    except (OSError, ValueError, RecursionError):
        receipt["first_missing_signal"] = "woodpecker-operation-failed"
    if verb != "status":
        if not send("sbin", "woodpecker-" + verb, receipt["ok"], target="woodpecker",
                    signal=receipt["first_missing_signal"], duration_ms=int((time.monotonic() - started) * 1000)):
            # Keep the primary refusal if there was one.
            if receipt["ok"]:
                receipt.update(ok=False, first_missing_signal="woodpecker-ledger-unavailable")
    return _final(receipt)
