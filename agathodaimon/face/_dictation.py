"""Dictation recording, speech-server discovery, and upload lifecycle."""
from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from agathodaimon._envelope import appliance_runtime_path
from agathodaimon._nidus.lock import LockUnavailable, acquire_fd
from agathodaimon._nidus.run import run as nidus_run

from agathodaimon.face._session import (
    FaceError, OWNER_USER, _owner, _runtime_dir, owner_run, owner_session_environment,
)


_DICTATE_PID = "agathodaimon-face-dictate.pid"
_DICTATE_WAV = "agathodaimon-face-dictate.wav"
_DICTATE_UPLOAD_SECONDS = 30
_DICTATE_STOP_SECONDS = 3


_DICTATE_ROSTER_DOOR = "/api/v1/ruyi"
_DICTATE_ROSTER_NOUN = "network/ruyi-staff-roster"
_DICTATE_ROSTER_VERB = "list-the-ruyi-staves-of-the-lan-with-their-trust-by-reading-the-store-and-sweeping-the-peers"
_DICTATE_ROSTER_SECONDS = 3
_DICTATE_ROSTER_LIMIT = 8 * 1024 * 1024
_DICTATE_GATEWAY_PORT = 3014
_DICTATE_PROMPT = "transcribe the speech with proper punctuation and capitalization."


def _dictate_roster_seat() -> str:
    """Use the default-route gateway and only trust a port for that address."""
    perspective_path = appliance_runtime_path("ruyi")
    root = perspective_path.parents[2]
    try:
        perspective = json.loads(perspective_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        perspective = {}
    if not isinstance(perspective, dict):
        perspective = {}
    row = perspective.get("self")
    seat = perspective.get("gateway_seat")
    local = False
    if isinstance(row, dict) and isinstance(seat, dict):
        gateway_mac = seat.get("mac")
        local = isinstance(gateway_mac, str) and bool(gateway_mac) and row.get("mac") == gateway_mac

    try:
        routes = (root / "proc/net/route").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        routes = ""
    selected = None
    for line in routes.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            number = int(fields[2], 16)
            metric = int(fields[6])
            if number == 0 or int(fields[3], 16) & 3 != 3 or not 0 <= metric <= 0xFFFFFFFF:
                continue
            gateway = socket.inet_ntoa(number.to_bytes(4, "little"))
        except (ValueError, OverflowError):
            continue
        if selected is None or metric < selected[0]:
            selected = (metric, gateway)

    port = _DICTATE_GATEWAY_PORT
    if selected is None:
        if local:
            return f"http://127.0.0.1:{port}{_DICTATE_ROSTER_DOOR}"
        raise FaceError("ruyi-default-gateway-unavailable")
    _, gateway = selected
    if isinstance(seat, dict) and seat.get("ipv4") == gateway:
        declared_port = seat.get("caduceus_port")
        if type(declared_port) is int and 0 < declared_port < 65536:
            port = declared_port
    local = local or (isinstance(row, dict) and row.get("ipv4") == gateway)
    if not local:
        # Mirror gateway_is_local, including secondary IPv4 addresses.
        try:
            addresses = nidus_run(
                ["/usr/bin/ip", "-4", "-o", "addr", "show"], stdin=subprocess.DEVNULL,
                discard_stderr=True, timeout=2,
            )
            local = addresses.returncode == 0 and any(
                word.split("/", 1)[0] == gateway for word in addresses.stdout.split()
            )
        except (OSError, subprocess.TimeoutExpired):
            pass  # An unavailable local-address observation does not invent a local seat.
    host = "127.0.0.1" if local else gateway
    return f"http://{host}:{port}{_DICTATE_ROSTER_DOOR}"


def _dictate_speech_server(environment: Mapping[str, str], tools: Mapping[str, str]) -> dict[str, Any]:
    try:
        seat = _dictate_roster_seat()
        curl = shutil.which("curl", path=environment["PATH"])
        if curl is None:
            raise FaceError("ruyi-roster-client-unavailable")
        def ask(url: str, named: bool) -> tuple[bytes, int]:
            argv = [curl, "--disable", "--silent", "--fail", "--noproxy", "*", "--max-time", str(_DICTATE_ROSTER_SECONDS),
                    "--max-filesize", str(_DICTATE_ROSTER_LIMIT)]
            if named:
                argv += ["--header", "Content-Type: application/json", "--data", "{}", "--write-out", "\n%{http_code}"]
            process = _dictate_spawn(argv + ["--url", url], environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            try:
                output, _ = process.communicate(timeout=_DICTATE_ROSTER_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise FaceError("ruyi-roster-timeout")
            if process.returncode and not (named and process.returncode == 22):
                signal_name = "ruyi-roster-timeout" if process.returncode == 28 else "ruyi-roster-unreachable"
                raise FaceError(signal_name)
            return output, process.returncode

        named_url = seat.removesuffix(_DICTATE_ROSTER_DOOR) + f"/api/v1/{_DICTATE_ROSTER_NOUN}/{_DICTATE_ROSTER_VERB}"
        output, code = ask(named_url, True)
        body, separator, status = output.rpartition(b"\n")
        try:
            roster = json.loads(body) if not code and separator and status == b"200" and len(body) <= _DICTATE_ROSTER_LIMIT else None
        except (ValueError, UnicodeError):
            roster = None
        stop = roster.get("stop") if isinstance(roster, dict) else None
        named_good = (isinstance(roster, dict) and roster.get("schema") == "caduceus.staff.receipt.v1"
                      and isinstance(stop, dict) and stop.get("noun") == _DICTATE_ROSTER_NOUN
                      and stop.get("verb") == _DICTATE_ROSTER_VERB and isinstance(roster.get("staves"), list))
        if not named_good:
            output, _ = ask(seat, False)
            try:
                roster = json.loads(output) if len(output) <= _DICTATE_ROSTER_LIMIT else None
            except (ValueError, UnicodeError):
                roster = None
            if not isinstance(roster, dict):
                raise FaceError("ruyi-roster-malformed")
            schema = roster.get("schema")
            if schema == "caduceus.staff.receipt.v1":
                stop = roster.get("stop")
                matches = (isinstance(stop, dict)
                           and stop.get("noun") == _DICTATE_ROSTER_DOOR.removeprefix("/api/v1/")
                           and stop.get("verb") == "")
            else:
                matches = schema == "caduceus.ruyi.v1"
            if not matches or not isinstance(roster.get("staves"), list):
                raise FaceError("ruyi-roster-malformed")
        if not isinstance(roster, dict) or ("ok" in roster and roster["ok"] is not True):
            raise FaceError("ruyi-roster-malformed")
        # Neither timestamps nor the stored perspective select a service.
        for stave in roster["staves"]:
            if not isinstance(stave, dict):
                raise FaceError("ruyi-roster-malformed")
            services = stave.get("services")
            if services is None:
                continue
            if not isinstance(services, list):
                raise FaceError("ruyi-roster-malformed")
            for service in services:
                if not isinstance(service, dict):
                    raise FaceError("ruyi-roster-malformed")
                if (service.get("kind") != "speech-to-text"
                        or service.get("protocol") != "openai-audio-transcriptions"):
                    continue
                host = stave.get("canonical_name") or stave.get("ipv4")
                port, path, model = service.get("port"), service.get("path"), service.get("model")
                if (not isinstance(host, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host) is None
                        or type(port) is not int or not 0 < port < 65536
                        or not isinstance(path, str) or re.fullmatch(r"/[^\s\x00-\x1f?#]*", path) is None
                        or (model is not None and not isinstance(model, str))):
                    raise FaceError("ruyi-service-malformed")
                return {"endpoint": f"http://{host}:{port}{path}", "model": model, "prompt": _DICTATE_PROMPT}
        raise FaceError("ruyi-speech-service-absent")
    except FaceError as error:
        _dictate_notice(environment, tools, "dialog-warning", "No speech server on this network")
        raise FaceError(
            "face-dictate-speech-server-absent",
            roster_signal=error.signal,
        ) from None


def _dictate_file(path: Path, account: pwd.struct_passwd) -> int:
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW
    try:
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        else:
            if os.geteuid() == 0:
                os.fchown(fd, account.pw_uid, account.pw_gid)
        metadata = os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != account.pw_uid
                or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600):
            os.close(fd)
            raise FaceError("face-dictate-runtime-file-unsafe")
        return fd
    except OSError:
        raise FaceError("face-dictate-runtime-file-unavailable")


def _dictate_spawn(argv: Sequence[str], environment: Mapping[str, str], **kwargs: Any) -> subprocess.Popen:
    # Spawn the program itself, not runuser: the recorded PID must be pw-record.
    account = _owner()
    identity = ({"user": account.pw_uid, "group": account.pw_gid,
                 "extra_groups": os.getgrouplist(OWNER_USER, account.pw_gid)}
                if os.geteuid() == 0 else {})
    try:
        return subprocess.Popen(
            list(argv), env=dict(environment), start_new_session=True, close_fds=True,
            umask=0o077, stderr=subprocess.DEVNULL, **identity, **kwargs,
        )
    except OSError:
        raise FaceError("face-dictate-owner-exec-failed")


def _dictate_identity(pid: int, account: pwd.struct_passwd, recorder: str) -> str | None:
    try:
        proc = Path("/proc") / str(pid)
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] in {"Z", "X"}:
            return None
        if proc.stat().st_uid != account.pw_uid or (proc / "exe").resolve() != Path(recorder).resolve():
            raise FaceError("face-dictate-recorder-identity-mismatch")
        return fields[19]  # /proc stat field 22: starttime, after the parenthesized comm.
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, IndexError, ValueError):
        raise FaceError("face-dictate-recorder-identity-unavailable")


def _dictate_notice(environment: Mapping[str, str], tools: Mapping[str, str], sound: str, message: str) -> None:
    # Status only; the separate success toast carries text, never a staff receipt.
    process = _dictate_spawn(
        [tools["paplay"], f"/usr/share/sounds/freedesktop/stereo/{sound}.oga"],
        environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    )
    process.poll()
    owner_run([tools["notify-send"], "ASR", message], environment, timeout=2)


def _dictate_upload() -> None:
    """Private owner child pipe, not a staff receipt; the parent bounds its entire life."""
    import http.client
    import secrets
    from urllib.parse import urlsplit
    connection = None
    try:
        config = json.load(sys.stdin)
        endpoint = urlsplit(config["endpoint"])
        boundary = "dictate-" + secrets.token_hex(16)
        prefix = b"".join(
            (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n"
             + config[key] + "\r\n").encode("utf-8")
            for key in ("model", "prompt")
            if config[key] is not None
        )
        prefix += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                   f"filename=\"dictate.wav\"\r\nContent-Type: audio/wav\r\n\r\n").encode()
        suffix = f"\r\n--{boundary}--\r\n".encode()
        constructor = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
        connection = constructor(endpoint.hostname, endpoint.port, timeout=_DICTATE_UPLOAD_SECONDS)
        fd = os.open(config["wav"], os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as audio:
            metadata = os.fstat(audio.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid():
                raise ValueError("unsafe audio")
            target = endpoint.path or "/"
            if endpoint.query:
                target += "?" + endpoint.query
            connection.putrequest("POST", target)
            connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            connection.putheader("Content-Length", str(len(prefix) + metadata.st_size + len(suffix)))
            connection.endheaders()
            connection.send(prefix)
            while chunk := audio.read(65536):
                connection.send(chunk)
            connection.send(suffix)
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            print(json.dumps({"signal": "face-dictate-upload-http-failed", "http_status": response.status}))
            return
        raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("response limit")
        result = json.loads(raw)
        text = result.get("text") if isinstance(result, dict) else None
        if not isinstance(text, str) or not text.strip():
            print(json.dumps({"signal": "face-dictate-transcription-empty"}))
            return
        print(json.dumps({"text": text}))
    except (TimeoutError, socket.timeout):
        print(json.dumps({"signal": "face-dictate-upload-timeout"}))
    except Exception:
        print(json.dumps({"signal": "face-dictate-upload-failed"}))
    finally:
        if connection is not None:
            connection.close()


def dictate(_payload: dict[str, Any]) -> Mapping[str, Any]:
    account = _owner()
    runtime = _runtime_dir(account)
    try:
        metadata = runtime.lstat()
    except OSError:
        raise FaceError("face-dictate-runtime-directory-unavailable")
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != account.pw_uid or metadata.st_mode & 0o077:
        raise FaceError("face-dictate-runtime-directory-unsafe")
    environment, _source = owner_session_environment(require_wayland=True)
    socket_path = runtime / ".ydotool_socket"
    try:
        metadata = socket_path.lstat()
        socket_ok = stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid in {0, account.pw_uid}
    except OSError:
        socket_ok = False
    if not socket_ok:
        raise FaceError("face-dictate-ydotool-socket-unavailable", ydotool_socket=str(socket_path))
    environment["YDOTOOL_SOCKET"] = str(socket_path)
    tools = {}
    for name in ("pw-record", "wl-copy", "ydotool", "notify-send", "paplay"):
        utility = shutil.which(name, path=environment["PATH"])
        if utility is None:
            raise FaceError(f"face-dictate-{name}-unavailable")
        tools[name] = utility
    pid_path = runtime / _DICTATE_PID
    # A new idle press must discover before even creating the PID/lock record.
    config = _dictate_speech_server(environment, tools) if not pid_path.exists() else None
    wav = runtime / _DICTATE_WAV
    fd = _dictate_file(pid_path, account)
    try:
        try:
            acquire_fd(fd, blocking=False)
        except LockUnavailable:
            raise FaceError("face-dictate-busy")
        record = os.pread(fd, 128, 0).decode("ascii").strip()
        pid, started = 0, ""
        if record:
            try:
                raw_pid, started = record.split()
                pid = int(raw_pid)
                if pid <= 1 or not started.isdigit():
                    raise ValueError("invalid pid")
            except ValueError:
                raise FaceError("face-dictate-pid-record-invalid")
        current = _dictate_identity(pid, account, tools["pw-record"]) if pid else None
        if current is not None and current != started:
            raise FaceError("face-dictate-recorder-identity-mismatch")
        if current is None:
            if config is None:
                config = _dictate_speech_server(environment, tools)
            audio_fd = _dictate_file(wav, account)
            os.ftruncate(audio_fd, 0)
            os.close(audio_fd)
            process = _dictate_spawn(
                [tools["pw-record"], "--rate", "16000", "--channels", "1", "--format", "s16", str(wav)],
                environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            )
            time.sleep(0.1)
            if process.poll() is not None:
                wav.unlink(missing_ok=True)
                os.ftruncate(fd, 0)
                raise FaceError("face-dictate-recorder-start-failed")
            identity = _dictate_identity(process.pid, account, tools["pw-record"])
            if identity is None:
                process.poll()
                wav.unlink(missing_ok=True)
                os.ftruncate(fd, 0)
                raise FaceError("face-dictate-recorder-start-failed")
            os.ftruncate(fd, 0)
            os.pwrite(fd, f"{process.pid} {identity}\n".encode(), 0)
            _dictate_notice(environment, tools, "message-new-instant", "On — recording")
            return {"state": "recording", "ydotool_socket": str(socket_path)}

        # A pidfd prevents a PID-reuse race between identity check and SIGINT.
        import select
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            os.ftruncate(fd, 0)
            raise FaceError("face-dictate-recorder-exited")
        try:
            if _dictate_identity(pid, account, tools["pw-record"]) != started:
                raise FaceError("face-dictate-recorder-identity-mismatch")
            signal.pidfd_send_signal(pidfd, signal.SIGINT)
            waiter = select.poll()
            waiter.register(pidfd, select.POLLIN)
            if not waiter.poll(_DICTATE_STOP_SECONDS * 1000):
                raise FaceError("face-dictate-recorder-stop-timeout", timeout_seconds=_DICTATE_STOP_SECONDS)
        finally:
            os.close(pidfd)
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass  # Another CLI invocation started it; its parent/init reaps it.
        os.ftruncate(fd, 0)
        try:
            # Re-resolve after stopping; failure also clears the stopped capture.
            config = _dictate_speech_server(environment, tools)
            _dictate_notice(environment, tools, "complete", "Off — transcribing…")
            upload_env = dict(environment, PYTHONDONTWRITEBYTECODE="1",
                              PYTHONPATH=str(Path(__file__).resolve().parents[2]))
            process = _dictate_spawn(
                [sys.executable, "-B", "-c", "from agathodaimon.face._shared import _dictate_upload; _dictate_upload()"],
                upload_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
            try:
                output, _ = process.communicate(
                    json.dumps({**config, "wav": str(wav)}).encode(), timeout=_DICTATE_UPLOAD_SECONDS,
                )
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise FaceError("face-dictate-upload-timeout", timeout_seconds=_DICTATE_UPLOAD_SECONDS)
            try:
                result = json.loads(output)
            except (UnicodeError, ValueError):
                raise FaceError("face-dictate-upload-failed")
            if "signal" in result:
                if result["signal"] == "face-dictate-transcription-empty":
                    _dictate_notice(environment, tools, "dialog-warning", "No transcription returned")
                fields = {"timeout_seconds": _DICTATE_UPLOAD_SECONDS} if result["signal"].endswith("timeout") else {}
                if "http_status" in result:
                    fields["http_status"] = result["http_status"]
                raise FaceError(result["signal"], **fields)
            text = result["text"]
            copy = _dictate_spawn([tools["wl-copy"]], environment,
                                  stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
            try:
                copy.communicate(text.encode("utf-8"), timeout=3)
            except subprocess.TimeoutExpired:
                copy.kill()
                copy.communicate()
                raise FaceError("face-dictate-wl-copy-timeout")
            if copy.returncode != 0:
                raise FaceError("face-dictate-wl-copy-failed")
            pasted = owner_run(
                [tools["ydotool"], "key", "29:1", "42:1", "47:1", "47:0", "42:0", "29:0"],
                environment, timeout=3,
            )
            if pasted.returncode != 0:
                raise FaceError("face-dictate-paste-failed", ydotool_socket=str(socket_path))
            owner_run([tools["notify-send"], "-t", "8000", "ASR — transcribed", text], environment, timeout=2)
            return {"state": "transcribed", "chars": len(text), "ydotool_socket": str(socket_path)}
        finally:
            wav.unlink(missing_ok=True)
    finally:
        os.close(fd)
