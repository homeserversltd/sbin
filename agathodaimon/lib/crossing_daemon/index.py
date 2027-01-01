"""A bounded local warm-fork staff crossing server."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import pwd
import selectors
import signal
import socket
import stat
import struct
import sys
import syslog
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from threading import current_thread, main_thread

from agathodaimon import _load_trace, cli
from agathodaimon._nidus.receipt_fields import nullable_signal

SCHEMA = 'caduceus.staff.crossing.v1'
REQUEST_LIMIT = 256 * 1024
STDOUT_LIMIT = 1024 * 1024
STDERR_LIMIT = 64 * 1024
GRACE = 0.25
REQUEST_TIMEOUT = 5
SESSION_LIMIT = 64
PIPE_LIMITS = {'stdout': STDOUT_LIMIT, 'stderr': STDERR_LIMIT, 'notice': 4096}
REAP_INTERVAL = 0.02


class MissingField(ValueError):
    pass


def reply(code, out='', err=''):
    return (json.dumps({'schema': SCHEMA, 'exit': code, 'stdout': out, 'stderr': err},
                       ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')


def request_fields(data):
    """Parse top-level values while preserving the envelope's original bytes."""
    text = data.decode('utf-8')
    decoder = json.JSONDecoder()
    i = 0
    def whitespace(pos):
        while pos < len(text) and text[pos] in ' \t\r\n':
            pos += 1
        return pos
    i = whitespace(i)
    if i == len(text) or text[i] != '{':
        raise ValueError('request-object-required')
    i += 1
    fields, raw_envelope = {}, None
    while True:
        i = whitespace(i)
        if i < len(text) and text[i] == '}':
            i += 1
            break
        key, i = decoder.raw_decode(text, i)
        if not isinstance(key, str) or key in fields:
            raise ValueError('request-key-invalid')
        i = whitespace(i)
        if i >= len(text) or text[i] != ':':
            raise ValueError('request-invalid')
        i = whitespace(i + 1)
        start = i
        value, i = decoder.raw_decode(text, i)
        fields[key] = value
        if key == 'envelope':
            raw_envelope = value if isinstance(value, str) else text[start:i]
        i = whitespace(i)
        if i < len(text) and text[i] == ',':
            i = whitespace(i + 1)
            if i >= len(text) or text[i] == '}':
                raise ValueError('request-invalid')
            continue
        if i < len(text) and text[i] == '}':
            i += 1
            break
        raise ValueError('request-invalid')
    if whitespace(i) != len(text):
        raise ValueError('request-invalid')
    for field in ('schema', 'band', 'envelope', 'timeoutMs'):
        if field not in fields:
            raise MissingField(field)
    if fields['schema'] != SCHEMA:
        raise ValueError('crossing-schema-invalid')
    band, envelope, timeout = fields['band'], fields['envelope'], fields['timeoutMs']
    if not isinstance(band, str) or not band or len(band) > 256:
        raise ValueError('crossing-band-invalid')
    if not isinstance(envelope, (dict, str)):
        raise ValueError('crossing-envelope-invalid')
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 600000:
        raise ValueError('crossing-timeout-invalid')
    return band, raw_envelope, timeout


def peer_identity(conn):
    _pid, uid, _gid = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid == 0:
        return uid, 'root'
    for name in ('owner', 'caduceus'):
        try:
            if uid == pwd.getpwnam(name).pw_uid:
                return uid, name
        except KeyError:
            pass
    return uid, 'other'


def set_socket_acl(path):
    """Root plus exactly the named owner and service users, not a shared group."""
    owner = pwd.getpwnam('owner').pw_uid
    service = pwd.getpwnam('caduceus').pw_uid
    if owner == service or 0 in (owner, service):
        raise ValueError('crossing-socket-identities-invalid')
    undefined = 0xffffffff
    entries = [(0x01, 6, undefined)]
    entries += [(0x02, 6, uid) for uid in sorted((owner, service))]
    entries += [(0x04, 0, undefined), (0x10, 6, undefined), (0x20, 0, undefined)]
    acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)
    os.setxattr(path, 'system.posix_acl_access', acl, follow_symlinks=False)


def grant_directory_search(path):
    """Add search for the two peers without broadening other ACL entries."""
    info = os.stat(path, follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode):
        raise OSError('crossing-parent-not-directory')
    accounts = [pwd.getpwnam('owner'), pwd.getpwnam('caduceus')]
    undefined = 0xffffffff
    try:
        raw = os.getxattr(path, 'system.posix_acl_access', follow_symlinks=False)
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        entries = [(1, (info.st_mode >> 6) & 7, undefined),
                   (4, (info.st_mode >> 3) & 7, undefined),
                   (32, info.st_mode & 7, undefined)]
    else:
        if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from('<I', raw)[0] != 2:
            raise ValueError('crossing-directory-acl-invalid')
        entries = [struct.unpack_from('<HHI', raw, offset) for offset in range(4, len(raw), 8)]
    mask = next((perm for tag, perm, _ in entries if tag == 16), (info.st_mode >> 3) & 7)
    original = list(entries)
    # Preserve the old effective permissions before widening the mask for x.
    entries = [(tag, perm & mask if tag in (2, 4, 8) else perm, ident)
               for tag, perm, ident in entries if tag != 16]
    other = next(perm for tag, perm, _ in original if tag == 32)
    for account in accounts:
        if account.pw_uid == info.st_uid:
            entries = [(tag, perm | 1 if tag == 1 else perm, ident) for tag, perm, ident in entries]
            continue
        existing = next((perm & mask for tag, perm, ident in original
                         if tag == 2 and ident == account.pw_uid), None)
        if existing is None:
            groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
            matches = [perm for tag, perm, ident in original
                       if (tag == 4 and info.st_gid in groups) or (tag == 8 and ident in groups)]
            existing = 0
            for perm in matches:
                existing |= perm & mask
            if not matches:
                existing = other
        entries = [(tag, perm, ident) for tag, perm, ident in entries
                   if not (tag == 2 and ident == account.pw_uid)]
        entries.append((2, existing | 1, account.pw_uid))
    entries.append((16, mask | 1, undefined))
    order = {1: 0, 2: 1, 4: 2, 8: 3, 16: 4, 32: 5}
    entries.sort(key=lambda item: (order[item[0]], item[2]))
    value = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)
    os.setxattr(path, 'system.posix_acl_access', value, follow_symlinks=False)


def audit(uid, band, outcome, started, signal_name=None, missing_field=None):
    if not isinstance(band, str) or not band or len(band) > 256 or any(
        c not in 'abcdefghijklmnopqrstuvwxyz0123456789/_.-' for c in band
    ):
        band = 'invalid'
    signal_name = signal_name or ('none' if outcome == 'ok' else outcome)
    missing_field = missing_field or ('none' if outcome == 'ok' else 'unknown')
    msg = (f'who={uid} verb=crossing target={band} outcome={outcome} '
           f'duration_ms={int((time.monotonic()-started)*1000)} '
           f'signal={signal_name} first_missing_field={missing_field}')
    syslog.syslog(syslog.LOG_INFO, msg)


def _close_inherited(keep):
    for name in os.listdir('/proc/self/fd'):
        if name.isdecimal():
            fd = int(name)
            if fd > 2 and fd not in keep:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _child(conn, notice, control, stdout_fd, stderr_fd, identity, band, raw, deadline):
    delivered = False
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.setsid()
        os.dup2(stdout_fd, 1)
        os.dup2(stderr_fd, 2)
        _close_inherited({conn.fileno(), notice, control})
        sys.stdout = os.fdopen(1, 'w', encoding='utf-8', buffering=1, closefd=False)
        sys.stderr = os.fdopen(2, 'w', encoding='utf-8', buffering=1, closefd=False)
        os.environ.clear()
        os.environ.update({'HOME': '/root', 'LOGNAME': 'root', 'USER': 'root',
                           'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                           'SHELL': '/bin/bash'})
        outcome, code, signal_name = 'failed', 1, 'unknown'
        try:
            if identity == 'other':
                outcome, signal_name = 'refused', 'peer-refused'
                raise PermissionError('crossing-peer-refused')
            try:
                result = cli.execute_crossing(band, raw, identity, STDOUT_LIMIT)
                code, admitted = result
            except SystemExit as exc:
                code, admitted = exc.code if isinstance(exc.code, int) else 1, True
            if not admitted:
                outcome, code, signal_name = 'refused', 1, 'band-not-published'
            else:
                outcome = 'ok' if code == 0 else 'failed'
                signal_name = 'none' if code == 0 else 'band-nonzero-exit'
        except cli.CrossingOutputLimit:
            code, outcome, signal_name = 1, 'output-limit', 'output-limit'
            print('crossing-output-limit', file=sys.stderr)
        except BaseException as exc:
            code = 1
            if outcome != 'refused':
                outcome = 'failed'
                known = (OSError, ValueError, TypeError, RuntimeError, ImportError, PermissionError)
                signal_name = type(exc).__name__ if type(exc) in known else 'band-exception'
            print('crossing-child-failed', file=sys.stderr)
        sys.stdout.flush()
        sys.stderr.flush()
        os.close(1)
        os.close(2)
        os.write(notice, json.dumps({'outcome': outcome, 'exit': int(code or 0), 'signal': signal_name}).encode())
        os.close(notice)
        # Only the forked child writes a normal crossing response.  The parent
        # drains bounded OS pipes and sends the resulting wire bytes back here.
        while True:
            chunk = os.read(control, 65536)
            if not chunk:
                break
            conn.settimeout(max(0.001, deadline - time.monotonic()))
            conn.sendall(chunk)
        delivered = True
    except BaseException:
        pass
    finally:
        os._exit(0 if delivered else 1)


def _kill_group(pid, sig):
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass


class _State(Enum):
    READING_REQ = auto()
    DRAINING = auto()
    HANDING_OFF = auto()
    KILLING = auto()
    REAPING = auto()
    REPLYING = auto()


@dataclass(eq=False)
class _Session:
    conn: socket.socket
    uid: int
    identity: str
    started: float
    deadline: float
    state: _State = _State.READING_REQ
    band: str = ''
    pid: int | None = None
    request: bytearray = field(default_factory=bytearray)
    pipes: dict[str, int] = field(default_factory=dict)
    chunks: dict[str, bytearray] = field(default_factory=dict)
    wire: memoryview | None = None
    fallback: bytes | None = None
    handoff_started: bool = False
    stopped_child: bool = False
    outcome: str = 'failed'
    changed: bool = False
    receipt_failed: bool = False
    signal_name: str | None = None
    missing_field: str | None = None


def _require_single_thread():
    # Check kernel tasks, including native threads not registered with Python.
    if current_thread() is not main_thread() or len(os.listdir('/proc/self/task')) != 1:
        raise OSError('crossing-requires-single-main-thread')


class CrossingDaemon:
    def __init__(self, path):
        absolute = os.path.abspath(os.fspath(path))
        self.path = os.path.join(os.path.realpath(os.path.dirname(absolute)), os.path.basename(absolute))
        self._stopping = False
        self._sessions = set()
        self._overflow = None

    def stop(self, *_signal):
        self._stopping = True

    def serve_forever(self):
        _require_single_thread()
        # The abstract guard has kernel lifetime and cannot race another starter.
        with (socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as guard,
              socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server,
              selectors.DefaultSelector() as self._selector):
            guard.bind('\0crossing-' + hashlib.sha256(os.fsencode(self.path)).hexdigest())
            self._prepare_socket_path()
            server.bind(self.path)
            bound = os.lstat(self.path)
            try:
                os.chmod(self.path, 0o600)
                if os.geteuid() == 0:
                    set_socket_acl(self.path)
                _load_trace.warm_schema_seats()
                server.listen(SESSION_LIMIT)
                server.setblocking(False)
                self._listener = server
                self._selector.register(server, selectors.EVENT_READ)
                previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
                try:
                    for sig in previous:
                        signal.signal(sig, self.stop)
                    self._run(server)
                finally:
                    self._unregister(server)
                    try:
                        self._shutdown()
                    finally:
                        for sig, handler in previous.items():
                            signal.signal(sig, handler)
            finally:
                try:
                    current = os.lstat(self.path)
                    if (current.st_dev, current.st_ino) == (bound.st_dev, bound.st_ino):
                        os.unlink(self.path)
                except FileNotFoundError:
                    pass

    def _prepare_socket_path(self):
        parent = Path(self.path).parent
        try:
            parent.mkdir(mode=0o711, parents=True, exist_ok=False)
        except FileExistsError:
            pass
        else:
            # Search the new directory without granting directory listing.
            os.chmod(parent, 0o711)
        if os.geteuid() == 0:
            parent_info = os.stat(parent, follow_symlinks=False)
            if parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
                raise OSError('crossing-parent-not-root-controlled')
            grant_directory_search(parent)
        try:
            existing = os.lstat(self.path)
            if not stat.S_ISSOCK(existing.st_mode):
                raise OSError('crossing-path-not-socket')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.25)
                try:
                    probe.connect(self.path)
                except ConnectionRefusedError:
                    current = os.lstat(self.path)
                    if (current.st_dev, current.st_ino) != (existing.st_dev, existing.st_ino):
                        raise OSError('crossing-path-changed')
                    os.unlink(self.path)
                else:
                    raise OSError('crossing-path-in-use')
        except FileNotFoundError:
            pass

    def _run(self, server):
        while not self._stopping:
            events = self._selector.select(self._tick())
            self._tick()
            for key, _ in events:
                if self._stopping:
                    break
                if key.fileobj is server:
                    if self._overflow is None:
                        self._accept(server)
                    continue
                session, lane = key.data
                # The clock or an earlier ready lane can close this FD.
                if session not in self._sessions and session is not self._overflow:
                    continue
                try:
                    if lane == 'request' and session.state is _State.READING_REQ:
                        self._read_request(session)
                    elif (session.state is _State.DRAINING and lane in PIPE_LIMITS
                          and session.pipes.get(lane) == key.fd):
                        self._drain(session, lane)
                    elif lane == 'control' and session.state is _State.HANDING_OFF:
                        self._write_control(session)
                    elif lane == 'reply' and session.state is _State.REPLYING:
                        self._write_reply(session)
                except BlockingIOError:
                    continue
                except (OSError, ValueError, RecursionError) as exc:
                    self._io_failed(session, exc)

    def _accept(self, server):
        try:
            conn, _ = server.accept()
        except (BlockingIOError, ConnectionAbortedError):
            return
        started = time.monotonic()
        uid = -1
        busy = len(self._sessions) >= SESSION_LIMIT
        try:
            conn.setblocking(False)
            uid, identity = peer_identity(conn)
            session = _Session(conn, uid, identity, started, started + REQUEST_TIMEOUT)
            if busy:
                # One refusal-only slot. Leave further connections in the
                # kernel backlog until the whole small refusal has been sent.
                session.outcome = 'busy'
                self._selector.unregister(server)
                try:
                    self._queue_reply(session, reply(1, err='crossing-busy'))
                except OSError:
                    self._selector.register(server, selectors.EVENT_READ)
                    raise
                self._overflow = session
            else:
                self._selector.register(conn, selectors.EVENT_READ, (session, 'request'))
                self._sessions.add(session)
        except OSError:
            conn.close()
            audit(uid, '', 'busy' if busy else 'failed', started, 'request-io-failed')

    def _read_request(self, session):
        data = session.request
        chunk = session.conn.recv(min(65536, REQUEST_LIMIT + 1 - len(data)))
        if not chunk:
            raise ValueError('crossing-request-incomplete')
        data.extend(chunk)
        if len(data) > REQUEST_LIMIT:
            raise ValueError('crossing-request-limit')
        if b'\n' not in chunk:
            return
        if not chunk.endswith(b'\n') or chunk.count(b'\n') != 1:
            raise ValueError('crossing-request-framing')
        band, raw, timeout = request_fields(data[:-1])
        session.band = band
        session.deadline = time.monotonic() + timeout / 1000
        self._selector.unregister(session.conn)
        session.request.clear()
        self._fork(session, raw)

    def _fork(self, session, raw):
        pairs = []
        try:
            for _ in range(4):
                pairs.append(os.pipe2(os.O_CLOEXEC))
            (out_r, out_w), (err_r, err_w), (notice_r, notice_w), (control_r, control_w) = pairs
            _require_single_thread()
            pid = os.fork()
        except OSError:
            for pair in pairs:
                for fd in pair:
                    os.close(fd)
            raise
        if pid == 0:
            _child(session.conn, notice_w, control_r, out_w, err_w,
                   session.identity, session.band, raw, session.deadline)
        session.pid = pid
        session.state = _State.DRAINING
        session.pipes = {'stdout': out_r, 'stderr': err_r, 'notice': notice_r, 'control': control_w}
        for fd in (out_w, err_w, notice_w, control_r):
            os.close(fd)
        for lane in PIPE_LIMITS:
            session.chunks[lane] = bytearray()
            fd = session.pipes[lane]
            os.set_blocking(fd, False)
            self._selector.register(fd, selectors.EVENT_READ, (session, lane))
        os.set_blocking(control_w, False)

    def _drain(self, session, lane):
        data = session.chunks[lane]
        limit = PIPE_LIMITS[lane]
        chunk = os.read(session.pipes[lane], min(65536, limit + 1 - len(data)))
        if chunk:
            data.extend(chunk)
            if len(data) > limit:
                self._abort(session, 'output-limit', 'crossing-output-limit', grace=True)
            return
        self._close_pipe(session, lane)
        if session.pipes.keys() == {'control'}:
            self._prepare_handoff(session)

    def _prepare_handoff(self, session):
        stdout = session.chunks['stdout']
        stderr = session.chunks['stderr']
        notice = session.chunks['notice']
        if not notice:
            self._abort(session, 'child-died', 'crossing-child-died')
            return
        result = json.loads(notice)
        session.outcome = result['outcome']
        session.signal_name = result['signal']
        try:
            body = json.loads(stdout)
        except (ValueError, RecursionError):
            body = None
        if isinstance(body, dict):
            session.changed = cli._stage_changed(body) is True
            session.receipt_failed = body.get('ok') is False
            found = nullable_signal(body.get("first_missing_signal"))
            if session.outcome == 'failed' and found in (
                'agathodaimon-band-not-published', 'agathodaimon-envelope-invocation-failed',
                'chord-secret-carrier-refused',
            ):
                session.signal_name = found
        session.wire = memoryview(reply(result['exit'], stdout.decode('utf-8', 'replace'),
                                        stderr.decode('utf-8', 'replace')))
        session.chunks.clear()
        session.state = _State.HANDING_OFF
        self._selector.register(session.pipes['control'], selectors.EVENT_WRITE, (session, 'control'))

    def _write_control(self, session):
        n = os.write(session.pipes['control'], session.wire[:65536])
        session.handoff_started = True
        session.wire = session.wire[n:]
        if not session.wire:
            session.wire = None
            self._close_pipe(session, 'control')
            session.state = _State.REAPING

    def _queue_reply(self, session, wire):
        self._unregister(session.conn)
        session.wire = memoryview(wire)
        session.deadline = time.monotonic() + REQUEST_TIMEOUT
        session.state = _State.REPLYING
        self._selector.register(session.conn, selectors.EVENT_WRITE, (session, 'reply'))

    def _write_reply(self, session):
        n = session.conn.send(session.wire)
        session.wire = session.wire[n:]
        if not session.wire:
            self._finish(session)

    def _abort(self, session, outcome, error=None, *, grace=False):
        session.outcome = session.signal_name = outcome
        # Once any wire bytes have reached the child they may be on the socket.
        # Never append a second frame to a stalled or broken child response.
        if error and not session.handoff_started:
            session.fallback = reply(1, err=error)
        session.stopped_child = True
        _kill_group(session.pid, signal.SIGTERM if grace else signal.SIGKILL)
        if grace:
            # Keep the pipes open during grace: TERM-aware stops can unwind
            # without an artificial broken pipe, but we no longer buffer them.
            for fd in session.pipes.values():
                self._unregister(fd)
            session.chunks.clear()
            session.wire = None
            session.state = _State.KILLING
            session.deadline = time.monotonic() + GRACE
        else:
            self._clear_pipes(session)
            session.state = _State.REAPING

    def _io_failed(self, session, exc):
        if session.state is _State.REPLYING:
            self._finish(session)
        elif session.pid is not None:
            self._abort(session, 'response-failed', 'crossing-request-failed')
        else:
            self._request_failed(session, exc)

    def _request_failed(self, session, exc):
        known = {'request-invalid', 'request-object-required', 'request-key-invalid',
                 'crossing-schema-invalid', 'crossing-band-invalid', 'crossing-envelope-invalid',
                 'crossing-timeout-invalid', 'crossing-request-incomplete',
                 'crossing-request-limit', 'crossing-request-framing',
                 'crossing-requires-single-main-thread'}
        if isinstance(exc, MissingField):
            session.signal_name, session.missing_field = 'missing-required-field', str(exc)
        elif isinstance(exc, (json.JSONDecodeError, RecursionError)):
            session.signal_name = 'invalid-json'
        elif isinstance(exc, UnicodeError):
            session.signal_name = 'invalid-utf8'
        elif isinstance(exc, TimeoutError):
            session.signal_name = 'request-timeout'
        elif str(exc) in known:
            session.signal_name = str(exc)
        else:
            session.signal_name = 'request-io-failed'
        session.request.clear()
        self._queue_reply(session, reply(1, err='crossing-request-failed'))

    def _tick(self):
        now = time.monotonic()
        wait = 1.0  # Also bound the latency of a stop signal on an idle listener.
        if self._overflow is not None:
            remaining = self._overflow.deadline - now
            if remaining <= 0:
                self._finish(self._overflow)
            else:
                wait = min(wait, remaining)
        for session in tuple(self._sessions):
            state = session.state
            if state is _State.REAPING and self._reap(session):
                continue
            if now >= session.deadline and not (state is _State.REAPING and session.stopped_child):
                if state is _State.READING_REQ:
                    self._request_failed(session, TimeoutError())
                elif state is _State.REPLYING:
                    self._finish(session)
                    continue
                elif state is _State.KILLING:
                    # Keep the child's PID reserved through the last group signal.
                    _kill_group(session.pid, signal.SIGKILL)
                    self._clear_pipes(session)
                    session.state = _State.REAPING
                else:
                    self._abort(session, 'timeout', 'crossing-timeout', grace=True)
            if session.state is _State.REAPING:
                wait = min(wait, REAP_INTERVAL)
                if session.stopped_child:
                    continue
            wait = min(wait, max(0.0, session.deadline - now))
        return wait

    def _reap(self, session):
        try:
            pid, status = os.waitpid(session.pid, os.WNOHANG)
        except ChildProcessError:
            pid, status = session.pid, None
        if not pid:
            return False
        session.pid = None
        if not session.stopped_child and (status is None or not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0):
            session.outcome = session.signal_name = 'response-failed'
            if not session.handoff_started:
                session.fallback = reply(1, err='crossing-child-died')
        if session.fallback is not None and not self._stopping:
            self._queue_reply(session, session.fallback)
        else:
            self._finish(session)
        return True

    def _unregister(self, fileobj):
        try:
            self._selector.unregister(fileobj)
        except KeyError:
            pass

    def _close_pipe(self, session, lane):
        fd = session.pipes.pop(lane)
        self._unregister(fd)
        os.close(fd)

    def _clear_pipes(self, session):
        for lane in tuple(session.pipes):
            self._close_pipe(session, lane)
        session.chunks.clear()
        session.wire = None

    def _finish(self, session):
        self._unregister(session.conn)
        session.conn.close()
        if session is self._overflow:
            self._overflow = None
            if not self._stopping:
                self._selector.register(self._listener, selectors.EVENT_READ)
        else:
            self._sessions.remove(session)
        if session.outcome != 'ok' or session.changed or session.receipt_failed:
            audit(session.uid, session.band, session.outcome, session.started,
                  session.signal_name, session.missing_field)

    def _shutdown(self):
        self._stopping = True
        if self._overflow is not None:
            self._finish(self._overflow)
        for session in tuple(self._sessions):
            if session.pid is None:
                self._finish(session)
            elif session.state is not _State.KILLING:
                self._abort(session, 'shutdown', grace=True)
        while self._sessions:
            wait = self._tick()
            if self._sessions:
                self._selector.select(wait)
