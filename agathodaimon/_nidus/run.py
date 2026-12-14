from __future__ import annotations

import os
import signal
import subprocess
from typing import IO, Literal, Mapping, Sequence, overload

_CAPTURE_STDERR = object()

@overload
def run(
    command: Sequence[str], *, timeout: float | None = 30,
    input: str | None = None, stdin: int | IO[str] | IO[bytes] | None = None,
    env: Mapping[str, str] | Mapping[bytes, bytes] | None = None,
    encoding: str | None = None, errors: str | None = None,
    kill_group: bool = False, discard_stdout: bool = False,
    discard_stderr: bool = False, text: Literal[True] = True, check: bool = False,
    pass_fds: Sequence[int] = (), user: str | int | None = None,
    group: str | int | None = None, extra_groups: Sequence[str | int] | None = None,
    cwd: str | os.PathLike[str] | None = None, stdout=None, stderr=_CAPTURE_STDERR,
) -> subprocess.CompletedProcess[str]: ...


@overload
def run(
    command: Sequence[str], *, timeout: float | None = 30,
    input: bytes | None = None, stdin: int | IO[str] | IO[bytes] | None = None,
    env: Mapping[str, str] | Mapping[bytes, bytes] | None = None,
    encoding: str | None = None, errors: str | None = None,
    kill_group: bool = False, discard_stdout: bool = False,
    discard_stderr: bool = False, text: Literal[False], check: bool = False,
    pass_fds: Sequence[int] = (), user: str | int | None = None,
    group: str | int | None = None, extra_groups: Sequence[str | int] | None = None,
    cwd: str | os.PathLike[str] | None = None, stdout=None, stderr=_CAPTURE_STDERR,
) -> subprocess.CompletedProcess[bytes]: ...


@overload
def run(
    command: Sequence[str], *, timeout: float | None = 30,
    input: str | bytes | None = None, stdin: int | IO[str] | IO[bytes] | None = None,
    env: Mapping[str, str] | Mapping[bytes, bytes] | None = None,
    encoding: str | None = None, errors: str | None = None,
    kill_group: bool = False, discard_stdout: bool = False,
    discard_stderr: bool = False, text: bool, check: bool = False,
    pass_fds: Sequence[int] = (), user: str | int | None = None,
    group: str | int | None = None, extra_groups: Sequence[str | int] | None = None,
    cwd: str | os.PathLike[str] | None = None, stdout=None, stderr=_CAPTURE_STDERR,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]: ...


def run(
    command: Sequence[str],
    *,
    timeout: float | None = 30,
    input: str | bytes | None = None,
    stdin: int | IO[str] | IO[bytes] | None = None,
    env: Mapping[str, str] | Mapping[bytes, bytes] | None = None,
    encoding: str | None = None,
    errors: str | None = None,
    kill_group: bool = False,
    discard_stdout: bool = False,
    discard_stderr: bool = False,
    text: bool = True,
    check: bool = False,
    pass_fds: Sequence[int] = (),
    user: str | int | None = None,
    group: str | int | None = None,
    extra_groups: Sequence[str | int] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    stdout=None,
    stderr=_CAPTURE_STDERR,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    """Capture streams as text by default; optionally discard, use bytes or check."""
    if not text and (encoding is not None or errors is not None):
        raise ValueError("encoding and errors cannot be used in bytes mode")
    if stdout is not None and discard_stdout:
        raise ValueError("stdout and discard_stdout cannot both be used")
    if stderr is not _CAPTURE_STDERR and discard_stderr:
        raise ValueError("stderr and discard_stderr cannot both be used")
    options = _process_options(pass_fds, user, group, extra_groups, cwd)
    argv = list(command)
    stdout_target = stdout if stdout is not None else (subprocess.DEVNULL if discard_stdout else subprocess.PIPE)
    stderr_target = stderr if stderr is not _CAPTURE_STDERR else (subprocess.DEVNULL if discard_stderr else subprocess.PIPE)
    if not kill_group:
        return subprocess.run(
            argv, stdout=stdout_target, stderr=stderr_target, text=text,
            timeout=timeout, check=check, input=input, stdin=stdin, env=env,
            encoding=encoding, errors=errors,
            **options,
        )

    if input is not None:
        if stdin is not None:
            raise ValueError("stdin and input arguments may not both be used.")
        stdin = subprocess.PIPE

    with subprocess.Popen(
        argv, stdin=stdin, stdout=stdout_target, stderr=stderr_target,
        text=text, env=env, encoding=encoding, errors=errors, start_new_session=True,
        **options,
    ) as process:
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except BaseException:
            # The leader may have exited while a descendant still holds a pipe.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        if check and process.returncode:
            raise subprocess.CalledProcessError(process.returncode, argv, output=stdout, stderr=stderr)
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def _process_options(pass_fds, user, group, extra_groups, cwd):
    options = {}
    if pass_fds:
        options["pass_fds"] = pass_fds
    if user is not None:
        options["user"] = user
    if group is not None:
        options["group"] = group
    if extra_groups is not None:
        options["extra_groups"] = extra_groups
    if cwd is not None:
        options["cwd"] = cwd
    return options


def popen(
    command: Sequence[str], *, stdin=None, stdout=subprocess.PIPE,
    stderr=subprocess.PIPE, env=None, text: bool = False,
    encoding: str | None = None, errors: str | None = None,
    pass_fds: Sequence[int] = (), user: str | int | None = None,
    group: str | int | None = None, extra_groups: Sequence[str | int] | None = None,
    cwd: str | os.PathLike[str] | None = None, start_new_session: bool = False,
    preexec_fn=None,
) -> subprocess.Popen:
    """Start a process with caller-owned streaming pipes."""
    if not text and (encoding is not None or errors is not None):
        raise ValueError("encoding and errors cannot be used in bytes mode")
    options = _process_options(pass_fds, user, group, extra_groups, cwd)
    if start_new_session:
        options["start_new_session"] = True
    if preexec_fn is not None:
        options["preexec_fn"] = preexec_fn
    return subprocess.Popen(
        list(command), stdin=stdin, stdout=stdout, stderr=stderr, env=env,
        text=text, encoding=encoding, errors=errors, **options,
    )
