"""Shared per-invocation Sway screen reconciliation and supervision."""
import hashlib
import json
import os
import select
import signal
import stat
import subprocess
import time
from pathlib import Path

from agathodaimon._nidus.lock import LockUnavailable, held
from agathodaimon._nidus.unit import systemctl

SWAYMSG = "/usr/bin/swaymsg"
WAYVNC = "/usr/bin/wayvnc"
WAYVNCCTL = "/usr/bin/wayvncctl"
VIRTUAL_OUTPUT = "HEADLESS-1"
SUPERVISE_WAYVNC = False
POLL_SECONDS = 1.0
COMPOSITOR_IPC_FAILURE_GRACE_SECONDS = 15.0


def quoted(value):
    return json.dumps(value, ensure_ascii=False)


def is_headless_output(name):
    return isinstance(name, str) and name.startswith("HEADLESS-")


class ScreenSupervisor:
    VIRTUAL_OUTPUT = VIRTUAL_OUTPUT

    def __init__(self, *, run=subprocess.run):
        self._run = run
        self.error_sink = None
        self.wayvnc_config = os.environ.get("SCREEN_SUPERVISOR_WAYVNC_CONFIG", "/home/hermes/.config/wayvnc/config")
        self.follower = os.environ.get("SCREEN_SUPERVISOR_FOLLOWER", "wayvnc")
        self.wayvnc_process = None
        self.vnc_output = None
        self.sunshine_output = None
        self.last_error = None
        self.managed_disabled_outputs = set()
        self.selected_physical_output = None
        self.selected_virtual_output = None
        self.last_compositor_success = 0.0

    def report_error(self, message):
        if message != self.last_error:
            if self.error_sink is None:
                print("monitor-first screen: " + message, flush=True)
            else:
                self.error_sink(message)
            self.last_error = message


    def sway(self, command):
        return self._run(
            [SWAYMSG, command], check=True, capture_output=True, text=True, timeout=5
        )


    def get_outputs(self):
        result = self._run(
            [SWAYMSG, "-t", "get_outputs", "-r"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        value = json.loads(result.stdout)
        if not isinstance(value, list):
            raise RuntimeError("sway-output-list-invalid")
        return [item for item in value if isinstance(item, dict)]


    def get_workspaces(self):
        result = self._run(
            [SWAYMSG, "-t", "get_workspaces", "-r"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        value = json.loads(result.stdout)
        if not isinstance(value, list):
            raise RuntimeError("sway-workspace-list-invalid")
        return [item for item in value if isinstance(item, dict)]


    def active_names(self, outputs):
        return {
            item.get("name")
            for item in outputs
            if item.get("active") is True and isinstance(item.get("name"), str)
        }


    def ensure_wayvnc(self):
        if not SUPERVISE_WAYVNC:
            return
        if self.wayvnc_process is not None and self.wayvnc_process.poll() is not None:
            code = self.wayvnc_process.returncode
            self.wayvnc_process = None
            self.vnc_output = None
            self.report_error("wayvnc exited; restarting it (status " + str(code) + ")")
        if self.wayvnc_process is None:
            self.wayvnc_process = subprocess.Popen(
                [WAYVNC, "--config", self.wayvnc_config], stdin=subprocess.DEVNULL
            )
            self.report_error("wayvnc started under supervisor")


    def select_vnc_output(self, target):
        if self.vnc_output == target:
            return True
        if SUPERVISE_WAYVNC and (self.wayvnc_process is None or self.wayvnc_process.poll() is not None):
            return False
        try:
            self._run(
                [WAYVNCCTL, "output-set", target],
                check=True,
                capture_output=True,
                text=True,
                timeout=2,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.report_error("wayvncctl output-set " + target + " pending: " + type(exc).__name__)
            return False
        self.vnc_output = target
        self.last_error = None
        return True


    def move_every_workspace_and_focus(self, target):
        workspaces = self.get_workspaces()
        names = []
        for workspace in workspaces:
            name = workspace.get("name")
            if not isinstance(name, str):
                raise RuntimeError("sway-workspace-name-missing")
            names.append(name)
            if workspace.get("output") != target:
                self.sway("workspace " + quoted(name))
                self.sway("move workspace to output " + quoted(target))
        by_name = {
            workspace.get("name"): workspace
            for workspace in self.get_workspaces()
            if isinstance(workspace.get("name"), str)
        }
        if any(by_name.get(name, {}).get("output") != target for name in names):
            self.report_error("workspace migration readback pending for " + target)
            return False
        if target not in self.active_names(self.get_outputs()):
            self.report_error("selected output is no longer active: " + target)
            return False
        focused = any(
            workspace.get("focused") is True and workspace.get("output") == target
            for workspace in by_name.values()
        )
        if not focused:
            self.sway("focus output " + quoted(target))
        final_workspaces = self.get_workspaces()
        final_by_name = {
            workspace.get("name"): workspace
            for workspace in final_workspaces
            if isinstance(workspace.get("name"), str)
        }
        if any(final_by_name.get(name, {}).get("output") != target for name in names):
            self.report_error("workspace migration readback pending for " + target)
            return False
        if final_workspaces and not any(
            workspace.get("focused") is True and workspace.get("output") == target
            for workspace in final_workspaces
        ):
            self.report_error("focus readback pending for " + target)
            return False
        return True


    def physical_outputs(self, outputs):
        return sorted(
            (
                item
                for item in outputs
                if item.get("active") is True
                and isinstance(item.get("name"), str)
                and not is_headless_output(item["name"])
            ),
            key=lambda item: item["name"],
        )


    def headless_names(self, outputs):
        return sorted({item["name"] for item in outputs if is_headless_output(item.get("name"))})


    def preferred_virtual_output(self, outputs):
        names = self.headless_names(outputs)
        active = self.active_names(outputs)
        return next((name for name in names if name in active), names[0] if names else None)


    def reconcile(self):
        self.selected_virtual_output = None
        outputs = self.get_outputs()
        physical = self.physical_outputs(outputs)
        physical_names = {item["name"] for item in physical}
        if self.selected_physical_output not in physical_names:
            self.selected_physical_output = None
        if not physical:
            recoverable = sorted(
                item["name"]
                for item in outputs
                if item.get("name") in self.managed_disabled_outputs
                and item.get("active") is not True
                and not is_headless_output(item.get("name"))
            )
            for candidate in recoverable:
                try:
                    self.sway("output " + quoted(candidate) + " enable")
                    outputs = self.get_outputs()
                    physical = self.physical_outputs(outputs)
                    if physical:
                        break
                except (OSError, subprocess.SubprocessError) as exc:
                    self.report_error("managed physical output re-enable pending: " + type(exc).__name__)
        if physical:
            physical_names = {item["name"] for item in physical}
            if self.selected_physical_output not in physical_names:
                self.selected_physical_output = physical[0]["name"]
            target = self.selected_physical_output
        else:
            self.selected_physical_output = None
            target = self.preferred_virtual_output(outputs)
            if target is None:
                self.sway("create_output")
                outputs = self.get_outputs()
                target = self.preferred_virtual_output(outputs)
            if target is None:
                self.report_error("fallback output did not appear")
                return
            self.selected_virtual_output = target
            if target not in self.active_names(outputs):
                self.sway("output " + quoted(target) + " enable")
                outputs = self.get_outputs()
        if target not in self.active_names(outputs):
            self.report_error("selected output is no longer active: " + target)
            return
        if self.follower == "wayvnc":
            try:
                self.ensure_wayvnc()
                self.select_vnc_output(target)
            except (OSError, subprocess.SubprocessError) as exc:
                self.report_error("WayVNC attempt pending: " + type(exc).__name__)
        # Keep the source alive until workspace placement and focus are verified.
        if not self.move_every_workspace_and_focus(target):
            return
        outputs = self.get_outputs()
        extras = self.headless_names(outputs)
        if physical:
            extras.extend(item["name"] for item in self.physical_outputs(outputs))
        retired = False
        for output in extras:
            if output == target:
                continue
            active = self.active_names(outputs)
            if target not in active:
                self.report_error("selected output disappeared during transition: " + target)
                return
            if is_headless_output(output):
                if output not in self.headless_names(outputs):
                    continue
                self.sway("output " + quoted(output) + " unplug")
            else:
                if output not in active:
                    continue
                self.sway("output " + quoted(output) + " disable")
                self.managed_disabled_outputs.add(output)
            retired = True
            outputs = self.get_outputs()
        if retired and not self.move_every_workspace_and_focus(target):
            return
        if self.follower == "sunshine" and self.sunshine_output != target:
            try:
                # screen/follow wraps this runner to enter the owner session and record argv.
                systemctl(
                    "--user", "restart", "sunshine@screen.service",
                    runner=lambda argv: self._run(
                        argv, check=True, capture_output=True, text=True, timeout=15,
                    ),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                self.report_error("Sunshine restart pending: " + type(exc).__name__)
                return
            self.sunshine_output = target


    def start_subscription(self):
        return subprocess.Popen(
            [SWAYMSG, "-m", "-t", "subscribe", '["output"]'],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )


    def compositor_responding(self):
        try:
            self._run(
                [SWAYMSG, "-t", "get_version", "-r"],
                check=True,
                capture_output=True,
                text=True,
                timeout=2,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        self.last_compositor_success = time.monotonic()
        return True


    def stop_subscription(self, subscriber):
        if subscriber is None:
            return
        if subscriber.poll() is None:
            subscriber.terminate()
            try:
                subscriber.wait(timeout=2)
            except subprocess.TimeoutExpired:
                subscriber.kill()
                subscriber.wait(timeout=2)
        if subscriber.stdout is not None:
            subscriber.stdout.close()


    def stop_wayvnc(self):
        if self.wayvnc_process is None:
            return
        if self.wayvnc_process.poll() is None:
            self.wayvnc_process.terminate()
            try:
                self.wayvnc_process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.wayvnc_process.kill()
                self.wayvnc_process.wait(timeout=2)
        self.wayvnc_process = None
        self.vnc_output = None


    def stop_on_signal(self, _signum, _frame):
        raise SystemExit(0)


    def main(self):
        if self.follower not in ("wayvnc", "sunshine", "none"):
            raise RuntimeError("screen-supervisor-follower-invalid")
        runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
        if not runtime_dir:
            raise RuntimeError("XDG_RUNTIME_DIR-missing")
        sway_socket = os.environ.get("SWAYSOCK")
        if not sway_socket:
            raise RuntimeError("SWAYSOCK-missing")
        runtime = Path(runtime_dir)
        metadata = runtime.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise RuntimeError("screen-supervisor-runtime-directory-unsafe")
        session_key = hashlib.sha256(os.fsencode(sway_socket)).hexdigest()
        lock_path = runtime / ("sway-seat-screen-supervisor-" + session_key + ".lock")
        try:
            with held(lock_path.name, path=lock_path, blocking=False):
                self.supervise(sway_socket)
        except LockUnavailable as error:
            # Only contention is a successful no-op; report other lock failures.
            if error.__context__ is None or isinstance(error.__context__, BlockingIOError):
                return
            raise


    def supervise(self, sway_socket):
        signal.signal(signal.SIGTERM, self.stop_on_signal)
        signal.signal(signal.SIGINT, self.stop_on_signal)
        subscriber = None
        self.last_compositor_success = time.monotonic()
        compositor_seen_response = False
        try:
            while True:
                if compositor_seen_response and not os.path.exists(sway_socket):
                    self.report_error("previously responsive Sway socket disappeared; stopping session helper")
                    break
                if not self.compositor_responding():
                    if compositor_seen_response and not os.path.exists(sway_socket):
                        self.report_error("previously responsive Sway socket disappeared; stopping session helper")
                        break
                    if time.monotonic() - self.last_compositor_success >= COMPOSITOR_IPC_FAILURE_GRACE_SECONDS:
                        self.report_error("Sway compositor IPC stayed unavailable; stopping session helper")
                        break
                    self.stop_subscription(subscriber)
                    subscriber = None
                    time.sleep(POLL_SECONDS)
                    continue
                compositor_seen_response = True
                if subscriber is not None and subscriber.poll() is not None:
                    self.stop_subscription(subscriber)
                    subscriber = None
                if subscriber is None:
                    try:
                        subscriber = self.start_subscription()
                    except OSError as exc:
                        subscriber = None
                        self.report_error("Sway output subscription pending: " + type(exc).__name__)
                try:
                    self.reconcile()
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    self.report_error("reconcile pending: " + type(exc).__name__)
                if subscriber is not None and subscriber.stdout is not None:
                    readable, _, _ = select.select(
                        [subscriber.stdout], [], [], POLL_SECONDS
                    )
                    if readable:
                        if not subscriber.stdout.readline():
                            self.stop_subscription(subscriber)
                            subscriber = None
                            time.sleep(POLL_SECONDS)
                else:
                    time.sleep(POLL_SECONDS)
        finally:
            self.stop_subscription(subscriber)
            self.stop_wayvnc()
