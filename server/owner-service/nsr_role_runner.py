#!/usr/bin/env python3
"""Container entrypoint for the Docker Compose install (one service role per container).

The classic install (`server/setup.sh`) starts each OpenWeave role with fixed
arguments, so the Guard's Node ID and Fabric ID must be known before anything
runs. The Compose install starts *unconfigured* instead: this runner waits until
the browser Setup Portal has written `runtime.json` for its role, then starts
`owner-service-v2` with exactly the arguments and environment recorded there.

- When `runtime.json` changes (the portal re-applied the setup), the service is
  restarted with the new values. The container itself keeps running.
- When the service exits unexpectedly it is restarted with a short backoff.
- `--with-api` (gateway container only) also runs the REST/SSE API + Setup
  Portal in the same network namespace as the Weave tunnel, which is what
  Nest Detect pairing needs.

`runtime.json` schema (written by `nsr_setup.py`):
    {"generation": 3, "argv": ["/usr/local/bin/owner-service-v2", "--role", ...],
     "env": {"WYSE_ADVERTISE_HOST": "192.168.1.50", ...}}
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = Path("/var/lib/nest-guard-controller")
DEFAULT_BINARY = "/usr/local/bin/owner-service-v2"
ENV_LINK = Path("/etc/nest-secure-resurrection.env")
ROLES = ("directory", "pairing", "gateway")
POLL_SEC = 1.0
MAX_BACKOFF_SEC = 30.0


def log(msg: str) -> None:
    sys.stderr.write(f"[nsr-runner] {msg}\n")
    sys.stderr.flush()


def runtime_path(data_dir: Path, role: str) -> Path:
    return data_dir / "owner-service-v2" / role / "runtime.json"


def load_runtime(path: Path) -> dict[str, Any] | None:
    """Return the validated runtime description, or None when absent or malformed."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    argv = raw.get("argv")
    env = raw.get("env") or {}
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        return None
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        return None
    try:
        generation = int(raw.get("generation") or 0)
    except (TypeError, ValueError):
        generation = 0
    return {"generation": generation, "argv": list(argv), "env": dict(env)}


def runtime_signature(runtime: dict[str, Any] | None) -> str:
    """Stable fingerprint of what would be executed; a change means 'restart the service'."""
    if runtime is None:
        return ""
    return json.dumps([runtime["argv"], sorted(runtime["env"].items())], separators=(",", ":"))


class Managed:
    """One supervised child process with restart backoff."""

    def __init__(self, name: str):
        self.name = name
        self.proc: subprocess.Popen[bytes] | None = None
        self.signature = ""
        self.backoff = 1.0
        self.next_start = 0.0
        self.started_at = 0.0

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, argv: list[str], env: dict[str, str], signature: str) -> None:
        full_env = dict(os.environ)
        full_env.update(env)
        try:
            self.proc = subprocess.Popen(argv, env=full_env)
        except OSError as exc:
            log(f"{self.name}: could not start {argv[0]}: {exc}")
            self.proc = None
            self.schedule_retry()
            return
        self.signature = signature
        self.started_at = time.monotonic()
        log(f"{self.name}: started (pid {self.proc.pid})")

    def settle(self) -> None:
        """Forget earlier crashes once the child has stayed up for a minute."""
        if self.running() and time.monotonic() - self.started_at > 60.0:
            self.backoff = 1.0

    def stop(self, grace_sec: float = 8.0, sig: int = signal.SIGTERM) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            if sig == signal.SIGINT:
                self.proc.send_signal(signal.SIGINT)
                try:
                    self.proc.wait(timeout=max(1.0, grace_sec / 2.0))
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=max(1.0, grace_sec / 2.0))
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait()
            else:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=grace_sec)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        self.proc = None

    def schedule_retry(self) -> None:
        self.next_start = time.monotonic() + self.backoff
        self.backoff = min(self.backoff * 2.0, MAX_BACKOFF_SEC)

    def reap(self) -> bool:
        """Return True when the child just exited on its own."""
        if self.proc is not None and self.proc.poll() is not None:
            log(f"{self.name}: exited with code {self.proc.returncode}; restarting in {self.backoff:.0f}s")
            self.proc = None
            self.schedule_retry()
            return True
        return False


def link_env_file(data_dir: Path) -> None:
    """Make the helper scripts' default env path follow the persistent data volume."""
    target = data_dir / "nest-secure-resurrection.env"
    try:
        if ENV_LINK.is_symlink() or ENV_LINK.exists():
            return
        ENV_LINK.symlink_to(target)
    except OSError:
        pass


def _env_truthy(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def api_command() -> list[str]:
    host = (os.environ.get("NSR_API_LISTEN_HOST") or "0.0.0.0").strip()
    port = (os.environ.get("NSR_API_LISTEN_PORT") or "8420").strip()
    return [
        sys.executable,
        str(HERE / "wyse_guard_api.py"),
        "--host", host,
        "--port", port,
    ]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--role", required=True, choices=ROLES)
    p.add_argument("--with-api", action="store_true", help="Also run the REST API + Setup Portal in this container")
    p.add_argument("--data-dir", type=Path, default=Path(os.environ.get("NSR_DATA_DIR") or DEFAULT_DATA_DIR))
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rt_path = runtime_path(args.data_dir, args.role)
    service = Managed(f"{args.role} service")
    api = Managed("api") if args.with_api else None
    stopping = False

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    if api is not None:
        link_env_file(args.data_dir)
        if _env_truthy("NSR_HOMEKIT_ENABLED", False):
            hk_port = (os.environ.get("NSR_HOMEKIT_PORT") or "51826").strip()
            net_mode = (os.environ.get("NSR_NETWORK_MODE") or "bridge").strip().lower()
            log(f"homekit: enabled (port={hk_port}, network_mode={net_mode})")
            if net_mode != "host":
                log("homekit: note — use docker-compose.homekit.yml (network_mode: host) for LAN mDNS discovery")

    announced_waiting = False
    while not stopping:
        now = time.monotonic()

        if api is not None:
            api.reap()
            api.settle()
            if not api.running() and now >= api.next_start:
                api.start(api_command(), {}, "api")

        runtime = load_runtime(rt_path)
        wanted = runtime_signature(runtime)
        service.reap()
        service.settle()
        if runtime is None:
            if service.running():
                log(f"{service.name}: setup was removed; stopping")
                service.stop()
            if not announced_waiting:
                log(f"{args.role}: waiting for setup — open the Setup Portal in a browser to finish installation")
                announced_waiting = True
        else:
            announced_waiting = False
            if service.running() and service.signature != wanted:
                log(f"{service.name}: setup changed; restarting")
                service.stop()
                service.backoff = 1.0
                service.next_start = 0.0
            if not service.running() and now >= service.next_start:
                service.start(runtime["argv"], runtime["env"], wanted)

        time.sleep(POLL_SEC)

    log("stopping")
    service.stop()
    if api is not None:
        # Send SIGINT first so wyse_guard_api.py exits cleanly and stops HomeKit mDNS.
        api.stop(sig=signal.SIGINT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
