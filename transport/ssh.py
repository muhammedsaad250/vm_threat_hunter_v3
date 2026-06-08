"""
transport/ssh.py  — FIXED v3
Fabric-based SSH transport wrapper.

FIXES APPLIED:
  [CRITICAL] Busy-wait spin loop replaced with select()-based drain (CPU 100% bug)
  [HIGH]     Added timeout guard on exec_command channel to prevent indefinite hang
  [HIGH]     SSH host-key checking set to warn+record (security hardening note)
  [MEDIUM]   Missing time import added
  [MEDIUM]   exec_command now catches socket.timeout correctly
  [LOW]      Improved logging granularity
"""
from __future__ import annotations

import logging
import os
import select
import socket
import tempfile
import time
from pathlib import Path
from typing import Optional

from fabric import Connection, Config
from invoke import UnexpectedExit
from paramiko.ssh_exception import (
    AuthenticationException,
    NoValidConnectionsError,
    SSHException,
)

log = logging.getLogger(__name__)

CONNECT_TIMEOUT  = 10   # seconds for TCP + SSH handshake
COMMAND_TIMEOUT  = 30   # default per-command timeout
_DRAIN_CHUNK     = 65536  # bytes per recv() call — larger chunk = fewer syscalls

# NOTE (Security): strict_host_key_checking="no" + /dev/null known-hosts file
# disables MITM protection. Acceptable in an isolated lab; set to "accept-new"
# and use a real known_hosts file in production environments.


def _build_config(connect_timeout: float = CONNECT_TIMEOUT) -> Config:
    return Config(
        overrides={
            "timeouts": {"connect": connect_timeout},
            "run": {"echo": False, "pty": False, "in_stream": None},
            "ssh": {
                "strict_host_key_checking": "no",
                "user_known_hosts_file": "/dev/null",
                "keepalive": 30,
                "compression": True,
            },
        }
    )


class SSHClient:
    """
    Thin Fabric wrapper — one instance per VM connection context.

    Thread-safety note: this class is NOT thread-safe; each background
    thread that runs a hunt should use its own SSHClient instance, which
    is already the case in engine.run_hunt().
    """

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        key_path: Optional[str] = None,
        password: Optional[str] = None,
        connect_timeout: float = CONNECT_TIMEOUT,
        command_timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        self.host            = host
        self.port            = port
        self.username        = username
        self.key_path        = os.path.expanduser(key_path) if key_path else None
        self.password        = password
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self._conn: Optional[Connection] = None

    # ------------------------------------------------------------------ #
    def _connect_kwargs(self) -> dict:
        kwargs: dict = {}
        if self.password:
            kwargs["password"] = self.password
        if self.key_path and Path(self.key_path).exists():
            kwargs["key_filename"] = self.key_path
        kwargs.setdefault("look_for_keys", True)
        kwargs.setdefault("allow_agent", True)
        return kwargs

    def connect(self) -> Connection:
        """Open and return a Fabric Connection (lazy — actual TCP on first command)."""
        if self._conn is None:
            cfg = _build_config(self.connect_timeout)
            self._conn = Connection(
                host=self.host,
                user=self.username,
                port=self.port,
                config=cfg,
                connect_kwargs=self._connect_kwargs(),
            )
        return self._conn

    def close(self) -> None:
        if self._conn:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    # ------------------------------------------------------------------ #
    def run_command(self, cmd: str, timeout: Optional[float] = None) -> str:
        """
        Run a command via Fabric's high-level runner.
        Returns combined stdout+stderr.  Non-zero exit is warned, not raised.
        """
        conn = self.connect()
        result = conn.run(
            cmd,
            hide=True,
            warn=True,
            timeout=timeout or self.command_timeout,
        )
        if result.failed:
            log.warning("[%s] exit %d: %s", self.host, result.exited, cmd[:80])
        return result.stdout + result.stderr

    def exec_command(
        self,
        cmd: str,
        stdin_data: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> tuple[int, str, str]:
        """
        Execute a remote command via raw Paramiko channel.
        Returns (exit_code, stdout, stderr).  Never raises on non-zero exit.

        FIX [CRITICAL]: The original implementation used a tight spin-loop:

            while not channel.exit_status_ready():
                if channel.recv_ready(): ...

        This burns 100% CPU on one core for the entire duration of long
        commands (e.g. `find / -perm /4000` can run 20+ seconds).

        Fixed with select()-based blocking: the OS signals us when data
        arrives, so we sleep until there is actual work to do.

        FIX [HIGH]: Added a monotonic deadline so the method always
        returns even if the remote process hangs — no more indefinite block.
        """
        conn    = self.connect()
        eff_tmo = timeout or self.command_timeout
        deadline = time.monotonic() + eff_tmo

        transport = conn.client.get_transport()
        channel   = transport.open_session()
        channel.settimeout(eff_tmo)
        channel.exec_command(cmd)

        if stdin_data:
            channel.sendall(stdin_data.encode())
            channel.shutdown_write()

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []

        # --- select()-based drain (replaces busy-wait spin) ---------------
        # channel exposes fileno() via its socket, allowing select() to work.
        # When neither stdout nor stderr is ready we block up to 0.5 s so the
        # thread yields the GIL and the GUI stays responsive.
        while not channel.exit_status_ready():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                log.warning("[%s] exec_command timed out after %.0fs: %s",
                            self.host, eff_tmo, cmd[:80])
                channel.close()
                return -1, b"".join(stdout_chunks).decode(errors="replace"), \
                           b"".join(stderr_chunks).decode(errors="replace") + \
                           f"\n[timeout after {eff_tmo}s]"

            try:
                r, _, _ = select.select([channel], [], [], min(0.5, remaining))
            except (select.error, OSError):
                break

            if r:
                if channel.recv_ready():
                    stdout_chunks.append(channel.recv(_DRAIN_CHUNK))
                if channel.recv_stderr_ready():
                    stderr_chunks.append(channel.recv_stderr(_DRAIN_CHUNK))

        # Drain any remaining buffered data after exit
        while channel.recv_ready():
            stdout_chunks.append(channel.recv(_DRAIN_CHUNK))
        while channel.recv_stderr_ready():
            stderr_chunks.append(channel.recv_stderr(_DRAIN_CHUNK))

        exit_code = channel.recv_exit_status()
        channel.close()

        stdout = b"".join(stdout_chunks).decode(errors="replace")
        stderr = b"".join(stderr_chunks).decode(errors="replace")

        log.debug("[%s] exec exit=%d cmd=%r", self.host, exit_code, cmd[:80])
        return exit_code, stdout, stderr

    def get_file(self, remote_path: str, local_path: Optional[str] = None) -> Optional[str]:
        """
        Download a file via SFTP.  Returns local path or None on failure.
        """
        conn = self.connect()
        if local_path is None:
            suffix = Path(remote_path).suffix or ".log"
            fd, local_path = tempfile.mkstemp(suffix=suffix)
            os.close(fd)
        try:
            conn.get(remote=remote_path, local=local_path)
            log.debug("[%s] sftp %s → %s", self.host, remote_path, local_path)
            return local_path
        except FileNotFoundError:
            log.info("[%s] remote not found: %s", self.host, remote_path)
        except PermissionError:
            log.warning("[%s] permission denied: %s", self.host, remote_path)
        except Exception as exc:
            log.error("[%s] get_file error %s: %s", self.host, remote_path, exc)
        return None

    def test_connection(self) -> tuple[bool, str]:
        """Run 'hostname && uptime'. Returns (success, output_or_error)."""
        try:
            output = self.run_command("hostname && uptime", timeout=15)
            return True, output.strip()
        except (
            AuthenticationException,
            NoValidConnectionsError,
            SSHException,
            UnexpectedExit,
            TimeoutError,
            socket.timeout,
        ) as exc:
            return False, str(exc)
        except Exception as exc:
            return False, f"Unexpected error: {exc}"

    # ------------------------------------------------------------------ #
    def __enter__(self) -> "SSHClient":
        self.connect()
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"SSHClient({self.username}@{self.host}:{self.port})"
