"""Paramiko-based low-interaction SSH honeypot.

Authentication is always accepted so attackers reveal their next steps.
No command is ever executed: the shell is entirely simulated.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime

import paramiko

from .events import EventLogger
from .shell import ShellContext, initial_context, prompt, run_command

FAKE_VERSION = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"


@dataclass(frozen=True)
class SessionInfo:
    src_ip: str
    src_port: int


class HoneypotServer(paramiko.ServerInterface):
    """Accept every credential and expose a fake session."""

    def __init__(self, session: SessionInfo, logger: EventLogger):
        self.session = session
        self.logger = logger
        self.shell_request = threading.Event()
        self.username: str | None = None
        self.exec_command: str | None = None

    def _log(self, event: str, **fields) -> None:
        self.logger.log(
            event, src_ip=self.session.src_ip, src_port=self.session.src_port, **fields
        )

    def check_auth_password(self, username: str, password: str) -> int:
        self.username = username
        self._log("auth", method="password", username=username, password=password)
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.username = username
        self._log(
            "auth",
            method="publickey",
            username=username,
            fingerprint=key.get_fingerprint().hex(),
        )
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self, channel, term, width, height, pixelwidth, pixelheight, modes
    ) -> bool:
        return True

    def check_channel_shell_request(self, channel) -> bool:
        self.shell_request.set()
        return True

    def check_channel_exec_request(self, channel, command) -> bool:
        self.exec_command = command.decode("utf-8", errors="replace")
        self.shell_request.set()
        return True


class Honeypot:
    """A threaded SSH honeypot listening on a TCP port."""

    def __init__(
        self,
        logger: EventLogger,
        host_key: paramiko.PKey,
        bind_host: str = "0.0.0.0",
        port: int = 2222,
        hostname: str = "srv-prod-01",
        max_connections: int = 50,
    ):
        self.logger = logger
        self.host_key = host_key
        self.bind_host = bind_host
        self.port = port
        self.hostname = hostname
        self.max_connections = max_connections
        self.bound_port: int | None = None

        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._slots = threading.BoundedSemaphore(max_connections)

    def start(self) -> int:
        if self._thread is not None:
            raise RuntimeError("el honeypot ya está iniciado")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.port))
        sock.listen(100)
        sock.settimeout(0.5)
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self._thread = threading.Thread(
            target=self._accept_loop, name="honeypot-accept", daemon=True
        )
        self._thread.start()
        return self.bound_port

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                client, address = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                self.logger.log(
                    "reject", src_ip=address[0], src_port=address[1], reason="max_connections"
                )
                client.close()
                continue
            threading.Thread(
                target=self._handle_client,
                args=(client, address),
                name=f"honeypot-{address[0]}:{address[1]}",
                daemon=True,
            ).start()

    def _handle_client(self, client: socket.socket, address: tuple[str, int]) -> None:
        src_ip, src_port = address[0], address[1]
        started = time.monotonic()
        transport: paramiko.Transport | None = None
        self.logger.log("connect", src_ip=src_ip, src_port=src_port)
        try:
            client.settimeout(20)  # bound the SSH handshake
            transport = paramiko.Transport(client)
            transport.local_version = FAKE_VERSION
            transport.add_server_key(self.host_key)
            session = SessionInfo(src_ip=src_ip, src_port=src_port)
            server = HoneypotServer(session, self.logger)
            transport.start_server(server=server)
            client.settimeout(None)  # blocking reads for the session
            self.logger.log(
                "client_version", src_ip=src_ip, version=transport.remote_version
            )
            channel = transport.accept(timeout=20)
            if channel is None:
                return
            if not server.shell_request.wait(timeout=10):
                return
            if server.exec_command is not None:
                self._run_exec(channel, server, server.exec_command)
            else:
                self._run_shell(channel, server)
        except Exception as error:  # paramiko raises many exception types
            self.logger.log("error", src_ip=src_ip, error=str(error))
        finally:
            if transport is not None:
                transport.close()
            else:
                client.close()
            self.logger.log(
                "disconnect",
                src_ip=src_ip,
                seconds=round(time.monotonic() - started, 2),
            )
            self._slots.release()

    def _banner(self, context: ShellContext) -> bytes:
        last_login = datetime.now().strftime("%a %b %d %H:%M:%S %Y")
        motd = (
            "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.1.0-18-amd64 x86_64)\r\n"
            "\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/pro\r\n"
            "\r\n"
            f"Last login: {last_login} from 10.0.0.1\r\n"
        )
        return motd.encode() + prompt(context).encode()

    def _run_shell(self, channel: paramiko.Channel, server: HoneypotServer) -> None:
        username = server.username or "root"
        context = initial_context(username, self.hostname)
        channel.sendall(self._banner(context))
        buffer = ""
        while not self._stop.is_set():
            try:
                data = channel.recv(1024)
            except Exception:
                break
            if not data:
                break
            buffer += data.decode("utf-8", errors="replace")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                command = line.rstrip("\r")
                if not command.strip():
                    channel.sendall(prompt(context).encode())
                    continue
                self.logger.log(
                    "command",
                    src_ip=server.session.src_ip,
                    username=username,
                    command=command,
                )
                if command.strip().lower() in {"exit", "logout", "quit"}:
                    channel.sendall(b"logout\r\n")
                    return
                output, context = run_command(command, context)
                if output:
                    channel.sendall(
                        output.replace("\n", "\r\n").encode() + b"\r\n"
                    )
                channel.sendall(prompt(context).encode())

    def _run_exec(
        self, channel: paramiko.Channel, server: HoneypotServer, command: str
    ) -> None:
        username = server.username or "root"
        context = initial_context(username, self.hostname)
        self.logger.log(
            "command", src_ip=server.session.src_ip, username=username, command=command
        )
        output, _ = run_command(command, context)
        if output:
            channel.sendall(output.replace("\n", "\r\n").encode() + b"\r\n")
        channel.send_exit_status(0)
        channel.close()
