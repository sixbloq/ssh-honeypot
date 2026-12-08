"""Fake shell: deterministic, side-effect free command responses."""

from __future__ import annotations

import posixpath
import shlex
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class ShellContext:
    username: str
    hostname: str
    cwd: str
    is_root: bool

    @property
    def home(self) -> str:
        return "/root" if self.is_root else f"/home/{self.username}"


def initial_context(username: str, hostname: str) -> ShellContext:
    is_root = username == "root"
    home = "/root" if is_root else f"/home/{username}"
    return ShellContext(username=username, hostname=hostname, cwd=home, is_root=is_root)


def prompt(context: ShellContext) -> str:
    marker = "#" if context.is_root else "$"
    return f"{context.username}@{context.hostname}:{_display_cwd(context)}{marker} "


def _display_cwd(context: ShellContext) -> str:
    home = context.home
    if context.cwd == home:
        return "~"
    if context.cwd.startswith(home + "/"):
        return "~" + context.cwd[len(home):]
    return context.cwd


_FAKE_DIRS = {
    "/", "/tmp", "/var", "/var/log", "/etc", "/home", "/root", "/usr",
    "/usr/bin", "/opt", "/srv",
}

_OS_RELEASE = (
    'PRETTY_NAME="Ubuntu 24.04.1 LTS"\n'
    'NAME="Ubuntu"\n'
    'VERSION_ID="24.04"\n'
    'VERSION="24.04.1 LTS (Noble Numbat)"\n'
    'ID=ubuntu\n'
)

_BASHRC = (
    "# ~/.bashrc\n"
    "export PS1='\\u@\\h:\\w\\$ '\n"
    "alias ll='ls -alF'\n"
    "alias la='ls -A'\n"
)


def _resolve(target: str, context: ShellContext) -> str:
    if target in ("", "~"):
        return context.home
    if target.startswith("~/"):
        return posixpath.join(context.home, target[2:])
    if not target.startswith("/"):
        return posixpath.normpath(posixpath.join(context.cwd, target))
    return posixpath.normpath(target)


def _exists(path: str, context: ShellContext) -> bool:
    if path in _FAKE_DIRS:
        return True
    if path in {context.home, f"{context.home}/.bashrc", f"{context.home}/notas.txt"}:
        return True
    return path in {"/etc/passwd", "/etc/shadow", "/etc/hostname", "/etc/os-release", "/etc/hosts"}


def _passwd(context: ShellContext) -> str:
    lines = [
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
    ]
    if not context.is_root:
        lines.append(
            f"{context.username}:x:1000:1000:{context.username}:/home/{context.username}:/bin/bash"
        )
    return "\n".join(lines)


def _cat(target: str, context: ShellContext) -> str:
    path = _resolve(target, context)
    if path == "/etc/passwd":
        return _passwd(context)
    if path == "/etc/shadow":
        if context.is_root:
            return "root:$6$rounds=656000$abc123$hashfalso:19700:0:99999:7:::"
        return f"cat: {target}: Permission denied"
    if path == "/etc/hostname":
        return context.hostname
    if path == "/etc/os-release":
        return _OS_RELEASE
    if path == f"{context.home}/.bashrc":
        return _BASHRC
    if path == f"{context.home}/notas.txt":
        return "pendiente: revisar backup\n"
    return f"cat: {target}: No such file or directory"


def _ls(context: ShellContext, args: list[str]) -> str:
    long_format = any(arg.startswith("-") and "l" in arg for arg in args)
    if context.cwd == "/":
        names = ["bin", "boot", "dev", "etc", "home", "lib", "opt", "root", "srv", "tmp", "usr", "var"]
    elif context.cwd == context.home:
        names = [".bashrc", "notas.txt", "server.properties"]
    elif context.cwd == "/etc":
        names = ["hostname", "hosts", "os-release", "passwd", "shadow"]
    else:
        names = []
    if not long_format:
        return "  ".join(names)
    lines = ["total 12"]
    lines += [
        f"-rw-r--r-- 1 {context.username} {context.username} 4096 dic  8 10:00 {name}"
        for name in names
    ]
    return "\n".join(lines)


def _ps() -> str:
    return (
        "    PID TTY          TIME CMD\n"
        "      1 ?        00:00:01 systemd\n"
        "    412 ?        00:00:00 sshd\n"
        "    913 pts/0    00:00:00 bash\n"
        "    980 pts/0    00:00:00 ps"
    )


def run_command(command: str, context: ShellContext) -> tuple[str, ShellContext]:
    """Return (output, new_context) for a command. Never touches the real system."""
    stripped = command.strip()
    if not stripped:
        return "", context
    try:
        parts = shlex.split(stripped)
    except ValueError:
        parts = stripped.split()
    if not parts:
        return "", context
    name, args = parts[0], parts[1:]

    if name == "whoami":
        return context.username, context
    if name == "id":
        if context.is_root:
            return "uid=0(root) gid=0(root) groups=0(root)", context
        return (
            f"uid=1000({context.username}) gid=1000({context.username}) "
            f"groups=1000({context.username}),27(sudo)",
            context,
        )
    if name == "pwd":
        return context.cwd, context
    if name == "hostname":
        return context.hostname, context
    if name == "uname":
        if "-a" in args:
            return (
                f"Linux {context.hostname} 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC "
                "Debian 6.1.76-1 (2024-02-01) x86_64 GNU/Linux",
                context,
            )
        return "Linux", context
    if name == "echo":
        return " ".join(args), context
    if name == "cat":
        if not args:
            return "cat: missing operand", context
        return "\n".join(_cat(target, context) for target in args), context
    if name == "cd":
        target = args[0] if args else "~"
        new_cwd = _resolve(target, context)
        if _exists(new_cwd, context):
            return "", replace(context, cwd=new_cwd)
        return f"bash: cd: {target}: No such file or directory", context
    if name == "ls":
        return _ls(context, args), context
    if name == "ps":
        return _ps(), context
    if name == "free":
        return (
            "               total        used        free      shared  buff/cache   available\n"
            "Mem:           7.7Gi       1.2Gi       5.9Gi        12Mi       0.8Gi       6.3Gi\n"
            "Swap:          2.0Gi          0B       2.0Gi",
            context,
        )
    if name == "df":
        return (
            "Filesystem      Size  Used Avail Use% Mounted on\n"
            "/dev/sda1        40G   12G   26G  32% /",
            context,
        )
    if name in {"wget", "curl"}:
        target = args[-1] if args else ""
        return f"{name}: unable to resolve host address '{target}'", context
    if name == "sudo":
        if context.is_root:
            return run_command(" ".join(args), context)
        return "sudo: a password is required", context
    if name == "clear":
        return "\x1b[H\x1b[2J", context
    if name == "history":
        return "", context
    return f"bash: {name}: command not found", context
