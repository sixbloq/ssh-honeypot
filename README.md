# SSH Honeypot

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/ssh-honeypot/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/ssh-honeypot/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Paramiko](https://img.shields.io/badge/ssh-paramiko-informational)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A low-interaction SSH honeypot in Python. It accepts any credentials, gives
the attacker a fake Ubuntu shell and records every credential and command as
JSONL, **without executing anything** on the real system.

Useful to see what hits your server, collect attacker commands and feed a log
analyzer such as [log-sentinel](https://github.com/sixbloq/log-sentinel).

## Features

- **Real SSH protocol** via Paramiko: captures usernames, passwords, public-key
  fingerprints and the client version.
- **Fake shell**: `whoami`, `id`, `uname`, `pwd`, `ls`, `cat`, `cd`, `ps`,
  `free`, `df`, `sudo`, `wget`/`curl` (never fetch anything) and more.
- **Never executes commands** and opens no outbound connections.
- **Structured logs**: `events.jsonl` plus a human-readable `honeypot.log`,
  written in a thread-safe way.
- **Bounded resources**: max concurrent connections, one thread per session and
  a handshake timeout.
- **Configurable**: bind address, port, fake hostname, log directory and host
  key (generated with `0600` permissions if missing).
- **Tests** including an integration test with a real SSH client.

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/sixbloq/ssh-honeypot.git
cd ssh-honeypot
python -m venv .venv
.venv/bin/pip install -e .
```

## Usage

```bash
# Listen on every interface, port 2222
.venv/bin/ssh-honeypot

# Only localhost, custom logs and fake hostname
.venv/bin/ssh-honeypot --bind 127.0.0.1 --port 2222 \
  --log-dir honeypot-logs --hostname srv-prod-01

# Or as a module
.venv/bin/python -m sshhoneypot --port 2222
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--bind ADDR` | Listen interface | `0.0.0.0` |
| `--port PORT` | Listen port | `2222` |
| `--log-dir DIR` | Log directory | `honeypot-logs` |
| `--hostname NAME` | Fake hostname shown in the shell | `srv-prod-01` |
| `--max-connections N` | Concurrent connections | `50` |
| `--host-key FILE` | Server private key (generated if missing) | `~/.local/share/ssh-honeypot/host_key` |

### Sample events (`events.jsonl`)

```json
{"ts": "2026-12-08T09:30:51+00:00", "event": "connect", "src_ip": "203.0.113.9", "src_port": 58156}
{"ts": "2026-12-08T09:30:51+00:00", "event": "client_version", "src_ip": "203.0.113.9", "version": "SSH-2.0-libssh_0.9.6"}
{"ts": "2026-12-08T09:30:51+00:00", "event": "auth", "src_ip": "203.0.113.9", "src_port": 58156, "method": "password", "username": "root", "password": "123456"}
{"ts": "2026-12-08T09:30:51+00:00", "event": "command", "src_ip": "203.0.113.9", "username": "root", "command": "whoami"}
{"ts": "2026-12-08T09:30:52+00:00", "event": "command", "src_ip": "203.0.113.9", "username": "root", "command": "cat /etc/passwd"}
{"ts": "2026-12-08T09:30:52+00:00", "event": "disconnect", "src_ip": "203.0.113.9", "seconds": 0.95}
```

### What gets captured

| Event | Fields |
| --- | --- |
| `connect` / `disconnect` | source IP and port, session duration |
| `client_version` | SSH client banner |
| `auth` | method, username, password or key fingerprint |
| `command` | username and every command typed |
| `error` / `reject` | protocol errors or connection limit |

## Security notes

- It **exposes a port**: run it only on systems you administer, ideally in an
  isolated VM, container or VLAN, and restrict it with a firewall.
- It accepts **every** login by design; the shell is a simulation.
- It never executes commands, but it does log credentials typed by attackers:
  treat the logs as sensitive and do not publish them unredacted.
- Run it as an unprivileged user (it uses a high port, no root needed).
- The host key is generated locally and kept private (`0600`).

## Legal notice

Use it only on systems you own or have written authorization for. Record and
analyze only traffic you are allowed to.

## Limitations

- Low interaction: not a real SSH server, no SFTP/SCP, and the fake shell only
  knows a handful of commands.
- IPv4 only.
- No per-IP rate limiting (only a global connection cap).
- One thread per connection.

## Development

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Project layout:

```
ssh-honeypot/
├── sshhoneypot/
│   ├── server.py    # Paramiko server, sessions and fake shell loop
│   ├── shell.py     # deterministic, side-effect free command responses
│   ├── events.py    # thread-safe JSONL + text logging
│   └── cli.py       # arguments and startup
├── tests/
│   ├── test_shell.py
│   ├── test_events.py
│   └── test_server.py
├── requirements.txt
└── pyproject.toml
```

## License

MIT. See [LICENSE](LICENSE).
