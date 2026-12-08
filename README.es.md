# SSH Honeypot

**Español** | [English](README.md)

[![Tests](https://github.com/sixbloq/ssh-honeypot/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/ssh-honeypot/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Paramiko](https://img.shields.io/badge/ssh-paramiko-informational)
[![License: MIT](https://img.shields.io/badge/licencia-MIT-yellow.svg)](LICENSE)

Honeypot SSH de baja interacción escrito en Python. Acepta cualquier
credencial, le da al atacante un shell falso de Ubuntu y registra cada
credencial y comando en JSONL, **sin ejecutar nada** en el sistema real.

Útil para ver qué llega a tu servidor, recopilar comandos de atacantes y
alimentar un analizador de logs como
[log-sentinel](https://github.com/sixbloq/log-sentinel).

## Características

- **Protocolo SSH real** con Paramiko: captura usuarios, contraseñas,
  huellas de claves públicas y la versión del cliente.
- **Shell falso**: `whoami`, `id`, `uname`, `pwd`, `ls`, `cat`, `cd`, `ps`,
  `free`, `df`, `sudo`, `wget`/`curl` (sin descargar nada) y más.
- **Nunca ejecuta comandos** ni abre conexiones salientes.
- **Logs estructurados**: `events.jsonl` y un `honeypot.log` legible, escritos
  de forma thread-safe.
- **Recursos acotados**: máximo de conexiones concurrentes, un hilo por sesión
  y timeout de handshake.
- **Configurable**: interfaz, puerto, hostname falso, carpeta de logs y clave
  del host (se genera con permisos `0600` si no existe).
- **Tests** incluido uno de integración con un cliente SSH real.

## Instalación

Requiere Python 3.10+.

```bash
git clone https://github.com/sixbloq/ssh-honeypot.git
cd ssh-honeypot
python -m venv .venv
.venv/bin/pip install -e .
```

## Uso

```bash
# Escucha en todas las interfaces, puerto 2222
.venv/bin/ssh-honeypot

# Solo localhost, logs y hostname falso personalizados
.venv/bin/ssh-honeypot --bind 127.0.0.1 --port 2222 \
  --log-dir honeypot-logs --hostname srv-prod-01

# O como módulo
.venv/bin/python -m sshhoneypot --port 2222
```

### Opciones

| Opción | Descripción | Por defecto |
| --- | --- | --- |
| `--bind DIR` | Interfaz de escucha | `0.0.0.0` |
| `--port PUERTO` | Puerto de escucha | `2222` |
| `--log-dir DIR` | Carpeta de logs | `honeypot-logs` |
| `--hostname NOMBRE` | Hostname falso mostrado en el shell | `srv-prod-01` |
| `--max-connections N` | Conexiones concurrentes | `50` |
| `--host-key ARCHIVO` | Clave privada del servidor (se genera si falta) | `~/.local/share/ssh-honeypot/host_key` |

### Ejemplo de eventos (`events.jsonl`)

```json
{"ts": "2026-12-08T09:30:51+00:00", "event": "connect", "src_ip": "203.0.113.9", "src_port": 58156}
{"ts": "2026-12-08T09:30:51+00:00", "event": "client_version", "src_ip": "203.0.113.9", "version": "SSH-2.0-libssh_0.9.6"}
{"ts": "2026-12-08T09:30:51+00:00", "event": "auth", "src_ip": "203.0.113.9", "src_port": 58156, "method": "password", "username": "root", "password": "123456"}
{"ts": "2026-12-08T09:30:51+00:00", "event": "command", "src_ip": "203.0.113.9", "username": "root", "command": "whoami"}
{"ts": "2026-12-08T09:30:52+00:00", "event": "command", "src_ip": "203.0.113.9", "username": "root", "command": "cat /etc/passwd"}
{"ts": "2026-12-08T09:30:52+00:00", "event": "disconnect", "src_ip": "203.0.113.9", "seconds": 0.95}
```

### Qué se captura

| Evento | Campos |
| --- | --- |
| `connect` / `disconnect` | IP y puerto de origen, duración de la sesión |
| `client_version` | Banner del cliente SSH |
| `auth` | Método, usuario, contraseña o huella de clave |
| `command` | Usuario y cada comando escrito |
| `error` / `reject` | Errores de protocolo o límite de conexiones |

## Notas de seguridad

- **Expone un puerto**: úsalo solo en sistemas que administres, idealmente en
  una VM, contenedor o VLAN aislada, y restíngelo con firewall.
- Acepta **todas** las credenciales por diseño; el shell es una simulación.
- Nunca ejecuta comandos, pero registra credenciales escritas por atacantes:
  trata los logs como sensibles y no los publiques sin redactar.
- Ejecútalo como usuario sin privilegios (usa un puerto alto, no necesita root).
- La clave del host se genera localmente y se mantiene privada (`0600`).

## Aviso legal

Úsalo solo en sistemas que te pertenezcan o para los que tengas autorización
escrita. Registra y analiza solo tráfico que te esté permitido.

## Limitaciones

- Baja interacción: no es un servidor SSH real, sin SFTP/SCP, y el shell falso
  solo conoce unos pocos comandos.
- Solo IPv4.
- Sin rate limiting por IP (solo un límite global de conexiones).
- Un hilo por conexión.

## Desarrollo

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Estructura del proyecto:

```
ssh-honeypot/
├── sshhoneypot/
│   ├── server.py    # servidor Paramiko, sesiones y bucle del shell falso
│   ├── shell.py     # respuestas deterministas y sin efectos reales
│   ├── events.py    # logging JSONL + texto thread-safe
│   └── cli.py       # argumentos y arranque
├── tests/
│   ├── test_shell.py
│   ├── test_events.py
│   └── test_server.py
├── requirements.txt
└── pyproject.toml
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
