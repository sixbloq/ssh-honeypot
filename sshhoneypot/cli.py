"""Command-line entry point for the SSH honeypot."""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

import paramiko

from .events import EventLogger
from .server import Honeypot


def default_host_key_path() -> Path:
    data_home = os.environ.get("XDG_DATA_HOME")
    base = Path(data_home) if data_home else Path.home() / ".local" / "share"
    return base / "ssh-honeypot" / "host_key"


def load_or_create_host_key(path: Path) -> paramiko.RSAKey:
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    path.chmod(0o600)
    return key


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-honeypot",
        description=(
            "Honeypot SSH de baja interacción: captura credenciales y comandos "
            "sin ejecutar nada en el sistema."
        ),
        epilog=(
            "Úsalo solo en sistemas que administres. Expone el puerto indicado a la "
            "red; no lo pongas en un equipo con acceso a datos sensibles."
        ),
    )
    parser.add_argument(
        "--bind", default="0.0.0.0", help="interfaz de escucha (por defecto 0.0.0.0)"
    )
    parser.add_argument(
        "--port", type=int, default=2222, help="puerto de escucha (por defecto 2222)"
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=Path("honeypot-logs"),
        help="carpeta de logs (por defecto honeypot-logs)",
    )
    parser.add_argument(
        "--hostname",
        default="srv-prod-01",
        help="hostname falso mostrado en el shell",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=50,
        help="conexiones concurrentes máximas",
    )
    parser.add_argument(
        "--host-key",
        type=Path,
        default=None,
        help="clave privada del servidor (se genera si no existe)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    host_key = load_or_create_host_key(args.host_key or default_host_key_path())
    logger = EventLogger(args.log_dir)
    honeypot = Honeypot(
        logger=logger,
        host_key=host_key,
        bind_host=args.bind,
        port=args.port,
        hostname=args.hostname,
        max_connections=args.max_connections,
    )
    port = honeypot.start()
    print(f"SSH honeypot escuchando en {args.bind}:{port}")
    print(f"Logs: {logger.text_path} y {logger.jsonl_path}")
    print("Pulsa Ctrl+C para detener.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nDeteniendo...")
    finally:
        honeypot.stop()
    return 0
