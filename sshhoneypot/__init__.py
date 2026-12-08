"""SSH honeypot: capture attacker credentials and commands safely."""

from .events import EventLogger
from .server import Honeypot
from .shell import initial_context, run_command

__version__ = "0.1.0"
__all__ = ["EventLogger", "Honeypot", "initial_context", "run_command", "__version__"]
