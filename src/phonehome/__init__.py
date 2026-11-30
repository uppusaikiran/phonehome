"""phonehome: catch malware calling home in network logs."""

from phonehome.events import Event, read
from phonehome.hunt import Finding, hunt

__all__ = ["Event", "Finding", "hunt", "read"]
__version__ = "2.0.0"
