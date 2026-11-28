"""Logo shown when a scan starts (stderr, so it never pollutes piped output)."""
from __future__ import annotations

from . import __version__

AUTHOR = "Virk7-08"
ART = r"""
  _   _      _   ____
 | \ | | ___| |_/ ___|  ___ __ _ _ __
 |  \| |/ _ \ __\___ \ / __/ _` | '_ \
 | |\  |  __/ |_ ___) | (_| (_| | | | |
 |_| \_|\___|\__|____/ \___\__,_|_| |_|
"""


def logo(color: bool = False) -> str:
    tag = f"  network scanner  |  ports . CVE . risk . recon      v{__version__}  by {AUTHOR}"
    if color:
        return f"\033[1;36m{ART}\033[0m\033[2m{tag}\033[0m\n"
    return f"{ART}{tag}\n"
