"""Product folder under %ProgramData% / %APPDATA%."""
from __future__ import annotations

import os

PRODUCT_DIR = "NovaHub"


def product_dir(root: str) -> str:
    return os.path.join(root, PRODUCT_DIR)
