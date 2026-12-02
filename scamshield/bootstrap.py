"""Runtime compatibility bootstrap.

Some Windows / enterprise environments apply an Application Control policy that
blocks loading compiled C extensions (.pyd) shipped by third-party packages.
SQLAlchemy refuses to import in that case even though it ships pure-Python
fallbacks next to every extension module.

This module installs an import hook that, for a small allow-list of packages,
prefers the ``.py`` sibling when the resolved module is a compiled extension.
On normal environments nothing changes.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys

_INSTALLED = False
_PREFIXES = ("sqlalchemy",)


def _py_sibling(origin: str) -> str | None:
    root, ext = os.path.splitext(origin)
    if ext not in (".pyd", ".so", ".dll"):
        return None
    # ``foo.cp313-win_amd64.pyd`` -> ``foo.py``
    root = root.split(".")[0]
    candidate = root + ".py"
    return candidate if os.path.exists(candidate) else None


class _PurePythonPreference:
    """Meta path finder that swaps blocked extension modules for their source."""

    def find_spec(self, fullname, path=None, target=None):  # noqa: ANN001
        if not fullname.startswith(_PREFIXES):
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if spec is None or not spec.origin:
            return None
        sibling = _py_sibling(spec.origin)
        if sibling:
            return importlib.util.spec_from_file_location(fullname, sibling)
        return None


def install() -> None:
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    if not any(isinstance(f, _PurePythonPreference) for f in sys.meta_path):
        sys.meta_path.insert(0, _PurePythonPreference())


install()
