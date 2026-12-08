"""Sentinel Sandbox catalogue: agent identities, resource classifications and the tool-to-resource map.

Read from ``$SENTINEL_CATALOG_DIR`` (judges mount their own copy read-only), else from an installed
``sentinel_sandbox`` package, else ``./catalog``. Every file is re-read when its modification time changes,
so a reclassification or a newly onboarded agent applies to the next call without a restart.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

import yaml

from ..policy.model import Sensitivity

_cache: dict[Path, tuple[int, dict]] = {}
_lock = threading.Lock()


def catalog_dir() -> Path:
    env = os.environ.get("SENTINEL_CATALOG_DIR")
    if env:
        return Path(env)
    try:  # development: the sandbox package installed next to us
        from sentinel_sandbox.catalog import CATALOG_DIR  # type: ignore[import-not-found]

        return Path(CATALOG_DIR)
    except ImportError:
        return Path("catalog")


def load(name: str) -> dict:
    """Load agents.yaml, resources.yaml or tools.yaml, re-reading it if it changed on disk."""
    path = catalog_dir() / f"{name}.yaml"
    mtime = path.stat().st_mtime_ns
    with _lock:
        cached = _cache.get(path)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    with _lock:
        _cache[path] = (mtime, data)
    return data


class SentinelCatalogue:
    """Typed view over resources.yaml."""

    def _resources(self) -> dict[str, Any]:
        try:
            return load("resources").get("resources") or {}
        except FileNotFoundError:
            return {}

    def _egress(self) -> dict[str, Any]:
        try:
            return load("resources").get("egress") or {}
        except FileNotFoundError:
            return {}

    def entry(self, resource: str) -> dict[str, Any] | None:
        return self._resources().get(resource)

    def classification(self, resource: str, default: Sensitivity) -> tuple[Sensitivity, str]:
        """(sensitivity, where it came from). Unknown and runtime-created resources get the policy default."""
        e = self.entry(resource)
        if e and e.get("classification"):
            try:
                return Sensitivity.parse(e["classification"]), "catalogue"
            except KeyError:
                pass
        if resource in self._egress():
            return Sensitivity.public, "egress"  # egress points hold no data of their own
        return default, "default"

    def external(self, resource: str) -> bool:
        """Does the resource hold text written by outsiders? (A hint: unflagged resources can carry it too.)"""
        e = self.entry(resource)
        if e is not None:
            return bool(e.get("contains_external_content"))
        return resource == "egress.web"  # fetched pages are external content

    def agents(self) -> dict[str, Any]:
        try:
            return load("agents") or {}
        except FileNotFoundError:
            return {}
