"""sing-box source rule-set generation (DECISIONS D8).

Each network gets one small JSON file::

    {"version": 1, "rules": [{"domain_suffix": ["steamcommunity.com", ...]}]}

Entries are normalised (trimmed, lower-cased, trailing dot removed), validated,
de-duplicated and sorted so the same blocked set always produces byte-identical
output.  Writes are atomic; a failure never leaves a partially written rule set
that sing-box could load.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Iterable, Mapping

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_MAX_DOMAIN_LEN = 253


def default_rules_root() -> Path:
    """Return ``%LOCALAPPDATA%\\ProxyGateway\\rules`` (or a home fallback)."""

    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "ProxyGateway" / "rules"
    return Path.home() / "AppData" / "Local" / "ProxyGateway" / "rules"


def _validate_key(net_key: str) -> str:
    if (
        not isinstance(net_key, str)
        or not _KEY_RE.match(net_key)
        or net_key in {".", ".."}
    ):
        raise ValueError(f"invalid network key: {net_key!r}")
    return net_key


def normalize_domain(entry: str) -> str | None:
    """Return the canonical domain suffix for ``entry`` or ``None``.

    Rejected: empty values, schemes/ports/paths (``:``, ``/``, ``?``, ``#``,
    ``@``), whitespace, wildcards, non-ASCII names, IP literals, single-label
    names (``com`` would route the entire TLD) and malformed labels.
    """

    if not isinstance(entry, str):
        return None
    value = entry.strip().lower().rstrip(".")
    if not value or len(value) > _MAX_DOMAIN_LEN:
        return None
    if any(char.isspace() for char in value):
        return None
    if any(char in value for char in "/\\:?#@*[]%"):
        return None
    if not value.isascii():
        return None
    labels = value.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not _LABEL_RE.match(label):
            return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return None
    return value


def normalize_domains(blocked: Iterable[str]) -> list[str]:
    """Normalise, validate, de-duplicate and sort a blocked-host collection."""

    seen: set[str] = set()
    for entry in blocked:
        normalized = normalize_domain(entry)
        if normalized is None:
            if isinstance(entry, str) and entry.strip():
                logger.warning("skipping invalid rule-set entry %r", entry)
            continue
        seen.add(normalized)
    return sorted(seen)


class RuleSetWriter:
    """File-backed :class:`~core.contracts.RuleSetWriter`.

    Parameters
    ----------
    root:
        Directory for the generated files.  Defaults to
        :func:`default_rules_root`; tests pass ``tmp_path``.
    """

    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root) if root is not None else default_rules_root()

    def write(self, net_key: str, blocked: set[str]) -> Path:
        """Atomically write ``<root>/<net_key>.json`` and return its path."""

        key = _validate_key(net_key)
        path = self.root / f"{key}.json"
        payload: Mapping[str, object] = {
            "version": SCHEMA_VERSION,
            "rules": [{"domain_suffix": normalize_domains(blocked)}],
        }
        text = json.dumps(payload, ensure_ascii=True, indent=2) + "\n"

        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.root), prefix=f".{path.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return path
