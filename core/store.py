"""Per-network profile storage for the Proxy Gateway agent.

Layout (DECISIONS §7)::

    <root>/networks/<key>.json                  per-network profile
    <root>/networks/corrupt/<key>-<ts>.json     quarantined bad profiles

``root`` defaults to ``%LOCALAPPDATA%\\ProxyGateway`` and is overridable, which
is what tests use.  All writes are atomic (temp file in the destination
directory + :func:`os.replace`), UTF-8, and touch only the profile being
saved — one network can never corrupt another (R3).

A profile that cannot be parsed or validated is *moved* to ``corrupt/`` with a
UTC timestamp and replaced by a blank profile; nothing is silently deleted.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from core.contracts import DomainRecord, NetworkId, NetworkProfile

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_VALID_METHODS = {
    "clean",
    "ip-blackhole",
    "dns-poisoned",
    "sni-reset",
    "sni-drop",
    "unknown",
    "manual",
}


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string with a ``Z`` suffix."""

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_root() -> Path:
    """Return the default storage root (``%LOCALAPPDATA%\\ProxyGateway``)."""

    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "ProxyGateway"
    return Path.home() / "AppData" / "Local" / "ProxyGateway"


def _validate_key(key: str) -> str:
    if not isinstance(key, str) or not _KEY_RE.match(key) or key in {".", ".."}:
        raise ValueError(f"invalid network key: {key!r}")
    return key


def _as_str(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    return value


def _as_opt_str(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string or null")
    return value


def _as_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer")
    return value


# ---------------------------------------------------------------------------
# JSON (de)serialisation
# ---------------------------------------------------------------------------


def network_to_dict(net: NetworkId) -> dict[str, Any]:
    """Serialise a :class:`NetworkId` to a JSON-compatible dict."""

    return {
        "key": net.key,
        "kind": net.kind,
        "ssid": net.ssid,
        "bssid": net.bssid,
        "gateway_mac": net.gateway_mac,
        "subnet": net.subnet,
        "dns": list(net.dns),
    }


def network_from_dict(data: Mapping[str, Any]) -> NetworkId:
    """Deserialise and validate a :class:`NetworkId` dict."""

    if not isinstance(data, Mapping):
        raise ValueError("network must be an object")
    kind = _as_str(data.get("kind"), "network.kind")
    if kind not in ("wifi", "ethernet"):
        raise ValueError(f"unknown network kind: {kind!r}")
    dns_value = data.get("dns", [])
    if not isinstance(dns_value, list) or not all(isinstance(item, str) for item in dns_value):
        raise ValueError("network.dns must be a list of strings")
    return NetworkId(
        key=_validate_key(_as_str(data.get("key"), "network.key")),
        kind=kind,
        ssid=_as_opt_str(data.get("ssid"), "network.ssid"),
        bssid=_as_opt_str(data.get("bssid"), "network.bssid"),
        gateway_mac=_as_opt_str(data.get("gateway_mac"), "network.gateway_mac"),
        subnet=_as_str(data.get("subnet"), "network.subnet"),
        dns=tuple(dns_value),
    )


def domain_to_dict(rec: DomainRecord) -> dict[str, Any]:
    """Serialise a :class:`DomainRecord`."""

    return {
        "blocked": bool(rec.blocked),
        "confidence": float(rec.confidence),
        "method": rec.method,
        "direct_ok": int(rec.direct_ok),
        "direct_fail": int(rec.direct_fail),
        "proxy_ok": int(rec.proxy_ok),
        "proxy_fail": int(rec.proxy_fail),
        "resolved_direct": list(rec.resolved_direct),
        "resolved_proxy": list(rec.resolved_proxy),
        "last_checked": rec.last_checked,
        "ttl": int(rec.ttl),
    }


def domain_from_dict(data: Mapping[str, Any]) -> DomainRecord:
    """Deserialise and validate a :class:`DomainRecord`."""

    if not isinstance(data, Mapping):
        raise ValueError("domain record must be an object")
    blocked = data.get("blocked")
    if not isinstance(blocked, bool):
        raise ValueError("domain.blocked must be a boolean")
    confidence = data.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("domain.confidence must be a number")
    method = _as_str(data.get("method"), "domain.method")
    if method not in _VALID_METHODS:
        raise ValueError(f"unknown method: {method!r}")

    def string_list(name: str) -> list[str]:
        value = data.get(name, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"domain.{name} must be a list of strings")
        return list(value)

    return DomainRecord(
        blocked=blocked,
        confidence=float(confidence),
        method=method,
        direct_ok=_as_int(data.get("direct_ok", 0), "domain.direct_ok"),
        direct_fail=_as_int(data.get("direct_fail", 0), "domain.direct_fail"),
        proxy_ok=_as_int(data.get("proxy_ok", 0), "domain.proxy_ok"),
        proxy_fail=_as_int(data.get("proxy_fail", 0), "domain.proxy_fail"),
        resolved_direct=string_list("resolved_direct"),
        resolved_proxy=string_list("resolved_proxy"),
        last_checked=_as_str(data.get("last_checked", ""), "domain.last_checked"),
        ttl=_as_int(data.get("ttl", 3600), "domain.ttl"),
    )


def profile_to_dict(profile: NetworkProfile) -> dict[str, Any]:
    """Serialise a :class:`NetworkProfile`."""

    return {
        "schema": int(profile.schema),
        "network": network_to_dict(profile.network),
        "label": profile.label,
        "first_seen": profile.first_seen,
        "last_seen": profile.last_seen,
        "whitelist": sorted(profile.whitelist),
        "ip_blackhole": list(profile.ip_blackhole),
        "domains": {host: domain_to_dict(rec) for host, rec in profile.domains.items()},
    }


def profile_from_dict(data: Mapping[str, Any]) -> NetworkProfile:
    """Deserialise and validate a :class:`NetworkProfile`.

    Raises :class:`ValueError` for anything that does not match schema 1; the
    caller quarantines the file in that case.
    """

    if not isinstance(data, Mapping):
        raise ValueError("profile must be an object")
    schema = data.get("schema")
    if schema != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema: {schema!r}")
    network = network_from_dict(data.get("network", {}))
    whitelist = data.get("whitelist", [])
    if not isinstance(whitelist, list) or not all(isinstance(item, str) for item in whitelist):
        raise ValueError("whitelist must be a list of strings")
    ip_blackhole = data.get("ip_blackhole", [])
    if not isinstance(ip_blackhole, list) or not all(
        isinstance(item, str) for item in ip_blackhole
    ):
        raise ValueError("ip_blackhole must be a list of strings")
    domains_value = data.get("domains", {})
    if not isinstance(domains_value, Mapping):
        raise ValueError("domains must be an object")
    domains: dict[str, DomainRecord] = {}
    for host, record in domains_value.items():
        if not isinstance(host, str) or not host:
            raise ValueError("domain host must be a non-empty string")
        domains[host] = domain_from_dict(record)

    return NetworkProfile(
        schema=SCHEMA_VERSION,
        network=network,
        label=_as_str(data.get("label", network.ssid or network.kind), "label"),
        first_seen=_as_str(data.get("first_seen", ""), "first_seen"),
        last_seen=_as_str(data.get("last_seen", ""), "last_seen"),
        domains=domains,
        whitelist=set(whitelist),
        ip_blackhole=list(ip_blackhole),
    )


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------


class Store:
    """File-backed :class:`~core.contracts.Store` implementation.

    Parameters
    ----------
    root:
        Storage root.  Defaults to :func:`default_root`.
    clock:
        Callable returning an ISO-8601 UTC timestamp; injectable for tests.
    """

    def __init__(
        self,
        root: Path | str | None = None,
        *,
        clock: Callable[[], str] | None = None,
    ) -> None:
        self.root = Path(root) if root is not None else default_root()
        self._networks_dir = self.root / "networks"
        self._corrupt_dir = self._networks_dir / "corrupt"
        self._clock = clock or utc_now_iso
        self._lock = threading.RLock()
        self._cache: dict[str, NetworkProfile] = {}

    # -- paths ---------------------------------------------------------

    def _profile_path(self, key: str) -> Path:
        return self._networks_dir / f"{_validate_key(key)}.json"

    def _quarantine(self, key: str, path: Path) -> Path:
        """Move an unusable profile into ``corrupt/`` and return the new path."""

        self._corrupt_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        target = self._corrupt_dir / f"{key}-{stamp}.json"
        counter = 1
        while target.exists():
            target = self._corrupt_dir / f"{key}-{stamp}-{counter}.json"
            counter += 1
        try:
            os.replace(path, target)
        except OSError:
            logger.exception("failed to quarantine %s", path)
            return target
        logger.warning("quarantined corrupt profile %s -> %s", path, target)
        return target

    def _read_profile_file(self, path: Path) -> NetworkProfile:
        data = json.loads(path.read_text(encoding="utf-8"))
        return profile_from_dict(data)

    # -- atomic writes -------------------------------------------------

    def _atomic_write_json(self, path: Path, payload: Mapping[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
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

    # -- protocol ------------------------------------------------------

    def load(self, net: NetworkId) -> NetworkProfile:
        """Load ``net``'s profile, creating a blank one if it is missing.

        Corrupt or invalid files are quarantined and replaced by a blank
        profile.  Loading never inherits another network's rules.
        """

        key = _validate_key(net.key)
        with self._lock:
            if key in self._cache:
                profile = self._cache[key]
                profile.network = net
                return profile

            path = self._profile_path(key)
            if path.exists():
                try:
                    profile = self._read_profile_file(path)
                    if profile.network.key != key:
                        raise ValueError(
                            f"profile key {profile.network.key!r} does not match file {key!r}"
                        )
                except (ValueError, OSError, json.JSONDecodeError) as exc:
                    logger.warning("invalid profile %s: %s", path, exc)
                    self._quarantine(key, path)
                    profile = self._blank_profile(net)
                    self._atomic_write_json(path, profile_to_dict(profile))
            else:
                profile = self._blank_profile(net)
                self._atomic_write_json(path, profile_to_dict(profile))

            profile.network = net
            self._cache[key] = profile
            return profile

    def save(self, profile: NetworkProfile) -> None:
        """Atomically write exactly one profile file."""

        key = _validate_key(profile.network.key)
        with self._lock:
            self._atomic_write_json(self._profile_path(key), profile_to_dict(profile))
            self._cache[key] = profile

    def record(self, net_key: str, host: str, rec: DomainRecord) -> None:
        """Upsert ``host`` in the profile for ``net_key`` and persist it."""

        key = _validate_key(net_key)
        if not host:
            raise ValueError("host must be non-empty")
        with self._lock:
            profile = self._cache.get(key)
            if profile is None:
                path = self._profile_path(key)
                if not path.exists():
                    raise KeyError(f"unknown network profile: {key}")
                try:
                    profile = self._read_profile_file(path)
                except (ValueError, OSError, json.JSONDecodeError) as exc:
                    raise KeyError(f"unknown network profile: {key}") from exc
                if profile.network.key != key:
                    raise KeyError(f"unknown network profile: {key}")
                self._cache[key] = profile
            profile.domains[host] = rec
            profile.last_seen = self._clock()
            self._atomic_write_json(self._profile_path(key), profile_to_dict(profile))

    def forget(self, net_key: str, host: str) -> None:
        """Remove ``host`` from the profile and persist the change."""

        key = _validate_key(net_key)
        with self._lock:
            profile = self._cache.get(key)
            if profile is None:
                path = self._profile_path(key)
                if not path.exists():
                    raise KeyError(f"unknown network profile: {key}")
                profile = self._read_profile_file(path)
                self._cache[key] = profile
            if host in profile.domains:
                del profile.domains[host]
                profile.last_seen = self._clock()
                self._atomic_write_json(self._profile_path(key), profile_to_dict(profile))

    def blocked_hosts(self, net_key: str) -> set[str]:
        """Hosts recorded as blocked and not whitelisted."""

        with self._lock:
            profile = self._get(net_key)
            return {
                host
                for host, rec in profile.domains.items()
                if rec.blocked and host not in profile.whitelist
            }

    def whitelist(self, net_key: str) -> set[str]:
        with self._lock:
            return set(self._get(net_key).whitelist)

    def add_whitelist(self, net_key: str, host: str) -> None:
        with self._lock:
            profile = self._get(net_key)
            if host not in profile.whitelist:
                profile.whitelist.add(host)
                profile.last_seen = self._clock()
                self._atomic_write_json(
                    self._profile_path(net_key), profile_to_dict(profile)
                )

    def remove_whitelist(self, net_key: str, host: str) -> None:
        with self._lock:
            profile = self._get(net_key)
            if host in profile.whitelist:
                profile.whitelist.discard(host)
                profile.last_seen = self._clock()
                self._atomic_write_json(
                    self._profile_path(net_key), profile_to_dict(profile)
                )

    def list_networks(self) -> list[NetworkProfile]:
        """Return every valid profile on disk, sorted by network key."""

        with self._lock:
            profiles: list[NetworkProfile] = []
            if not self._networks_dir.exists():
                return profiles
            for path in sorted(self._networks_dir.glob("*.json")):
                try:
                    profiles.append(self._read_profile_file(path))
                except (ValueError, OSError, json.JSONDecodeError) as exc:
                    logger.warning("skipping invalid profile %s: %s", path, exc)
            profiles.sort(key=lambda profile: profile.network.key)
            return profiles

    # -- helpers -------------------------------------------------------

    def _get(self, net_key: str) -> NetworkProfile:
        key = _validate_key(net_key)
        profile = self._cache.get(key)
        if profile is not None:
            return profile
        path = self._profile_path(key)
        if not path.exists():
            raise KeyError(f"unknown network profile: {key}")
        profile = self._read_profile_file(path)
        self._cache[key] = profile
        return profile

    def _blank_profile(self, net: NetworkId) -> NetworkProfile:
        timestamp = self._clock()
        return NetworkProfile(
            schema=SCHEMA_VERSION,
            network=net,
            label=net.ssid or net.kind,
            first_seen=timestamp,
            last_seen=timestamp,
            domains={},
            whitelist=set(),
            ip_blackhole=[],
        )
