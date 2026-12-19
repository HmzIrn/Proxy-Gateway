"""App paths, user preferences, DPAPI secrets and the sing-box runtime config builder.

Layout under ``%LOCALAPPDATA%\\ProxyGateway`` (DECISIONS §7)::

    networks/<key>.json        per-network profiles (owned by core.store)
    rules/<key>.json           generated source rule sets (owned by core.ruleset)
    logs/<component>.log       rotating logs (5 x 2 MB)
    config.json                user preferences (ports, fail_closed, log level)
    secrets.json               DPAPI-protected VM credentials
    state.json                 last network key, paused flag, clean-shutdown marker
    sing-box-runtime.json      rendered sing-box client config (contains secrets!)

``secrets.json`` stores only a DPAPI ciphertext blob; no credential ever appears in
plaintext on disk or in logs.  ``client/config.base.json`` is the human-reviewable
template: this module deep-copies it and substitutes ``{{PLACEHOLDER}}`` tokens
structurally (after JSON parsing, so Windows path backslashes are escaped by
``json.dumps`` rather than pasted into raw JSON text).
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import logging
import os
import re
import sys
import tempfile
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from core.contracts import NetworkId  # noqa: F401  (re-exported convenience for callers)

logger = logging.getLogger(__name__)

APP_NAME = "ProxyGateway"
PREFS_SCHEMA = 1
SECRETS_SCHEMA = 1
STATE_SCHEMA = 1

_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z0-9_]+)\}\}")

_CRYPTPROTECT_UI_FORBIDDEN = 0x1
_CRYPTPROTECT_LOCAL_MACHINE = 0x4

_LOG_LEVELS = ("trace", "debug", "info", "warn", "error")
_REQUIRED_SECRET_KEYS = ("ip", "port", "uuid", "public_key", "short_id", "sni")
_LOG_MAX_BYTES = 2 * 1024 * 1024
_LOG_BACKUPS = 5
_logging_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------


def default_root() -> Path:
    """Return ``%LOCALAPPDATA%\\ProxyGateway`` (with a home fallback)."""

    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / APP_NAME
    return Path.home() / "AppData" / "Local" / APP_NAME


def bundle_root() -> Path:
    """Directory holding bundled resources (``client/config.base.json`` etc.)."""

    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent


class AppPaths:
    """Resolved filesystem paths for the app.

    ``root`` is overridable so tests (and portable runs) can point at a temp
    directory instead of ``%LOCALAPPDATA%\\ProxyGateway``.
    """

    def __init__(
        self,
        root: Path | str | None = None,
        *,
        base_config: Path | str | None = None,
        binary: Path | str | None = None,
    ) -> None:
        self.root = Path(root) if root is not None else default_root()
        self._base_config = Path(base_config) if base_config is not None else None
        self._binary = Path(binary) if binary is not None else None

    # -- directories ---------------------------------------------------

    @property
    def networks_dir(self) -> Path:
        return self.root / "networks"

    @property
    def rules_dir(self) -> Path:
        return self.root / "rules"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def corrupt_dir(self) -> Path:
        return self.networks_dir / "corrupt"

    # -- files ---------------------------------------------------------

    @property
    def config_json(self) -> Path:
        return self.root / "config.json"

    @property
    def secrets_json(self) -> Path:
        return self.root / "secrets.json"

    @property
    def state_json(self) -> Path:
        return self.root / "state.json"

    @property
    def singbox_runtime_json(self) -> Path:
        return self.root / "sing-box-runtime.json"

    @property
    def singbox_pid_json(self) -> Path:
        return self.root / "sing-box-runtime.pid"

    def log_file(self, component: str = "agent") -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", component) or "agent"
        return self.logs_dir / f"{safe}.log"

    @property
    def base_config(self) -> Path:
        """Source-of-truth sing-box client template."""

        override = os.environ.get("PROXYGATEWAY_BASE_CONFIG")
        if override:
            return Path(override)
        if self._base_config is not None:
            return self._base_config
        return bundle_root() / "client" / "config.base.json"

    @property
    def singbox_binary(self) -> Path:
        """sing-box executable (bundled under ``client/singbox/``)."""

        override = os.environ.get("PROXYGATEWAY_SINGBOX")
        if override:
            return Path(override)
        if self._binary is not None:
            return self._binary
        if getattr(sys, "frozen", False):
            # PyInstaller onefile extracts bundled binaries into _MEIPASS/singbox.
            bundled = bundle_root() / "singbox" / "sing-box.exe"
            if bundled.exists():
                return bundled
            return Path(sys.executable).parent / "singbox" / "sing-box.exe"
        return bundle_root() / "client" / "singbox" / "sing-box.exe"

    @property
    def wintun_dll(self) -> Path:
        return self.singbox_binary.parent / "wintun.dll"

    # -- helpers -------------------------------------------------------

    def ensure(self) -> "AppPaths":
        """Create the root, networks, rules and logs directories."""

        for directory in (self.root, self.networks_dir, self.rules_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)
        return self


# ---------------------------------------------------------------------------
# Atomic JSON helpers
# ---------------------------------------------------------------------------


def write_json_atomic(path: Path | str, payload: Any) -> Path:
    """Write ``payload`` as UTF-8 JSON via a temp file + ``os.replace``."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def read_json(path: Path | str) -> Any:
    """Read JSON from ``path``; raises ``FileNotFoundError`` when absent."""

    return json.loads(Path(path).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Preferences (config.json)
# ---------------------------------------------------------------------------


class Prefs:
    """User preferences stored in ``config.json``.

    Defaults: mixed_port 1081, clash_port 9090, fail_closed False (fail open),
    log_level "info".
    """

    __slots__ = ("mixed_port", "clash_port", "fail_closed", "log_level")

    def __init__(
        self,
        mixed_port: int = 1081,
        clash_port: int = 9090,
        fail_closed: bool = False,
        log_level: str = "info",
    ) -> None:
        self.mixed_port = _coerce_port(mixed_port, 1081, "mixed_port")
        self.clash_port = _coerce_port(clash_port, 9090, "clash_port")
        self.fail_closed = bool(fail_closed)
        level = str(log_level).strip().lower() if log_level is not None else "info"
        if level == "warning":
            level = "warn"
        self.log_level = level if level in _LOG_LEVELS else "info"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PREFS_SCHEMA,
            "mixed_port": self.mixed_port,
            "clash_port": self.clash_port,
            "fail_closed": self.fail_closed,
            "log_level": self.log_level,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "Prefs":
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            mixed_port=data.get("mixed_port", 1081),
            clash_port=data.get("clash_port", 9090),
            fail_closed=data.get("fail_closed", False) if isinstance(data.get("fail_closed", False), bool) else False,
            log_level=data.get("log_level", "info") if isinstance(data.get("log_level", "info"), str) else "info",
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Prefs) and self.to_dict() == other.to_dict()

    def __repr__(self) -> str:
        return (
            f"Prefs(mixed_port={self.mixed_port}, clash_port={self.clash_port}, "
            f"fail_closed={self.fail_closed}, log_level={self.log_level!r})"
        )


def _coerce_port(value: Any, default: int, name: str) -> int:
    if isinstance(value, bool):
        return default
    try:
        port = int(value)
    except (TypeError, ValueError):
        logger.warning("invalid %s %r; using %d", name, value, default)
        return default
    if not (1 <= port <= 65535):
        logger.warning("%s %d out of range; using %d", name, port, default)
        return default
    return port


def load_prefs(paths: AppPaths | None = None) -> Prefs:
    """Load ``config.json``; missing or corrupt files fall back to defaults."""

    paths = paths or AppPaths()
    path = paths.config_json
    if not path.exists():
        return Prefs()
    try:
        data = read_json(path)
    except (OSError, ValueError) as exc:
        logger.warning("could not read %s (%s); using defaults", path, exc)
        return Prefs()
    if not isinstance(data, Mapping):
        return Prefs()
    return Prefs.from_dict(data)


def save_prefs(paths: AppPaths, prefs: Prefs) -> Path:
    """Atomically persist preferences to ``config.json``."""

    return write_json_atomic(paths.config_json, prefs.to_dict())


# ---------------------------------------------------------------------------
# Application state marker (state.json, owned by engine)
# ---------------------------------------------------------------------------


def load_state(paths: AppPaths) -> dict[str, Any]:
    """Load ``state.json``; returns ``{}`` when missing or unreadable."""

    path = paths.state_json
    if not path.exists():
        return {}
    try:
        data = read_json(path)
    except (OSError, ValueError) as exc:
        logger.warning("could not read %s (%s); starting fresh", path, exc)
        return {}
    return dict(data) if isinstance(data, Mapping) else {}


def save_state(paths: AppPaths, state: Mapping[str, Any]) -> Path:
    payload = dict(state)
    payload.setdefault("schema", STATE_SCHEMA)
    return write_json_atomic(paths.state_json, payload)


# ---------------------------------------------------------------------------
# DPAPI secrets
# ---------------------------------------------------------------------------


class SecretsProtector:
    """Protocol-like base for secret blob protection (tests inject fakes)."""

    def protect(self, data: bytes) -> bytes:  # pragma: no cover - interface
        raise NotImplementedError

    def unprotect(self, data: bytes) -> bytes:  # pragma: no cover - interface
        raise NotImplementedError


def _dpapi_call(data: bytes, *, protect: bool, entropy: bytes | None, flags: int) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only available on Windows")
    if protect:
        description: str | None = "ProxyGateway"
    else:
        description = None

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def make_blob(value: bytes) -> tuple[_Blob, Any]:
        if not value:
            return _Blob(0, None), None
        buf = ctypes.create_string_buffer(value, len(value))
        return _Blob(len(value), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_blob, _in_buf = make_blob(data)
    ent_blob, _ent_buf = make_blob(entropy or b"")
    ent_ptr = ctypes.byref(ent_blob) if entropy else None
    out_blob = _Blob()

    if protect:
        fn = crypt32.CryptProtectData
        fn.argtypes = [
            ctypes.POINTER(_Blob),
            ctypes.c_wchar_p,
            ctypes.POINTER(_Blob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_Blob),
        ]
        fn.restype = ctypes.c_int
        ok = fn(
            ctypes.byref(in_blob),
            description,
            ent_ptr,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
    else:
        fn = crypt32.CryptUnprotectData
        fn.argtypes = [
            ctypes.POINTER(_Blob),
            ctypes.c_void_p,
            ctypes.POINTER(_Blob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_Blob),
        ]
        fn.restype = ctypes.c_int
        ok = fn(
            ctypes.byref(in_blob),
            None,  # ppwszDataDescr (freed manually below)
            ent_ptr,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
    if not ok:
        err = ctypes.get_last_error()
        action = "CryptProtectData" if protect else "CryptUnprotectData"
        raise OSError(err, f"{action} failed (WinError {err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


class DpapiProtector(SecretsProtector):
    """Per-user Windows DPAPI protection via ``crypt32`` (no UI prompt).

    ``scope="machine"`` uses ``CRYPTPROTECT_LOCAL_MACHINE`` instead of the
    default per-user scope.  ``entropy`` adds a second factor to the blob.
    """

    def __init__(self, *, entropy: bytes | None = None, scope: str = "user") -> None:
        if scope not in ("user", "machine"):
            raise ValueError("scope must be 'user' or 'machine'")
        self._entropy = entropy
        self._flags = _CRYPTPROTECT_UI_FORBIDDEN | (
            _CRYPTPROTECT_LOCAL_MACHINE if scope == "machine" else 0
        )

    def protect(self, data: bytes) -> bytes:
        return _dpapi_call(data, protect=True, entropy=self._entropy, flags=self._flags)

    def unprotect(self, data: bytes) -> bytes:
        return _dpapi_call(data, protect=False, entropy=self._entropy, flags=self._flags)


def save_secrets(paths: AppPaths, secrets: Mapping[str, Any], protector: SecretsProtector) -> Path:
    """Encrypt ``secrets`` with ``protector`` and atomically write ``secrets.json``."""

    plain = json.dumps(dict(secrets), ensure_ascii=True, sort_keys=True).encode("utf-8")
    blob = protector.protect(plain)
    payload = {
        "schema": SECRETS_SCHEMA,
        "protector": type(protector).__name__,
        "data": base64.b64encode(blob).decode("ascii"),
    }
    return write_json_atomic(paths.secrets_json, payload)


def load_secrets(paths: AppPaths, protector: SecretsProtector) -> dict[str, Any]:
    """Read and decrypt ``secrets.json``."""

    path = paths.secrets_json
    if not path.exists():
        raise FileNotFoundError(f"secrets file not found: {path}")
    try:
        envelope = read_json(path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"secrets file is not valid JSON: {path}") from exc
    if not isinstance(envelope, Mapping) or envelope.get("schema") != SECRETS_SCHEMA:
        raise ValueError("unsupported secrets file schema")
    data_b64 = envelope.get("data")
    if not isinstance(data_b64, str):
        raise ValueError("secrets file is missing encrypted data")
    try:
        blob = base64.b64decode(data_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("secrets file has invalid base64 data") from exc
    plain = protector.unprotect(blob)
    try:
        result = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("decrypted secrets are not valid JSON") from exc
    if not isinstance(result, dict):
        raise ValueError("decrypted secrets must be a JSON object")
    return result


# ---------------------------------------------------------------------------
# Credentials import
# ---------------------------------------------------------------------------


def _normalize_cred_key(key: str) -> str:
    normalized = key.strip().lower().replace("-", "_").replace(" ", "_")
    if normalized in ("sing_box_version", "singbox_version", "sing_box"):
        return "singbox_version"
    if normalized == "publickey":
        return "public_key"
    if normalized == "shortid":
        return "short_id"
    if normalized == "fingerprint":
        return "utls_fingerprint"
    return normalized


def parse_credentials_text(text: str) -> dict[str, str]:
    """Parse ``key=value`` lines from credentials text.

    Handles a UTF-8 BOM, non-ASCII comments and blank lines.  Only key names
    (never values) appear in error messages.
    """

    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        raw_key, raw_value = line.split("=", 1)
        key = _normalize_cred_key(raw_key)
        value = raw_value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def parse_credentials_file(path: Path | str) -> dict[str, Any]:
    """Read, validate and normalise a ``credentials.txt`` file.

    Returns a dict containing ``ip``, ``port`` (int), ``uuid``, ``public_key``,
    ``short_id``, ``sni`` plus defaults for ``flow``, ``utls_fingerprint``,
    ``security``, ``protocol``.  Raises ``ValueError`` (naming only the
    offending key) when a required key is missing or invalid.
    """

    credentials_path = Path(path)
    text = credentials_path.read_text(encoding="utf-8-sig", errors="replace")
    raw = parse_credentials_text(text)

    missing = [key for key in _REQUIRED_SECRET_KEYS if not raw.get(key)]
    if missing:
        raise ValueError(f"credentials file is missing required keys: {', '.join(missing)}")

    port_text = raw["port"]
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("credentials key 'port' is not an integer") from exc
    if not (1 <= port <= 65535):
        raise ValueError("credentials key 'port' is out of range")

    ip = raw["ip"].strip()
    if not ip or any(ch.isspace() for ch in ip):
        raise ValueError("credentials key 'ip' is not a valid address")

    result: dict[str, Any] = {
        "protocol": raw.get("protocol") or "vless",
        "transport": raw.get("transport") or "tcp",
        "flow": raw.get("flow") or "xtls-rprx-vision",
        "security": raw.get("security") or "reality",
        "utls_fingerprint": raw.get("utls_fingerprint") or "chrome",
        "ip": ip,
        "port": port,
        "uuid": raw["uuid"],
        "public_key": raw["public_key"],
        "short_id": raw["short_id"],
        "sni": raw["sni"],
        "singbox_version": raw.get("singbox_version") or "",
    }
    return result


def import_credentials(
    credentials_path: Path | str,
    paths: AppPaths,
    protector: SecretsProtector,
) -> dict[str, Any]:
    """Import VM credentials and write DPAPI-protected ``secrets.json``.

    Generates and persists a random Clash API secret if one does not exist.
    Returns the stored secrets dict (never log it wholesale).
    """

    creds = parse_credentials_file(credentials_path)
    paths.ensure()
    creds["clash_secret"] = creds.get("clash_secret") or os.urandom(16).hex()
    save_secrets(paths, creds, protector)
    logger.info(
        "imported VM credentials for %s:%s (sni=%s) into %s",
        creds["ip"],
        creds["port"],
        creds["sni"],
        paths.secrets_json,
    )
    return creds


def ensure_clash_secret(paths: AppPaths, secrets: dict[str, Any], protector: SecretsProtector) -> str:
    """Return the Clash API secret, generating and persisting it if absent."""

    secret = secrets.get("clash_secret")
    if isinstance(secret, str) and secret:
        return secret
    secret = os.urandom(16).hex()
    secrets["clash_secret"] = secret
    try:
        save_secrets(paths, secrets, protector)
    except Exception:  # pragma: no cover - best effort persistence
        logger.exception("could not persist generated clash secret")
    return secret


def summarize_secrets(secrets: Mapping[str, Any]) -> dict[str, Any]:
    """Non-secret summary safe to print or display (no UUID, keys, short_id)."""

    return {
        "ip": secrets.get("ip"),
        "port": secrets.get("port"),
        "sni": secrets.get("sni"),
        "flow": secrets.get("flow", "xtls-rprx-vision"),
        "utls_fingerprint": secrets.get("utls_fingerprint", "chrome"),
        "security": secrets.get("security", "reality"),
        "singbox_version": secrets.get("singbox_version") or secrets.get("sing_box_version", ""),
        "has_uuid": bool(secrets.get("uuid")),
        "has_public_key": bool(secrets.get("public_key")),
        "has_short_id": bool(secrets.get("short_id")),
        "has_clash_secret": bool(secrets.get("clash_secret")),
    }


# ---------------------------------------------------------------------------
# Server settings (tray dialog / manual entry, no credentials.txt needed)
# ---------------------------------------------------------------------------

SERVER_FIELDS = (
    "ip",
    "port",
    "uuid",
    "public_key",
    "short_id",
    "sni",
    "flow",
    "utls_fingerprint",
    "security",
    "protocol",
    "transport",
)

_SERVER_DEFAULTS = {
    "flow": "xtls-rprx-vision",
    "utls_fingerprint": "chrome",
    "security": "reality",
    "protocol": "vless",
    "transport": "tcp",
}
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SHORT_ID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")


def validate_server_settings(
    values: Mapping[str, Any], *, allow_blank_secrets: bool = False
) -> dict[str, Any]:
    """Validate and normalise server settings entered in the tray dialog.

    Returns a dict with ``ip``, ``port`` (int), ``uuid``, ``public_key``,
    ``short_id``, ``sni`` and the optional fields (``flow``,
    ``utls_fingerprint``, ``security``, ``protocol``, ``transport``) filled with
    their defaults.  Raises ``ValueError`` with a message suitable for a dialog.

    With ``allow_blank_secrets=True`` empty ``uuid`` / ``public_key`` /
    ``short_id`` / ``sni`` are accepted as "keep the stored value" (used by the
    tray before :class:`core.server.ServerSettingsManager` merges them).
    """

    if not isinstance(values, Mapping):
        raise ValueError("server settings must be a mapping")

    def required(name: str, label: str, allow_blank: bool = False) -> str:
        raw = values.get(name)
        text = str(raw).strip() if raw is not None else ""
        if not text:
            if allow_blank:
                return ""
            raise ValueError(f"{label} is required")
        if any(ch.isspace() for ch in text):
            raise ValueError(f"{label} must not contain spaces")
        return text

    ip = required("ip", "Server address")
    if "://" in ip or "/" in ip or ":" in ip and not _is_ipv6_literal(ip):
        raise ValueError("Server address must be an IP or hostname, not a URL")

    try:
        port = int(str(values.get("port", "")).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError("Port must be a number between 1 and 65535") from exc
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535")

    uuid = required("uuid", "UUID", allow_blank_secrets)
    if uuid and not _UUID_RE.match(uuid):
        raise ValueError("UUID must look like xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")

    public_key = required("public_key", "Public key", allow_blank_secrets)
    if public_key and len(public_key) < 16:
        raise ValueError("Public key looks too short")

    short_id = str(values.get("short_id") or "").strip()
    if short_id and not _SHORT_ID_RE.match(short_id):
        raise ValueError("Short ID must be 0-16 hexadecimal characters")

    sni = required("sni", "SNI", allow_blank_secrets)
    if sni and (len(sni) > 253 or "." not in sni):
        raise ValueError("SNI must be a hostname such as www.microsoft.com")

    result: dict[str, Any] = {
        "ip": ip,
        "port": port,
        "uuid": uuid,
        "public_key": public_key,
        "short_id": short_id,
        "sni": sni,
    }
    for key, default in _SERVER_DEFAULTS.items():
        raw = values.get(key)
        text = str(raw).strip() if raw is not None else ""
        result[key] = text or default
    if values.get("singbox_version"):
        result["singbox_version"] = str(values["singbox_version"])
    return result


def _is_ipv6_literal(text: str) -> bool:
    import ipaddress

    try:
        ipaddress.IPv6Address(text)
        return True
    except ValueError:
        return False


def merge_server_settings(
    existing: Mapping[str, Any], updates: Mapping[str, Any]
) -> dict[str, Any]:
    """Return ``existing`` with validated server fields replaced, secrets kept.

    ``clash_secret`` (and any other non-server key) is preserved so changing the
    target server never invalidates the local Clash API secret.
    """

    merged = dict(existing)
    merged.update(validate_server_settings(updates))
    return merged


# ---------------------------------------------------------------------------
# Runtime sing-box config builder
# ---------------------------------------------------------------------------


def load_base_config(paths: AppPaths) -> dict[str, Any]:
    """Load and return ``client/config.base.json`` (must be a JSON object)."""

    path = paths.base_config
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"base config must be a JSON object: {path}")
    return data


def _validate_net_key(net_key: str) -> str:
    if not isinstance(net_key, str) or not _KEY_RE.match(net_key) or net_key in {".", ".."}:
        raise ValueError(f"invalid network key: {net_key!r}")
    return net_key


def _render_placeholders(value: Any, mapping: Mapping[str, Any]) -> Any:
    if isinstance(value, dict):
        return {key: _render_placeholders(item, mapping) for key, item in value.items()}
    if isinstance(value, list):
        return [_render_placeholders(item, mapping) for item in value]
    if isinstance(value, str):
        exact = _PLACEHOLDER_RE.fullmatch(value)
        if exact is not None:
            name = exact.group(1)
            if name not in mapping:
                raise ValueError(f"unknown config placeholder: {{{{{name}}}}}")
            return mapping[name]

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in mapping:
                raise ValueError(f"unknown config placeholder: {{{{{name}}}}}")
            return str(mapping[name])

        return _PLACEHOLDER_RE.sub(replace, value)
    return value


def build_runtime_config(
    base: Mapping[str, Any],
    secrets: Mapping[str, Any],
    net_key: str,
    rules_path: Path | str,
    prefs: Prefs,
    clash_secret: str,
) -> dict[str, Any]:
    """Render the sing-box client config from the base template.

    Substitution is structural (parsed JSON object in, dict out) so paths with
    backslashes are correctly JSON-escaped by the eventual ``json.dumps``.
    Raises ``KeyError``/``ValueError`` if required secrets or placeholders are
    missing.  Never logs secret values.
    """

    _validate_net_key(net_key)
    for required in _REQUIRED_SECRET_KEYS:
        if required not in secrets or secrets[required] in (None, ""):
            raise KeyError(f"missing secret: {required}")
    if not isinstance(clash_secret, str) or not clash_secret:
        raise ValueError("clash_secret must be a non-empty string")

    mapping: dict[str, Any] = {
        "VM_IP": str(secrets["ip"]),
        "VM_PORT": int(secrets["port"]),
        "UUID": str(secrets["uuid"]),
        "FLOW": str(secrets.get("flow") or "xtls-rprx-vision"),
        "SNI": str(secrets["sni"]),
        "UTLS_FINGERPRINT": str(secrets.get("utls_fingerprint") or "chrome"),
        "PUBLIC_KEY": str(secrets["public_key"]),
        "SHORT_ID": str(secrets["short_id"]),
        "RULES_PATH": str(rules_path),
        "MIXED_PORT": int(prefs.mixed_port),
        "CLASH_PORT": int(prefs.clash_port),
        "CLASH_SECRET": str(clash_secret),
        "LOG_LEVEL": str(prefs.log_level),
    }
    rendered = _render_placeholders(dict(base), mapping)
    if not isinstance(rendered, dict):
        raise ValueError("rendered config is not an object")
    return rendered


def write_runtime_config(paths: AppPaths, config: Mapping[str, Any]) -> Path:
    """Atomically write the rendered runtime config (contains secrets; keep out of logs)."""

    return write_json_atomic(paths.singbox_runtime_json, dict(config))


def make_config_writer(
    paths: AppPaths,
    base: Mapping[str, Any] | None,
    secrets: Mapping[str, Any],
    prefs: Prefs,
    *,
    clash_secret: str | None = None,
    rules_root: Path | str | None = None,
) -> Callable[[str], Path]:
    """Build the ``config_writer(net_key) -> Path`` used by the supervisor.

    The writer rewrites ``sing-box-runtime.json`` atomically for each network
    key, pointing ``route.rule_set[blocked].path`` at ``rules/<key>.json``.
    """

    base_config = dict(base) if base is not None else load_base_config(paths)
    secret = clash_secret or secrets.get("clash_secret")
    if not isinstance(secret, str) or not secret:
        raise ValueError("clash_secret is required to build the runtime config")
    rule_dir = Path(rules_root) if rules_root is not None else paths.rules_dir

    def write(net_key: str) -> Path:
        rules_path = rule_dir / f"{_validate_net_key(net_key)}.json"
        rendered = build_runtime_config(base_config, secrets, net_key, rules_path, prefs, secret)
        return write_runtime_config(paths, rendered)

    return write


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


def setup_logging(
    paths: AppPaths | None = None,
    component: str = "agent",
    *,
    level: str | int | None = None,
    console: bool = False,
) -> logging.Logger:
    """Configure a rotating file handler (5 x 2 MB) for ``component``.

    Idempotent: calling it twice does not duplicate handlers.  Returns the
    component logger.  ``PROXYGATEWAY_LOG_DIR`` overrides the log directory
    (handy for tests).
    """

    paths = paths or AppPaths()
    log_dir_env = os.environ.get("PROXYGATEWAY_LOG_DIR")
    log_dir = Path(log_dir_env) if log_dir_env else paths.logs_dir
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / paths.log_file(component).name

    root = logging.getLogger()
    with _logging_lock:
        resolved_level = _resolve_log_level(level)
        if root.level == logging.NOTSET or root.level > resolved_level:
            root.setLevel(resolved_level)

        target = str(log_path.resolve())
        already = any(
            isinstance(handler, RotatingFileHandler)
            and getattr(handler, "baseFilename", None) == target
            for handler in root.handlers
        )
        formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        if not already:
            file_handler = RotatingFileHandler(
                log_path, maxBytes=_LOG_MAX_BYTES, backupCount=_LOG_BACKUPS, encoding="utf-8"
            )
            file_handler.setFormatter(formatter)
            file_handler.setLevel(resolved_level)
            root.addHandler(file_handler)
            if console and not any(
                type(handler) is logging.StreamHandler for handler in root.handlers
            ):
                stream_handler = logging.StreamHandler()
                stream_handler.setFormatter(formatter)
                stream_handler.setLevel(resolved_level)
                root.addHandler(stream_handler)
    return logging.getLogger(component)


def _resolve_log_level(level: str | int | None) -> int:
    if isinstance(level, int):
        return level
    if level is None:
        return logging.INFO
    name = str(level).strip().lower()
    if name == "warning":
        name = "warn"
    return {
        "trace": logging.DEBUG,
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warn": logging.WARNING,
        "error": logging.ERROR,
    }.get(name, logging.INFO)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m core.config",
        description="Proxy Gateway configuration and secrets helper",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    import_cmd = sub.add_parser(
        "import", help="import VM credentials into DPAPI-protected secrets.json"
    )
    import_cmd.add_argument("credentials_path", help="path to deploy/vm/credentials.txt")
    import_cmd.add_argument("--root", default=None, help="override storage root (default LOCALAPPDATA)")

    show_cmd = sub.add_parser("show", help="show non-secret summary of stored secrets")
    show_cmd.add_argument("--root", default=None, help="override storage root (default LOCALAPPDATA)")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    protector: SecretsProtector | None = None,
    paths: AppPaths | None = None,
) -> int:
    """CLI entry point.  Prints only non-secret fields (never UUID/keys/secret)."""

    parser = _build_cli_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    resolved_paths = paths or AppPaths(getattr(args, "root", None))
    resolved_protector = protector or DpapiProtector()

    try:
        if args.command == "import":
            creds = import_credentials(args.credentials_path, resolved_paths, resolved_protector)
            summary = summarize_secrets(creds)
            print(
                "imported VM credentials: "
                f"ip={summary['ip']} port={summary['port']} sni={summary['sni']} "
                f"flow={summary['flow']} fingerprint={summary['utls_fingerprint']} "
                f"security={summary['security']} sing-box={summary['singbox_version'] or 'unknown'}"
            )
            print(f"stored encrypted secrets at {resolved_paths.secrets_json}")
            return 0
        if args.command == "show":
            stored = load_secrets(resolved_paths, resolved_protector)
            summary = summarize_secrets(stored)
            for key, value in summary.items():
                print(f"{key}={value}")
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
