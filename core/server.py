"""Change the target VM server from the tray without hand-editing files.

``ServerSettingsManager`` owns the DPAPI round-trip:

* ``current()`` returns only **non-secret** values for prefilling the dialog
  (address, port, SNI, flow, uTLS fingerprint).  UUID / Reality public key /
  short ID are never sent back to the UI; blank dialog fields keep them.
* ``apply(values)`` validates the dialog input, merges it over the stored
  secrets, re-encrypts ``secrets.json`` and invokes ``on_apply(secrets)`` so the
  caller can rebuild the runtime config and restart sing-box.

The module never logs secret values and never writes plaintext credentials.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Mapping

from core.config import (
    AppPaths,
    SecretsProtector,
    ensure_clash_secret,
    load_secrets,
    merge_server_settings,
    save_secrets,
    summarize_secrets,
)

logger = logging.getLogger(__name__)

__all__ = ["ServerSettingsManager"]

#: Fields the dialog may leave blank to keep the stored value.
_KEEP_IF_BLANK = ("uuid", "public_key", "short_id")


class ServerSettingsManager:
    """Read, validate and persist target-server settings (DPAPI at rest)."""

    def __init__(
        self,
        paths: AppPaths,
        protector: SecretsProtector,
        *,
        on_apply: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.paths = paths
        self.protector = protector
        self._on_apply = on_apply

    # -- read ---------------------------------------------------------------

    def load(self) -> dict[str, Any]:
        """Return stored secrets, or ``{}`` when nothing has been imported."""

        try:
            return load_secrets(self.paths, self.protector)
        except FileNotFoundError:
            return {}

    def current(self) -> dict[str, Any]:
        """Non-secret values for the dialog (blank means "keep stored")."""

        secrets = self.load()
        if not secrets:
            return {}
        return {
            "ip": str(secrets.get("ip") or ""),
            "port": str(secrets.get("port") or ""),
            "sni": str(secrets.get("sni") or ""),
            "flow": str(secrets.get("flow") or ""),
            "utls_fingerprint": str(secrets.get("utls_fingerprint") or ""),
            # Deliberately blank: the dialog replaces these only when typed.
            "uuid": "",
            "public_key": "",
            "short_id": "",
        }

    # -- write --------------------------------------------------------------

    def apply(self, values: Mapping[str, Any]) -> dict[str, Any]:
        """Validate, persist and activate new server settings.

        Raises ``ValueError`` with a user-facing message when the input is not
        valid, or when the existing ``secrets.json`` cannot be decrypted.
        Returns a non-secret summary of the applied settings.
        """

        existing = self.load()
        candidate: dict[str, Any] = dict(values)
        for key in _KEEP_IF_BLANK:
            text = str(candidate.get(key) or "").strip()
            if not text:
                candidate[key] = existing.get(key, "")
        if not str(candidate.get("sni") or "").strip():
            candidate["sni"] = existing.get("sni", "www.microsoft.com")

        merged = merge_server_settings(existing, candidate)
        secret = ensure_clash_secret(self.paths, merged, self.protector)
        merged["clash_secret"] = secret
        save_secrets(self.paths, merged, self.protector)
        logger.info(
            "target server updated to %s:%s (sni=%s)",
            merged.get("ip"),
            merged.get("port"),
            merged.get("sni"),
        )

        if self._on_apply is not None:
            self._on_apply(merged)
        return summarize_secrets(merged)

    # -- diagnostics --------------------------------------------------------

    def describe(self) -> str:
        """One-line non-secret description for the tray status/tooltip."""

        secrets = self.load()
        if not secrets:
            return "no server configured"
        ip = secrets.get("ip") or "?"
        port = secrets.get("port") or "?"
        return f"{ip}:{port}"

    def secrets_path(self) -> Path:
        return self.paths.secrets_json
