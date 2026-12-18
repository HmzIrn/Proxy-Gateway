"""Offline integration checks from the Lane F QA matrix (fakes only).

The live scripts in this folder (``qa_live.py``, ``idle_soak.py``) talk to the
real network and are not collected by pytest.  This module keeps the
offline-testable matrix rows in the regular suite:

* row 10: a hand-corrupted per-network profile is quarantined by the real
  Store while the real EngineImpl still loads the network and starts the
  controller with an empty rule set (no crash).
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from core.config import AppPaths
from core.engine import EngineImpl
from core.ruleset import RuleSetWriter
from core.store import Store
from tests.fakes import CAMPUS_WIFI, FakeDetector, FakeProber, FakeSingBox


class _FakeObserver:
    async def tick(self) -> None:
        return None

    def reset(self) -> None:
        return None


@pytest.fixture
def workdir():
    base = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pg-integration-", dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_corrupt_profile_is_quarantined_and_engine_still_starts(workdir: Path) -> None:
    paths = AppPaths(workdir).ensure()
    corrupt_bytes = "{ this is not valid json — QA row 10"
    profile_path = paths.networks_dir / f"{CAMPUS_WIFI.key}.json"
    profile_path.write_text(corrupt_bytes, encoding="utf-8")

    controller = FakeSingBox()
    engine = EngineImpl(
        FakeDetector(CAMPUS_WIFI),
        Store(workdir),
        FakeProber(),
        RuleSetWriter(workdir / "rules"),
        controller,
        paths=paths,
        observer_factory=_FakeObserver,
    )

    engine.poll_once()

    quarantined = list(paths.corrupt_dir.glob(f"{CAMPUS_WIFI.key}-*.json"))
    assert len(quarantined) == 1
    assert quarantined[0].read_text(encoding="utf-8") == corrupt_bytes
    # A blank replacement profile was written/used and the tunnel started.
    assert Store(workdir).load(CAMPUS_WIFI).domains == {}
    assert controller.started_with == [CAMPUS_WIFI.key]
    assert engine.state != "error"
    rules_payload = json.loads((workdir / "rules" / f"{CAMPUS_WIFI.key}.json").read_text(encoding="utf-8"))
    domains = [
        domain
        for rule in rules_payload.get("rules", [])
        for domain in rule.get("domain_suffix", [])
    ]
    assert domains == []
