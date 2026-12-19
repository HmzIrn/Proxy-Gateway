"""Offline tests for :mod:`core.observer` (no sockets, no real sleeping)."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

import pytest

from core.contracts import ConnSnapshot, DomainRecord
from core.observer import Observer
from core.prober import ProbeOutcome, Prober
from tests.fakes import (
    CAMPUS_WIFI,
    FakeProber,
    FakeRuleSetWriter,
    FakeSingBox,
    FakeStore,
)

KEY = CAMPUS_WIFI.key


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class Clock:
    """Deterministic clock returning aware UTC datetimes."""

    def __init__(self, start: str = "2026-12-17T00:00:10Z") -> None:
        self._now = _dt(start)

    def __call__(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> datetime:
        self._now = self._now + timedelta(seconds=seconds)
        return self._now


class Harness:
    """Bundle of fakes plus an Observer wired to them."""

    def __init__(
        self,
        *,
        start: str = "2026-12-17T00:00:10Z",
        key: str | None = KEY,
        prober=None,
        **options,
    ) -> None:
        self.clock = Clock(start)
        self.store = FakeStore()
        self.prober = prober if prober is not None else FakeProber()
        self.ruleset = FakeRuleSetWriter()
        self.controller = FakeSingBox()
        self.key = key
        self.obs = Observer(
            self.store,
            self.prober,
            self.ruleset,
            self.controller,
            current_key=lambda: self.key,
            clock=self.clock,
            **options,
        )
        self.store.load(CAMPUS_WIFI)

    def set_conns(self, *snapshots: ConnSnapshot) -> None:
        self.controller.conns = list(snapshots)

    def domains(self) -> dict[str, DomainRecord]:
        return self.store.profiles[KEY].domains


def conn(
    cid: str,
    host: str | None,
    *,
    chains=("direct",),
    download: int = 0,
    upload: int = 100,
    started: str = "2026-12-17T00:00:05Z",
    process: str | None = "chrome.exe",
) -> ConnSnapshot:
    return ConnSnapshot(
        id=cid,
        host=host,
        chains=list(chains),
        download=download,
        upload=upload,
        started=started,
        process=process,
    )


def control() -> ConnSnapshot:
    return conn(
        "ctrl",
        "example.com",
        download=200_000,
        upload=900,
        started="2026-12-17T00:00:00Z",
    )


async def cycle(h: Harness, before, after, *, advance: float = 1.0) -> tuple[list[str], list[str]]:
    """Track ``before`` on one tick, then vanish to ``after`` on the next."""

    h.set_conns(*before)
    first = await h.obs.tick()
    h.clock.advance(advance)
    h.set_conns(*after)
    return first, await h.obs.tick()


class ScriptedTransport:
    """Scripted probe transport for the real :class:`core.prober.Prober`."""

    def __init__(
        self,
        *,
        direct: str = "timeout",
        proxy: str = "ok",
        direct_ips: tuple[str, ...] = (),
        proxy_ips: tuple[str, ...] = ("203.0.113.10",),
    ) -> None:
        self.direct = direct
        self.proxy = proxy
        self.direct_ips = direct_ips
        self.proxy_ips = proxy_ips
        self.calls: list[tuple[str, str]] = []

    async def probe_direct(self, host: str) -> ProbeOutcome:
        self.calls.append(("direct", host))
        return ProbeOutcome(
            self.direct,
            12 if self.direct == "ok" else None,
            self.direct_ips if self.direct == "ok" else (),
        )

    async def probe_proxy(self, host: str) -> ProbeOutcome:
        self.calls.append(("proxy", host))
        return ProbeOutcome(
            self.proxy,
            40 if self.proxy == "ok" else None,
            self.proxy_ips if self.proxy == "ok" else (),
        )


# ---------------------------------------------------------------------------
# Learning
# ---------------------------------------------------------------------------


async def test_blocked_connection_is_learned(caplog) -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "steamcommunity.com", download=0, upload=120)
    ctrl = control()
    h.set_conns(blocked, ctrl)

    with caplog.at_level(logging.INFO, logger="core.observer"):
        assert await h.obs.tick() == []
        assert h.prober.calls == []
        h.clock.advance(1)
        h.set_conns(ctrl)
        learned = await h.obs.tick()

    assert learned == ["steamcommunity.com"]
    assert h.prober.calls == ["steamcommunity.com"]

    record = h.domains()["steamcommunity.com"]
    assert record.blocked is True
    assert record.method == "sni-drop"
    assert record.direct_fail == 1
    assert record.proxy_ok == 1
    assert record.confidence == pytest.approx(2 / 3)

    assert h.ruleset.written[KEY] == {"steamcommunity.com"}
    assert h.controller.reloads == 1
    assert "steamcommunity.com" in h.obs.candidates()
    assert any(
        "learned host=steamcommunity.com" in item.getMessage() for item in caplog.records
    )


async def test_working_connection_is_not_probed() -> None:
    h = Harness()
    working = conn("c1", "cdn.example.com", download=100_000, upload=900)
    ctrl = control()

    assert await cycle(h, [working, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


async def test_tls_handshake_bytes_still_count_as_failed() -> None:
    """Campus-WiFi completes TLS and downloads certs before the first-read stall."""

    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    # Real /connections sample from Campus-WiFi: certificates arrived, app data did not.
    blocked = conn("c1", "steamcommunity.com", download=5606, upload=649)
    ctrl = control()

    assert await cycle(h, [blocked, ctrl], [ctrl]) == ([], ["steamcommunity.com"])

    assert h.prober.calls == ["steamcommunity.com"]
    record = h.domains()["steamcommunity.com"]
    assert record.blocked is True and record.method == "sni-drop"
    assert h.ruleset.written[KEY] == {"steamcommunity.com"}
    assert h.controller.reloads == 1


async def test_large_payload_above_suspect_threshold_is_not_probed() -> None:
    h = Harness()
    h.prober.set("cdn.example.com", "ok", "ok", "clean")
    working = conn("c1", "cdn.example.com", download=32 * 1024 + 1, upload=900)
    ctrl = control()

    assert await cycle(h, [working, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []


async def test_stalled_listed_connection_is_learned_without_disappearing() -> None:
    """Live evidence: sing-box keeps a hung flow listed after the client left."""

    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    ctrl = control()
    blocked = conn(
        "c1",
        "steamcommunity.com",
        download=5606,
        upload=649,
        started=iso(h.clock()),
    )
    h.set_conns(blocked, ctrl)

    assert await h.obs.tick() == []
    h.clock.advance(1)
    h.set_conns(blocked, ctrl)
    assert await h.obs.tick() == []
    assert h.prober.calls == []

    # 2.5 s with no new bytes: still listed in /connections, yet a suspect.
    h.clock.advance(1.5)
    assert await h.obs.tick() == ["steamcommunity.com"]
    assert h.prober.calls == ["steamcommunity.com"]
    assert h.domains()["steamcommunity.com"].blocked is True
    assert h.ruleset.written[KEY] == {"steamcommunity.com"}
    assert h.controller.reloads == 1


async def test_growing_connection_is_not_treated_as_stalled() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    ctrl = control()
    started = iso(h.clock())

    for download in (1000, 4000, 9000):
        h.set_conns(
            conn("c1", "steamcommunity.com", download=download, started=started),
            ctrl,
        )
        assert await h.obs.tick() == []
        h.clock.advance(1)

    assert h.prober.calls == []


async def test_old_idle_listed_connection_is_not_probed() -> None:
    h = Harness()
    h.prober.set("chat.example.com", "timeout", "ok", "sni-drop")
    old = conn(
        "c1",
        "chat.example.com",
        download=900,
        started=iso(h.clock() - timedelta(seconds=120)),
    )
    h.set_conns(old, control())

    assert await h.obs.tick() == []
    h.clock.advance(30)
    h.set_conns(old, control())
    assert await h.obs.tick() == []

    assert h.prober.calls == []


async def test_already_proxied_connection_is_ignored() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    proxied = conn("c1", "steamcommunity.com", chains=["vm"], download=0)
    ctrl = control()

    assert await cycle(h, [proxied, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0
    # Seen on a proxied chain, so still a candidate for later sweeps.
    assert "steamcommunity.com" in h.obs.candidates()


async def test_failed_proxy_is_not_learned() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "timeout", "unknown")
    blocked = conn("c1", "steamcommunity.com", download=0)
    ctrl = control()

    assert await cycle(h, [blocked, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == ["steamcommunity.com"]
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


async def test_direct_ok_is_not_recorded() -> None:
    h = Harness()
    h.prober.set("example.org", "ok", "ok", "clean")
    flaky = conn("c1", "example.org", download=0)
    ctrl = control()

    assert await cycle(h, [flaky, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == ["example.org"]
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


async def test_short_lived_connection_is_a_suspect() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    # Lived 0.6 s when it vanished: below short_fail_s.
    blocked = conn(
        "c1", "steamcommunity.com", download=0, started=iso(_dt("2026-12-17T00:00:09.4Z"))
    )
    ctrl = control()

    _, learned = await cycle(h, [blocked, ctrl], [ctrl], advance=0.2)

    assert learned == ["steamcommunity.com"]
    assert h.prober.calls == ["steamcommunity.com"]


async def test_medium_lived_connection_is_not_a_suspect() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    # Lived 1.7 s: between short_fail_s and suspect_grace_s.
    blocked = conn(
        "c1", "steamcommunity.com", download=0, started=iso(_dt("2026-12-17T00:00:08.5Z"))
    )
    ctrl = control()

    _, learned = await cycle(h, [blocked, ctrl], [ctrl], advance=0.2)

    assert learned == []
    assert h.prober.calls == []


async def test_unparseable_started_falls_back_to_first_seen() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "steamcommunity.com", download=0, started="not-a-timestamp")
    ctrl = control()

    _, learned = await cycle(h, [blocked, ctrl], [ctrl])

    assert learned == ["steamcommunity.com"]
    assert h.prober.calls == ["steamcommunity.com"]


async def test_host_is_normalised_before_learning() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "  STEAMCOMMUNITY.com.  ", download=0)
    ctrl = control()

    _, learned = await cycle(h, [blocked, ctrl], [ctrl])

    assert learned == ["steamcommunity.com"]
    assert "steamcommunity.com" in h.domains()
    assert h.ruleset.written[KEY] == {"steamcommunity.com"}


async def test_merge_accumulates_with_existing_record() -> None:
    h = Harness()
    h.store.record(
        KEY,
        "steamcommunity.com",
        DomainRecord(
            blocked=True,
            confidence=0.5,
            method="sni-drop",
            direct_fail=1,
            proxy_ok=1,
        ),
    )
    h.store.writes.clear()

    transport = ScriptedTransport(direct="timeout", proxy="ok")
    h.obs.prober = Prober(transport=transport, clock=lambda: "2026-12-17T00:00:00Z")
    blocked = conn("c1", "steamcommunity.com", download=0)
    ctrl = control()

    _, learned = await cycle(h, [blocked, ctrl], [ctrl])

    assert learned == ["steamcommunity.com"]
    record = h.domains()["steamcommunity.com"]
    assert record.blocked is True
    assert record.direct_fail == 2
    assert record.proxy_ok == 2
    assert record.confidence == pytest.approx(0.75)
    assert h.controller.reloads == 1


async def test_real_prober_merge_path_records_full_probe_result() -> None:
    transport = ScriptedTransport(direct="timeout", proxy="ok")
    real_prober = Prober(transport=transport, clock=lambda: "2026-12-17T00:00:00Z")
    h = Harness(prober=real_prober)
    blocked = conn("c1", "steamcommunity.com", download=0)
    ctrl = control()

    _, learned = await cycle(h, [blocked, ctrl], [ctrl])

    assert learned == ["steamcommunity.com"]
    record = h.domains()["steamcommunity.com"]
    assert record.blocked is True
    assert record.method == "sni-drop"
    assert record.confidence == pytest.approx(2 / 3)
    assert record.resolved_proxy == ["203.0.113.10"]
    assert record.last_checked == "2026-12-17T00:00:00Z"
    assert ("direct", "steamcommunity.com") in transport.calls
    assert ("proxy", "steamcommunity.com") in transport.calls


# ---------------------------------------------------------------------------
# Debounce and reset
# ---------------------------------------------------------------------------


async def test_debounce_limits_repeated_probes() -> None:
    h = Harness()
    host = "steamcommunity.com"
    h.prober.set(host, "timeout", "ok", "sni-drop")
    ctrl = control()

    first = conn("c1", host, download=0)
    assert await cycle(h, [first, ctrl], [ctrl]) == ([], [host])
    assert h.prober.calls == [host]
    assert h.controller.reloads == 1

    # Second failure 5 s later: inside the 60 s debounce window.
    second = conn("c2", host, download=0)
    assert await cycle(h, [second, ctrl], [ctrl], advance=5) == ([], [])
    assert h.prober.calls == [host]
    assert h.controller.reloads == 1

    # Third failure after the debounce window expires: probed again.
    third = conn("c3", host, download=0)
    h.set_conns(ctrl, third)
    assert await h.obs.tick() == []
    h.clock.advance(60)
    h.set_conns(ctrl)
    assert await h.obs.tick() == [host]
    assert h.prober.calls == [host, host]
    assert h.controller.reloads == 2


async def test_reset_clears_tracking_and_debounce() -> None:
    h = Harness()
    host = "steamcommunity.com"
    h.prober.set(host, "timeout", "ok", "sni-drop")
    ctrl = control()

    first = conn("c1", host, download=0)
    assert await cycle(h, [first, ctrl], [ctrl]) == ([], [host])
    assert h.prober.calls == [host]

    h.obs.reset()
    assert host in h.obs.candidates()

    # Same host fails again well inside the debounce window; after reset() it
    # must be probed again.
    second = conn("c2", host, download=0)
    assert await cycle(h, [second, ctrl], [ctrl]) == ([], [host])
    assert h.prober.calls == [host, host]
    assert h.controller.reloads == 2


async def test_lone_failed_connection_is_learned_when_snapshot_empties() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "steamcommunity.com", download=0)
    h.set_conns(blocked)

    assert await h.obs.tick() == []
    h.clock.advance(1)
    h.set_conns()
    assert await h.obs.tick() == ["steamcommunity.com"]

    assert h.prober.calls == ["steamcommunity.com"]
    assert h.domains()["steamcommunity.com"].blocked is True
    assert h.ruleset.written[KEY] == {"steamcommunity.com"}
    assert h.controller.reloads == 1


async def test_lone_successful_connection_is_not_probed_when_snapshot_empties() -> None:
    h = Harness()
    working = conn("c1", "cdn.example.com", download=200_000)
    h.set_conns(working)

    assert await h.obs.tick() == []
    h.clock.advance(1)
    h.set_conns()
    assert await h.obs.tick() == []

    assert h.prober.calls == []
    assert h.store.writes == []
    assert h.controller.reloads == 0


async def test_fast_small_transfer_is_not_probed() -> None:
    """A quick request that delivered payload is churn, not a blocked host."""

    h = Harness()
    short_lived = conn("c1", "api.example.com", download=1200, started=iso(h.clock()))
    h.set_conns(short_lived)
    h.clock.advance(0.2)
    h.set_conns()

    assert await h.obs.tick() == []
    assert h.prober.calls == []


async def test_reset_prevents_learning_on_controller_restart() -> None:
    h = Harness()
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "steamcommunity.com", download=0)
    h.set_conns(blocked)
    assert await h.obs.tick() == []

    # Controller stopped/restarted: Engine calls reset(); the vanished flow is
    # no longer tracked and must not be treated as evidence.
    h.obs.reset()
    h.set_conns(blocked)
    assert await h.obs.tick() == []
    h.clock.advance(1)
    h.set_conns()
    assert await h.obs.tick() == ["steamcommunity.com"]
    assert h.prober.calls == ["steamcommunity.com"]


# ---------------------------------------------------------------------------
# Exclusions and candidates
# ---------------------------------------------------------------------------


async def test_excluded_hosts_are_skipped() -> None:
    h = Harness(deny_hosts=["denied.example.com", "203.0.113.10"])
    h.store.add_whitelist(KEY, "allowed.example.com")

    excluded = [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.10",
        "203.0.113.10",
        "::1",
        "allowed.example.com",
        "denied.example.com",
        "",
    ]
    for host in excluded:
        if host:
            h.prober.set(host, "timeout", "ok", "sni-drop")

    blocked = [conn(f"x{index}", host, download=0) for index, host in enumerate(excluded)]
    blocked.append(conn("x-none", None, download=0))
    ctrl = control()

    assert await cycle(h, [*blocked, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0

    candidates = h.obs.candidates()
    for host in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "203.0.113.10", "::1"):
        assert host not in candidates
    assert "denied.example.com" not in candidates
    assert "example.com" in candidates


async def test_whitelist_matching_is_normalised() -> None:
    h = Harness()
    h.store.add_whitelist(KEY, "ALLOWED.Example.COM.")
    h.prober.set("allowed.example.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "allowed.example.com", download=0)
    ctrl = control()

    assert await cycle(h, [blocked, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []
    assert h.store.writes == []


async def test_candidate_lru_cap_and_touch() -> None:
    h = Harness(max_candidates=3)

    h.set_conns(
        conn("a", "a.example.com", download=100),
        conn("b", "b.example.com", download=100),
        conn("c", "c.example.com", download=100),
    )
    assert await h.obs.tick() == []
    h.clock.advance(1)
    h.set_conns(conn("d", "d.example.com", download=100))
    assert await h.obs.tick() == []

    # Oldest (a) was evicted; order is oldest -> newest.
    assert h.obs.candidates() == ["b.example.com", "c.example.com", "d.example.com"]

    # Seeing b again refreshes it in the LRU.
    h.set_conns(
        conn("d", "d.example.com", download=100),
        conn("b2", "b.example.com", download=100),
    )
    assert await h.obs.tick() == []
    assert h.obs.candidates() == ["c.example.com", "d.example.com", "b.example.com"]


# ---------------------------------------------------------------------------
# Failures, missing key/profile, and run loop
# ---------------------------------------------------------------------------


async def test_tick_returns_empty_when_controller_fails(caplog) -> None:
    h = Harness()

    def boom():
        raise RuntimeError("clash api down")

    h.controller.connections = boom  # type: ignore[method-assign]

    with caplog.at_level(logging.ERROR, logger="core.observer"):
        assert await h.obs.tick() == []

    assert any("connections" in item.getMessage() for item in caplog.records)


async def test_run_survives_controller_exceptions() -> None:
    h = Harness(interval=0.01)
    calls: list[int] = []

    def boom():
        calls.append(1)
        raise RuntimeError("clash api down")

    h.controller.connections = boom  # type: ignore[method-assign]
    task = asyncio.create_task(h.obs.run())
    try:
        for _ in range(100):
            if len(calls) >= 2:
                break
            await asyncio.sleep(0.005)
        assert len(calls) >= 2
        assert not task.done()
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


async def test_missing_current_key_records_nothing() -> None:
    h = Harness(key=None)
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "steamcommunity.com", download=0)
    ctrl = control()

    assert await cycle(h, [blocked, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


async def test_unknown_profile_records_nothing() -> None:
    h = Harness(key="unknownkey01")
    h.prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    blocked = conn("c1", "steamcommunity.com", download=0)
    ctrl = control()

    assert await cycle(h, [blocked, ctrl], [ctrl]) == ([], [])

    assert h.prober.calls == []
    assert h.store.writes == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


class FlakyProber(FakeProber):
    """Raises for one host, behaves normally for the rest."""

    def __init__(self, broken: str) -> None:
        super().__init__()
        self.broken = broken

    async def probe(self, host: str):
        if host == self.broken:
            self.calls.append(host)
            raise RuntimeError("probe exploded")
        return await super().probe(host)


async def test_probe_exception_does_not_abort_the_tick() -> None:
    flaky = FlakyProber("boom.example.com")
    flaky.set("good.example.com", "timeout", "ok", "sni-drop")
    h = Harness(prober=flaky)
    ctrl = control()

    boom = conn("c1", "boom.example.com", download=0)
    good = conn("c2", "good.example.com", download=0)

    _, learned = await cycle(h, [boom, good, ctrl], [ctrl])

    assert learned == ["good.example.com"]
    assert flaky.calls == ["boom.example.com", "good.example.com"]
    assert "good.example.com" in h.domains()
    assert h.controller.reloads == 1


# ---------------------------------------------------------------------------
# sweep() and constructor validation
# ---------------------------------------------------------------------------


class SweepingProber(FakeProber):
    def __init__(self, store: FakeStore) -> None:
        super().__init__()
        self.store = store
        self.sweeps: list[tuple[str, int]] = []

    async def sweep_stale(self, net_key: str, older_than_s: int):
        self.sweeps.append((net_key, older_than_s))
        self.store.record(
            net_key,
            "newly-blocked.example.com",
            DomainRecord(blocked=True, confidence=0.9, method="sni-drop"),
        )
        return []


async def test_sweep_rewrites_ruleset_when_blocked_set_changes() -> None:
    h = Harness()
    sweeping = SweepingProber(h.store)
    h.obs.prober = sweeping

    changed = await h.obs.sweep(3600)

    assert changed == ["newly-blocked.example.com"]
    assert sweeping.sweeps == [(KEY, 3600)]
    assert h.ruleset.written[KEY] == {"newly-blocked.example.com"}
    assert h.controller.reloads == 1


async def test_sweep_without_changes_does_not_reload() -> None:
    h = Harness()

    assert await h.obs.sweep(3600) == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


async def test_sweep_without_current_key_is_a_noop() -> None:
    h = Harness(key=None)

    assert await h.obs.sweep(3600) == []
    assert h.ruleset.written == {}
    assert h.controller.reloads == 0


def test_constructor_rejects_invalid_arguments() -> None:
    parts = {
        "store": FakeStore(),
        "prober": FakeProber(),
        "ruleset": FakeRuleSetWriter(),
        "controller": FakeSingBox(),
    }

    with pytest.raises(ValueError):
        Observer(interval=0, current_key=lambda: None, **parts)
    with pytest.raises(ValueError):
        Observer(max_candidates=0, current_key=lambda: None, **parts)
    with pytest.raises(ValueError):
        Observer(debounce_s=-1, current_key=lambda: None, **parts)
    with pytest.raises(ValueError):
        Observer(suspect_max_download=-1, current_key=lambda: None, **parts)
    with pytest.raises(ValueError):
        Observer(fail_threshold_s=-1, current_key=lambda: None, **parts)
    with pytest.raises(ValueError):
        Observer(stall_window_s=0, current_key=lambda: None, **parts)
