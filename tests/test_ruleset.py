"""Offline tests for :mod:`core.ruleset`."""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.ruleset import RuleSetWriter, normalize_domain, normalize_domains


@pytest.fixture
def workdir() -> Iterator[Path]:
    """Throwaway directory under the OS temp root (see test_store.py)."""

    path = Path(tempfile.mkdtemp(prefix="proxygw-rules-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)

CAMPUS_BLOCKED = {
    "SteamCommunity.com",
    "store.steampowered.com.",
    "help.steampowered.com",
    "checkout.steampowered.com",
    "api.steampowered.com",
    "store.epicgames.com",
    "launcher.epicgames.com",
    "tracking.epicgames.com",
    "steamcommunity.com",  # duplicate after normalisation
}


def test_write_creates_expected_singbox_source_format(workdir: Path) -> None:
    writer = RuleSetWriter(workdir)
    path = writer.write("cafe00000001", CAMPUS_BLOCKED)

    assert isinstance(path, Path)
    assert path == workdir / "cafe00000001.json"
    assert path.exists()

    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload == {
        "version": 1,
        "rules": [
            {
                "domain_suffix": [
                    "api.steampowered.com",
                    "checkout.steampowered.com",
                    "help.steampowered.com",
                    "launcher.epicgames.com",
                    "steamcommunity.com",
                    "store.epicgames.com",
                    "store.steampowered.com",
                    "tracking.epicgames.com",
                ]
            }
        ],
    }


def test_same_input_gives_identical_bytes_regardless_of_set_order(
    workdir: Path,
) -> None:
    writer = RuleSetWriter(workdir)
    path = writer.write("abc123abc123", CAMPUS_BLOCKED)
    first = path.read_bytes()
    path_again = writer.write("abc123abc123", set(reversed(sorted(CAMPUS_BLOCKED))))
    assert path_again == path
    assert path.read_bytes() == first

    # A second writer over a fresh directory produces the same bytes.
    other = RuleSetWriter(workdir / "again").write("abc123abc123", CAMPUS_BLOCKED)
    assert other.read_bytes() == first


def test_empty_blocked_set_produces_empty_rules_array(workdir: Path) -> None:
    writer = RuleSetWriter(workdir)
    path = writer.write("emptynet0001", set())
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "version": 1,
        "rules": [{"domain_suffix": []}],
    }


def test_overwrite_replaces_previous_rules_atomically(workdir: Path) -> None:
    writer = RuleSetWriter(workdir)
    path = writer.write("net000000001", {"a.example.com", "b.example.com"})
    assert json.loads(path.read_text(encoding="utf-8"))["rules"][0][
        "domain_suffix"
    ] == ["a.example.com", "b.example.com"]

    writer.write("net000000001", {"b.example.com"})
    assert json.loads(path.read_text(encoding="utf-8"))["rules"][0][
        "domain_suffix"
    ] == ["b.example.com"]

    writer.write("net000000001", set())
    assert json.loads(path.read_text(encoding="utf-8"))["rules"][0][
        "domain_suffix"
    ] == []


def test_no_temp_files_left_behind(workdir: Path) -> None:
    writer = RuleSetWriter(workdir)
    for i in range(5):
        writer.write("net000000001", {f"h{i}.example.com"})
    entries = sorted(p.name for p in workdir.iterdir())
    assert entries == ["net000000001.json"]


def test_normalise_lowercases_strips_dot_and_sorts() -> None:
    assert normalize_domain("  SteamCommunity.COM. ") == "steamcommunity.com"
    assert normalize_domain("Example.com..") == "example.com"
    assert normalize_domains(
        ["B.example.com", "a.example.com.", " A.EXAMPLE.COM "]
    ) == ["a.example.com", "b.example.com"]
    # Order-independent input -> identical output.
    assert normalize_domains({"x.example.com", "y.example.com"}) == normalize_domains(
        ["y.example.com", "x.example.com"]
    )


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        ".",
        "..",
        "http://example.com",
        "https://example.com/path",
        "example.com/path",
        "example.com\\path",
        "example.com:443",
        "example.com?x=1",
        "example.com#frag",
        "user@example.com",
        "bad host.com",
        "example .com",
        "*.example.com",
        "*example.com",
        "com",  # single label would route an entire TLD
        "localhost",
        "-bad.example.com",
        "bad-.example.com",
        "bad..example.com",
        ".example.com",
        "exa_mple!.com",
        "192.168.1.1",
        "2001:db8::1",
        "münchen.de",  # non-ASCII (punycode is expected)
        "a" * 64 + ".example.com",
        "x" * 254,
        "a.com\nb.com",
    ],
)
def test_invalid_entries_are_rejected(bad: str) -> None:
    assert normalize_domain(bad) is None


def test_invalid_entries_are_skipped_without_crashing(workdir: Path) -> None:
    writer = RuleSetWriter(workdir)
    mixed = {
        "good.example.com",
        "https://evil.example.com",
        "has space.example.com",
        "slash/path.example.com",
        "",
        "*.wild.example.com",
        "SteamCommunity.COM.",
        "good.example.com",
    }
    path = writer.write("net000000001", mixed)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["rules"][0]["domain_suffix"] == [
        "good.example.com",
        "steamcommunity.com",
    ]


@pytest.mark.parametrize(
    "bad_key",
    ["../escape", "..", ".", "a/b", "a\\b", "C:\\temp\\x", "sub/dir/key", "", "k" * 129],
)
def test_unsafe_net_keys_are_rejected(workdir: Path, bad_key: str) -> None:
    root = workdir / "rules"
    writer = RuleSetWriter(root)
    with pytest.raises(ValueError):
        writer.write(bad_key, {"example.com"})
    assert not root.exists() or list(root.iterdir()) == []
    assert not (workdir / "escape.json").exists()


def test_plain_hex_key_is_accepted(workdir: Path) -> None:
    path = RuleSetWriter(workdir).write("a1b2c3d4e5f6", {"example.com"})
    assert path.parent == workdir
    assert path.name == "a1b2c3d4e5f6.json"


def test_write_returns_path_even_when_nested_root_missing(workdir: Path) -> None:
    nested = workdir / "a" / "b" / "rules"
    path = RuleSetWriter(nested).write("net000000001", {"example.com"})
    assert path.exists() and path.parent == nested
