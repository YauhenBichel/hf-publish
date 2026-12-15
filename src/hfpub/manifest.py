"""What a folder holds (names, sizes, sha256) and how it differs from what the Hub holds."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .scan import iter_files

#: Files the Hub adds by itself; their absence locally is not a problem.
HUB_MANAGED = frozenset({".gitattributes"})


@dataclass(frozen=True)
class FileEntry:
    name: str  # posix path relative to the folder
    size: int
    sha256: str


@dataclass(frozen=True)
class RemoteEntry:
    size: int | None
    sha256: str | None  # only known for LFS files


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_manifest(folder: Path) -> list[FileEntry]:
    return [FileEntry(name, path.stat().st_size, sha256_of(path)) for path, name in iter_files(folder)]


def compare(local: list[FileEntry], remote: dict[str, RemoteEntry]) -> list[str]:
    """Differences between a local folder and the Hub repo. An empty list means they match."""
    problems = []
    for entry in local:
        hub = remote.get(entry.name)
        if hub is None:
            problems.append(f"missing on hub: {entry.name}")
            continue
        if hub.size is not None and hub.size != entry.size:
            problems.append(f"size differs: {entry.name} local {entry.size} hub {hub.size}")
        if hub.sha256 is not None and hub.sha256 != entry.sha256:
            problems.append(f"sha256 differs: {entry.name}")
    expected = {entry.name for entry in local} | HUB_MANAGED
    extra = sorted(set(remote) - expected)
    problems += [f"only on hub: {name}" for name in extra]
    return problems
