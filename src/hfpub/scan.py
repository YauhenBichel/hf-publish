"""Find text that should not leave the machine: secrets, home paths, local addresses, forbidden files."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

#: (label, pattern). Labels containing "token" or "key" are masked in findings.
LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hf token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("github token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("pypi token", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}\b")),
    ("api key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("aws key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("home path", re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+/")),
    ("local url", re.compile(r"\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0):\d{2,5}\b")),
    ("private ip", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
)
#: Directory or file names that are never uploaded and never scanned.
SKIP_NAMES = frozenset({".git", ".cache", "__pycache__", ".DS_Store", ".venv"})
#: File names that are a finding by themselves.
FORBIDDEN_NAMES = frozenset({".env", "credentials.json", "id_rsa", "id_ed25519", "kubeconfig", ".netrc"})
FORBIDDEN_SUFFIXES = frozenset({".pem", ".key"})
#: Larger files are treated as binary payloads (weights) and not scanned.
MAX_TEXT_BYTES = 20 * 1024 * 1024
_MASK_KEEP = 6


@dataclass(frozen=True)
class Finding:
    path: str  # posix path relative to the scanned folder
    line: int  # 1-based; 0 for a finding about the file itself
    label: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.label}: {self.excerpt}"


def iter_files(folder: Path) -> Iterator[tuple[Path, str]]:
    """Yield (path, relative posix name) for every file under folder, skipping SKIP_NAMES."""
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder)
        if path.is_file() and not SKIP_NAMES.intersection(rel.parts):
            yield path, rel.as_posix()


def scan_line(path: str, line_no: int, line: str) -> list[Finding]:
    findings = []
    for label, pattern in LEAK_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        excerpt = line[max(0, match.start() - 20):match.end() + 20]
        if "token" in label or "key" in label:  # never echo a secret
            excerpt = excerpt.replace(match.group(0), match.group(0)[:_MASK_KEEP] + "…")
        findings.append(Finding(path, line_no, label, excerpt.strip()))
    return findings


def scan_file(path: Path, name: str) -> list[Finding]:
    if path.name in FORBIDDEN_NAMES or path.suffix in FORBIDDEN_SUFFIXES:
        return [Finding(name, 0, "forbidden file name", path.name)]
    if path.stat().st_size > MAX_TEXT_BYTES:
        return []
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return []  # binary
    text = data.decode("utf-8", errors="replace")
    return [f for n, line in enumerate(text.splitlines(), 1) for f in scan_line(name, n, line)]


def scan(folder: Path) -> list[Finding]:
    """All findings under folder, in path order."""
    return [f for path, name in iter_files(folder) for f in scan_file(path, name)]
