"""Find text that should not leave the machine: secrets, home paths, local addresses, e-mail addresses,
your own deny-listed words, and forbidden files, in a folder and optionally in its git history."""
from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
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
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")),
)
#: E-mail addresses that are meant to be public: no-reply senders and documentation domains.
_PUBLIC_EMAIL_LOCAL = frozenset({"noreply", "no-reply", "git"})
_PUBLIC_EMAIL_DOMAINS = ("users.noreply.github.com", "example.com", "example.org", "example.net")
#: Directory or file names that are never uploaded and never scanned.
SKIP_NAMES = frozenset({".git", ".cache", "__pycache__", ".DS_Store", ".venv"})
#: File names that are a finding by themselves.
FORBIDDEN_NAMES = frozenset({".env", "credentials.json", "id_rsa", "id_ed25519", "kubeconfig", ".netrc"})
FORBIDDEN_SUFFIXES = frozenset({".pem", ".key"})
#: A file in the scanned folder listing exact matches that are fine, one per line (e.g. a documented
#: default such as 127.0.0.1:8080). It is not scanned itself.
ALLOW_FILE = ".hfpub-allow"
#: Larger files are treated as binary payloads (weights) and not scanned.
MAX_TEXT_BYTES = 20 * 1024 * 1024
_MASK_KEEP = 6


@dataclass(frozen=True)
class Finding:
    path: str  # posix path relative to the scanned folder; "git:..." for history findings
    line: int  # 1-based; 0 for a finding about the file itself
    label: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.label}: {self.excerpt}"


@dataclass(frozen=True)
class Rules:
    """What else to flag (``deny``: words, case-insensitive) and which exact matches are fine (``allow``)."""

    deny: tuple[str, ...] = ()
    allow: frozenset[str] = field(default_factory=frozenset)


NO_RULES = Rules()


def read_list(path: Path) -> list[str]:
    """Non-empty lines of a list file; ``#`` starts a comment line."""
    lines = (raw.strip() for raw in path.read_text(encoding="utf-8").splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def load_rules(folder: Path, deny_file: Path | None = None) -> Rules:
    """Rules from ``deny_file`` (kept outside the folder: it may name private things) and the folder's allow file."""
    deny = tuple(read_list(deny_file)) if deny_file else ()
    allow_path = folder / ALLOW_FILE
    allow = frozenset(read_list(allow_path)) if allow_path.is_file() else frozenset()
    return Rules(deny=deny, allow=allow)


def _public_email(address: str) -> bool:
    local, _, domain = address.lower().partition("@")
    return local in _PUBLIC_EMAIL_LOCAL or domain.endswith(_PUBLIC_EMAIL_DOMAINS)


def iter_files(folder: Path) -> Iterator[tuple[Path, str]]:
    """Yield (path, relative posix name) for every file under folder, skipping SKIP_NAMES."""
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder)
        if path.is_file() and not SKIP_NAMES.intersection(rel.parts):
            yield path, rel.as_posix()


def scan_line(path: str, line_no: int, line: str, rules: Rules = NO_RULES) -> list[Finding]:
    findings = []
    for label, pattern in LEAK_PATTERNS:
        for match in pattern.finditer(line):
            text = match.group(0)
            if text in rules.allow or (label == "email" and _public_email(text)):
                continue
            excerpt = line[max(0, match.start() - 20) : match.end() + 20]
            if "token" in label or "key" in label:  # never echo a secret
                excerpt = excerpt.replace(text, text[:_MASK_KEEP] + "…")
            findings.append(Finding(path, line_no, label, excerpt.strip()))
            break  # one finding per label and line is enough
    lowered = line.lower()
    for word in rules.deny:
        start = lowered.find(word.lower())
        if start >= 0:
            excerpt = line[max(0, start - 20) : start + len(word) + 20]
            masked = excerpt.replace(line[start : start + len(word)], word[:2] + "…")  # the word may be private
            findings.append(Finding(path, line_no, "denied word", masked.strip()))
    return findings


def scan_text(name: str, data: bytes, rules: Rules = NO_RULES) -> list[Finding]:
    if len(data) > MAX_TEXT_BYTES or b"\0" in data[:8192]:
        return []  # weights or another binary payload
    text = data.decode("utf-8", errors="replace")
    return [f for n, line in enumerate(text.splitlines(), 1) for f in scan_line(name, n, line, rules)]


def _forbidden(name: str) -> bool:
    path = Path(name)
    return path.name in FORBIDDEN_NAMES or path.suffix in FORBIDDEN_SUFFIXES


def scan_file(path: Path, name: str, rules: Rules = NO_RULES) -> list[Finding]:
    if _forbidden(name):
        return [Finding(name, 0, "forbidden file name", path.name)]
    if path.stat().st_size > MAX_TEXT_BYTES:
        return []
    return scan_text(name, path.read_bytes(), rules)


def scan(folder: Path, rules: Rules | None = None) -> list[Finding]:
    """All findings under folder, in path order. Without ``rules``, only the folder's allow file applies."""
    rules = load_rules(folder) if rules is None else rules
    return [f for path, name in iter_files(folder) if name != ALLOW_FILE for f in scan_file(path, name, rules)]


def _git(folder: Path, *args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-C", str(folder), *args], input=stdin, capture_output=True, check=True).stdout


def _history_blobs(folder: Path) -> Iterator[tuple[str, str, bytes]]:
    """(sha, first path seen, content) for every file blob reachable from any ref."""
    paths: dict[str, str] = {}
    for line in _git(folder, "rev-list", "--all", "--objects").decode("utf-8", "replace").splitlines():
        sha, _, path = line.partition(" ")
        if path:
            paths.setdefault(sha, path)
    if not paths:
        return
    out = _git(folder, "cat-file", "--batch", stdin="".join(f"{sha}\n" for sha in paths).encode())
    pos = 0
    while pos < len(out):
        header_end = out.index(b"\n", pos)
        sha, kind, size = out[pos:header_end].decode().split()
        start, pos = header_end + 1, header_end + 1 + int(size) + 1
        if kind == "blob":
            yield sha, paths[sha], out[start : start + int(size)]


def _history_commits(folder: Path) -> Iterable[tuple[str, str]]:
    """(short sha, author, committer and message text) for every commit reachable from any ref."""
    fmt = "%h%x1fauthor %an <%ae>%ncommitter %cn <%ce>%n%B%x1e"
    for record in _git(folder, "log", "--all", f"--format={fmt}").decode("utf-8", "replace").split("\x1e"):
        sha, sep, text = record.strip().partition("\x1f")
        if sep:
            yield sha, text


def scan_git_history(folder: Path, rules: Rules | None = None) -> list[Finding]:
    """Findings in every committed file version, author, committer and message, on all refs.

    A file deleted or fixed in a later commit is still found here: pushing the repo publishes its history.
    Raises ``ValueError`` when folder is not inside a git repository.
    """
    rules = load_rules(folder) if rules is None else rules
    try:
        _git(folder, "rev-parse", "--git-dir")
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise ValueError(f"{folder} is not in a git repository") from exc
    findings = []
    for sha, path, data in _history_blobs(folder):
        if SKIP_NAMES.intersection(Path(path).parts) or Path(path).name == ALLOW_FILE:
            continue
        name = f"git:{path}@{sha[:8]}"
        if _forbidden(path):
            findings.append(Finding(name, 0, "forbidden file name", Path(path).name))
        else:
            findings.extend(scan_text(name, data, rules))
    for sha, text in _history_commits(folder):
        findings.extend(scan_text(f"git:commit {sha}", text.encode(), rules))
    return findings
