import subprocess

import pytest
from conftest import write

from hfpub.scan import load_rules, scan, scan_git_history


def test_finds_home_path_and_local_url(tmp_path):
    write(tmp_path, "eval.out", "loading /home/someone/runs/x\nmlflow at 127.0.0.1:5000\nok\n")
    labels = {(f.path, f.line, f.label) for f in scan(tmp_path)}
    assert labels == {("eval.out", 1, "home path"), ("eval.out", 2, "local url")}


def test_masks_secrets_in_excerpt(tmp_path):
    fake = "hf_" + "x" * 34  # built at runtime so no token-shaped literal sits in the repo
    write(tmp_path, "notes.txt", f"token {fake} here\n")
    [finding] = scan(tmp_path)
    assert finding.label == "hf token"
    assert fake not in finding.excerpt
    assert "hf_xxx…" in finding.excerpt


def test_forbidden_file_names(tmp_path):
    write(tmp_path, ".env", "X=1")
    write(tmp_path, "sub/server.pem", "irrelevant")
    assert [(f.path, f.label) for f in scan(tmp_path)] == [
        (".env", "forbidden file name"),
        ("sub/server.pem", "forbidden file name"),
    ]


def test_binary_files_and_skipped_dirs_are_ignored(tmp_path):
    write(tmp_path, "ckpt.pt", b"\0\0/home/someone/\0")
    write(tmp_path, ".git/config", "/home/someone/")
    write(tmp_path, "README.md", "# model\nsee https://github.com/owner/repo\n")
    assert scan(tmp_path) == []


def test_email_flagged_but_noreply_and_example_are_not(tmp_path):
    write(tmp_path, "a.md", "mail someone@" + "mail-host.org\n"  # built so no address-shaped literal is here
          "by 123+someone@users.noreply.github.com\nCo-Authored-By: x <noreply@vendor.com>\nuser@example.com\n")
    assert [(f.line, f.label) for f in scan(tmp_path)] == [(1, "email")]


def test_allow_file_skips_exact_matches_only(tmp_path):
    write(tmp_path, ".hfpub-allow", "# documented default\n127.0.0.1:8080\n")
    write(tmp_path, "README.md", "default 127.0.0.1:8080\nother 127.0.0.1:9000\n")
    assert [(f.path, f.line) for f in scan(tmp_path)] == [("README.md", 2)]


def test_deny_file_words_are_flagged_and_masked(tmp_path):
    deny = write(tmp_path / "private", "deny.txt", "BoxName\n")
    folder = tmp_path / "pub"
    write(folder, "notes.md", "ran on boxname.lan today\n")
    [finding] = scan(folder, load_rules(folder, deny))
    assert finding.label == "denied word"
    assert "boxname" not in finding.excerpt.lower()


def _git(folder, *args):
    subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True)


def test_git_history_finds_a_leak_fixed_later(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "A")
    _git(tmp_path, "config", "user.email", "1+a@users.noreply.github.com")
    write(tmp_path, "run.log", "loading /home/someone/x\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "first")
    write(tmp_path, "run.log", "clean\n")
    _git(tmp_path, "commit", "-qam", "contact me at someone@" + "mail-host.org")
    assert scan(tmp_path) == []
    labels = sorted((f.path.split("@")[0].split(" ")[0], f.label) for f in scan_git_history(tmp_path))
    assert labels == [("git:commit", "email"), ("git:run.log", "home path")]


def test_git_history_outside_a_repo_raises(tmp_path):
    with pytest.raises(ValueError):
        scan_git_history(tmp_path)
