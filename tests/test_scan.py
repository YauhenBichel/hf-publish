from conftest import write

from hfpub.scan import scan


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
