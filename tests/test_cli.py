import pytest
from conftest import write

from hfpub.cli import EXIT_OK, EXIT_PROBLEM, EXIT_REFUSED, main


@pytest.fixture
def model_dir(tmp_path):
    write(tmp_path, "README.md", "# demo\n")
    write(tmp_path, "weights.bin", b"\0\1\2")
    return tmp_path


def test_publish_creates_uploads_and_verifies(model_dir, hub, fake_api, capsys):
    assert main(["publish", "someone/demo", str(model_dir)], hub=hub) == EXIT_OK
    out = capsys.readouterr().out
    assert "PUBLIC" in out and "verify: OK" in out and "undo: hfpub delete someone/demo" in out
    assert fake_api.calls == ["create someone/demo", "upload someone/demo"]
    assert fake_api.private["someone/demo"] is False


def test_publish_refuses_leaky_folder(model_dir, hub, fake_api, capsys):
    write(model_dir, "eval.log", "saved to /home/someone/runs\n")
    assert main(["publish", "someone/demo", str(model_dir)], hub=hub) == EXIT_REFUSED
    assert "refusing to publish" in capsys.readouterr().out
    assert fake_api.calls == []


def test_dry_run_needs_no_hub(model_dir, capsys):
    assert main(["publish", "someone/demo", str(model_dir), "--dry-run"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "dry run: would create https://huggingface.co/someone/demo (PUBLIC)" in out
    assert "weights.bin  3 B" in out


def test_verify_reports_drift(model_dir, hub, fake_api, capsys):
    main(["publish", "someone/demo", str(model_dir)], hub=hub)
    (model_dir / "weights.bin").write_bytes(b"changed")
    assert main(["verify", "someone/demo", str(model_dir)], hub=hub) == EXIT_PROBLEM
    assert "size differs: weights.bin" in capsys.readouterr().out


def test_visibility_rename_and_undo_lines(model_dir, hub, fake_api, capsys):
    main(["publish", "someone/demo", str(model_dir), "--private"], hub=hub)
    assert fake_api.private["someone/demo"] is True
    main(["visibility", "someone/demo", "public"], hub=hub)
    main(["rename", "someone/demo", "someone/demo-2"], hub=hub)
    out = capsys.readouterr().out
    assert "undo: hfpub visibility someone/demo private" in out
    assert "undo: hfpub rename someone/demo-2 someone/demo" in out
    assert "someone/demo-2" in fake_api.repos


def test_delete_needs_exact_confirm(model_dir, hub, fake_api):
    main(["publish", "someone/demo", str(model_dir)], hub=hub)
    assert main(["delete", "someone/demo", "--confirm", "someone/other"], hub=hub) == EXIT_REFUSED
    assert "someone/demo" in fake_api.repos
    assert main(["delete", "someone/demo", "--confirm", "someone/demo"], hub=hub) == EXIT_OK
    assert "someone/demo" not in fake_api.repos


@pytest.mark.parametrize("bad", ["noslash", "a/b/c", "/name", "owner/"])
def test_repo_id_is_validated(bad):
    with pytest.raises(SystemExit):
        main(["ls", bad])


def test_info_prints_commit_and_licence(hub, capsys):
    assert main(["info", "someone/data", "--type", "dataset"], hub=hub) == EXIT_OK
    out = capsys.readouterr().out
    assert '"sha": "abc123"' in out and '"license": "mit"' in out


def test_download_pins_the_commit_and_records_it(hub, tmp_path, monkeypatch, capsys):
    import json

    seen = {}
    monkeypatch.setattr(hub, "download", lambda repo, t, folder, rev, inc: seen.update(rev=rev, inc=inc))
    argv = ["download", "someone/data", str(tmp_path), "--type", "dataset", "--include", "*.parquet"]
    assert main(argv, hub=hub) == EXIT_OK
    assert seen == {"rev": "abc123", "inc": ["*.parquet"]}
    record = json.loads((tmp_path / "hfpub.json").read_text())
    assert record["sha"] == "abc123" and record["license"] == "mit"
    assert "@ abc123 (license: mit)" in capsys.readouterr().out
