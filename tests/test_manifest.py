import hashlib

from conftest import write

from hfpub.manifest import RemoteEntry, compare, local_manifest


def test_local_manifest_lists_files_in_order(tmp_path):
    write(tmp_path, "b.txt", "hi")
    write(tmp_path, "a/weights.bin", b"abc")
    manifest = local_manifest(tmp_path)
    assert [(e.name, e.size) for e in manifest] == [("a/weights.bin", 3), ("b.txt", 2)]
    assert manifest[0].sha256 == hashlib.sha256(b"abc").hexdigest()


def test_compare_match_ignores_hub_managed_files(tmp_path):
    write(tmp_path, "w.bin", b"abc")
    remote = {"w.bin": RemoteEntry(3, hashlib.sha256(b"abc").hexdigest()), ".gitattributes": RemoteEntry(10, None)}
    assert compare(local_manifest(tmp_path), remote) == []


def test_compare_reports_every_kind_of_difference(tmp_path):
    write(tmp_path, "w.bin", b"abc")
    write(tmp_path, "card.md", "x")
    remote = {"w.bin": RemoteEntry(4, "0" * 64), "extra.txt": RemoteEntry(1, None)}
    assert compare(local_manifest(tmp_path), remote) == [
        "missing on hub: card.md",
        "size differs: w.bin local 3 hub 4",
        "sha256 differs: w.bin",
        "only on hub: extra.txt",
    ]
