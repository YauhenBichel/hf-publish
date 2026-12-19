from types import SimpleNamespace

import pytest

from hfpub.hub import Hub


def write(folder, name, data):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return path


class FakeApi:
    """Stands in for huggingface_hub.HfApi: keeps repos in memory and records calls."""

    def __init__(self):
        self.repos: dict[str, dict[str, bytes]] = {}
        self.private: dict[str, bool] = {}
        self.calls: list[str] = []

    def whoami(self):
        return {"name": "someone"}

    def create_repo(self, repo, repo_type, private, exist_ok):
        self.calls.append(f"create {repo}")
        self.repos.setdefault(repo, {})
        self.private[repo] = private
        return f"https://huggingface.co/{repo}"

    def upload_folder(self, repo_id, repo_type, folder_path, commit_message, ignore_patterns):
        from pathlib import Path

        from hfpub.scan import iter_files

        self.calls.append(f"upload {repo_id}")
        for path, name in iter_files(Path(folder_path)):
            self.repos[repo_id][name] = path.read_bytes()

    def model_info(self, repo, files_metadata):
        import hashlib

        files = {".gitattributes": b"*.bin filter=lfs\n", **self.repos[repo]}
        siblings = [SimpleNamespace(rfilename=n, size=len(b), lfs={"sha256": hashlib.sha256(b).hexdigest()})
                    for n, b in files.items()]
        return SimpleNamespace(siblings=siblings)

    def dataset_info(self, repo, revision=None, files_metadata=False):
        names = ["README.md", "data/test.parquet"]
        return SimpleNamespace(sha="abc123", card_data={"license": "mit"}, tags=["license:mit"], gated=False,
                               siblings=[SimpleNamespace(rfilename=n) for n in names])

    def update_repo_settings(self, repo, repo_type, private):
        self.private[repo] = private

    def move_repo(self, from_id, to_id, repo_type):
        self.repos[to_id] = self.repos.pop(from_id)

    def delete_repo(self, repo, repo_type):
        self.calls.append(f"delete {repo}")
        del self.repos[repo]


@pytest.fixture
def fake_api():
    return FakeApi()


@pytest.fixture
def hub(fake_api):
    return Hub(api=fake_api)
