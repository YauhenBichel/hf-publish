"""A thin wrapper over huggingface_hub.HfApi with only the calls hfpub needs.

Authentication is whatever HfApi finds (the token saved by `hf auth login`, or HF_TOKEN). This module never
reads, logs or returns the token.
"""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from .manifest import RemoteEntry
from .scan import SKIP_NAMES

RepoType = Literal["model", "dataset"]


def repo_url(repo: str, repo_type: RepoType) -> str:
    prefix = "datasets/" if repo_type == "dataset" else ""
    return f"https://huggingface.co/{prefix}{repo}"


class Hub:
    def __init__(self, api=None):
        if api is None:
            from huggingface_hub import HfApi  # imported lazily: scan and --dry-run need no network

            api = HfApi()
        self._api = api

    def whoami(self) -> str:
        return self._api.whoami()["name"]

    def create(self, repo: str, repo_type: RepoType, private: bool) -> str:
        return str(self._api.create_repo(repo, repo_type=repo_type, private=private, exist_ok=True))

    def upload(self, repo: str, repo_type: RepoType, folder: Path, message: str) -> None:
        ignore = [f"**/{name}/**" for name in SKIP_NAMES] + [f"{name}/**" for name in SKIP_NAMES] + list(SKIP_NAMES)
        self._api.upload_folder(repo_id=repo, repo_type=repo_type, folder_path=str(folder),
                                commit_message=message, ignore_patterns=ignore)

    def files(self, repo: str, repo_type: RepoType) -> dict[str, RemoteEntry]:
        get_info = self._api.dataset_info if repo_type == "dataset" else self._api.model_info
        info = get_info(repo, files_metadata=True)
        return {s.rfilename: RemoteEntry(s.size, _lfs_sha256(s)) for s in info.siblings}

    def set_private(self, repo: str, repo_type: RepoType, private: bool) -> None:
        self._api.update_repo_settings(repo, repo_type=repo_type, private=private)

    def rename(self, repo: str, new_repo: str, repo_type: RepoType) -> None:
        self._api.move_repo(from_id=repo, to_id=new_repo, repo_type=repo_type)

    def delete(self, repo: str, repo_type: RepoType) -> None:
        self._api.delete_repo(repo, repo_type=repo_type)

    def info(self, repo: str, repo_type: RepoType, revision: str | None = None) -> dict:
        """The commit, licence and file names of a repo: what to record before using someone else's files."""
        get_info = self._api.dataset_info if repo_type == "dataset" else self._api.model_info
        info = get_info(repo, revision=revision, files_metadata=False)
        card = getattr(info, "card_data", None) or getattr(info, "cardData", None) or {}
        license_ = card.get("license") if hasattr(card, "get") else getattr(card, "license", None)
        tags = list(getattr(info, "tags", None) or [])
        if license_ is None:                    # the Hub also exposes it as a "license:<id>" tag
            license_ = next((t.split(":", 1)[1] for t in tags if t.startswith("license:")), None)
        return {"repo": repo, "type": repo_type, "sha": info.sha, "license": license_,
                "gated": getattr(info, "gated", False), "files": sorted(s.rfilename for s in (info.siblings or []))}

    def download(self, repo: str, repo_type: RepoType, folder: Path, revision: str | None = None,
                 include: list[str] | None = None) -> str:
        """Copy a repo (or the files matching `include`) into `folder` at one commit. Returns the folder."""
        from huggingface_hub import snapshot_download  # lazily, like HfApi

        return snapshot_download(repo_id=repo, repo_type=repo_type, revision=revision, local_dir=str(folder),
                                 allow_patterns=include or None)


def _lfs_sha256(sibling) -> str | None:
    lfs = getattr(sibling, "lfs", None)
    if lfs is None:
        return None
    return lfs.get("sha256") if isinstance(lfs, dict) else getattr(lfs, "sha256", None)
