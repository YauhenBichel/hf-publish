"""hfpub command line. Every command that changes the Hub prints a one-line undo."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .hub import Hub, repo_url
from .manifest import compare, local_manifest
from .scan import load_rules, scan, scan_git_history

EXIT_OK, EXIT_PROBLEM, EXIT_REFUSED = 0, 1, 2


def _undo(args, command: str) -> str:
    type_flag = f" --type {args.type}" if args.type != "model" else ""
    return f"undo: hfpub {command}{type_flag}"


def _print_manifest(folder: Path) -> None:
    entries = local_manifest(folder)
    for e in entries:
        print(f"  {e.name}  {e.size:,} B  sha256 {e.sha256[:12]}")
    print(f"  {len(entries)} file(s), {sum(e.size for e in entries):,} B")


def cmd_whoami(args, hub: Hub) -> int:
    print(hub.whoami())  # the account name only, never the token
    return EXIT_OK


def _scan(args) -> list:
    folder = Path(args.dir)
    rules = load_rules(folder, Path(args.deny_file) if args.deny_file else None)
    findings = scan(folder, rules)
    if getattr(args, "git_history", False):
        findings += scan_git_history(folder, rules)
    return findings


def cmd_scan(args, hub: Hub | None) -> int:
    try:
        findings = _scan(args)
    except ValueError as exc:
        print(f"error: {exc}")
        return EXIT_PROBLEM
    for f in findings:
        print(f)
    where = f"{args.dir} and its git history" if args.git_history else args.dir
    print(f"{len(findings)} finding(s) in {where}")
    return EXIT_PROBLEM if findings else EXIT_OK


def cmd_create(args, hub: Hub) -> int:
    url = hub.create(args.repo, args.type, args.private)
    print(f"{url} ({'private' if args.private else 'PUBLIC'})")
    print(_undo(args, f"delete {args.repo} --confirm {args.repo}"))
    return EXIT_OK


def cmd_verify(args, hub: Hub) -> int:
    problems = compare(local_manifest(Path(args.dir)), hub.files(args.repo, args.type))
    for p in problems:
        print(f"PROBLEM: {p}")
    print("verify: OK" if not problems else f"verify: {len(problems)} problem(s)")
    return EXIT_PROBLEM if problems else EXIT_OK


def cmd_upload(args, hub: Hub | None) -> int:
    folder = Path(args.dir)
    if args.dry_run:
        print(f"dry run: would upload to {repo_url(args.repo, args.type)}:")
        _print_manifest(folder)
        return EXIT_OK
    hub.upload(args.repo, args.type, folder, args.message)
    print(f"uploaded {folder} -> {repo_url(args.repo, args.type)}")
    return cmd_verify(args, hub)


def cmd_publish(args, hub: Hub | None) -> int:
    findings = _scan(args)
    if findings and not args.allow_findings:
        for f in findings:
            print(f)
        print(f"refusing to publish: {len(findings)} finding(s). Clean the folder, or pass --allow-findings.")
        return EXIT_REFUSED
    print(f"scan: {len(findings)} finding(s)")
    if args.dry_run:
        print(f"dry run: would create {repo_url(args.repo, args.type)} ({'private' if args.private else 'PUBLIC'})")
        return cmd_upload(args, hub)
    cmd_create(args, hub)
    return cmd_upload(args, hub)


def cmd_ls(args, hub: Hub) -> int:
    for name, entry in sorted(hub.files(args.repo, args.type).items()):
        size = "?" if entry.size is None else f"{entry.size:,}"
        print(f"{name}\t{size}\t{(entry.sha256 or '')[:12]}")
    return EXIT_OK


def cmd_info(args, hub: Hub) -> int:
    print(json.dumps(hub.info(args.repo, args.type, args.revision), indent=1))
    return EXIT_OK


def cmd_download(args, hub: Hub) -> int:
    """Download at one commit, and write that commit and the licence next to the files (`hfpub.json`)."""
    info = hub.info(args.repo, args.type, args.revision)
    folder = Path(args.dir)
    hub.download(args.repo, args.type, folder, info["sha"], args.include)
    record = {k: info[k] for k in ("repo", "type", "sha", "license")} | {"include": args.include}
    (folder / "hfpub.json").write_text(json.dumps(record, indent=1) + "\n")
    print(f"downloaded {repo_url(args.repo, args.type)} @ {info['sha']} (license: {info['license']}) -> {folder}")
    return EXIT_OK


def cmd_visibility(args, hub: Hub) -> int:
    private = args.to == "private"
    hub.set_private(args.repo, args.type, private)
    print(f"{args.repo} is now {args.to.upper()}")
    print(_undo(args, f"visibility {args.repo} {'public' if private else 'private'}"))
    return EXIT_OK


def cmd_rename(args, hub: Hub) -> int:
    hub.rename(args.repo, args.to, args.type)
    print(f"renamed {args.repo} -> {args.to}; the Hub redirects the old URL")
    print(_undo(args, f"rename {args.to} {args.repo}"))
    return EXIT_OK


def cmd_delete(args, hub: Hub) -> int:
    if args.confirm != args.repo:
        print("refusing: pass --confirm with the exact repo name")
        return EXIT_REFUSED
    hub.delete(args.repo, args.type)
    print(f"deleted {args.repo}; this cannot be undone (re-create and re-upload)")
    return EXIT_OK


def _repo_id(value: str) -> str:
    owner, _, name = value.partition("/")
    if not owner or not name or "/" in name:
        raise argparse.ArgumentTypeError(f"expected owner/name, got {value!r}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hfpub", description="Publish a folder to the Hugging Face Hub safely.")
    parser.add_argument("--version", action="version", version=f"hfpub {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, func, help_text: str, repo=True, folder=False, offline=False):
        p = sub.add_parser(name, help=help_text)
        if repo:
            p.add_argument("repo", type=_repo_id, help="owner/name")
            p.add_argument("--type", choices=["model", "dataset"], default="model")
        if folder:
            p.add_argument("dir", help="the local folder")
        p.set_defaults(func=func, offline=offline)
        return p

    add("whoami", cmd_whoami, "print the logged-in account name", repo=False)
    p = add("scan", cmd_scan, "look for secrets, home paths and local addresses", repo=False, offline=True)
    p.add_argument("dir")
    p.add_argument("--git-history", action="store_true",
                   help="also scan every committed file version, author and message on all refs")
    p.add_argument("--deny-file", help="file of words to flag wherever they appear (one per line, any case)")
    p = add("create", cmd_create, "create a repo (public unless --private)")
    p.add_argument("--private", action="store_true")
    for name, func, help_text in (("upload", cmd_upload, "upload a folder, then verify it"),
                                  ("publish", cmd_publish, "scan, create, upload and verify")):
        p = add(name, func, help_text, folder=True)
        p.add_argument("-m", "--message", default="upload")
        p.add_argument("--dry-run", action="store_true", help="show what would happen; no network")
        if name == "publish":
            p.add_argument("--private", action="store_true")
            p.add_argument("--allow-findings", action="store_true", help="upload even if scan finds something")
            p.add_argument("--deny-file", help="file of words to flag wherever they appear (one per line, any case)")
    add("verify", cmd_verify, "compare the Hub repo with the folder", folder=True)
    add("ls", cmd_ls, "list the files in a Hub repo")
    add("info", cmd_info, "print a repo's commit, licence and files").add_argument("--revision")
    p = add("download", cmd_download, "download a repo at one commit; records commit and licence", folder=True)
    p.add_argument("--revision", help="branch, tag or commit (default: main, resolved to its commit)")
    p.add_argument("--include", action="append", help="glob of files to fetch; repeatable (default: all)")
    add("visibility", cmd_visibility, "make a repo public or private").add_argument("to", choices=["public", "private"])
    add("rename", cmd_rename, "rename a repo; the Hub redirects the old URL").add_argument("to", type=_repo_id)
    add("delete", cmd_delete, "delete a repo (cannot be undone)").add_argument("--confirm", required=True)
    return parser


def main(argv: list[str] | None = None, hub: Hub | None = None) -> int:
    args = build_parser().parse_args(argv)
    needs_hub = not args.offline and not getattr(args, "dry_run", False)
    if needs_hub and hub is None:
        hub = Hub()
    return args.func(args, hub)


if __name__ == "__main__":
    sys.exit(main())
