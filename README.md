# hfpub

A small command-line client for publishing a folder to the [Hugging Face Hub](https://huggingface.co) safely.

It wraps `huggingface_hub` with the steps that are easy to forget:

- **scan before upload**: refuse to publish tokens, private keys, home paths, local URLs and private IPs;
- **verify after upload**: compare every file on the Hub with the local copy (size and sha256);
- **print the undo**: every command that changes the Hub prints the command that reverts it.

## Install

```bash
uv tool install git+https://github.com/YauhenBichel/hf-publish
# or run once without installing
uvx --from git+https://github.com/YauhenBichel/hf-publish hfpub --help
```

Python 3.10 or newer. Log in once with `hf auth login` (or set `HF_TOKEN`). hfpub never reads, prints or stores the token itself; `huggingface_hub` handles it.

## Commands

| Command | What it does |
|---|---|
| `hfpub whoami` | print the logged-in account |
| `hfpub scan <folder> [--git-history] [--deny-file F]` | look for secrets, home paths, local addresses and e-mail addresses |
| `hfpub create <owner>/<name> [--private]` | create a repo (public unless `--private`) |
| `hfpub upload <owner>/<name> <folder> [--dry-run]` | scan, upload, then verify |
| `hfpub publish <owner>/<name> <folder> [--dry-run]` | scan, create, upload and verify |
| `hfpub verify <owner>/<name> <folder>` | compare the Hub repo with the folder |
| `hfpub ls <owner>/<name>` | list the files in a Hub repo |
| `hfpub info <owner>/<name> [--revision R]` | print the commit, licence and file names |
| `hfpub download <owner>/<name> <folder> [--include GLOB]` | download at one commit; writes `hfpub.json` with commit and licence |
| `hfpub visibility <owner>/<name> public\|private` | change visibility |
| `hfpub rename <owner>/<name> <owner>/<new-name>` | rename; the Hub redirects the old URL |
| `hfpub delete <owner>/<name> --confirm <owner>/<name>` | delete a repo (cannot be undone) |

Add `--type dataset` for dataset repos (the default is `model`). `--allow-findings` uploads despite scan findings; use it only after reading them.

Exit codes: `0` OK, `1` a problem was found (scan findings, verify mismatch), `2` refused (bad arguments, missing confirmation).

## Demo

The [examples/](examples/) folder has one clean folder and one that leaks. Neither command below needs network access.

```console
$ hfpub scan examples/leaky-folder
train.log:2: home path: checkpoint saved to /home/someone/runs/demo/ckpt.pt
train.log:3: local url: rics sent to http://127.0.0.1:5000
2 finding(s) in examples/leaky-folder
$ echo $?
1

$ hfpub publish someone/demo examples/demo-model --dry-run
scan: 0 finding(s)
dry run: would create https://huggingface.co/someone/demo (PUBLIC)
dry run: would upload to https://huggingface.co/someone/demo:
  README.md  136 B  sha256 93ce76a677ba
  config.json  41 B  sha256 c6b7479a8105
  weights.bin  3 B  sha256 ae4b3280e56e
  3 file(s), 180 B
```

## What the scan catches

| Finding | Example pattern |
|---|---|
| tokens and keys | Hugging Face, GitHub, PyPI, `sk-…` API keys, AWS access keys, PEM private keys |
| home paths | `/home/<user>/`, `/Users/<user>/` |
| local addresses | `localhost:<port>`, `127.0.0.1:<port>`, private IP ranges |
| e-mail addresses | any address, except no-reply senders (`noreply@…`, `…@users.noreply.github.com`) and `example.com/org/net` |
| your own words | each line of `--deny-file F` (any case), e.g. host and user names; the match is masked |
| forbidden files | `.env`, `credentials.json`, `id_rsa`, `kubeconfig`, `.netrc`, `*.pem`, `*.key` |

Token and key matches are masked in the output. Files over 20 MiB (weights) are not scanned for text. `.git`, `.venv`, caches and `__pycache__` are skipped and never uploaded.

**Allowed matches.** A `.hfpub-allow` file in the scanned folder lists exact matches that are fine, one per
line (`#` starts a comment), for example a documented default such as `127.0.0.1:8080`. Only that exact text
is skipped; `127.0.0.1:9000` on the next line is still a finding. Keep the deny file *outside* the folder: it names
the private things.

**Git history.** `--git-history` also scans every committed version of every file, and every author, committer
and commit message, on all refs. A leak removed in a later commit is still published by `git push`, so run it
before making a repo public.

The scan is a safety net, not a guarantee: read what you publish.

## Development

```bash
uv sync
uv run pytest -q
uv run ruff check .
```

The tests use a fake Hub client, so they need no network or account. The code is in [src/hfpub/](src/hfpub/):

- `scan.py`: leak patterns and the folder scanner;
- `manifest.py`: local file hashes and the comparison with the Hub;
- `hub.py`: a thin wrapper over `huggingface_hub.HfApi`;
- `cli.py`: the commands.

## Licence

[Apache-2.0](LICENSE)
