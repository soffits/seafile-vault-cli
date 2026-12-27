# Seafile Vault CLI

A CLI client that works with a single [Seafile](https://www.seafile.com/) library. You hand it a repo token (Seafile ties that token to one library), or an account token plus the library id, and it can list, search, read, download, and upload files in that library; it also covers shares, locks, metadata, and history. Each command prints a single JSON line and never prompts, which makes it a good fit for terminals, scripts, scheduled jobs, and AI agents. There's also an optional MCP server that exposes the read-only side as tools.

## Safety

The tool is built on the idea that whoever uses it can't exceed the token's limits, and by default can do less.

- A library is named by `SEAFILE_REPO_TOKEN` (one library only) or by `SEAFILE_REPO_ID` together with an account token; exactly one of the two. Environment variables are the sole source of tokens; command-line arguments never supply them.
- `SEAFILE_PERMISSION_MODE` starts at `read_only`. To write, you need `read_write`, and certain writes also require a confirmation flag you set explicitly.
- With a repo token, `SEAFILE_ACCOUNT_TOKEN` is optional; it comes into play only for thumbnails, for sharing whichever library is current, and for history. In account mode it is the credential for everything, and the commands can reach only the one library named by `SEAFILE_REPO_ID`. Instead of the value, `SEAFILE_ACCOUNT_TOKEN_FILE` can name a file holding it (set only one of the two). The repo token and account token travel in separate headers and are never combined.
- Any remote path must be a POSIX path that is absolute and normalized. The tool rejects `.`, `..`, relative paths, doubled slashes, control characters, and dangerous actions on the library root; it also rejects links from the server that point somewhere unexpected.
- Links for downloads and uploads have to share the server's origin. Errors and results get scrubbed of passwords, authorization headers, tokens, and URLs that carry tokens.
- Output drops repo ids, emails for owners and modifiers, lock holders, and other internals no caller needs; it keeps the ids for views, tags, and records that later commands accept.
- When someone requests a thumbnail, the tool never downloads the original file as a fallback.

## Installation

Install from the public source:

```bash
pipx install git+https://github.com/soffits/seafile-vault-cli.git
```

For a local checkout:

```bash
git clone https://github.com/soffits/seafile-vault-cli.git
cd seafile-vault-cli
uv sync --extra dev
uv run seafile-vault --help
```

Install MCP support only when needed:

```bash
pipx install 'git+https://github.com/soffits/seafile-vault-cli.git#egg=seafile-vault-cli[mcp]'
uv sync --extra dev --extra mcp
uv run seafile-vault-mcp
```

## Configuration

Required, with a repo token:

```bash
export SEAFILE_SERVER_URL="https://seafile.example.com"
export SEAFILE_REPO_TOKEN="repo-token-for-one-library"
export SEAFILE_PERMISSION_MODE="read_only"
```

Or, in account mode, a library the account can already see (owned, or shared to it directly or through a group):

```bash
export SEAFILE_SERVER_URL="https://seafile.example.com"
export SEAFILE_REPO_ID="library-uuid-from-GET-/api2/repos/"
export SEAFILE_ACCOUNT_TOKEN_FILE="$HOME/.config/seafile/account-token"
export SEAFILE_PERMISSION_MODE="read_only"
```

Account mode talks to Seafile's regular user API (`/api/v2.1/repos/<id>/...`, `/api2/repos/<id>/...`) instead of `/api/v2.1/via-repo-token/`. Commands, JSON output, permission mode, size limits, path checks, chunked upload, and hash checks are the same. Differences: directory times are reported in UTC, moving a directory renames on a name clash instead of merging, and resumable upload probing works (`resume_supported`). The permissions are the account's own, so the server may allow more than a repo token would; keep `SEAFILE_PERMISSION_MODE=read_only` unless you are writing. Setting both `SEAFILE_REPO_TOKEN` and `SEAFILE_REPO_ID` is a configuration error.

Optional:

```bash
export SEAFILE_ACCOUNT_TOKEN="account-token-for-optional-capabilities"
export SEAFILE_MAX_DOWNLOAD_SIZE=1073741824
export SEAFILE_MAX_READ_SIZE=1048576
export SEAFILE_MAX_WRITE_SIZE=10485760
export SEAFILE_REQUEST_TIMEOUT=30
export SEAFILE_UPLOAD_TIMEOUT=3600
export SEAFILE_UPLOAD_CHUNK_SIZE=64MiB
export SEAFILE_CONNECT_ADDRESSES="100.64.0.10"
```

`SEAFILE_CONNECT_ADDRESSES` takes one or more comma-separated IP addresses and connects to them instead of resolving the server hostname, for every request to the `SEAFILE_SERVER_URL` host and port, including the download and upload links the API returns on that host. The URL, `Host` header, TLS server name and certificate check keep using the real hostname, so the address must serve a valid certificate for it. This suits a private or direct route that is faster than the public one, for example a VPN address next to a proxied public hostname. An address that does not answer within three seconds is skipped for that run (retried after 60 seconds in a long-lived process) and the next address, then the normal public route, is used. The fallback is silent; add `-v` or `--verbose` (`seafile-vault -v download ...`) to print a note to stderr. If an address answers but fails TLS, the request fails instead of falling back. Setting it makes the client ignore HTTP proxy environment variables.

`download` streams directly to a mode-`0600` temporary file and has no file-size limit by default. Set `SEAFILE_MAX_DOWNLOAD_SIZE` only when an operator needs an explicit on-disk download cap. `SEAFILE_MAX_READ_SIZE` remains the in-memory limit for text, bytes, and base64 reads.

Use `read_only` for inspection and short-lived `read_write` only for sessions that must mutate remote state.

## Profiles

`seafile-library` selects one named profile from `~/.config/seafile-vault/libraries` or `SEAFILE_LIBRARY_CONFIG_DIR`:

```bash
seafile-library --list
seafile-library docs repo-info
seafile-library docs search / --name '*.md'
seafile-library docs metadata views list
```

A profile named `docs` maps only to `docs.env`. Profile files are strict UTF-8 `KEY=VALUE` files, without shell evaluation. The launcher rejects traversal, control characters, symlinks, unsupported keys, duplicate keys, malformed lines, NUL bytes, insecure directory permissions, and env files readable or writable by group/other users. Supported Seafile keys are `SEAFILE_SERVER_URL`, `SEAFILE_REPO_TOKEN`, `SEAFILE_REPO_ID`, `SEAFILE_ACCOUNT_TOKEN`, `SEAFILE_ACCOUNT_TOKEN_FILE`, `SEAFILE_PERMISSION_MODE`, size/time limits, chunk settings, and connect addresses.

## Commands

Read-only examples:

```bash
seafile-vault repo-info
seafile-vault list /
seafile-vault list / --recursive --type file --compact
seafile-vault search / --name '*.md' --type file --max-results 50
seafile-vault stat /docs/note.md
seafile-vault download /docs/note.md ./note.md
seafile-vault download-link /docs/note.md
```

Write examples:

```bash
SEAFILE_PERMISSION_MODE=read_write seafile-vault mkdir /exports
SEAFILE_PERMISSION_MODE=read_write seafile-vault mkdir /exports/2026/august --parents
SEAFILE_PERMISSION_MODE=read_write seafile-vault rename /drafts/note.md final.md
SEAFILE_PERMISSION_MODE=read_write seafile-vault move /drafts/final.md /exports
SEAFILE_PERMISSION_MODE=read_write seafile-vault copy /docs/note.md /exports
SEAFILE_PERMISSION_MODE=read_write seafile-vault copy /docs/project /exports --dir
SEAFILE_PERMISSION_MODE=read_write seafile-vault delete /exports/final.md
```

File copies use the single-file operation and preserve the server's conflict-renamed destination name. Directory copies use Seafile's synchronous single-item batch-copy route; copying into the source directory, the same parent, or a descendant is rejected locally.

Uploads:

```bash
SEAFILE_PERMISSION_MODE=read_write seafile-vault upload ./local.md /docs/
SEAFILE_PERMISSION_MODE=read_write seafile-vault upload ./local.md /docs/renamed.md
SEAFILE_PERMISSION_MODE=read_write seafile-vault upload ./local.md /docs/local.md --overwrite
SEAFILE_PERMISSION_MODE=read_write seafile-vault upload ./large.zip /exports/large.zip --chunked
SEAFILE_PERMISSION_MODE=read_write seafile-vault upload ./large.zip /exports/large.zip --chunk-size 64MiB
```

A destination that ends in `/`, or that is an existing folder, means "into this folder under the local file's name", as with `cp`; the folder must exist (`mkdir --parents`). Any other destination is the full target file path. If the target name is taken, the command fails with `remote_exists` before sending anything; `--overwrite` replaces a file and never a folder.

After the last byte the CLI checks the name, content id and size the server stored. `upload_unconfirmed` means the last part was sent but the result could not be confirmed as the file you asked for: the message says what is on the server when it can be read, so look there before uploading again instead of retrying.

An interrupted chunked upload resumes when the same command runs again and the server supports it, but only if the local file still starts with exactly the bytes already sent. A small record under `$XDG_STATE_HOME/seafile-vault/uploads/` (default `~/.local/state`) keeps a SHA-256 of them, without names or secrets. Otherwise the earlier parts are dropped and the upload starts at byte 0, as it always does with `--no-resume`. A file that changes while it is being uploaded is not stored.

Uploads open the local source once with symlink-safe flags, verify a regular file descriptor, check `SEAFILE_MAX_WRITE_SIZE`, and stream from that descriptor. Native chunked upload bounds each multipart request below `100000000` bytes.

## Locks

Locks are finite server locks plus local tracking records. Every successful `lock` must be paired with `unlock`, preferably in `finally` or a shell `trap`:

```bash
SEAFILE_PERMISSION_MODE=read_write seafile-vault locks
SEAFILE_PERMISSION_MODE=read_write seafile-vault lock /docs/note.md --expires 900
trap 'SEAFILE_PERMISSION_MODE=read_write seafile-vault unlock /docs/note.md >/dev/null || true' EXIT
# edit/upload the protected file here
SEAFILE_PERMISSION_MODE=read_write seafile-vault unlock /docs/note.md
trap - EXIT
SEAFILE_PERMISSION_MODE=read_write seafile-vault locks
```

Use `locks --prune` only after a `locks` audit proves records are stale because the server reports unlocked or the file is gone. Do not leave locks behind for other clients.

Normal `unlock` refuses paths absent from the local registry so it cannot silently release a lock created by another client. If the registry was genuinely lost, first verify the exact path and lock ownership, then use the explicit recovery form `unlock PATH --force-untracked --confirm`.

## History, restore, shares and thumbnails

History requires an account token (`SEAFILE_ACCOUNT_TOKEN`, or account mode):

```bash
seafile-vault history library --page 1 --per-page 100
seafile-vault history file /docs/note.md --cursor 0123456789abcdef0123456789abcdef01234567
```

Restore uses the repo token, requires `read_write`, and requires confirmation:

```bash
SEAFILE_PERMISSION_MODE=read_write seafile-vault restore file /docs/note.md --commit 0123456789abcdef0123456789abcdef01234567 --confirm
SEAFILE_PERMISSION_MODE=read_write seafile-vault restore dir /docs/archive --commit 0123456789abcdef0123456789abcdef01234567 --confirm
```

Public share list/create/revoke use `SEAFILE_ACCOUNT_TOKEN`. Creation requires finite expiry and explicit public confirmation; revoke reads the raw token from stdin and redacts it from errors:

```bash
seafile-vault share list
SEAFILE_PERMISSION_MODE=read_write seafile-vault share create /docs/note.md --expire-days 7 --permission view-only --confirm-public
printf '%s\n' "$SHARE_TOKEN" | SEAFILE_PERMISSION_MODE=read_write seafile-vault share revoke --token-stdin --confirm
```

Thumbnails use the explicit account-token thumbnail API to generate and fetch the server preview without downloading the original file. The output is a local mode-0600 image file suitable for agent vision tools:

```bash
seafile-vault thumbnail /images/diagram.png ./diagram-thumb.png --size 256 --overwrite
```

## Metadata

Metadata commands use Seafile v13 repo-token metadata routes. Reads work in `read_only`; mutations require `read_write`, `--confirm`, and bounded `--json-stdin` for server-native bodies. JSON stdin must be exactly one UTF-8 JSON object, with no trailing data, and is capped at 262144 bytes.

Read examples:

```bash
seafile-vault metadata views list
seafile-vault metadata views get VIEW_ID
seafile-vault metadata records list VIEW_ID --start 0 --limit 100
seafile-vault metadata tags status
seafile-vault metadata tags list --start 0 --limit 100
seafile-vault metadata tags files TAG_ID
printf '%s\n' '{"tags_ids":["TAG_ID"]}' | seafile-vault metadata files tags --json-stdin
```

Mutation examples:

```bash
printf '%s\n' '{"records_data":[{"record_id":"REC_ID","record":{"name":"Updated"}}]}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata records update --json-stdin --confirm
printf '%s\n' '{"name":"Review","type":"table","data":{}}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata views create --json-stdin --confirm
printf '%s\n' '{"view_id":"VIEW_ID","view_data":{"name":"Review 2"}}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata views update --json-stdin --confirm
printf '%s\n' '{"view_id":"VIEW_ID"}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata views delete --json-stdin --confirm
SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata tags enable --lang en --confirm
SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata tags disable --confirm
printf '%s\n' '{"tags_data":[{"name":"Important"}]}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata tags create --json-stdin --confirm
printf '%s\n' '{"tag_ids":["TAG_ID"]}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata tags delete --json-stdin --confirm
printf '%s\n' '{"file_tags_data":[{"record_id":"REC_ID","tags":["TAG_ID"]}]}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata files assign-tags --json-stdin --confirm
printf '%s\n' '{"target_tag_id":"TAG_ID","merged_tags_ids":["OLD_TAG_ID"]}' | SEAFILE_PERMISSION_MODE=read_write seafile-vault metadata tags merge --json-stdin --confirm
```

If metadata or tags are disabled for the library, commands return a structured `capability` error with an actionable message. Routes that a deployment does not expose are reported as unsupported capabilities rather than emulated through arbitrary URL calls.

## MCP

`seafile-vault-mcp` exposes safe read tools only: repo info, directory list, recursive name search, UTF-8 text read, same-origin download link, library/file history, current-library share list, metadata views list/get, metadata records list, metadata tags status/list, and tag files. It does not expose share creation/revocation, restore, lock/unlock, uploads, writes, deletes, moves, renames, or metadata mutations.

## JSON output

Successful commands write one compact JSON object to stdout:

```json
{"data":{"repo_name":"Example"},"ok":true}
```

Errors write one compact JSON object to stderr:

```json
{"error":{"code":"permission_denied","message":"write operation blocked: set SEAFILE_PERMISSION_MODE=read_write"},"ok":false}
```

Exit codes are stable: `0` success, `2` usage, `3` configuration or unsupported capability, `4` permission mode, `5` path/link/local input security, and `6` Seafile/remote/size/local lock failures.

## Development

Where things live: `client.py` has the Seafile protocol and the security checks, `backend.py` the two API dialects (repo token and account token), `cli.py` command dispatch and the JSON envelopes, `metadata.py` the metadata commands and bounded JSON stdin parsing, `mcp_server.py` the read-only MCP tools, and `lock_registry.py` local lock state and `upload_resume.py` the record of interrupted uploads (no secrets in either), all under `src/seafile_vault_cli/`. Tests never contact a live Seafile server or GitHub.

```bash
uv sync --extra dev --extra mcp
uv run ruff check src tests pyproject.toml
uv run pytest
uv build
```

## License

Copyright © 2026 Sakina. Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE).
