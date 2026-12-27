# Changelog

## Unreleased

## 0.8.1

- Fixed chunked uploads resuming with a local file that changed after the interruption, which could join old and new parts into one file. An upload now resumes only if the local file still starts with exactly the bytes already sent; otherwise the earlier parts are dropped and it starts at byte 0. Parts sent by earlier versions are not resumed.
- Fixed `--no-resume` failing with `Upload offset is invalid` while the server held earlier parts; it now drops them.
- An upload stops without storing anything when the local file changes while it is being sent.

## 0.8.0

- `upload` accepts a folder as the destination: a path ending in `/` or naming an existing folder uploads into it under the local file's name. Before, the folder's name was taken as the file name, and Seafile stored the upload beside the folder as `name (1)`.
- `upload` fails with `remote_exists` before sending anything when the target name is taken and `--overwrite` is not given, instead of letting the server store a renamed copy. `--overwrite` no longer replaces a folder with a file.
- Uploads, single-request ones included, are confirmed by the name, content id and size the server stored. A failed check is `upload_unconfirmed` and says what is on the server.
- Fixed `--overwrite` reporting success when the server still had an old file of the same size after a lost answer.

## 0.7.1

- Fixed `-v` repeating the public-route note on every request after a connect address failed; it now prints once per failure.

## 0.7.0

- Added `SEAFILE_CONNECT_ADDRESSES` (also accepted in library profiles): one or more IP addresses to connect to instead of resolving the server hostname, for every request to that host including download and upload links. TLS server name and certificate checks still use the real hostname. An address that does not answer within three seconds is skipped for the run and the public route is used; the global `-v`/`--verbose` flag prints a note about it to stderr.
- Renamed `SEAFILE_UPLOAD_DIRECT_IP` to `SEAFILE_CONNECT_ADDRESSES` and generalised it from curl-based single-request uploads to all requests. Removed the old variable, `upload --direct-ip`, the curl upload path and the `direct_origin` field of the upload result. Uploads larger than the chunk size now use the chunked route even when connect addresses are set.

## 0.6.0

- Added account mode: set `SEAFILE_REPO_ID` with `SEAFILE_ACCOUNT_TOKEN` or `SEAFILE_ACCOUNT_TOKEN_FILE` instead of `SEAFILE_REPO_TOKEN`, and every command runs through Seafile's regular user API for that library. Library profiles accept `SEAFILE_REPO_ID`.

## 0.5.0

- Relicensed from AGPL-3.0-only to AGPL-3.0-or-later; earlier versions stay AGPL-3.0-only.
- Added `SEAFILE_ACCOUNT_TOKEN_FILE`, an alternative to `SEAFILE_ACCOUNT_TOKEN` that reads the account token from a file.
