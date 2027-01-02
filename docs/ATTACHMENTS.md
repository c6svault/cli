# Encrypted attachment upload

Available since v0.9.19; install v0.9.20 or later for the corrected macOS 14+
deployment target. Check `c6s attachment upload --help` before using this with an
older installation. This writes directly to the selected
connected hosted vault; no subsequent `vault upload` is needed.

```sh
c6s --profile work item list --remote --json
c6s --profile work attachment upload REMOTE_ITEM_ID --file /path/to/settings.json --json
c6s --profile work attachment list REMOTE_ITEM_ID --json
```

The existing remote item receives a new attachment. Its fields/revision and other
attachments are not replaced. Exact bytes, including final newlines, remain intact.
Files must be regular (not symlinks/directories) and at most 16 MiB minus 28 bytes.
File contents and descriptive metadata are encrypted locally before transmission;
there is no plaintext temporary file or file-content output.

Optional flags: `--name` for the encrypted filename, `--media-type` (default
`application/octet-stream`), and `--agent-policy` (default `reference_only`).
Any file can be requested for a separately approved exact action, except one stored as
`never_agent`. Upload is not
authorization to read/use the file. Existing `request create --inject-file` still
binds the attachment ID, attachment revision, process and destination. Before
submitting, the CLI checks that the pinned attachment revision is ready; the
approving device refuses `never_agent`. Use the attachment revision from `c6s attachment list`.

A CLI without the vault key can upload too, and the upload needs no approval. It seals
the file for the owner's devices and cannot read it back. The first upload works after the
owner has opened a current c6s app once, because that app gives the CLI the public key.
Such a CLI reports no `agentPolicy` when it resumes a journal. In `attachment list --json` it
leaves out `plaintextLength`, and `filename`, `mediaType` and `agentPolicy` are empty.

## Files in an organization's vault

`attachment list`, `upload` and `delete` and `request create --inject-file` also take an
organization's item as `<organization-id>/<vault-id>/<item-id>`
(RFC 0033).
Such a file never changes, so its revision is always 1 and `attachment policy` doesn't
apply: upload the file again with another policy and delete the old one. An item has at most
100 files. `c6s item delete` deletes an item with its files. `attachment list --json` always
leaves out `plaintextLength` for these files.

## Interrupted uploads

Before contacting the server the CLI atomically saves a mode-0600 ciphertext-only
retry journal in the private c6s cache. `--journal /path/to/new-journal.json` chooses
a different new path. It never overwrites an existing file. The journal includes no
source path, filename, plaintext digest, access token or vault key. It contains
encrypted metadata/content and non-secret routing/idempotency data, so treat it as
a sensitive encrypted local record rather than shareable support output.

The default location comes from the OS cache directory (`$HOME/Library/Caches`
on macOS; `$XDG_CACHE_HOME`, or `$HOME/.cache`, on Linux). Missing cache parents
are created with mode 0700; existing directories are never chmod'd. The cache root
must be owned by the current user and not group/world-writable, and the `c6s` and
`attachment-uploads` directories must be owner-private. Cache or application
directory symlinks, non-directories, unsafe writable ancestors and wrong owners
fail before a remote write. Trusted root-owned system aliases such as macOS
`/var` are supported, but user-controlled symlink ancestors are rejected. If the
default location is unavailable, choose an explicit new `--journal` path. These
checks also apply to the default journal for attachment policy changes.

The response identifies the journal. Preserve it when connectivity fails:

```sh
c6s --profile work attachment upload --resume /path/to/journal.json --json
```

Resume reuses the same attachment ID, encrypted bytes and idempotency keys, even
after a lost successful response; the original file is no longer needed. Do not
repeat the original `--file` command unless a second attachment is intentional.
Never edit a journal, combine resume with policy/file options, or use another
account's key. Completed journals can be removed after verifying `state: ready`.

`--json` writes success metadata to stdout and errors to stderr. No raw server
errors or file values are included. Important error codes:

| Code | Safe next step |
| --- | --- |
| `attachment_upload_failed` | Retain and explicitly resume the same journal after checking connectivity. |
| `attachment_conflict` | Stop; inspect the exact remote metadata. Do not delete, remap or overwrite. |
| `attachment_parent_unavailable` | Verify the existing remote item ID and selected profile. |
| `attachment_journal_invalid` | Check the original profile/vault; never edit the journal or bypass authentication. |
| `attachment_journal_write_failed` | Check the private cache location or choose a new `--journal` path; no remote write was attempted. |
| `attachment_vault_key_changed` | The vault got a new key before the upload finished. Upload the file again; this journal can't finish. |
| `attachment_vault_unavailable` | The message says why the organization's vault can't be used. |
| `attachment_connection_required` | Finish trusted-device/vault connection using the existing onboarding flow. |

This command is owner-authorized upload, not a new MCP approval or plaintext
download surface. It does not silently broaden agent permissions.
