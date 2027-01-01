# Owner encrypted backup and restore

Shipped in signed stable v0.9.20 on 2026-09-11. The versioned contract is
maintained in `c6s/docs/VAULT_ARCHIVE.md` with a public synthetic interoperability vector.

## Scope

Export the selected profile's **hosted Personal vault**, including all active typed
items, exact field values/line endings, OTP seeds and ready binary attachments.
Unsynchronized local branches/conflict copies, history/trash, account/device/root/
recovery keys and approvals are excluded. Sync or preserve local work separately.
No actual personal vault is needed to run the synthetic tests.

Choose a unique random passphrase of at least 16 UTF-8 bytes and store it separately.
Only stdin is accepted, never a password argument or exported environment variable.
One final LF/CRLF is removed from password input; secret/file data is not normalized.
Do not put a literal password into shell history. An interactive shell can read a
non-exported variable with hidden input and pass it using its builtin `printf`, then
unset the variable immediately. Automation/agents must not collect this owner password.

## Commands

All commands below read the separate archive password from stdin. Placeholder paths
must be replaced; never pipe an existing account token or vault secret as a password.

```text
c6s --profile personal vault export --remote --out <new-backup.c6s> --password-stdin
c6s vault verify --file <backup.c6s> --password-stdin --json
c6s --profile personal vault import --remote --file <backup.c6s> --into <exact-vault-id> --password-stdin
c6s --profile personal vault import --remote --file <backup.c6s> --into <exact-vault-id> --journal <restore-journal.c6s> --password-stdin --yes
```

The first import command only previews counts and conflicts. Check the selected
profile and destination using `whoami` and `vault remote-status` before applying.
Import adds new IDs; it never replaces source/existing items or revives tombstones.
No old grant/approval is restored. Field/file policies remain unchanged; OTP seeds
remain `never_agent`. This owner interface is deliberately absent from MCP.

Keep the encrypted journal and original backup after interruption. Retry the exact
same profile, archive, destination and journal; do not delete destination records or
generate a different journal to bypass conflict. A failed response may have committed,
so the journal reuses the exact encrypted bodies and idempotency keys. Authentication
expiry can require login before resuming but never requires discarding the journal.
Restored objects changed or deleted after an earlier attempt stop the restore safely.

Output contains counts only. `--json` emits successful results to stdout and stable
error codes/progress to stderr. Offline `verify` never opens Keychain or logs in.
Encrypted files are mode 0600 and published without overwriting an existing path.
Keep redundant copies, and verify an archive before relying on it for recovery.

The first implementation bounds plaintext JSON to 64 MiB, at most 10,000 items/files,
and aggregate exported attachment bytes to 32 MiB. Existing per-file limits also
apply. Oversize/unfinished/concurrently changed vaults fail instead of silently
truncating. These are parser/memory limits, not a Free quota or a point-in-time
database snapshot. Native settings UI and independent security review remain pending.
