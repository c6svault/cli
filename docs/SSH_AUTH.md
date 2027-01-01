# Authentication over SSH

Use the same commands and selected profile as in a local terminal. Access tokens
renew automatically. There is no extra connection daemon, session ID, socket setup
or owner terminal that must remain open.

For a failure, check the executable and local OS state without reading credentials:

```sh
type -a c6s
/opt/homebrew/bin/c6s version
/opt/homebrew/bin/c6s doctor --json
```

A locked Keychain is not logout. Do not delete profiles, repeat OAuth sign-in,
re-enroll the device or reconnect the vault to fix local storage.

Doctor reports advisory status, not the result of credential access. Ordinary
commands attempt the exact OS operation with UI suppressed in non-graphical or
unknown contexts. They do not reject access based on a status snapshot alone.

If an actual credential operation fails and the owner's terminal also cannot
access the Keychain, the owner may run in their terminal:

```sh
/usr/bin/security unlock-keychain
/opt/homebrew/bin/c6s whoami --json
```

Enter the Mac/Keychain password only at Apple's hidden prompt. Never supply it
through chat, `-p`, an environment variable or a file. The optional repository
`scripts/recover-keychain-access.command` verifies the installed signature and
runs these steps without collecting the password itself. Run it without sudo.

If access is still denied despite an unlocked store, stop and inspect the signed
executable and item authorization. Do not grant all applications access, edit
partition lists or disable automatic locking. Non-graphical execution returns a
typed error instead of waiting for invisible GUI authentication.

Success in one SSH terminal does not prove another macOS security context has
access. Recheck the originally failing command once; report its actual result.
No password-free workaround is promised for a genuinely locked OS store.
If the owner's terminal already works, do not keep asking them to unlock there.
Inspect how the failing background program was launched. A supported restart from
the working terminal is only a diagnostic experiment, not guaranteed recovery;
it can interrupt other work and must be owner-controlled. Do not transfer tokens,
switch security sessions or create an authorization bridge to work around this.

Normal account renewal remains 60-minute access, 30-day refresh idle and 90-day
absolute expiry. Child-process failure consumes only its one-time grant; it does
not log out. A profile metadata write failure after rotation preserves the new
credential: repair local file storage, not the account.
