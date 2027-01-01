# AGENTS.md

## Product contract

- This repository is public. Keep private hosts, accounts, tickets and logs out of files,
  commits and pull requests.
- Do not invent cryptographic formats or approval behavior here; consume accepted
  versioned contracts and their test vectors under `internal/*/testdata`.
- Preserve stdout for successful human or machine output. Send errors, diagnostics,
  and progress to stderr.

## Security and Go

- Use Go 1.27 or newer and format with `gofmt`.
- Keep command I/O, credential storage, clocks, randomness boundaries, and service
  calls injectable for tests.
- Never print secret values, keys, recovery material, injected environment, or
  substituted commands in diagnostics or JSON.
- `otp get` of an owner-approved session is the sole derived-code output exception:
  only the generated OTP, identity and expiry metadata may be returned. The CLI
  never holds the seed.
- Requests and codes use keys released for that one request (RFC 0020). Never fall
  back to opening values with a stored vault root.
- Validate input before decrypting data or invoking the service/executor.
- Run `go test ./...`, `go test -race ./...`, and `go vet ./...` before committing.

## Git

- Commit messages must use `{type}: {message}`.
- Keep the `type` lowercase and concise.
- Write the `message` as an imperative, specific summary.
- Inspect staged and unstaged changes before every commit.
- Stage only files that belong to the current change.
