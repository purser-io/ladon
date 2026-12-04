# Contributing

1. Fork and branch from `main`.
2. Run `make check` and `make ui-test` before opening a pull request; CI
   runs the same plus the container build and the `huggingface_hub`
   end-to-end script.
3. Keep responses on HuggingFace compatible routes byte-compatible with
   huggingface.co field names; add a case to
   `internal/server/server_test.go` for behaviour changes.
4. Update `CHANGELOG.md` under *Unreleased*.
5. Commit messages: short imperative subject, body explaining why.

Bug reports should include the client (`huggingface_hub` version or UI),
the request path and the server log line.
