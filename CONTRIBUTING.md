# Contributing

Bug reports and pull requests are welcome.

## Reporting a conversion problem

Never attach a real export. Instead, describe the manager and version, the
command you ran and the loss report, or create a small export from a
throw-away vault that reproduces the problem.

## Adding or changing a format

- Base the mapping on the manager's documentation or its source code, and
  link it in the pull request.
- Readers fill the model in `crates/vaultferry/src/model.rs`. Writers must
  record in the `Report` everything they cannot store; nothing may be dropped
  silently.
- Never put secret values in errors or report messages.
- Add a round-trip test with synthetic data in `crates/vaultferry/tests/`.

## Checks

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

By contributing you agree that your work is licensed under the MIT license.
