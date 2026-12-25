# Contributing

Bug reports, fixes and improvements are welcome. For anything larger than a small fix, open an issue first so the
approach can be agreed before you spend time on it. Security issues: see [SECURITY.md](SECURITY.md).

## Before you open a pull request

Run what CI runs (`.github/workflows/ci.yml`):

| Check | Command | Needs |
|---|---|---|
| Static gate | `scripts/static-check.sh` | bash, git, python3 with PyYAML, shellcheck, cargo (dash, busybox when present) |
| Unit and dry-run tests | `tests/run.sh` | bash, python3 (no root, no network, no disk); Node.js 22.6+ for the TypeScript SDK's |
| Rust tests | `cd orchestrator && cargo test --workspace --locked` | the toolchain in `orchestrator/rust-toolchain.toml` |
| SDKs and `hsbx` together | `python3 sdk/conformance/run.py` | Node.js 22.6+, a built `orchestrator/target/debug/hsbx` |
| Release binaries | `scripts/build-release.sh --version v0.0.0-ci --out /tmp/rel --bins-only` | Docker (glibc 2.34 build), musl-tools |

`scripts/static-check.sh --no-cargo` skips `cargo fmt` / `clippy` when you run cargo yourself.

The full release (`scripts/build-release.sh` without `--bins-only`) builds the guest kernel, the EROFS bases and the
bare-metal ISO: it needs Docker, a lot of disk and time; run it on a disposable build machine, not your workstation.

## Rules the checks enforce

- Shell: `shellcheck -x -S style` clean; POSIX `sh` (dash) for the existing-host installer; no `set -x`.
- Rust: `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `Cargo.lock` committed (`--locked`).
- Pins: every downloaded input is pinned by digest in exactly one pins file (`host/versions-phase2.env`,
  `guest/versions-oss-toolchains.env`, `guest/versions-oss.env`, `guest/packs/pill/versions-pill.env`,
  `provision/versions.env`) and never copied elsewhere. Bump a pin in its file only.
- Hygiene: the open-source core carries no product-specific or site / personal identifiers
  (`python3 scripts/lib/oss_hygiene.py --core-pill-check`), and no file carries site or personal identifiers
  (`--site-check`). No secrets anywhere (`scripts/lib/secret_scan.py`); a test fixture that looks like one is marked
  `# secret-scan: allow`.
- Units: `scripts/lib/unit_lint.py` over `installer/host/systemd` and `installer/baremetal/files`.
- SDKs: after a change of `api/openapi.yaml` run `scripts/generate-sdks.py`. Every method has a case in
  `sdk/conformance/cases.json`, which both Python clients, the TypeScript one and `hsbx` must pass alike.
- Tests: new behavior comes with a unit or dry-run test (`tests/sh/test_*.sh`, `tests/py/test_*.py`) that runs
  without root, network or a real disk.

## Commits

Small, focused commits with a message that says what changed and why. By contributing you agree that your work is
licensed under `Apache-2.0 OR MIT` (see the License section of [README.md](README.md)).
