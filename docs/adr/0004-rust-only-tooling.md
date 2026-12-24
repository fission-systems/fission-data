# ADR 0004: Rust only; `xtask` for automation, Rhai for scripts

**Status:** Accepted (2026-12-24)
**Date:** 2026-12-24
**Deciders:** fission-data maintainers

## Context

The repository builds and validates data with Python (about 21,700 lines with
tests) and reads it with Rust. Trust, provenance, canonical hashing and the FPK2
format are implemented in both, so a rule change has to be made twice.

## Decision

The repository ends up with no Python.

- Product logic lives in library crates: the reader in `rust/fission-kb`, the
  data tooling in `rust/fission-data`.
- Automation (build, validate, release, the steps CI runs) is `cargo xtask`.
  Workflows call it and carry no inline programs.
- Scripts, meaning programs a maintainer edits without changing the tooling,
  are written in Rhai and run by `cargo xtask`. The Rhai host is added with the
  first script, not before.

`fission-data` is a separate crate so that Fission, which depends on
`fission-kb`, does not take on the tooling's dependencies.

## Order

A Python module is deleted when nothing imports it any more.

1. Validation: `tools/validate.py` becomes `cargo xtask validate`. CI switches to
   it in the same change.
2. Knowledge-base rules: the `kb_*` modules, FPK2 writing and the builders that
   use them. This ends the duplication of rules.
3. Dataset builders (FunctionDB, TypeDB, SemanticDB, source fetching, catalog).
   The reproducibility workflow already rebuilds the data and compares it, so a
   ported builder is accepted when its output is byte-identical.
4. Measurements. One-off experiments whose results are recorded in `docs/` are
   deleted; the ones still used are ported or rewritten as Rhai scripts.

## Acceptance for a ported check

The Rust and Python versions run on the same inputs, including deliberately
broken copies of the data, and must accept and reject the same ones with the
same messages before the Python version is deleted.

## Alternatives considered

- **Keep Python as an independent second implementation.** It cross-checks the
  Rust reader, but every rule is written twice. Golden vectors keep the pinned
  behaviour after the Python code is gone.
- **Put the tooling in `fission-kb` behind a feature.** One crate fewer, but the
  consumer library would carry TOML, regex and builder code.
- **Shell scripts for automation.** Not portable to Windows and not testable.

## Consequences

- No independent implementation checks the Rust reader once the port is done.
- Contributors need only a Rust toolchain to work on the data.
