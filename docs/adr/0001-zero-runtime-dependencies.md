# 0001 — One runtime dependency

**Status:** Accepted · 2026-12-08

## Context

gentool is run on machines where the legacy software lives: a clinic back office,
a factory floor PC, a locked-down terminal. Installing it must not mean resolving
a dependency tree, and the code has to stay auditable by someone reading it for
the first time.

The work is byte manipulation — parsing PE headers, deflate streams, minidumps,
INI text. All of it is in the standard library.

## Decision

`pefile` is the only runtime dependency. Everything else is standard library.

## Why

`pefile` is the one thing that would be genuinely expensive to reimplement: PE
parsing has decades of undocumented edge cases and its behaviour is the de-facto
reference. Everything else is either trivial (`struct`, `zlib`, `hashlib`) or
would be a liability to depend on for a tool that runs offline.

## Cost

- No `click`/`typer`, so the CLI is plain `argparse` and the help text is ours to
  write and to keep current.
- No `jsonschema`, so config validation is hand-written in `config.py`. That is
  roughly 200 lines and is tested.
- No `pytest` fixtures in the shipped tool, so tests use `unittest` where they
  need to run under both.

## Consequences

`pip-audit` watches one package, and a security advisory in it is a security
advisory in gentool. That is stated in the threat model.
