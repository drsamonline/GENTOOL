# 0004 — PolyForm Noncommercial 1.0.0

**Status:** Accepted · 2026-12-08 · supersedes MIT

## Context

The project shipped under MIT. The rest of the account (All4ONE, trestle) uses
PolyForm Noncommercial 1.0.0.

## Decision

Switch to PolyForm Noncommercial 1.0.0.

## Why

gentool is used by businesses to keep commercial software running. Noncommercial
terms keep it free for individuals, researchers, educators and internal
noncommercial use, and ask a commercial user to make contact.

It also matches the rest of the account, so there is one answer to "what licence
is this" across every repository.

## Cost

- It is **not** an OSI-approved open-source licence. It cannot be vendored into an
  open-source project, and some distributions will not package it.
- Anyone already relying on MIT for a commercial purpose has to stop or ask.
- It is longer and less understood than MIT, which costs adoption.

## Consequences

Recorded in `LICENSE` and in `pyproject.toml`. The badge and the landing page say
"PolyForm Noncommercial" rather than "open source", because it is not.
