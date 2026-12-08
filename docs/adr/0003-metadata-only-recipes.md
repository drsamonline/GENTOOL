# 0003 — Recipes carry metadata, never code

**Status:** Accepted · 2026-12-08

## Context

A compatibility recipe could be anything: a script, a patch binary, a bundle of
replacement DLLs. The most flexible design is also the most dangerous, because a
recipe hub is a distribution channel for other people's code.

## Decision

A recipe is JSON metadata only. It records:

- the SHA-256 of one specific build it applies to
- INI keys to clamp, and the values
- patch regions, expressed as offsets and bytes
- manifest settings

It never contains an executable, a script, or a binary payload.

## Why

A recipe that carries code is a supply-chain attack waiting for a maintainer's
account to be compromised. A recipe that carries *bytes and offsets* can only do
what `patch-pe` can do, and `patch-pe` refuses to run against a build whose hash
does not match.

The hash lock means a recipe cannot be quietly applied to a different version,
which is the failure mode that turns a helpful fix into a corrupted install.

## Cost

- Recipes cannot express logic. "If the INI has X, do Y" is not possible; a recipe
  is a flat list of changes.
- Every recipe is tied to one exact build. A vendor patch release invalidates it
  and someone has to write a new one.
- Contributors cannot ship a clever fix that needs a script.

## Consequences

The hub can be mirrored, reviewed in a pull request, and read by a human in under
a minute. That is the trade: less expressive, auditable.
