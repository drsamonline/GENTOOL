# 0006 — Patching validates everything, then writes

**Status:** Accepted · 2026-12-08

## Context

`patch-pe` applies a spec that may name several files and many byte regions. The
original implementation walked the spec and wrote each file as it went.

## Decision

Two phases. Phase one validates every file, every hash and every region against
what is on disk, and computes the result in memory. Phase two writes. If anything
fails in phase one, nothing is written at all.

## Why

A half-patched application is worse than an unpatched one. It will not run, it may
not uninstall, and the vendor's next update may not apply. The failure mode is not
"the fix did not work" but "the application is now broken in a way nobody can
diagnose".

Validation is cheap; writing is not reversible by the time you notice.

## Cost

- The whole result is held in memory before writing, so patching a 2 GB binary
  needs 2 GB free.
- Two passes over the data instead of one.
- The write phase can still fail partway (disk full, permissions), so it has its
  own rollback from the in-memory originals.

## Consequences

Both SHA-256 locks became mandatory at the same time: `orig_sha256` proves the
file is the build the spec describes, `patched_sha256` proves the spec produces
what it claims. Without the second, phase one could validate successfully and
still write the wrong bytes.
