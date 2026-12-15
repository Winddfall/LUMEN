---
name: lumen-contribute
description: >-
  Guide coding agents through contributing to LUMEN. Use when implementing a bug fix,
  feature, detection rule, or documentation PR to check Issue /claim status, enforce
  safety and plain-Chinese UX boundaries, write offline tests, and run CI preflight checks.
---

# LUMEN Contribution Workflow

Follow these steps whenever helping a contributor prepare a change in LUMEN.

## Steps

1. **Check Issue & `/claim` status**
   - Confirm the target GitHub Issue and verify the contributor has commented `/claim` on it (tiny typo/doc fixes may skip this).
   - Read [pr-and-commit-guide.md](./references/pr-and-commit-guide.md) for claim, commit, and PR rules.

2. **Verify project boundaries & codebase layout**
   - Review [codebase-and-rules.md](./references/codebase-and-rules.md) before designing changes.
   - Ensure the change preserves read-only scanning, zero telemetry, reversible-only Android remediation, privacy redaction, port-agnostic iOS hints, and plain-Chinese user-facing copy.

3. **Implement & add offline unit tests**
   - Make minimal, focused edits inside `src/main/kotlin/dev/lumen/`.
   - Add deterministic unit tests under `src/test/kotlin/dev/lumen/` using fake `Adb` / `IosRemote` doubles — see [offline-test-patterns.md](./examples/offline-test-patterns.md).

4. **Run preflight verification**
   - Execute [preflight.sh](./scripts/preflight.sh) from the repository root (checks branch, iOS port-hint guard, script syntax, unit tests, and `installDist`):
     ```bash
     ./.agents/skills/lumen-contribute/scripts/preflight.sh
     ```

5. **Prepare commit & Pull Request**
   - Commit with Conventional Commits (`<type>(<scope>): <summary>`).
   - Fill out the repository PR template (`Closes #<id>`, test results, and real-device notes if applicable).
