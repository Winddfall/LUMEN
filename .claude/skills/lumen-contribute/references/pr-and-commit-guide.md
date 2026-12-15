# Issue, Commit & PR Guide

## 1. Issue & `/claim` Policy
- Search open/closed issues first to avoid duplicate work.
- Use `.github/ISSUE_TEMPLATE/bug_report.md`, `feature_request.md`, or `app_sighting.yml` when filing new issues.
- Comment `/claim` on the target issue before starting work (first-come, first-served). If there is no meaningful progress or update within 7 days, maintainers may reopen the issue.
- Tiny typo/dead-link fixes may open a PR directly without claiming first.

## 2. Conventional Commits
Format: `<type>(<scope>): <summary>`

Common types: `feat`, `fix`, `docs`, `perf`, `refactor`, `test`, `ci`, `chore`.

Examples:
- `feat(ios): add lumen ios setup wizard`
- `fix(remediation): show advice on failed apply`
- `perf(scan): pipeline APK analysis with cache/streaming`
- `docs(readme): clarify jailbroken iPad 7 setup steps`

## 3. Pull Request Checklist
Follow `.github/PULL_REQUEST_TEMPLATE.md`:
- Keep one PR focused on one issue/feature.
- Include `Closes #<issue-id>` at the top of the PR description.
- Check off `./scripts/test.sh` verification and note real-device test details if applicable.
- Ensure GitHub Actions `CI` (`./scripts/test.sh --full`) passes before requesting review.
