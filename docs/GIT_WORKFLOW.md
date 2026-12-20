---
title: Git Workflow and Hygiene
description: Conventional Commits, atomic changes, pre-push verification, worktree isolation, and secret protection.
status: accepted
owner: platform
updated: 2026-12-20
tags: [git, commits, worktrees, security]
source_of_truth_for: [commit format, branch and worktree hygiene, secret exclusion]
---

# Git Workflow and Hygiene

## Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/) with focused, atomic changes:

```text
<type>(<optional-scope>): <imperative summary>
```

Allowed types: `feat`, `fix`, `perf`, `docs`, `refactor`, `test`, `chore`, `ci`.

Examples:
- `feat(agent): isolate concurrent runs in git worktrees`
- `fix(security): reject symlinks in zip extraction`
- `docs(standards): document YAML frontmatter schema`

## Verification Before Commit & Push

1. Run scoped checks for touched packages first, then the full test suite, linter, and build after the final edit.
2. Run `./scripts/verify.sh` to confirm docs, scripts, size budget, and links match repo state.
3. Stage only files touched in the current session using explicit paths or `git add -p`—never run `git add -A` or `git add .` when parallel agents share a worktree.
4. Keep pull requests focused and reviewable (target under ~500 lines / ~10 files when practical), avoid emojis in commits/PRs/issues, and include `Co-Authored-By` trailers if required by the target repo.

## Safe Automation & Worktrees

- Set `GIT_TERMINAL_PROMPT=0` in automated git subprocesses so missing credentials fail fast instead of hanging.
- Run parallel coding agents in isolated `git worktree` checkouts so concurrent edits never collide on the main working tree.
- Never run `git reset --hard`, `git clean -fd`, or `git push --force` without explicit user approval.

## Secret & Artifact Exclusion

Never commit:
- `.env`, API keys, certificates, or local SQLite/runtime databases.
- Build or dependency directories (`target/`, `node_modules/`, `.venv/`, `dist/`, `__pycache__/`).
