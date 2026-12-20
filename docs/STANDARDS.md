---
title: Standards and Rationale
description: Why concise AGENTS.md works, YAML frontmatter schema, coding standards, and skills-first execution.
status: accepted
owner: platform
updated: 2026-12-20
tags: [agents, standards, docs, frontmatter, skills]
source_of_truth_for: [AGENTS.md design rules, docs frontmatter schema, coding standards]
---

# Standards and Rationale

`AGENTS.md` is the cross-tool open standard for repository-level AI agent instructions (supported by Codex, Claude Code, Cursor, Copilot, Zed, Aider, and Windsurf).

## Why Concise Beats Bloated

1. **Token budget & accuracy**: Long, auto-generated instruction files dilute attention and increase reasoning cost. Keep `AGENTS.md` under ~150 lines and under OpenAI Codex's 32 KB project cap.
2. **Non-obvious invariants only**: Document exact commands, architectural boundaries, and failure modes an agent cannot infer by reading `Cargo.toml` or `package.json`.
3. **Imperative & scannable**: Use short bullets, bold lead-ins, and explicit `Always` / `Never` rules rather than conversational prose.

## Documentation Frontmatter Schema

Every Markdown file under `docs/` must begin with YAML frontmatter:

```yaml
---
title: Document Title
description: One-line summary of what this document covers.
status: accepted # draft | accepted | deprecated
owner: platform
updated: 2026-12-20 # YYYY-MM-DD
tags: [topic, subsystem]
source_of_truth_for: [invariants or modules owned by this doc]
---
```

When behavior changes, update the owning doc and bump `updated` in the same commit.

## Coding Standards Summary

- **Design for testability**: Keep domain logic pure and isolate external I/O behind thin adapters so tests run offline in milliseconds.
- **Explicit error handling**: Never swallow errors or rely on `.unwrap()` / bare `except:` in production paths.
- **Meaningful comments**: Explain *why* a constraint, workaround, or invariant exists; avoid narrating obvious syntax.
- **Skills first**: When a specialized skill (`SKILL.md`) exists for a domain (UI, animation, Rust, TDD, code review, debugging), read and follow it before writing code.

## Reference Repositories & Inspirations

Patterns in this repository are distilled from production open-source `AGENTS.md` implementations:

| Repository | Pattern Adopted |
|---|---|
| [`agentsmd/agents.md`](https://github.com/agentsmd/agents.md) | Open standard format, **Always / Ask first / Never** tri-tier boundaries, scoped commands |
| [`openai/codex`](https://github.com/openai/codex) | 32 KB project cap, exhaustive `match`/`switch` (avoid wildcard `_`), never hand-edit generated files |
| [`vercel/next.js`](https://github.com/vercel/next.js) | Verify APIs against installed bundled docs/types, preserve dev server HMR, package-scoped filters |
| [`calcom/cal.diy`](https://github.com/calcom/cal.diy) | `import type`, direct imports over barrel files, minimal `select` queries, page-level auth checks, small PRs |
| [`supabase/supabase`](https://github.com/supabase/supabase) / [`agent-skills`](https://github.com/supabase/agent-skills) | Guard against stale training data; enforce security policies (RLS, `security_invoker`) at the boundary |
| [`getsentry/sentry`](https://github.com/getsentry/sentry) | Hierarchical subdirectory `AGENTS.md` loading, objective non-sycophantic tone, explicit commit attribution |
| [`astral-sh/ruff`](https://github.com/astral-sh/ruff) / [`uv`](https://github.com/astral-sh/uv) | Isolate scratch/repro files outside repo root so they do not inherit root configs; mirror sibling tests |
| [`zed-industries/zed`](https://github.com/zed-industries/zed) | Single cross-tool `AGENTS.md` source of truth (no fragmented `.cursorrules`/`.windsurfrules` drift) |
| [`anomalyco/opencode`](https://github.com/anomalyco/opencode) | Explicit acyclic package dependency direction (`core` → `protocol` → `server`) and `type(scope): summary` PRs |

### Niche High-Star Repositories

Indie, creator-led, and CLI-focused repos with standout, minimal `AGENTS.md` setups:

| Repository | Pattern Adopted |
|---|---|
| [`steipete/agent-scripts`](https://github.com/steipete/agent-scripts) | Separate permanent hard rules (`AGENTS.md`) from repeatable workflows (`skills/<name>/SKILL.md`); strip internal IDs/codenames from public outputs |
| [`badlogic/pi-mono`](https://github.com/badlogic/pi-mono) | Direct technical prose only, no emojis in commits/PRs/code, and session-scoped `git add` (ban `git add -A` / `git add .` with parallel agents) |
| [`ghostty-org/ghostty`](https://github.com/ghostty-org/ghostty) | Targeted test filters over slow full suites, skip heavy app bundles during iteration, document ABI/portability invariants explicitly |
| [`sxyazi/yazi`](https://github.com/sxyazi/yazi) | Exports-only `mod.rs`/`lib.rs` (impl in same-named file), blank-line separation between logical stages, consistent `as_`/`to_`/`into_`/`try_`/`is_`/`has_` prefixes |
| [`jdx/mise`](https://github.com/jdx/mise) | Route checks through pinned task-runner entry points (`.mise.toml` `mise run check` / `test`) rather than ad-hoc shell commands |
| [`obra/superpowers`](https://github.com/obra/superpowers) | Enforce discipline skills (TDD red-green-refactor, root-cause debugging before patching) over ad-hoc edits |
| [`simonw/tools`](https://github.com/simonw/tools) | Favor small, single-purpose, self-contained utilities with reproducible offline test harnesses |
| [`oven-sh/bun`](https://github.com/oven-sh/bun) | Prove regression tests fail on the baseline/system binary and pass on the local build; symlink `CLAUDE.md -> AGENTS.md` |
| [`biomejs/biome`](https://github.com/biomejs/biome) | Read target files in full before broad edits; run a final review pass/subagent on non-trivial changes |
| [`honojs/hono`](https://github.com/honojs/hono) | Test HTTP routes via CLI or in-memory request helpers instead of spinning up manual background servers |
| [`Effect-TS/effect`](https://github.com/Effect-TS/effect) | Ship `AGENTS.md` inside published packages (`node_modules/<pkg>/AGENTS.md`) and include type-level tests alongside runtime tests |
| [`vitest-dev/vitest`](https://github.com/vitest-dev/vitest) | Compact package map + scoped test filters so single-file edits never trigger full-workspace test runs |
| [`jj-vcs/jj`](https://github.com/jj-vcs/jj) ecosystem | Forbid interactive VCS/TTY commands in automation so agent shells never hang waiting for input |
| [`charmbracelet/crush`](https://github.com/charmbracelet/crush) / [`goose`](https://github.com/aaif-goose/goose) / [`aider`](https://github.com/Aider-AI/aider) | Rely on standard root + global (`~/.agents/AGENTS.md`) discovery for seamless cross-harness portability |

> **Context hygiene tip**: Cap noisy command outputs by byte (`head -c 4000` / `tail -c 4000`) instead of unbounded dumps so diagnostics do not crowd out instructions.
