---
title: UI Stacks and Language Toolchains
description: Standardized toolchains (bun, uv, rustup+cargo), Web UI libraries, Rust GPUI/CPUI, and performance budgets.
status: accepted
owner: platform
updated: 2026-12-20
tags: [bun, uv, rust, shadcn, magicui, gpui, cpui, performance]
source_of_truth_for: [language toolchains, web UI stack, rust UI stack, performance rules]
---

# UI Stacks and Language Toolchains

## Language Toolchains

| Language | Toolchain | Standard Commands |
|---|---|---|
| JavaScript / TypeScript | `bun` | `bun install`, `bun run dev`, `bun run build`, `bun test` |
| Python | `uv` | `uv sync`, `uv run pytest -q`, `uv run ruff check` |
| Rust | `rustup` + `cargo` | `cargo check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets` |

Do not mix `npm`/`yarn`/`pnpm` in `bun` repos or `pip`/`poetry` in `uv` repos.

## Web UI Stack

Build web interfaces and control planes with:

- **Components & Primitives**: `shadcn/ui` (Radix + Tailwind CSS)
- **Motion & Polish**: `MagicUI` and `21st.dev` primitives (spotlight cards, number tickers, subtle borders)
- **Icons & Visuals**: `Lucide` icons, `DiceBear` for deterministic avatars (with offline SVG fallback), and `unDraw` for theme-aware vector illustrations
- **Extended Catalog**: See [UI Design Catalog](UI_CATALOG.md) for vetted UI inspiration sites, registries (`Base UI`, `coss ui`, `Animate UI`, `React Bits`, `Dice UI`, `Kokonut UI`, `Tailark`, `Motion Primitives`, `Skiper UI`), motion/physics/audio libraries (`GSAP`, `Motion`, `Lenis`, `Theatre.js`, `Rapier`, `Matter.js`, `librosa`, `WhisperX`), AI motion skills, 3D asset tools (`Polyfork`, `sculta` suite), CSS craft rules, visual styles, and OKLCH themes.

### Web UI & Performance Rules

- Keep main entry bundles lean with vendor chunk splitting and zero external runtime dependencies for local control planes.
- Animate composite-only properties (`transform`, `opacity`, `clip-path`) and zero-reflow color transitions (`background-color`, `color`, `border-color`).
- Honor `@media (prefers-reduced-motion: reduce)` and pause background polling when `document.hidden` is `true`.
- Apply core visual craft rules from [UI Design Catalog §5](UI_CATALOG.md#5-core-css--visual-craft-rules): concentric border radius, alpha borders, OKLCH palettes/gradients, matched icon weight, masked edges, blurred icon swaps, dark-mode surface depth, and `100dvh` dynamic viewport.

## Rust UI Stack

- Use **GPUI** or **CPUI** for native Rust desktop interfaces, resident shells, and GPU-accelerated UIs.
- Keep hot render/input paths lock-free and separate background async work (`tokio`) from UI state updates.

## Backend Performance Defaults

- Enable SQLite `WAL` mode, `synchronous = NORMAL`, and separate read connections for concurrent `GET` routes.
- Serve hot read paths from in-memory caches (`RwLock` + `bytes::Bytes`) with explicit invalidation on mutation.
- Configure Rust release profiles with `lto = "fat"`, `codegen-units = 1`, and `strip = "symbols"` where binary size and throughput matter.
