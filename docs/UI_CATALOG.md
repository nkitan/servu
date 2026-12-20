---
title: UI Design Catalog, Libraries, Motion, and 3D Assets
description: Researched catalog of UI websites, component libraries, GitHub repos, CSS design rules, 3D asset/CAD tools, visual styles, animations, and OKLCH color themes.
status: accepted
owner: platform
updated: 2026-12-20
tags: [ui, design, motion, libraries, 3d, oklch, animations, components, skills]
source_of_truth_for: [UI reference catalog, CSS craft rules, design types, animation patterns, color themes]
---

# UI Design Catalog, Libraries, Motion, and 3D Assets

Curated reference for frontend engineers and AI coding agents. Use `bun` for JS/TS installs (`bun add`, `bunx shadcn@latest add`) and `uv` for Python audio/speech tools (`uv add`). Always check `docs/UI_AND_TOOLCHAINS.md` for toolchain, bundle, and accessibility defaults before pulling in a library.

## Table of Contents

1. [UI Reference Websites & Showcases](#1-ui-reference-websites--showcases)
2. [UI Component Libraries & Registries](#2-ui-component-libraries--registries)
3. [Motion, Physics, Scroll & Audio Libraries](#3-motion-physics-scroll--audio-libraries)
4. [AI Agent Motion & Video Skills](#4-ai-agent-motion--video-skills)
5. [Core CSS & Visual Craft Rules](#5-core-css--visual-craft-rules)
6. [3D Models & Headless Asset Pipeline](#6-3d-models--headless-asset-pipeline)
7. [Visual Design Types](#7-visual-design-types)
8. [Animation Patterns & Recipes](#8-animation-patterns--recipes)
9. [Color Themes (OKLCH Tokens)](#9-color-themes-oklch-tokens)

---

## 1. UI Reference Websites & Showcases

### Interactive Playgrounds & Creative Tools

| Name | URL | Notes & Use Case |
|---|---|---|
| **Pintr** (Javier) | [javier.xyz/pintr](https://javier.xyz/pintr) | Experimental pixel/image and generative line-drawing web tool by Javier. (Note: original note listed `javier.xyzw/pintr`.) |
| **Sift** (Constraint Systems) | [sift.constraint.systems](https://sift.constraint.systems) | Slices images into layered planes for pseudo-3D perspective and optical interference. By Grant Custer. |
| **Wayglim** (Sirolius) | [sirolius.com/playground/wayglim](https://sirolius.com/playground/wayglim) | Browser studio to generate, tune, and export smooth WebGL light veils, auroras, and hero backgrounds. |
| **Butter Video** | [butter.video](https://butter.video) | High-craft SaaS product video editor combining minimalist typography with glossy kinetic 3D visuals. |

### Component Registries, Aggregators & AI Prompt Hubs

| Name | URL | Notes & Use Case |
|---|---|---|
| **21st.dev** | [21st.dev](https://21st.dev) | Component registry and marketplace for React/Tailwind/GSAP blocks built for AI-assisted frontend workflows. |
| **MagicUI** | [magicui.design](https://magicui.design) | Open-source animated UI components for design engineers (`magicuidesign/magicui`). |
| **Libraries.dev** | [devlibraries.com](https://devlibraries.com) | Meta-registry/search engine across thousands of open-source UI components, hooks, and design systems. |
| **MotionSites** | [motionsites.ai](https://motionsites.ai) | AI website prompts, UI sections, templates, and 3D/video hero backgrounds for Cursor/Bolt/v0. |
| **HorizonX** | [horizonx.so](https://horizonx.so) | UI motion kit and component library for React & Tailwind focused on fluid micro-interactions. |
| **Bencho** | [bencho.dev](https://bencho.dev) | Tactile, physics-based React micro-interactions (fling card stacks, drag-to-delete, UI sound effects). |
| **BoardUI** | [boardui.com](https://boardui.com) | React design system tailored for data-rich dashboards, modular cards, and agentic products. |
| **beUI** | [beui.dev](https://beui.dev) | Drop-in animated components for React, Next.js, and React Native (Motion, Tailwind, Reanimated) via `shadcn` CLI. |
| **Transitions.dev** | [transitions.dev](https://transitions.dev) | 43+ copy-ready CSS transition patterns (`t-*` classes) with `prefers-reduced-motion` guards and an agent skill (`npx skills add jakubantalik/transitions.dev`). |
| **UIArc (Arc UI)** | [uiarc.dev](https://uiarc.dev) | 150–250+ calm-motion React components/blocks; `shadcn` compatible with MCP server and `llms.txt`. |
| **Kobra** | [kobra.systems](https://kobra.systems) | Motion-rich, accessible React component library and design system alternative to `shadcn/ui`. |
| **EvilCharts** | [evilcharts.com](https://evilcharts.com) | Opinionated, animated open-source chart components for `shadcn/ui`, Tailwind CSS, and Recharts/ECharts. |

### Visual & Studio Inspiration References

| Name | URL | Notes |
|---|---|---|
| **Vinora** | [vinoratravel.com](https://vinoratravel.com) / [vinoraai.wine](https://vinoraai.wine) | Luxury vineyard/wine editorial aesthetics & AI sommelier concepts ("Vineyard OS" reference). |
| **mikes.cv** | `mikes.cv` | Personal CV/portfolio reference (verify live domain before citing). |
| **Studio Loop** | [studioloop.com.br](https://studioloop.com.br) | Multi-craft creative studio recognized for interactive digital art (Awwwards featured). |
| **General Admission House** | `generaladmission.house` | Cultural/creative gallery and event space web reference (verify live domain before citing). |
| **git.garageideas.com** | `garageideas.com` | Garage Ideas self-hosted Git/dev portal reference. |
| **IMD Day** | [imdday.ch](https://imdday.ch) | Swiss Interactive Media Design Day showcase for creative coding and interactive design. |
| **Fiddle.Digital Experiments** | [fiddle.digital](https://fiddle.digital) (`exp.fiddle.digital`) | Agency experiments hub (`FD.EXP`) featuring WebGL scenes, interactive cards, and dynamic motion. |
| **Seb Neil** | [sebneil.com](https://sebneil.com) | Creative director portfolio (original note spelled `sebniel.com`). |

---

## 2. UI Component Libraries & Registries

| Library | Website | GitHub Repo | Install / Usage | Best For |
|---|---|---|---|---|
| **MagicUI** | [magicui.design](https://magicui.design) | [magicuidesign/magicui](https://github.com/magicuidesign/magicui) | `bunx shadcn@latest add @magicui/<component>` | Spotlight cards, tickers, marquees, animated borders |
| **Vengeance UI** | — | [Ashutoshx7/VengeanceUI](https://github.com/Ashutoshx7/VengeanceUI) | `shadcn` CLI registry install | Landing pages, portfolios, SaaS launch blocks |
| **Animate UI** | [animate-ui.com](https://animate-ui.com) | [imskyleen/animate-ui](https://github.com/imskyleen/animate-ui) | `bunx @animate-ui/cli@latest animate all` | Animated drop-in primitives for Radix, Base UI, React Aria |
| **Uiverse** | [uiverse.io](https://uiverse.io) | Community web catalog | Copy-paste pure CSS / Tailwind | Creative buttons, toggles, loaders, cards |
| **Forge UI** | — | [BZDevelopments/Forge-UI](https://github.com/BZDevelopments/Forge-UI) | Clone / copy TS-first components | High-perf data tables (50k+ rows), forms, uploaders |
| **UI Lora** | [uilora.com](https://www.uilora.com) | — | Copy / web registry | Animated Next.js & React Native blocks |
| **Craftwork** | [craftwork.design](https://craftwork.design) | Hosted MCP server | Connect Craftwork MCP in agent config | UI kits, Figma templates, 3D assets, illustrations |
| **React Bits** | [reactbits.dev](https://reactbits.dev) | [DavidHDev/react-bits](https://github.com/DavidHDev/react-bits) | Copy or `shadcn` CLI registry | Text animations, shader/canvas backgrounds, micro-interactions |
| **Dice UI** | — | [sadmann7/diceui](https://github.com/sadmann7/diceui) | `shadcn` CLI / copy-paste | WCAG-accessible grids, command palettes, uploaders, step flows |
| **Kokonut UI** | [kokonutui.com](https://kokonutui.com) | [kokonut-labs/kokonutui](https://github.com/kokonut-labs/kokonutui) | `shadcn` CLI or MCP server | 100+ React components for AI chat, agents, SaaS dashboards |
| **coss ui** | [coss.com](https://coss.com) | [cosscom/ui](https://github.com/cosscom/ui) | Base UI + Tailwind patterns | Cal.com's production design system for dense apps |
| **Base UI** | [base-ui.com](https://base-ui.com) | [mui/base-ui](https://github.com/mui/base-ui) | `bun add @base-ui-components/react` | Unstyled, accessible headless React primitives |
| **Tailark** | [tailark.com](https://tailark.com) | [tailark/blocks](https://github.com/tailark/blocks) | `shadcn` registry (Dusk/Veil kits) | Responsive marketing blocks, sections, and pages |
| **Motion Primitives** | — | [ibelick/motion-primitives](https://github.com/ibelick/motion-primitives) | `shadcn` CLI / copy-paste | Smooth React/Motion + Tailwind interaction primitives |
| **Skiper UI** | [skiper-ui.com](https://skiper-ui.com) | Community mirror: [nischayhq/skiper-ui](https://github.com/nischayhq/skiper-ui) | `shadcn` CLI registry | 100+ uncommon, expressive Next.js/React components |

### Standard Registry Workflow

1. Prefer headless accessible primitives (`Base UI` or `Radix` via `shadcn/ui`) as the structural base.
2. Layer motion components (`Motion Primitives`, `Animate UI`, `MagicUI`, `beUI`) on top—never import an entire kit when one component suffices.
3. Wrap all animated primitives in `<MotionConfig reducedMotion="user">` (React) or CSS `@media (prefers-reduced-motion: reduce)`.

---

## 3. Motion, Physics, Scroll & Audio Libraries

### JavaScript / TypeScript (`bun add`)

| Library | GitHub / URL | Install | Primary Use Case |
|---|---|---|---|
| **GSAP** | [greensock/GSAP](https://github.com/greensock/GSAP) | `bun add gsap` | Timelines, `ScrollTrigger`, `SplitText`, `MorphSVG` (core & plugins free for commercial use) |
| **Motion** | [motiondivision/motion](https://github.com/motiondivision/motion) / [motion.dev](https://motion.dev) | `bun add motion` | Declarative React & vanilla layout animations, springs, gestures |
| **Lenis** | [darkroomengineering/lenis](https://github.com/darkroomengineering/lenis) / [lenis.dev](https://lenis.dev) | `bun add lenis` | Lightweight momentum smooth scrolling (pair with GSAP `ScrollTrigger`) |
| **Vanta.js** | [tengbao/vanta](https://github.com/tengbao/vanta) | `bun add vanta three` | Animated 3D WebGL hero backgrounds (waves, globe, fog, net) |
| **tsParticles** | [tsparticles/tsparticles](https://github.com/tsparticles/tsparticles) | `bun add @tsparticles/react @tsparticles/slim` | Customizable particle fields, confetti, interactive canvases |
| **Theatre.js** | [theatre-js/theatre](https://github.com/theatre-js/theatre) | `bun add @theatre/core @theatre/studio` | Visual timeline keyframe editor for web/Three.js choreography |
| **Rapier** | [dimforge/rapier](https://github.com/dimforge/rapier) | `bun add @dimforge/rapier2d` or `@dimforge/rapier3d` | Fast Rust/WASM 2D and 3D rigid-body physics engine |
| **Matter.js** | [liabru/matter-js](https://github.com/liabru/matter-js) | `bun add matter-js` | Pure JS 2D rigid-body physics for interactive UI widgets |

### Python Audio & Sync Tooling (`uv add`)

Useful when building beat-synced motion graphics, launch videos, or word-level animated captions:

| Library | GitHub Repo | Install | Primary Use Case |
|---|---|---|---|
| **librosa** | [librosa/librosa](https://github.com/librosa/librosa) | `uv add librosa` | Audio/music signal analysis, beat tracking, onset & tempo detection |
| **WhisperX** | [m-bain/whisperX](https://github.com/m-bain/whisperX) | `uv add whisperx` | Fast batched ASR with forced word-level timestamps & speaker diarization |

---

## 4. AI Agent Motion & Video Skills

Install these as skills/references when directing AI coding agents to build motion-heavy sites or programmatic launch videos:

| Tool / Skill | GitHub Repo | Purpose |
|---|---|---|
| **GSAP Skills** | [greensock/gsap-skills](https://github.com/greensock/gsap-skills) | Official `SKILL.md` instructions for 60fps GSAP timelines, `quickTo`, and cleanup. |
| **Hyperframes** | [heygen-com/hyperframes](https://github.com/heygen-com/hyperframes) | "Write HTML, get video" — deterministic, frame-accurate MP4 rendering from HTML/CSS/JS/GSAP. |
| **Impeccable** | [pbakaus/impeccable](https://github.com/pbakaus/impeccable) | Design audit and polish toolkit for UI crispness, spacing, and visual hierarchy. |
| **Reanimate** | [NiazMorshed2007/reanimate](https://github.com/NiazMorshed2007/reanimate) | Reverse-engineers web/video animations frame-by-frame to verify motion parity. |
| **Cinetic** | [Leonxlnx/cinetic](https://github.com/Leonxlnx/cinetic) | Launch-film and motion-design skill kit for AI agents using React/Remotion. |
| **Motionmaxxing** | [Tejashmakwana/motionmaxxing](https://github.com/Tejashmakwana/motionmaxxing) | 10-step film production protocol with asymmetric easing and `G0–G5` quality gates. |

---

## 5. Core CSS & Visual Craft Rules

Apply these ten rules by default to make web UIs look intentional and physically grounded:

1. **Concentric Radius**: Inner border radius must equal outer radius minus padding so corners stay parallel.
   ```css
   .card { border-radius: 16px; padding: 8px; }
   .card-inner { border-radius: calc(16px - 8px); /* 8px */ }
   ```
2. **Alpha Borders**: Use translucent `oklch()` / `rgb()` borders instead of opaque hex grays so borders adapt across light/dark surfaces and gradients.
   ```css
   border: 1px solid oklch(100% 0 0 / 0.12); /* dark mode */
   border: 1px solid oklch(0% 0 0 / 0.08);   /* light mode */
   ```
3. **OKLCH Palettes**: Define color scales in `oklch(L C H)` for perceptually uniform lightness and predictable WCAG contrast across hues.
4. **OKLCH Gradients**: Interpolate gradients in OKLCH (`linear-gradient(in oklch, ...)`) to eliminate muddy gray midpoints seen in sRGB.
5. **Matched Icon Weight**: Match SVG stroke width (`1.5px` or `1.75px`) to adjacent font weight and size so icons never look heavier or thinner than labels.
6. **Masked Edges**: Fade horizontal carousels, logs, and scrolling lists using CSS masks instead of hard clipping boxes.
   ```css
   mask-image: linear-gradient(to right, transparent, black 10%, black 90%, transparent);
   ```
7. **Blurred Icon Swaps**: Transition icon state changes (e.g., copy → check) with simultaneous `opacity`, subtle `scale(0.85 → 1)`, and `filter: blur(4px → 0)` over `150–200ms`.
8. **Dark Mode Depth**: Convey elevation in dark mode with progressively lighter surfaces and subtle top-edge alpha highlights rather than heavy drop shadows.
9. **Dynamic Viewport**: Use `100dvh` / `min-h-dvh` instead of `100vh` so mobile browser chrome never clips full-height layouts or sheets.
10. **Multiply Blending**: Use `mix-blend-mode: multiply` (light themes) for paper grain, shadows, and ink textures so highlights stay clean and white backgrounds disappear.

---

## 6. 3D Models & Headless Asset Pipeline

### Pre-Built Three.js Assets

- **Polyfork** ([polyfork.dev](https://polyfork.dev) / GitHub `polyfork-catalog`): Open catalog of thousands of free low-poly 3D models and themed kits for Three.js, web apps, and games, exported as GLB or ES modules.

### Pure-Rust Headless 3D Engine Suite (`sculta` Ecosystem)

Lightweight Rust alternative to headless Blender for programmatic 3D pipelines and AI agents ([wrong-nebula/sculta](https://github.com/wrong-nebula/sculta)):

| Engine | Role in Pipeline |
|---|---|
| **Sculta** | Primary geometry, B-rep modeling, manifold CSG booleans, and CAD export (declarative pipe language, MCP server, JS/TS bindings). |
| **Hullyeah** | Mesh conditioning: cleanup, decimation, UV atlas packing, and convex collision hull generation. |
| **BoneDry** | Headless rigging, kinematics, and procedural animation prep for game/web engines. |
| **Jolteon** | Zero-dependency pure-Rust headless 3D renderer for terminal previews and lighting verification. |

---

## 7. Visual Design Types

Reference taxonomy when choosing an art direction or prompt style for landing pages, explainers, and motion graphics:

| Category | Styles |
|---|---|
| **Print & Analog** | Risograph, Linocut, Woodblock Print, Woodcut Print, Screen Print, Cyanotype, Letterpress, Blueprint, Comic Halftone, Hatching, Postage Stamp, Banknote Engraving, Sketchnote |
| **Painterly & Photographic** | Oil Painting, Duotone, Golden Hour, Highkey, SkySwap, Mark Ferrari Style (color-cycling pixel landscapes), Silent Film |
| **Tactile & Physical Craft** | Paper Craft, Paper Cut-out, Cardboard Diorama, Stop-Motion Clay, Hand Puppet Theatre, Plastic Vinyl, Stick Figure Story, Whiteboard Explainer, Minimal Counter Story |
| **Pixel, Retro & Stylized 3D** | Pixel Art, HD Pixel Sprite, Dark Pixel Grunge, Low-Poly Neon 3D, Starfield, Speed Lines, Limited Animation, Colored Shadow Puppetry |

*(Corrected typos from original scratch list: "Paper Cut-out Ppper" → Paper Cut-out, "Hand Pupper Theatre" → Hand Puppet Theatre.)*

---

## 8. Animation Patterns & Recipes

Prefer composite-only properties (`transform`, `opacity`, `clip-path`) and honor `prefers-reduced-motion: reduce`.

| Pattern | Recommended Stack | Notes |
|---|---|---|
| **Hyperspace Tunnel** | Three.js / WebGL or CSS `perspective` + `translateZ` | Star/streak instancing; clamp DPR to `2`. |
| **Liquid Cursor Reveal** | SVG `<feTurbulence>` / `<feDisplacementMap>` or GLSL shader | Fallback to soft radial `mask-image` on low-power devices. |
| **Click Path Reveal** | CSS `clip-path: circle(0% at x y)` → `circle(150% at x y)` | Origin-aware transition from click coordinates. |
| **Cylinder Carousel** | CSS `transform-style: preserve-3d` + `rotateY` + `translateZ` | Pair with pointer drag and keyboard arrows. |
| **Agentic Build** | Motion `AnimatePresence` + staggered layout reveal | Progressive skeleton → live node/code stream entrance. |
| **3D Page Flythrough** | Lenis + GSAP `ScrollTrigger` + Three.js camera path | Scrubbed camera spline with `prefers-reduced-motion` static fallback. |
| **Object Click Momentum** | Motion spring physics or `Matter.js` / `Rapier` | Preserve pointer release velocity into damped spring. |
| **Particle Disintegration** | Canvas 2D pixel sampling or `tsParticles` / WebGL points | Snapshot element bounding box and dissolve upward/outward. |
| **Genie Scroll** | SVG warp / CSS `clip-path` + GSAP `ScrollTrigger` | Tapered bottom-edge pinch synced to scroll progress. |
| **3D Product Flip** | CSS `perspective` + `rotateY(180deg)` + `backface-visibility: hidden` | Spring curve with subtle highlight sweep. |
| **Clip-Path Reveal** | CSS `clip-path: inset(...)` or `polygon(...)` | Zero-reflow wipe reveal for cards, images, and headings. |

---

## 9. Color Themes (OKLCH Tokens)

High-contrast, opinionated three-color themes ready to drop into CSS custom properties:

```css
/* 1. Sky Blue + Cloudy White + Amber Red */
[data-theme="sky-amber"] {
  --bg: oklch(97% 0.01 240);      /* Cloudy White */
  --fg: oklch(52% 0.16 245);      /* Sky Blue */
  --accent: oklch(58% 0.21 32);   /* Amber Red */
}

/* 2. Red Orange + Snowy White + Yellow Punk */
[data-theme="punk-orange"] {
  --bg: oklch(98% 0.005 90);      /* Snowy White */
  --fg: oklch(60% 0.22 30);       /* Red Orange */
  --accent: oklch(88% 0.19 98);   /* Yellow Punk */
}

/* 3. Deep Blue + Pure White + Bubblegum Pink */
[data-theme="cobalt-bubblegum"] {
  --bg: oklch(100% 0 0);          /* Pure White */
  --fg: oklch(30% 0.14 260);      /* Deep Blue */
  --accent: oklch(72% 0.20 350);  /* Bubblegum Pink */
}

/* 4. Lavender + Chartreuse + Tomato Red */
[data-theme="lavender-chartreuse"] {
  --bg: oklch(84% 0.09 295);      /* Lavender */
  --fg: oklch(89% 0.22 125);      /* Chartreuse */
  --accent: oklch(59% 0.23 28);   /* Tomato Red */
}

/* 5. Jet Black + Hot Pink + Chartreuse */
[data-theme="cyber-noir"] {
  --bg: oklch(12% 0 0);           /* Jet Black */
  --fg: oklch(65% 0.27 355);      /* Hot Pink */
  --accent: oklch(89% 0.22 125);  /* Chartreuse */
}

/* 6. Warm Ivory + Emerald Green + Vermilion */
[data-theme="ivory-emerald"] {
  --bg: oklch(96% 0.02 85);       /* Warm Ivory */
  --fg: oklch(48% 0.15 155);      /* Emerald Green */
  --accent: oklch(57% 0.23 29);   /* Vermilion */
}
```

> Always verify text/background contrast meets WCAG AA (`4.5:1` for body text, `3:1` for large text/UI icons) before shipping; treat saturated accents as surfaces, borders, or large display marks rather than body copy on light backgrounds.
