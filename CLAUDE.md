# Lens

Codebase → knowledge graph → dashboard, with a security view. pnpm + Turborepo monorepo, TypeScript strict, ESM, Node 22+.

## Layout
- `packages/core` analysis engine. Browser-safe subset is `@lens/core/browser` (types, search, graph-utils); the dashboard must import only from there.
  - `scan.ts` orchestrates: walk → tree-sitter extract (`extract.ts`) / non-code parsers (`noncode.ts`) → import resolution (`resolve.ts`) → graph → heuristics (`heuristics.ts`) → security (`security/*`).
  - `apply.ts` merges agent patches; `schema.ts` holds every zod schema. Agents never touch the graph file directly.
  - `context.ts` builds the compact per-agent inputs; `diff.ts` impact analysis; `knowledge.ts` markdown wiki mode.
- `packages/cli` the `lens` binary and the token-gated dashboard server (`server.ts`).
- `packages/dashboard` React 19 + React Flow + ELK (web worker) + zustand + Tailwind v4, built by vite-plugin-singlefile into one `dist/index.html`. The CLI replaces `<!--LENS_DATA-->` to embed data for static export.
- `skills/`, `agents/`, `hooks/`, `.claude-plugin/` the Claude Code plugin (plugin root is the repo root).
- `bin/lens` launcher: builds on first run, then execs the CLI.

## Commands
- `pnpm install && pnpm build` · `pnpm test` · `pnpm typecheck`
- `pnpm dev:dashboard` (uses `packages/dashboard/public/sample-graph.json`)
- `bin/lens scan <dir>` · `bin/lens serve <dir>` · `bin/lens rules --install` (every check as a rule in `~/.claude/CLAUDE.md`)

## Conventions
- Graph schema id is `lens/1` (`packages/core/src/types.ts`). Changing a type means updating `schema.ts`, the dashboard, and bumping the schema id if old graphs break.
- Tree-sitter grammars come from `tree-sitter-wasms` and load through `web-tree-sitter@0.25` (pinned; newer ABI breaks those grammars). Grammars are preloaded before parsing because loading one after the WASM heap grows is slow.
- New security rules go in `security/rules.ts` with a fixture line in `packages/core/test/fixtures/vuln-app` and an assertion in `core.test.ts`. Every new check id also needs a rule in `rules-catalog.ts` (`rules-catalog.test.ts` fails without one).
- Anything an agent writes is validated by a zod schema with length caps. Keep it that way.
- Versions: bump `package.json` (root + packages) and `.claude-plugin/plugin.json` together.


<!-- claude-state:start -->
## Current State
_Snapshot 2026-12-12, generated from the repo. Update this section at the end of every session._

- Branch: `fix/permanent-health` · remote: `https://github.com/wpf002/lens.git`
- Uncommitted changes at snapshot: 1 file(s)
- Recent commits:
  - 2026-12-06 The installed rules block no longer names Lens, and installs replace blocks written under the old lens-rules 
  - 2026-11-25 Stop flagging raw queries whose names pass through a same-file anchored-regex validator, and pass the rate-li
  - 2026-11-25 Remediate on Security and Architecture works like Health: Security audits changed code first, Architecture ge
  - 2026-11-25 Install a checksum-verified gitleaks in the server image so repos whose pre-commit hook runs a secret scan ca
  - 2026-11-25 Give every Health item one row layout: actions and status share a right-aligned slot, the Fix confirm opens i
  - 2026-11-25 Stop flagging handled failures as swallowed errors, named eslint-disable-line rules as all-rule escapes, seed
  - 2026-11-25 Remediate on Health reviews every file changed since the last review before it shows the fix prompt, so the p
  - 2026-11-25 Remediate shows one prompt with Copy Prompt, and fixes from it close in Lens: each item carries its Lens id, 
- TODO/FIXME markers in source: 11 (`grep -rn "TODO\|FIXME" --exclude-dir=node_modules .`)
- Working on now: _(next session fills this in)_
- Broken / blocked: _(next session fills this in)_
- Next steps: _(next session fills this in)_

## Session Protocol
- On start: read this file, then run `git log -10 --oneline` and `git status`. Don't re-explore the whole codebase unless the task needs it.
- On end (or when Will says "wrap up" / "handoff"): rewrite **Current State** with what changed, what's broken, decisions made, and the next 1–3 steps. Keep it short. Commit it with the work.
- Record lasting decisions (stack choices, naming, constraints) under **Decisions** so they aren't re-litigated.
<!-- claude-state:end -->
