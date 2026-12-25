/**
 * Local dashboard server. Threat model: other local processes and web pages in
 * the user's browser. So:
 *  - binds 127.0.0.1 by default
 *  - every /api call needs a random per-run token (header, constant-time compare)
 *  - Host header must be a loopback name (blocks DNS rebinding)
 *  - /api/file serves only paths that are file nodes in the graph, re-checked
 *    with realpath so symlinks can't escape the project
 *  - strict CSP and no CORS headers
 *  - switching projects (/api/project/*) needs the token too, and only opens
 *    directories; the native picker is spawned with an argv array, no shell
 */
import http from "node:http";
import { execFile } from "node:child_process";
import os from "node:os";
import { promises as fs, statSync, realpathSync } from "node:fs";
import path from "node:path";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { authorizeUrl, disconnectGithub, ensureGithubLoaded, finishOAuth, githubAppMode, githubConnected, githubLogin, githubSaved, listGithubRepos, oauthAvailable } from "./github.js";
import { PrBusy, PrLock } from "./pr-lock.js";
import { cloneOrUpdate, commitFilesAndPush, type ConflictResolver, type PullRequest, createPullRequest, fetchBaseCommit, fixesPatch, listRepos, mergePullRequest, parseRepo, pullRequestFiles, pushFixes, pushPending, pushState, reposDir, syncBeforeFixing, takeDroppedFiles, uncommittedPaths, type PushInfo } from "./cloud.js";
import { MAX_TEST_REPAIRS, allowAnotherRepair, gateNeedsWork, recordRepairAttempt, repairItems, repairsLeft, saveRepairItems, testWatchStep, type TestGate } from "./ci.js";
import { grantCheckPermissions } from "./ci-permissions.js";
import type { AppliedFix } from "./commit-text.js";
import { FIX_SOURCES, SOURCES, appliedFixIds, applyFixes, discardFixesTouching, isPendingFix, loadRemediation, markCommittedFixesMerged, markFixesMerged, SHIPPED_OUTSIDE_LENS, undoFix, undoFixesSince, type FixSource, type RemediationSource } from "./remediate.js";
import { layoutPrompt, loadLayoutPlan, reopenLayoutArea, usableMoves } from "./layout-plan.js";
import { EnrichRunner, closeFindingsFixedInCommits, closeFindingsOnChangedCode, followFileMoves, HEALTH_BATCH, markVerifiedSafe, auditPath, auditWithDecisions, saveDecision, loadWontFix, setWontFix, estimateCost, reviewEstimate, reviewPlan, type CostEstimate, fixAllPlan, buildFixPrompt, remediateBudget, remediateLimit, remediationItems, remediationRecord, TEST_REPAIR_ID, checkClaudeAuth, reviewPath, type AuditRecord, type EnrichTask, type ReviewRecord } from "./enrich.js";
import { TestsBroken } from "./local-tests.js";
import { LoginLimiter, SessionStore, clientAddress } from "./login-security.js";
import {
  buildBatches, diffImpact, graphIsStale, isGitRepo, loadGraph, paths, readJson, scanAndSave, EmbeddingIndex, isFileKind,
  type EmbeddingStore, type KnowledgeGraph,
} from "@lens/core";

export interface ServeOptions {
  root: string;
  port: number;
  host: string;
  token?: string;
  graphFile?: string;
  /** Hosted mode: projects are GitHub repos cloned under this workspace folder. */
  cloud?: { workspace: string; login: { username: string; password: string } | null };
}

const MAX_FILE_BYTES = 2_000_000;
/** LENS_POLL_MS replaces the three intervals below so tests can drive the whole pull request loop in seconds. */
const pollOverrideMs = process.env.LENS_POLL_MS === undefined ? undefined : z.coerce.number().int().positive().parse(process.env.LENS_POLL_MS);
/** How often the test watcher asks GitHub about a pull request's CI. */
const TEST_POLL_MS = pollOverrideMs ?? 30_000;
const JOB_POLL_MS = pollOverrideMs ?? 5_000;
const BASE_FETCH_INTERVAL_MS = pollOverrideMs ?? 5 * 60_000;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export function dashboardHtmlPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [path.join(here, "dashboard.html"), path.resolve(here, "../../dashboard/dist/index.html")];
  for (const c of candidates) {
    try {
      statSync(c);
      return c;
    } catch { /* next */ }
  }
  throw new Error("Dashboard build not found. Run `pnpm build` in the Lens repo.");
}

/**
 * SHA-256 sources for the inline scripts in `html`. The dashboard is one file with its code inlined,
 * so the CSP allows exactly those scripts instead of any inline script. Exported for tests.
 */
export function inlineScriptHashes(html: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script\s*>/gi)) {
    // Browsers hash the script text after turning CRLF and CR into LF, so match that.
    const text = m[1]!.replace(/\r\n?/g, "\n");
    out.push(`'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`);
  }
  return [...new Set(out)];
}

export const cspFor = (html: string): string => [
  "default-src 'none'",
  ["script-src 'self'", ...inlineScriptHashes(html)].join(" "),
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "worker-src blob:",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

export async function startServer(opts: ServeOptions): Promise<{ url: string; token: string; close: () => Promise<void> }> {
  const token = opts.token ?? randomBytes(24).toString("base64url");
  const tokenBuf = Buffer.from(token);
  const html = await fs.readFile(dashboardHtmlPath(), "utf8");
  const CSP = cspFor(html);

  // Everything tied to the project being shown. Replaced wholesale on /api/project/open.
  interface Project {
    root: string;
    graphPath: string;
    graphFile?: string;
    cache: { mtime: number; graph: KnowledgeGraph; allowed: Set<string> } | null;
    embeddings: EmbeddingIndex | null;
    git: boolean;
  }
  const loadProject = async (dir: string, graphFile?: string): Promise<Project> => {
    const root = realpathSync(path.resolve(dir));
    if (!graphFile) {
      await followFileMoves(root);
      await closeFindingsFixedInCommits(root);
      await closeFindingsOnChangedCode(root);
    }
    const store = await readJson<EmbeddingStore>(paths(root).embeddings);
    return {
      root,
      graphFile,
      graphPath: graphFile ? path.resolve(graphFile) : paths(root).graph,
      cache: null,
      embeddings: store && Object.keys(store.vectors).length ? new EmbeddingIndex(store) : null,
      git: isGitRepo(root),
    };
  };
  /** `owner/name` when `root` is a repo cloned into the cloud workspace. */
  const repoName = (root: string): string | null => {
    if (!opts.cloud) return null;
    const rel = path.relative(realpathSync(reposDir(opts.cloud.workspace)), root);
    const parts = rel.split(path.sep);
    return parts.length === 2 && !rel.startsWith("..") ? parts.join("/") : null;
  };
  let proj = await loadProject(opts.root, opts.graphFile);

  /** Rescan a graph saved by another Lens build or at an older commit, so Health matches the code as it is now. */
  const refreshes = new Map<string, Promise<unknown>>();
  const rescanIfStale = async (p: Project): Promise<boolean> => {
    if (p.graphFile) return false;
    const saved = await loadGraph(p.root);
    if (!saved || !graphIsStale(saved, p.root)) return false;
    if (!refreshes.has(p.root)) {
      console.error(`[scan] ${p.root} changed since its last scan, rescanning`);
      refreshes.set(p.root, scanAndSave(p.root).then(() => followFileMoves(p.root)).then(() => closeFindingsFixedInCommits(p.root)).then(() => closeFindingsOnChangedCode(p.root)).finally(() => refreshes.delete(p.root)));
    }
    await refreshes.get(p.root);
    return true;
  };
  /** Move a clean cloud clone onto the latest base, then rescan if the code changed since the last scan. */
  const catchUp = async (p: Project): Promise<boolean> => {
    if (repoName(p.root)) {
      await syncBeforeFixing(p.root).catch((e: unknown) => {
        console.error(`[github] couldn't move to the latest base: ${e instanceof Error ? e.message.slice(0, 200) : e}`);
      });
    }
    return rescanIfStale(p);
  };
  const getGraph = async (p: Project = proj) => {
    if (!p.cache) await rescanIfStale(p);
    const st = await fs.stat(p.graphPath);
    if (!p.cache || p.cache.mtime !== st.mtimeMs) {
      const g = p.graphFile ? await readJson<KnowledgeGraph>(p.graphPath) : await loadGraph(p.root);
      if (!g) throw new Error("Could not read graph");
      const allowed = new Set(g.nodes.filter((n) => n.path && (isFileKind(n) || n.kind === "article" || n.kind === "source")).map((n) => n.path!));
      p.cache = { mtime: st.mtimeMs, graph: g, allowed };
    }
    return p.cache;
  };
  await getGraph(); // fail fast

  const enrich = new EnrichRunner();
  // After Lens opens or updates a pull request, wait for its CI. Tests Lens broke get a repair
  // run, and the repair is pushed to the same pull request, up to MAX_TEST_REPAIRS times.
  let watchingTests: string | null = null;
  const prLock = new PrLock();
  /** Hold the PR lock for a push, then reopen the fixes its merge with the base had to drop. */
  const holdPush = <T>(label: string, root: string, work: () => Promise<T>): Promise<T> =>
    prLock.hold(label, async () => {
      try {
        return await work();
      } finally {
        const dropped = await takeDroppedFiles(root);
        const reopened = dropped.length ? await discardFixesTouching(root, dropped) : 0;
        if (reopened) console.error(`[github] reopened ${reopened} fix(es) the merge with the base dropped`);
      }
    });
  /** A Claude run resolves a merge's conflict markers in the working tree; cloud.ts checks and commits the result. */
  const resolveConflicts: ConflictResolver = async (root, files, base) => {
    const authProblem = await checkClaudeAuth();
    if (authProblem) throw new Error(authProblem);
    const job = enrich.start("merge", root, estimateCost("remediate", files.length).limit, { conflicts: { files, base } });
    while (job.state === "running") await sleep(JOB_POLL_MS);
    if (job.state !== "done") throw new Error(job.error ?? `the conflict run ${job.state}`);
  };
  const shippedChecks = new Set<string>();
  const lastBaseFetch = new Map<string, number>();
  /** Look for pending fixes already in the latest base, once per base commit. The dashboard polls this, so the fetch is throttled. */
  const markShippedOnce = async (root: string, pr: number) => {
    if (Date.now() - (lastBaseFetch.get(root) ?? 0) < BASE_FETCH_INTERVAL_MS) return;
    lastBaseFetch.set(root, Date.now());
    const base = await fetchBaseCommit(root);
    const key = `${root}@${base}`;
    if (shippedChecks.has(key)) return;
    shippedChecks.add(key);
    const marked = await markCommittedFixesMerged(root, pr, base);
    if (marked) console.error(`[github] ${marked} pending fix(es) are already in the base branch; marked merged`);
  };
  /** Head commit key -> the base commit its last try merged against. */
  const conflictTries = new Map<string, string>();
  const lastConflictCheck = new Map<string, number>();
  /** GitHub can't merge the pull request: merge its base in and resolve the conflicts. Once per head and base commit pair. */
  const resolvePrConflicts = async (root: string, pr: PullRequest) => {
    const key = `${root}#${pr.number}@${pr.tests?.sha ?? ""}`;
    if (conflictTries.has(key) && Date.now() - (lastConflictCheck.get(key) ?? 0) < BASE_FETCH_INTERVAL_MS) return;
    lastConflictCheck.set(key, Date.now());
    const base = await fetchBaseCommit(root).catch((e: unknown) => {
      console.error(`[github] couldn't fetch the base for PR #${pr.number}: ${e instanceof Error ? e.message.slice(0, 200) : e}`);
      return "";
    });
    if (conflictTries.get(key) === base) return;
    conflictTries.set(key, base);
    try {
      await prLock.whenFree(JOB_POLL_MS);
      await holdPush("the conflict merge", root, () => pushPending(root, [], resolveConflicts));
    } catch (e) {
      console.error(`[github] PR #${pr.number}: ${e instanceof Error ? e.message : e}`);
    }
  };
  const permissionTries = new Set<string>();
  /** A check refused a GITHUB_TOKEN permission: grant it in the workflow and push. Once per head commit. */
  const grantRefusedPermissions = async (root: string, gate: TestGate): Promise<boolean> => {
    const key = `${root}#${gate.pr}@${gate.sha}`;
    if (permissionTries.has(key)) return false;
    permissionTries.add(key);
    const files = new Set<string>();
    const granted: string[] = [];
    for (const check of gate.broken.filter((b) => b.permissions?.length)) {
      const file = await grantCheckPermissions(root, check.name, check.permissions!);
      if (!file) continue;
      files.add(file);
      granted.push(`${check.name} (${check.permissions!.join(", ")})`);
    }
    if (!files.size) return false;
    console.log(`[tests] PR #${gate.pr}: granting workflow permissions to ${granted.join("; ")}`);
    await prLock.whenFree(JOB_POLL_MS);
    await holdPush("the workflow permission push", root, () => commitFilesAndPush(root, [...files], `Grant CI jobs the GitHub token permissions they need\n\n${granted.join("\n")}`, resolveConflicts));
    return true;
  };
  const repairingTests = () => enrich.running && enrich.job?.checkId === TEST_REPAIR_ID;
  const withRepairFlag = (st: PushInfo | null): PushInfo | null =>
    st?.pr?.tests && repairingTests() ? { ...st, pr: { ...st.pr, tests: { ...st.pr.tests, repairing: true } } } : st;
  const watchTests = async (root: string) => {
    if (watchingTests === root) return;
    watchingTests = root;
    let repairedSha: string | undefined;
    try {
      while (proj.root === root) {
        if (enrich.running) {
          await sleep(TEST_POLL_MS);
          continue;
        }
        const st = await pushState(root);
        const gate = st?.pr?.state === "open" ? st.pr.tests : undefined;
        if (!gate || st?.dirty) return;
        const step = testWatchStep(gate, repairedSha);
        if (step === "wait") {
          await sleep(TEST_POLL_MS);
          continue;
        }
        if (step === "stop") return;
        if (await grantRefusedPermissions(root, gate)) continue;
        if (!repairsLeft(gate)) return;
        const authProblem = await checkClaudeAuth();
        if (authProblem) return console.error(`[tests] can't repair: ${authProblem}`);
        const items = repairItems(gate, await pullRequestFiles(root, gate.pr).catch(() => []));
        await saveRepairItems(root, items);
        await recordRepairAttempt(root, gate.pr);
        console.log(`[tests] PR #${gate.pr} broke ${items.length} check(s); repair ${gate.attempts + 1} of ${gate.allowedRepairs ?? MAX_TEST_REPAIRS}`);
        await prLock.whenFree(JOB_POLL_MS);
        const repaired = await holdPush("the test repair", root, async () => {
          const before = await appliedFixIds(root, "health");
          const job = enrich.start("remediate", root, remediateLimit(TEST_REPAIR_ID, items.length), { source: "health", checkId: TEST_REPAIR_ID });
          while (job.state === "running") await sleep(JOB_POLL_MS);
          // A repair whose edits are stopped or still break tests must not ride along on the next push.
          const rollBack = async (why: string) => {
            const undone = await undoFixesSince(root, "health", before);
            if (undone.length) await scanAndSave(root);
            console.error(`[tests] repair ${why}, undid ${undone.length} fix(es)`);
            return false;
          };
          if (job.state !== "done") return rollBack(`${job.state}${job.error ? ` (${job.error})` : ""}`);
          if (!job.remediation?.applied) {
            console.error(`[tests] repair made no changes${job.error ? `: ${job.error}` : ""}`);
            return false;
          }
          try {
            await pushPending(root, await recordedFixes(root), resolveConflicts);
          } catch (e) {
            if (e instanceof TestsBroken) return rollBack(`still breaks tests: ${e.message}`);
            throw e;
          }
          return true;
        });
        if (!repaired) return;
        repairedSha = gate.sha;
      }
    } catch (e) {
      console.error(`[tests] ${e instanceof Error ? e.message : e}`);
    } finally {
      watchingTests = null;
    }
  };
  let switching = false;
  /** Scan `dir` (incremental when it already has a graph) and make it the served project. */
  const openProject = async (dir: string) => {
    let real: string;
    try {
      real = realpathSync(path.resolve(dir));
    } catch {
      throw new HttpFail(404, "folder not found");
    }
    if (!statSync(real).isDirectory()) throw new HttpFail(400, "not a folder");
    if (real === path.parse(real).root || real === os.homedir()) throw new HttpFail(400, "pick a project folder, not your whole disk or home folder");
    if (switching) throw new HttpFail(409, "already opening a project");
    if (enrich.running) throw new HttpFail(409, "wait for the AI run to finish before switching projects");
    switching = true;
    try {
      await scanAndSave(real);
      await markVerifiedSafe(real);
      const next = await loadProject(real);
      await getGraph(next);
      proj = next;
      return { root: real, project: next.cache!.graph.project };
    } finally {
      switching = false;
    }
  };

  const send = (res: http.ServerResponse, status: number, body: unknown, type = "application/json; charset=utf-8") => {
    const data = typeof body === "string" ? body : JSON.stringify(body);
    res.writeHead(status, {
      "content-type": type,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-resource-policy": "same-origin",
      ...(type.startsWith("text/html") ? { "content-security-policy": CSP, "x-frame-options": "DENY" } : {}),
    });
    res.end(data);
  };

  /** OAuth callback on this host, as the browser sees it behind Railway's proxy. */
  const callbackUrl = (req: http.IncomingMessage) => {
    const first = (h: string | string[] | undefined) => (Array.isArray(h) ? h[0] : h)?.split(",")[0]?.trim();
    const proto = first(req.headers["x-forwarded-proto"]) ?? "http";
    const host = first(req.headers["x-forwarded-host"]) ?? req.headers.host ?? "localhost";
    return `${proto}://${host}/github/callback`;
  };

  // Hosted server with a login: each sign-in gets its own expiring token.
  const sessions = opts.cloud?.login ? new SessionStore(opts.cloud.workspace, opts.cloud.login) : null;
  const limiter = new LoginLimiter();
  const headerToken = (req: http.IncomingMessage) => {
    const h = req.headers["x-lens-token"];
    return Array.isArray(h) ? h[0] ?? "" : h ?? "";
  };
  const authed = async (req: http.IncomingMessage) => {
    const raw = headerToken(req);
    const v = Buffer.from(raw);
    if (v.length === tokenBuf.length && timingSafeEqual(v, tokenBuf)) return true;
    return sessions ? sessions.valid(raw) : false;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const hostHeader = (req.headers.host ?? "").replace(/:\d+$/, "");
      if (!LOOPBACK.has(hostHeader) && opts.host !== "0.0.0.0" && !opts.cloud) return send(res, 421, { error: "bad host" });
      const url = new URL(req.url ?? "/", "http://localhost");
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) return send(res, 200, html, "text/html; charset=utf-8");
      if (opts.cloud && url.pathname.startsWith("/api/")) await ensureGithubLoaded();
      if (req.method === "GET" && url.pathname === "/favicon.ico") return send(res, 204, "");
      if (opts.cloud && req.method === "GET" && url.pathname === "/github/callback") {
        try {
          await finishOAuth(url.searchParams.get("code") ?? "", url.searchParams.get("state") ?? "", callbackUrl(req));
        } catch (e) {
          return send(res, 400, `GitHub sign-in failed: ${(e as Error).message}\n`, "text/plain; charset=utf-8");
        }
        res.writeHead(302, { location: "/" });
        return res.end();
      }
      if (!url.pathname.startsWith("/api/")) return send(res, 404, { error: "not found" });
      if (req.method === "GET" && url.pathname === "/api/auth") return send(res, 200, { login: !!opts.cloud });
      if (opts.cloud && req.method === "POST" && url.pathname === "/api/login") {
        const login = opts.cloud.login;
        if (!login || !sessions) return send(res, 503, { error: "Login isn't set up. Add LENS_USERNAME and LENS_PASSWORD in Railway." });
        const client = clientAddress(req, true);
        if (!limiter.allowed(client)) return send(res, 429, { error: "Too many wrong passwords. Try again in 15 minutes." });
        let body: { username?: unknown; password?: unknown } = {};
        try {
          body = JSON.parse(await readBody(req, 2_000)) as typeof body;
        } catch {
          /* falls through to a failed login */
        }
        const same = (a: unknown, b: string) =>
          typeof a === "string" && timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());
        const userOk = same(body.username, login.username);
        const passOk = same(body.password, login.password);
        if (!userOk || !passOk) {
          limiter.fail(client);
          await new Promise((r) => setTimeout(r, 750));
          return send(res, 403, { error: "Wrong username or password." });
        }
        limiter.succeed(client);
        return send(res, 200, { token: await sessions.create() });
      }
      if (!(await authed(req))) {
        // Slows token guessing on a public host.
        if (opts.cloud) await new Promise((r) => setTimeout(r, 750));
        return send(res, 401, { error: "missing or invalid token" });
      }
      if (sessions && req.method === "POST" && url.pathname === "/api/logout") {
        await sessions.revoke(headerToken(req));
        return send(res, 200, { ok: true });
      }

      if (req.method === "GET" && url.pathname === "/api/meta") {
        const { graph } = await getGraph();
        return send(res, 200, { project: graph.project, hasEmbeddings: !!proj.embeddings, git: proj.git, root: proj.root, canPick: !opts.cloud && process.platform === "darwin", cloud: !!opts.cloud, canPush: !!opts.cloud && githubConnected(), github: opts.cloud ? { available: oauthAvailable() || githubAppMode(), login: githubLogin(), app: githubAppMode(), saved: githubSaved() } : undefined, repo: repoName(proj.root), canEnrich: !proj.graphFile, ...(await estimatesFor(proj.root, graph, !proj.graphFile)) });
      }
      if (req.method === "GET" && url.pathname === "/api/graph") {
        const { graph } = await getGraph();
        return send(res, 200, graph);
      }
      if (req.method === "GET" && url.pathname === "/api/file") {
        const rel = url.searchParams.get("path") ?? "";
        const { allowed } = await getGraph();
        if (!rel || !allowed.has(rel) || rel.includes("\0")) return send(res, 403, { error: "path not in graph" });
        const { root } = proj;
        const abs = path.resolve(root, rel);
        let real: string;
        try {
          real = realpathSync(abs);
        } catch {
          return send(res, 404, { error: "file not found" });
        }
        if (!real.startsWith(root + path.sep)) return send(res, 403, { error: "path escapes project" });
        const st = await fs.stat(real);
        if (st.size > MAX_FILE_BYTES) return send(res, 413, { error: "file too large" });
        const content = await fs.readFile(real, "utf8");
        const node = (await getGraph()).graph.nodes.find((n) => n.path === rel && isFileKind(n));
        return send(res, 200, { path: rel, language: node?.language ?? "text", content });
      }
      if (req.method === "GET" && url.pathname === "/api/diff") {
        if (!proj.git) return send(res, 409, { error: "not a git repository" });
        const base = url.searchParams.get("base") ?? undefined;
        const { graph } = await getGraph();
        try {
          return send(res, 200, diffImpact(proj.root, graph, { base }));
        } catch (e) {
          return send(res, 400, { error: (e as Error).message.split("\n")[0] });
        }
      }
      if (req.method === "POST" && url.pathname === "/api/search/embed") {
        const { embeddings } = proj;
        if (!embeddings) return send(res, 404, { error: "no embeddings; run `lens embed`" });
        const body = await readBody(req, 10_000);
        const q = (JSON.parse(body) as { q?: unknown }).q;
        if (typeof q !== "string" || !q.trim() || q.length > 500) return send(res, 400, { error: "q must be a non-empty string" });
        return send(res, 200, { results: await embeddings.query(q, 40) });
      }
      if (req.method === "GET" && url.pathname === "/api/architecture") {
        if (proj.graphFile) return send(res, 200, { plan: null, layout: null });
        const { graph } = await getGraph();
        const plan = await loadLayoutPlan(proj.root);
        const files = graph.nodes.filter((n) => isFileKind(n) && n.path).length;
        const areaEstimates = Object.fromEntries((plan?.areas ?? []).map((a) => [a.id, estimateCost("remediate", usableMoves(proj.root, a.moves).length)]));
        return send(res, 200, { plan, layout: graph.layout ?? null, prompt: layoutPrompt(graph, plan), estimates: { plan: estimateCost("architecture", files), areas: areaEstimates } });
      }
      const enrichMatch = /^\/api\/enrich\/(domain|audit|summaries|review|remediate|architecture)$/.exec(url.pathname);
      if (req.method === "POST" && enrichMatch) {
        const task = enrichMatch[1] as EnrichTask;
        if (proj.graphFile) return send(res, 409, { error: "AI runs need a scanned project, not --graph" });
        if (prLock.label) return send(res, 409, { error: `wait for ${prLock.label} to finish` });
        const body = await readBody(req, 2_000); // the server sets the limit; clients can't raise it
        const opts = JSON.parse(body || "{}") as { source?: unknown; checkId?: unknown; note?: unknown; fixNew?: unknown; areaId?: unknown };
        const note = typeof opts.note === "string" && opts.note.trim() ? opts.note.trim().slice(0, 600) : undefined;
        const source: FixSource = FIX_SOURCES.includes(opts.source as FixSource) ? (opts.source as FixSource) : "audit";
        const areaId = task === "architecture" && typeof opts.areaId === "string" ? opts.areaId : undefined;
        const area = areaId ? (await loadLayoutPlan(proj.root))?.areas.find((a) => a.id === areaId) : undefined;
        if (areaId && !area) return send(res, 400, { error: "that area is not in the layout plan" });
        const checkId = typeof opts.checkId === "string" ? opts.checkId : undefined;
        const budget =
          area
            ? estimateCost("remediate", usableMoves(proj.root, area.moves).length).limit
            : task === "remediate" && source !== "review" && !checkId
            ? (await fixAllPlan(proj.root, source)).estimate.limit
            : task === "remediate"
              ? await remediateBudget(proj.root, source, checkId) : (await estimatesFor(proj.root, (await getGraph()).graph, true)).enrichEstimates[task as Exclude<EnrichTask, "remediate" | "merge">].limit;
        if (enrich.running) return send(res, 409, { error: "an AI run is already in progress" });
        const prepare = async () => {
          const authProblem = await checkClaudeAuth();
          if (authProblem) throw new Error(authProblem);
          await catchUp(proj);
        };
        return send(res, 202, enrich.start(task, proj.root, budget, { source, checkId, note, fixNew: task === "review" && opts.fixNew === true, areaId, prepare }));
      }
      if (req.method === "POST" && url.pathname === "/api/sync") {
        if (enrich.running) return send(res, 200, { changed: false });
        return send(res, 200, { changed: await catchUp(proj) });
      }
      if (req.method === "GET" && url.pathname === "/api/audit") {
        if (proj.graphFile) return send(res, 200, { audit: null });
        return send(res, 200, { audit: await auditWithDecisions(proj.root) });
      }
      if (req.method === "POST" && url.pathname === "/api/checklist/decide") {
        if (proj.graphFile) return send(res, 400, { error: "read-only graph" });
        let body: { id?: unknown; status?: unknown } = {};
        try {
          body = JSON.parse((await readBody(req, 1_000)) || "{}") as typeof body;
        } catch {
          return send(res, 400, { error: "bad JSON" });
        }
        const graph = await loadGraph(proj.root);
        const known = new Set((graph?.security?.checklist ?? []).map((c) => c.id));
        if (typeof body.id !== "string" || !known.has(body.id)) return send(res, 400, { error: "unknown checklist item" });
        if (body.status !== null && body.status !== "pass" && body.status !== "fail" && body.status !== "na") return send(res, 400, { error: "status must be pass, fail, na or null" });
        await saveDecision(proj.root, body.id, body.status as "pass" | "fail" | "na" | null);
        return send(res, 200, { audit: await auditWithDecisions(proj.root) });
      }
      if (req.method === "GET" && url.pathname === "/api/review") {
        if (proj.graphFile) return send(res, 200, { review: null });
        return send(res, 200, { review: await readJson<ReviewRecord>(reviewPath(proj.root)) });
      }
      if (req.method === "GET" && url.pathname === "/api/remediation/fix") {
        const source = url.searchParams.get("source") ?? "";
        if (!SOURCES.includes(source as RemediationSource)) return send(res, 400, { error: "source must be audit, review, health, or layout" });
        const fix = (await loadRemediation(proj.root, source as RemediationSource))?.fixes.find((f) => f.id === url.searchParams.get("id"));
        if (!fix) return send(res, 404, { error: "fix not found" });
        return send(res, 200, { files: fix.files ?? [] });
      }
      if (req.method === "GET" && url.pathname === "/api/remediation/prompt") {
        if (proj.graphFile) return send(res, 400, { error: "read-only graph" });
        const source = url.searchParams.get("source");
        if (source !== "audit" && source !== "health") return send(res, 400, { error: "source must be audit or health" });
        return send(res, 200, await buildFixPrompt(proj.root, source));
      }
      if (req.method === "GET" && url.pathname === "/api/remediation") {
        if (proj.graphFile) return send(res, 200, { remediation: null });
        // Edits stay server-side; the dashboard gets diffs.
        const records: Record<string, unknown> = {};
        for (const s of SOURCES) {
          const rec = await remediationRecord(proj.root, s);
          // Records written by older builds can lack files. Diffs load per fix from /api/remediation/fix; with hundreds of fixes they made this response megabytes.
          records[s] = rec && { ...rec, edits: undefined, legacyIds: undefined, fixes: rec.fixes.map((f) => ({ ...f, files: (f.files ?? []).map((file) => ({ ...file, diff: undefined })) })) };
        }
        const audit = await fixAllPlan(proj.root, "audit");
        const health = await fixAllPlan(proj.root, "health");
        const review = estimateCost("remediate", (await remediationItems(proj.root, "review")).length);
        return send(res, 200, {
          records,
          estimates: { audit: audit.estimate, review, health: health.estimate },
          fixAll: { audit: { items: audit.items, first: audit.first }, health: { items: health.items, first: health.first } },
          healthBatch: HEALTH_BATCH,
          healthItems: health.items,
          wontFix: await loadWontFix(proj.root),
        });
      }
      if (req.method === "POST" && url.pathname === "/api/items/wontfix") {
        if (proj.graphFile) return send(res, 400, { error: "read-only graph" });
        const { id, on } = JSON.parse((await readBody(req, 1_000)) || "{}") as { id?: unknown; on?: unknown };
        if (typeof id !== "string" || !/^[\w.~-]{1,120}$/.test(id) || typeof on !== "boolean") return send(res, 400, { error: "id and on are required" });
        await setWontFix(proj.root, id, on);
        return send(res, 200, { wontFix: await loadWontFix(proj.root) });
      }
      if (req.method === "POST" && url.pathname === "/api/remediation/apply") {
        if (enrich.running) return send(res, 409, { error: "wait for the AI run to finish" });
        if (prLock.label) return send(res, 409, { error: `wait for ${prLock.label} to finish` });
        const { ids, source } = JSON.parse((await readBody(req, 10_000)) || "{}") as { ids?: unknown; source?: unknown };
        if (!Array.isArray(ids) || !ids.length || ids.length > 30 || !ids.every((x) => typeof x === "string")) return send(res, 400, { error: "ids must be a non-empty list" });
        if (!SOURCES.includes(source as RemediationSource)) return send(res, 400, { error: "source must be audit, review, health, or layout" });
        const result = await applyFixes(proj.root, source as RemediationSource, ids as string[]);
        if (result.applied.length) await scanAndSave(proj.root);
        return send(res, 200, result);
      }
      if (req.method === "POST" && url.pathname === "/api/remediation/undo") {
        const { id, source } = JSON.parse((await readBody(req, 1_000)) || "{}") as { id?: unknown; source?: unknown };
        if (typeof id !== "string" || !SOURCES.includes(source as RemediationSource)) return send(res, 400, { error: "id and source required" });
        if (prLock.label) return send(res, 409, { error: `wait for ${prLock.label} to finish` });
        await undoFix(proj.root, source as RemediationSource, id);
        if (source === "layout") await followFileMoves(proj.root, await reopenLayoutArea(proj.root, id));
        await scanAndSave(proj.root);
        return send(res, 200, { ok: true });
      }
      if (req.method === "GET" && url.pathname === "/api/enrich/status") {
        return send(res, 200, enrich.job && enrich.job.root === proj.root ? enrich.job : { state: "idle" });
      }
      if (req.method === "POST" && url.pathname === "/api/enrich/cancel") {
        enrich.cancel();
        return send(res, 200, enrich.job ?? { state: "idle" });
      }
      if (opts.cloud && req.method === "GET" && url.pathname === "/api/github/connect") {
        if (githubAppMode()) return send(res, 400, { error: "Lens is connected through the GitHub App." });
        if (!oauthAvailable()) return send(res, 400, { error: "Add GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in Railway." });
        return send(res, 200, { url: authorizeUrl(callbackUrl(req)) });
      }
      if (opts.cloud && req.method === "POST" && url.pathname === "/api/github/disconnect") {
        return send(res, 200, { ok: true, ...(await disconnectGithub()) });
      }
      if (opts.cloud && req.method === "GET" && url.pathname === "/api/github/repos") {
        try {
          return send(res, 200, { repos: await listGithubRepos() });
        } catch (e) {
          return send(res, 502, { error: (e as Error).message });
        }
      }
      if (opts.cloud && req.method === "GET" && url.pathname === "/api/project/repos") {
        return send(res, 200, { repos: await listRepos(opts.cloud.workspace) });
      }
      if (opts.cloud && req.method === "GET" && url.pathname === "/api/project/patch") {
        if (!repoName(proj.root)) return send(res, 400, { error: "this project isn't a cloned repo" });
        const patch = await fixesPatch(proj.root);
        if (!patch) return send(res, 400, { error: "No changes to download." });
        return send(res, 200, { name: `${repoName(proj.root)!.replace("/", "-")}-lens-fixes.patch`, patch });
      }
      if (opts.cloud && req.method === "GET" && url.pathname === "/api/project/push") {
        const st = repoName(proj.root) ? await pushState(proj.root) : null;
        // A pull request merged on GitHub, or before Lens recorded merges, still ships its fixes.
        if (st?.pr?.state === "merged") await markFixesMerged(proj.root, st.pr.number, await uncommittedPaths(proj.root));
        if (repoName(proj.root) && !st?.branch) await markShippedOnce(proj.root, st?.pr?.number ?? SHIPPED_OUTSIDE_LENS).catch((e: unknown) => {
          console.error(`[github] couldn't check the base for shipped fixes: ${e instanceof Error ? e.message.slice(0, 200) : e}`);
        });
        const tests = st?.pr?.state === "open" ? st.pr.tests : undefined;
        if (tests && gateNeedsWork(tests)) void watchTests(proj.root);
        if (st?.pr?.state === "open" && st.pr.conflicts && !st.dirty && !enrich.running && !prLock.label) void resolvePrConflicts(proj.root, st.pr);
        return send(res, 200, { state: withRepairFlag(st), busy: prLock.label });
      }
      if (opts.cloud && req.method === "POST" && url.pathname === "/api/project/pr/fix-tests") {
        if (enrich.running) return send(res, 409, { error: "wait for the AI run to finish" });
        const st = repoName(proj.root) ? await pushState(proj.root) : null;
        const pr = st?.pr?.state === "open" ? st.pr : null;
        if (!pr || !(await allowAnotherRepair(proj.root, pr.number))) return send(res, 400, { error: "No broken tests to fix." });
        void watchTests(proj.root);
        return send(res, 200, { state: withRepairFlag(await pushState(proj.root)), busy: prLock.label });
      }
      if (opts.cloud && req.method === "POST" && url.pathname === "/api/project/push") {
        if (!githubConnected()) return send(res, 400, { error: "Connect GitHub to push, or use Download Patch." });
        if (enrich.running) return send(res, 409, { error: "wait for the AI run to finish" });
        if (!repoName(proj.root)) return send(res, 400, { error: "this project isn't a cloned repo" });
        return send(res, 200, await holdPush("the push", proj.root, async () => pushFixes(proj.root, await recordedFixes(proj.root), resolveConflicts)));
      }
      if (opts.cloud && req.method === "POST" && (url.pathname === "/api/project/pr" || url.pathname === "/api/project/merge")) {
        if (!githubConnected()) return send(res, 400, { error: "Connect GitHub first." });
        if (enrich.running) return send(res, 409, { error: "wait for the AI run to finish" });
        if (!repoName(proj.root)) return send(res, 400, { error: "this project isn't a cloned repo" });
        if (url.pathname === "/api/project/merge") {
          const pr = await prLock.hold("the merge", async () => {
            const merged = await mergePullRequest(proj.root);
            await markFixesMerged(proj.root, merged.number);
            await scanAndSave(proj.root);
            return merged;
          });
          return send(res, 200, { pr });
        }
        const pr = await holdPush("the pull request", proj.root, async () => createPullRequest(proj.root, await recordedFixes(proj.root), resolveConflicts));
        void watchTests(proj.root);
        return send(res, 200, { pr });
      }
      if (req.method === "POST" && url.pathname === "/api/project/pick") {
        if (opts.cloud) return send(res, 501, { error: "enter a GitHub repo instead" });
        if (process.platform !== "darwin") return send(res, 501, { error: "the folder picker is only available on macOS; type a path instead" });
        const picked = await pickFolder(path.dirname(proj.root));
        if (!picked) return send(res, 200, { cancelled: true });
        return send(res, 200, await openProject(picked));
      }
      if (req.method === "POST" && url.pathname === "/api/project/open") {
        const body = await readBody(req, 10_000);
        if (opts.cloud) {
          const spec = (JSON.parse(body) as { repo?: unknown; path?: unknown });
          const raw = typeof spec.repo === "string" ? spec.repo : typeof spec.path === "string" ? spec.path : "";
          const r = raw.length <= 300 ? parseRepo(raw) : null;
          if (!r) return send(res, 400, { error: "enter a GitHub repo, like owner/name" });
          if (enrich.running) return send(res, 409, { error: "wait for the AI run to finish before switching projects" });
          const dir = await cloneOrUpdate(opts.cloud.workspace, r);
          const opened = await openProject(dir);
          await fs.writeFile(path.join(opts.cloud.workspace, "last-repo"), `${r.owner}/${r.name}\n`).catch(() => undefined);
          return send(res, 200, opened);
        }
        const dir = (JSON.parse(body) as { path?: unknown }).path;
        if (typeof dir !== "string" || !dir.trim() || dir.length > 4096 || dir.includes("\0")) return send(res, 400, { error: "path must be a non-empty string" });
        const expanded = dir.trim().replace(/^~(?=$|\/)/, os.homedir());
        if (!path.isAbsolute(expanded)) return send(res, 400, { error: "use an absolute path (or ~/...)" });
        return send(res, 200, await openProject(expanded));
      }
      return send(res, 404, { error: "not found" });
    } catch (e) {
      if (e instanceof HttpFail) return send(res, e.status, { error: e.message });
      if (e instanceof PrBusy) return send(res, 409, { error: e.message });
      return send(res, 500, { error: (e as Error).message.slice(0, 200) });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, opts.host, () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : opts.port;
  const hostForUrl = opts.host === "0.0.0.0" || opts.host === "127.0.0.1" ? "127.0.0.1" : opts.host;
  return {
    url: `http://${hostForUrl}:${port}/#token=${token}`,
    token,
    close: () => {
      enrich.cancel();
      return new Promise((r) => server.close(() => r()));
    },
  };
}

class HttpFail extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/** macOS "Choose Folder" dialog. Resolves null when the user cancels. */
function pickFolder(startIn: string): Promise<string | null> {
  const script = [
    "on run argv",
    "tell me to activate",
    'set p to choose folder with prompt "Choose a project for Lens" default location (POSIX file (item 1 of argv))',
    "return POSIX path of p",
    "end run",
  ];
  const args = script.flatMap((l) => ["-e", l]).concat(startIn);
  return new Promise((resolve, reject) => {
    execFile("osascript", args, { timeout: 10 * 60_000 }, (err, stdout, stderr) => {
      if (err) {
        // -128 is "User canceled."
        if (/-128/.test(stderr) || /-128/.test(err.message)) return resolve(null);
        return reject(new Error(`folder picker failed: ${stderr.trim() || err.message}`));
      }
      const p = stdout.trim();
      resolve(p ? p.replace(/\/$/, "") || "/" : null);
    });
  });
}

/** Per-task cost estimates for the project being served, and the files waiting for review. */
/** Unmerged applied and undone fixes across every source, for commit messages and pull request text. */
async function recordedFixes(root: string): Promise<AppliedFix[]> {
  const fixes: AppliedFix[] = [];
  for (const src of SOURCES) {
    for (const f of (await loadRemediation(root, src))?.fixes ?? []) {
      const undone = f.status === "undone" && f.mergedIn === undefined;
      if (isPendingFix(f) || undone) fixes.push({ title: f.title, files: f.files.map((file) => file.path), ...(undone && { undone }) });
    }
  }
  return fixes;
}

async function estimatesFor(root: string, g: KnowledgeGraph, hasSource: boolean) {
  const files = g.nodes.filter((n) => isFileKind(n) && n.path).length;
  const pending = buildBatches(g, { pendingOnly: true }).reduce((a, b) => a + b.files.length, 0);
  const review = hasSource ? await reviewPlan(root, g) : { files: 0, batches: 0, estimate: reviewEstimate(0) };
  const enrichEstimates: Record<Exclude<EnrichTask, "remediate" | "merge">, CostEstimate> = {
    domain: estimateCost("domain", files),
    audit: estimateCost("audit", files),
    review: review.estimate,
    summaries: estimateCost("summaries", Math.max(1, pending)),
    architecture: estimateCost("architecture", files),
  };
  return { enrichEstimates, reviewPending: { files: review.files, batches: review.batches } };
}

function readBody(req: http.IncomingMessage, limit: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) {
        reject(new Error("body too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
