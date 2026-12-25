import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { execFileSync } from "node:child_process";
import { loadGraph, paths, saveGraph, scanAndSave, scannerBuild } from "@lens/core";
import { inlineScriptHashes, startServer } from "../src/server.js";
import { createHash } from "node:crypto";

const FIX = path.resolve(__dirname, "../../core/test/fixtures/vuln-app");

function get(url: string, headers: Record<string, string> = {}): Promise<{ status: number; body: string; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, headers }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode!, body, headers: res.headers }));
    });
    req.on("error", reject);
    req.end();
  });
}

function post(url: string, body: unknown, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const u = new URL(url);
    const data = JSON.stringify(body);
    const req = http.request({ method: "POST", host: u.hostname, port: u.port, path: u.pathname, headers: { "Content-Type": "application/json", ...headers } }, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode!, body: b }));
    });
    req.on("error", reject);
    req.end(data);
  });
}

/** Same length as `token`, last char changed, so it reaches the compare and fails it. */
function wrongToken(token: string): string {
  const last = token.endsWith("x") ? "y" : "x";
  return token.slice(0, -1) + last;
}

describe("lens serve", () => {
  let dir: string;
  let base: string;
  let token: string;
  let close: () => Promise<void>;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "lens-srv-"));
    await fs.cp(FIX, dir, { recursive: true });
    await fs.symlink("/etc/hosts", path.join(dir, "src", "link.ts"));
    await scanAndSave(dir, { full: true });
    const s = await startServer({ root: dir, port: 0, host: "127.0.0.1" });
    base = s.url.split("/#")[0]!;
    token = s.token;
    close = s.close;
  });
  afterAll(async () => close?.());

  const auth = () => ({ "X-Lens-Token": token });

  it("serves the dashboard with a CSP", async () => {
    const r = await get(`${base}/`);
    expect(r.status).toBe(200);
    expect(r.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(r.body).toContain("<!--LENS_DATA-->");
  });

  it("allows only the dashboard's own inline scripts, by hash", async () => {
    const r = await get(`${base}/`);
    const scriptSrc = String(r.headers["content-security-policy"]).split("; ").find((d) => d.startsWith("script-src "))!;
    expect(scriptSrc).not.toContain("unsafe-inline");
    const inline = [...r.body.matchAll(/<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script\s*>/gi)].map((m) => m[1]!);
    expect(inline.length).toBeGreaterThan(0);
    for (const code of inline) expect(scriptSrc).toContain(`'sha256-${createHash("sha256").update(code).digest("base64")}'`);
    expect(inlineScriptHashes("<script>a</script><script src=x.js></script><script>a</script>")).toEqual([`'sha256-${createHash("sha256").update("a").digest("base64")}'`]);
    expect(inlineScriptHashes("<script>a\r\nb</script>")).toEqual(inlineScriptHashes("<script>a\nb</script>"));
  });

  it("requires the token on every API route", async () => {
    for (const p of ["/api/meta", "/api/graph", "/api/file?path=src/server.ts", "/api/diff"]) {
      expect((await get(base + p)).status).toBe(401);
      expect((await get(base + p, { "X-Lens-Token": wrongToken(token) })).status).toBe(401);
    }
  });

  // The server token is random base64url, so 1 run in 64 ends in "x". Swapping the
  // last char for a fixed "x" then sent the real token and got a 200.
  it("builds a wrong token that differs from the real one for any last char", () => {
    for (const t of ["abcx", "abcy", token]) {
      const wrong = wrongToken(t);
      expect(wrong).not.toBe(t);
      expect(wrong).toHaveLength(t.length);
    }
  });

  it("serves graph files and nothing else", async () => {
    expect((await get(`${base}/api/file?path=src/server.ts`, auth())).status).toBe(200);
    for (const p of ["../../etc/passwd", "/etc/passwd", "src/../../../etc/passwd", "src/link.ts", ".git/config", "src/server.ts%00.png"]) {
      const r = await get(`${base}/api/file?path=${encodeURIComponent(p)}`, auth());
      expect(r.status, p).toBeGreaterThanOrEqual(403);
    }
  });

  it("rejects non-loopback Host headers (DNS rebinding)", async () => {
    const r = await get(`${base}/api/graph`, { ...auth(), Host: "attacker.example:80" });
    expect(r.status).toBe(421);
  });

  it("reports meta", async () => {
    const r = await get(`${base}/api/meta`, auth());
    expect(JSON.parse(r.body)).toMatchObject({ hasEmbeddings: false, project: { name: "vuln-app" } });
  });

  it("switches projects only with the token and only to folders", async () => {
    expect((await post(`${base}/api/project/open`, { path: dir })).status).toBe(401);
    expect((await post(`${base}/api/project/open`, { path: "relative/dir" }, auth())).status).toBe(400);
    expect((await post(`${base}/api/project/open`, { path: path.join(dir, "nope") }, auth())).status).toBe(404);
    expect((await post(`${base}/api/project/open`, { path: path.join(dir, "package.json") }, auth())).status).toBe(400);
    expect((await post(`${base}/api/project/open`, { path: os.homedir() }, auth())).status).toBe(400);

    const other = await fs.mkdtemp(path.join(os.tmpdir(), "lens-other-"));
    await fs.writeFile(path.join(other, "main.py"), "def hello():\n    return 1\n");
    const r = await post(`${base}/api/project/open`, { path: other }, auth());
    expect(r.status).toBe(200);
    const meta = JSON.parse((await get(`${base}/api/meta`, auth())).body);
    expect(meta.root).toBe(await fs.realpath(other));
    // Files from the old project are no longer served.
    expect((await get(`${base}/api/file?path=src/server.ts`, auth())).status).toBe(403);
    expect((await get(`${base}/api/file?path=main.py`, auth())).status).toBe(200);
  });

  it("runs the domain agent through Claude Code and merges its patch", async () => {
    const fake = path.join(os.tmpdir(), `fake-claude-${process.pid}.mjs`);
    await fs.writeFile(
      fake,
      `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const out = /Output: (.+)/.exec(prompt)[1].trim();
const budget = process.argv[process.argv.indexOf("--max-budget-usd") + 1];
console.log(JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Read", input: { file_path: process.cwd() + "/main.py" } }] } }));
fs.writeFileSync(out, JSON.stringify({ domains: [{ name: "Greetings", summary: "Says hello.", entities: [], businessRules: [], flows: [{ name: "Hello", summary: "Returns one.", entryPoint: "hello", entryType: "manual", steps: [{ name: "Answer", summary: "Returns 1.", nodeIds: ["function:main.py:hello"] }, { name: "Ghost", summary: "x", nodeIds: ["function:nope.py:ghost"] }] }] }] }));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.0123, budget }));
`,
    );
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/domain`, {})).status).toBe(401);
      // Clients can't set the spending limit; the server derives it from project size.
      const meta = JSON.parse((await get(`${base}/api/meta`, auth())).body);
      for (const t of ["domain", "audit", "review", "summaries"]) {
        const e = meta.enrichEstimates[t];
        expect(e.low).toBeLessThanOrEqual(e.high);
        expect(e.limit).toBeGreaterThanOrEqual(e.high);
        expect(e.limit).toBeLessThanOrEqual(20);
      }
      expect((await post(`${base}/api/enrich/domain`, { budgetUsd: 1.5 }, auth())).status).toBe(202);
      let job: { state: string; costUsd?: number; result?: { domains: number }; progress: string[]; error?: string } = { state: "running", progress: [] };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      expect(job.costUsd).toBeCloseTo(0.0123);
      expect(job.result?.domains).toBe(1);
      expect(job.progress).toContain("Reading main.py");
      const graph = JSON.parse((await get(`${base}/api/graph`, auth())).body) as { nodes: Array<{ kind: string; name: string }> };
      expect(graph.nodes.some((n) => n.kind === "domain" && n.name === "Greetings")).toBe(true);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("runs a read-only AI audit and stores validated checklist verdicts", async () => {
    const fake = path.join(os.tmpdir(), `fake-auditor-${process.pid}.mjs`);
    const argsLog = path.join(os.tmpdir(), `fake-auditor-args-${process.pid}.json`);
    await fs.writeFile(
      fake,
      `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)[1].trim();
fs.writeFileSync(${JSON.stringify(argsLog)}, JSON.stringify(process.argv.slice(2)));
fs.writeFileSync(get("Report path"), "# Security audit\\n");
fs.writeFileSync(get("Verdicts path"), JSON.stringify({ summary: "Fine for launch.", items: [
  { id: "t2-errors", status: "pass", evidence: ["main.py:1 generic error handler"] },
  { id: "t9-bogus", status: "fail", evidence: [] }
] }));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.5 }));
`,
    );
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/audit`, {})).status).toBe(401);
      expect((await post(`${base}/api/enrich/audit`, {}, auth())).status).toBe(202);
      let job: { state: string; error?: string; audit?: { items: number } } = { state: "running" };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      expect(job.audit?.items).toBe(1); // unknown id dropped
      const { audit } = JSON.parse((await get(`${base}/api/audit`, auth())).body);
      expect(audit.items).toEqual([{ id: "t2-errors", status: "pass", evidence: ["main.py:1 generic error handler"] }]);
      expect(audit.costUsd).toBe(0.5);
      const args = JSON.parse(await fs.readFile(argsLog, "utf8")) as string[];
      const tools = args.slice(args.indexOf("--allowedTools") + 1);
      expect(tools).not.toContain("Edit");
      expect(tools.some((t) => t.startsWith("Bash"))).toBe(false);
      expect(tools).not.toContain("Write");
      // Claude Code path rules only work as Edit(...); Write(...) rules are refused.
      expect(tools.filter((t) => /^Edit\(\/\/.+\/SECURITY_AUDIT\.md\)$/.test(t))).toHaveLength(1);
      expect(tools.some((t) => t.startsWith("Write("))).toBe(false);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("recovers audit output from the final message when writes are refused", async () => {
    const fake = path.join(os.tmpdir(), `fake-auditor2-${process.pid}.mjs`);
    const verdicts = JSON.stringify({ items: [{ id: "t3-logs", status: "fail", evidence: ["main.py:1 logs headers"], fix: "Redact them." }] });
    const text = "Writes were refused.\n```markdown\n# Recovered report\n```\n```json\n" + verdicts + "\n```";
    await fs.writeFile(fake, `#!/usr/bin/env node\nconsole.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.2, result: ${JSON.stringify(text)} }));\n`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/audit`, {}, auth())).status).toBe(202);
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      const { audit } = JSON.parse((await get(`${base}/api/audit`, auth())).body);
      expect(audit.items[0]).toMatchObject({ id: "t3-logs", status: "fail" });
      const meta = JSON.parse((await get(`${base}/api/meta`, auth())).body);
      expect(await fs.readFile(path.join(meta.root, "SECURITY_AUDIT.md"), "utf8")).toContain("Recovered report");
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("summarizes pending files batch by batch and merges them", async () => {
    const fake = path.join(os.tmpdir(), `fake-summarizer-${process.pid}.mjs`);
    const argsLog = path.join(os.tmpdir(), `fake-summarizer-args-${process.pid}.json`);
    await fs.writeFile(
      fake,
      `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
fs.writeFileSync(${JSON.stringify(argsLog)}, JSON.stringify(process.argv.slice(2)));
for (const m of prompt.matchAll(/input (\\S+) -> output (\\S+)/g)) {
  const batch = JSON.parse(fs.readFileSync(m[1], "utf8"));
  fs.writeFileSync(m[2], JSON.stringify({ nodes: batch.files.map((f) => ({ id: f.id, summary: "Written by the fake analyzer for " + f.path + "." })) }));
}
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.3 }));
`,
    );
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/summaries`, {}, auth())).status).toBe(202);
      let job: { state: string; error?: string; summaries?: { files: number; batchesDone: number; batchesTotal: number } } = { state: "running" };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      expect(job.summaries?.files).toBeGreaterThan(0);
      expect(job.summaries?.batchesDone).toBe(job.summaries?.batchesTotal);
      const graph = JSON.parse((await get(`${base}/api/graph`, auth())).body) as { nodes: Array<{ id: string; summary: string; summarySource: string }> };
      const main = graph.nodes.find((n) => n.id === "file:main.py")!;
      expect(main.summarySource).toBe("llm");
      expect(main.summary).toContain("fake analyzer");
      const args = JSON.parse(await fs.readFile(argsLog, "utf8")) as string[];
      expect(args[args.indexOf("--model") + 1]).toBe("sonnet");
      expect(args.filter((a) => /^Edit\(\/\/.+\/\.lens\/intermediate\/enrich-\*\.json\)$/.test(a))).toHaveLength(1);

      // Nothing left to do: a second run finishes immediately without calling Claude.
      await fs.rm(argsLog);
      expect((await post(`${base}/api/enrich/summaries`, {}, auth())).status).toBe(202);
      for (let i = 0; i < 50; i++) {
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
        if (job.state !== "running") break;
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(job.summaries?.batchesTotal).toBe(0);
      await expect(fs.stat(argsLog)).rejects.toThrow();
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("runs a read-only senior review and stores its findings", async () => {
    const fake = path.join(os.tmpdir(), `fake-reviewer-${process.pid}.mjs`);
    const argsLog = path.join(os.tmpdir(), `fake-reviewer-args-${process.pid}.json`);
    await fs.writeFile(
      fake,
      `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)[1].trim();
fs.writeFileSync(${JSON.stringify(argsLog)}, JSON.stringify(process.argv.slice(2)));
const ctx = JSON.parse(fs.readFileSync(get("Context"), "utf8"));
if (!ctx.files?.length) throw new Error("no files in context");
const prior = ctx.priorFindings.find((f) => f.title === "Logic in the entry file");
fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [
  { title: "Logic in the entry file", severity: "low", category: "design", path: "main.py", line: 1, detail: "Everything lives in main.py.", fix: "Split when it grows.", ...(prior ? { priorId: prior.id } : {}) }
] }));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.4 }));
`,
    );
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/review`, {})).status).toBe(401);
      expect((await post(`${base}/api/enrich/review`, {}, auth())).status).toBe(202);
      let job: { state: string; error?: string; review?: { findings: number } } = { state: "running" };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.review?.findings).toBe(1);
      const { review } = JSON.parse((await get(`${base}/api/review`, auth())).body);
      expect(review.findings[0]).toMatchObject({ title: "Logic in the entry file", category: "design" });
      // "Fix Issues" on the Health page starts from the review's open findings.
      const rem = JSON.parse((await get(`${base}/api/remediation`, auth())).body);
      expect(rem.healthItems).toBeGreaterThanOrEqual(1);
      const args = JSON.parse(await fs.readFile(argsLog, "utf8")) as string[];
      const tools = args.slice(args.indexOf("--allowedTools") + 1);
      expect(tools.slice(0, 3)).toEqual(["Read", "Grep", "Glob"]);
      expect(tools.slice(3)).toHaveLength(1);
      expect(tools[3]).toMatch(/^Edit\(\/\/.+\/\.lens\/intermediate\/review-0\.json\)$/);
      // Every file was reviewed, so nothing is pending and a second run finds no new findings.
      const after = JSON.parse((await get(`${base}/api/meta`, auth())).body);
      expect(after.reviewPending.files).toBe(0);
      expect((await post(`${base}/api/enrich/review`, {}, auth())).status).toBe(202);
      job = { state: "running" };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.review?.findings).toBe(0);
      expect(JSON.parse((await get(`${base}/api/review`, auth())).body).review.findings).toHaveLength(1);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("fixes what passes validation, refuses the rest, and undoes exactly", async () => {
    const { audit } = JSON.parse((await get(`${base}/api/audit`, auth())).body);
    expect(audit.items.some((i: { status: string }) => i.status === "fail")).toBe(true); // t3-logs from the earlier audit test
    const meta = JSON.parse((await get(`${base}/api/meta`, auth())).body);
    const root = meta.root as string;
    const original = await fs.readFile(path.join(root, "main.py"), "utf8");
    const fake = path.join(os.tmpdir(), `fake-remediator-${process.pid}.mjs`);
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const verdicts = /Verdicts path: (.+)/.exec(prompt);
if (verdicts) {
  // The re-audit after the fix confirms the check passes.
  fs.writeFileSync(/Report path: (.+)/.exec(prompt)[1].trim(), "# Security audit\\n");
  fs.writeFileSync(verdicts[1].trim(), JSON.stringify({ summary: "Fixed.", items: [{ id: "t3-logs", status: "pass", evidence: ["main.py:1 redacted"] }] }));
  console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.3 }));
  process.exit(0);
}
const ws = /Project copy \\(edit files here\\): (.+)/.exec(prompt)[1].trim();
const out = /Report path: (.+)/.exec(prompt)[1].trim();
const main = path.join(ws, "main.py");
fs.writeFileSync(main, fs.readFileSync(main, "utf8").replace("return 1", "return 2"));
fs.writeFileSync(path.join(ws, ".env"), "KEY=1");
fs.mkdirSync(path.join(ws, ".git"), { recursive: true });
fs.writeFileSync(path.join(ws, ".git", "HEAD"), "x");
fs.writeFileSync(out, JSON.stringify({
  summary: "One fix.",
  fixes: [
    { itemId: "t3-logs", title: "Return 2", explanation: "Demo.", files: ["main.py", ".env"] },
    { itemId: "t3-logs", title: "Claimed", explanation: "Demo.", files: [] },
  ],
  skipped: [{ itemId: "t1-env", reason: "Outside code: needs a hosting setting." }],
}));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.3 }));
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "audit" }, auth())).status).toBe(202);
      let job: { state: string; error?: string; remediation?: { proposed: number; invalid: number } } = { state: "running" };
      for (let i = 0; i < 100 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.remediation).toMatchObject({ proposed: 1, invalid: 0, applied: 1 });
      // Lens re-audited the check it fixed, and the audit now passes it.
      const reaudit = JSON.parse((await get(`${base}/api/audit`, auth())).body).audit;
      expect(reaudit.items.find((i: { id: string }) => i.id === "t3-logs").status).toBe("pass");
      const remediation = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.audit;
      expect(remediation.edits).toBeUndefined(); // raw edits never leave the server
      const good = remediation.fixes.find((f: { title: string }) => f.title === "Return 2");
      expect(good.files.map((f: { path: string }) => f.path)).toEqual(["main.py"]);
      expect(good.files[0].diff).toBeUndefined(); // diffs load per fix, keeping the list small
      const fixFiles = JSON.parse((await get(`${base}/api/remediation/fix?source=audit&id=${good.id}`, auth())).body).files;
      expect(fixFiles[0].diff).toContain("+    return 2");
      expect((await get(`${base}/api/remediation/fix?source=audit&id=missing`, auth())).status).toBe(404);
      expect(remediation.skipped.some((x: { reason: string }) => x.reason.includes("changed no files"))).toBe(true);
      expect(good.status).toBe("applied"); // Fix applies valid edits itself
      expect(await fs.readFile(path.join(root, "main.py"), "utf8")).toContain("return 2");
      await expect(fs.stat(path.join(root, ".env"))).rejects.toThrow();

      expect((await post(`${base}/api/remediation/apply`, { ids: [good.id], source: "audit" })).status).toBe(401);
      const again = JSON.parse((await post(`${base}/api/remediation/apply`, { ids: [good.id], source: "audit" }, auth())).body);
      expect(again.failed.map((f: { id: string }) => f.id)).toEqual([good.id]);

      expect((await post(`${base}/api/remediation/undo`, { id: good.id, source: "audit" }, auth())).status).toBe(200);
      expect(await fs.readFile(path.join(root, "main.py"), "utf8")).toBe(original);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("keeps fixing a check past three rounds until the re-audit passes it", async () => {
    const root = JSON.parse((await get(`${base}/api/meta`, auth())).body).root as string;
    await fs.writeFile(
      path.join(root, ".lens", "audit.json"),
      JSON.stringify({ generatedAt: new Date().toISOString(), report: "", items: [{ id: "t3-logs", status: "fail", evidence: ["main.py:1 logs a token"] }] }),
    );
    const counter = path.join(os.tmpdir(), `fake-rounds-${process.pid}.txt`);
    await fs.writeFile(counter, "0");
    const fake = path.join(os.tmpdir(), `fake-rounds-${process.pid}.mjs`);
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => prompt.split("\\n").find((l) => l.startsWith(k + ": "))?.slice(k.length + 2).trim();
const done = () => { console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.01 })); process.exit(0); };
if (get("Findings path")) { fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [] })); done(); }
if (get("Verdicts path")) {
  // Each fix covers one more spot; the check passes only after the fourth.
  const fixes = Number(fs.readFileSync(${JSON.stringify(counter)}, "utf8"));
  fs.writeFileSync(get("Report path"), "# Security audit\\n");
  const item = fixes >= 4 ? { id: "t3-logs", status: "pass", evidence: ["main.py redacted"] } : { id: "t3-logs", status: "fail", evidence: ["main.py:" + (fixes + 2) + " logs a token"] };
  fs.writeFileSync(get("Verdicts path"), JSON.stringify({ summary: "x", items: [item] }));
  done();
}
const n = Number(fs.readFileSync(${JSON.stringify(counter)}, "utf8")) + 1;
fs.writeFileSync(${JSON.stringify(counter)}, String(n));
const ws = get("Project copy \\(edit files here\\)");
fs.appendFileSync(path.join(ws, "main.py"), "# redacted " + n + "\\n");
fs.writeFileSync(get("Report path"), JSON.stringify({ fixes: [{ itemId: "t3-logs", title: "Redact spot " + n, explanation: "x", files: ["main.py"] }], skipped: [] }));
done();
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "audit" }, auth())).status).toBe(202);
      let job: { state: string; error?: string; fixAll?: { fixed: number } } = { state: "running" };
      for (let i = 0; i < 300 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.fixAll?.fixed).toBe(4);
      const audit = JSON.parse((await get(`${base}/api/audit`, auth())).body).audit;
      expect(audit.items.find((i: { id: string }) => i.id === "t3-logs").status).toBe("pass");
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("Fix on Health loops until nothing is left, deletes stale docs, and can undo", async () => {
    const meta = JSON.parse((await get(`${base}/api/meta`, auth())).body);
    const root = meta.root as string;
    const doc = path.join(root, "IMPLEMENTATION_SUMMARY.md");
    await fs.writeFile(doc, "# Done\n\nChanged `src/old/a.ts` and `src/old/b.ts`.\n");
    expect((await post(`${base}/api/project/open`, { path: root }, auth())).status).toBe(200); // rescan
    const fake = path.join(os.tmpdir(), `fake-fixall-${process.pid}.mjs`);
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const items = JSON.parse(fs.readFileSync(/Items: (.+)/.exec(prompt)[1].trim(), "utf8")).items;
const ws = /Project copy \\(edit files here\\): (.+)/.exec(prompt)[1].trim();
const out = /Report path: (.+)/.exec(prompt)[1].trim();
const fixes = [], skipped = [];
for (const it of items) {
  if (it.evidence[0].startsWith("IMPLEMENTATION_SUMMARY.md")) {
    fs.writeFileSync(ws + "/IMPLEMENTATION_SUMMARY.md", "");
    fixes.push({ itemId: it.id, title: "Delete stale summary", explanation: "Nothing links to it.", files: ["IMPLEMENTATION_SUMMARY.md"] });
  }
  else skipped.push({ itemId: it.id, reason: "Not something to change here." });
}
fs.writeFileSync(out, JSON.stringify({ fixes, skipped }));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "health" }, auth())).status).toBe(202);
      let job: { state: string; error?: string; fixAll?: { fixed: number; batches: number }; costUsd?: number } = { state: "running" };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      expect(job.fixAll?.fixed).toBe(1);
      expect(job.costUsd).toBeCloseTo(0.05 * (job.fixAll?.batches ?? 1)); // costs add up across batches
      await expect(fs.stat(doc)).rejects.toThrow();
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.health;
      const del = rec.fixes.find((f: { status: string }) => f.status === "applied");
      expect(del.files[0].deleted).toBe(true);
      expect((await post(`${base}/api/remediation/undo`, { id: del.id, source: "health" }, auth())).status).toBe(200);
      expect(await fs.readFile(doc, "utf8")).toContain("Changed `src/old/a.ts`");
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("Fix All retries a batch that runs past the time limit one issue at a time instead of ending the run", async () => {
    const fake = path.join(os.tmpdir(), `fake-slow-${process.pid}.mjs`);
    const runs = path.join(os.tmpdir(), `fake-slow-runs-${process.pid}.jsonl`);
    await fs.rm(runs, { force: true });
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
if (get("Findings path")) fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [] }));
else {
  const items = JSON.parse(fs.readFileSync(get("Items"), "utf8")).items;
  fs.appendFileSync(${JSON.stringify(runs)}, JSON.stringify(items.map((i) => i.id)) + "\\n");
  if (items.length > 1) await new Promise((r) => setTimeout(r, 60_000));
  const ws = get("Project copy \\\\(edit files here\\\\)");
  const fixes = [];
  if (!fs.existsSync(ws + "/SLOW_FIX.md")) {
    fs.writeFileSync(ws + "/SLOW_FIX.md", "# Fixed\\n");
    fixes.push({ itemId: items[0].id, title: "Add note", explanation: "Adds a note.", files: ["SLOW_FIX.md"] });
  }
  const skipped = items.filter((i) => !fixes.some((f) => f.itemId === i.id)).map((i) => ({ itemId: i.id, reason: "Not something to change here." }));
  fs.writeFileSync(get("Report path"), JSON.stringify({ fixes, skipped }));
}
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.01 }));
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    process.env.LENS_CLAUDE_TIMEOUT_MS = "500";
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "health" }, auth())).status).toBe(202);
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 600 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      const sent: string[][] = (await fs.readFile(runs, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
      const slow = sent.find((ids) => ids.length > 1);
      expect(slow).toBeDefined();
      const alone = new Set(sent.filter((ids) => ids.length === 1).map((ids) => ids[0]));
      expect(slow!.every((id) => alone.has(id))).toBe(true);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
      delete process.env.LENS_CLAUDE_TIMEOUT_MS;
    }
  }, 40_000);

  it("Remediate gives every item it sent a reason when Claude drops it", async () => {
    const fake = path.join(os.tmpdir(), `fake-drop-${process.pid}.mjs`);
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
if (get("Findings path")) fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [] }));
else fs.writeFileSync(get("Report path"), JSON.stringify({ fixes: [], skipped: [] }));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "health" }, auth())).status).toBe(202);
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.health;
      const reasons = new Map(rec.skipped.map((x: { itemId: string; reason: string }) => [x.itemId, x.reason]));
      expect(reasons.size).toBeGreaterThan(0);
      expect([...reasons.values()].every((r) => typeof r === "string" && r.length > 0)).toBe(true);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  // Regression: items a shared batch left out were marked "Lens couldn't fix this." without ever getting a run of their own.
  it("Remediate retries items a shared batch leaves out one at a time before calling them unfixable", async () => {
    const fake = path.join(os.tmpdir(), `fake-partial-${process.pid}.mjs`);
    const runs = path.join(os.tmpdir(), `fake-partial-runs-${process.pid}.jsonl`);
    await fs.rm(runs, { force: true });
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
if (get("Findings path")) fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [] }));
else {
  const items = JSON.parse(fs.readFileSync(get("Items"), "utf8")).items;
  fs.appendFileSync(${JSON.stringify(runs)}, JSON.stringify(items.map((i) => i.id)) + "\\n");
  const ws = get("Project copy \\\\(edit files here\\\\)");
  const answered = items.length > 1 ? items.slice(0, 1) : items;
  const fixes = answered.map((i, n) => {
    const file = "PARTIAL_" + Date.now() + "_" + n + ".md";
    fs.writeFileSync(ws + "/" + file, "# Fixed " + i.id + "\\n");
    return { itemId: i.id, title: "Add note", explanation: "Adds a note.", files: [file] };
  });
  fs.writeFileSync(get("Report path"), JSON.stringify({ fixes, skipped: [] }));
}
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.01 }));
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "health" }, auth())).status).toBe(202);
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 600 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      const sent: string[][] = (await fs.readFile(runs, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
      const shared = sent.find((ids) => ids.length > 1);
      expect(shared).toBeDefined();
      const alone = new Set(sent.filter((ids) => ids.length === 1).map((ids) => ids[0]));
      expect(shared!.slice(1).every((id) => alone.has(id))).toBe(true);
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.health;
      const unfixable = rec.skipped.filter((x: { itemId: string; reason: string }) => shared!.includes(x.itemId) && x.reason === "Lens couldn't fix this.");
      expect(unfixable).toEqual([]);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  }, 40_000);

  it("Remediate settles review findings that an older record claims fixed, and rows it never sends", async () => {
    const fake = path.join(os.tmpdir(), `fake-stale-${process.pid}.mjs`);
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
if (get("Findings path")) fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [] }));
else fs.writeFileSync(get("Report path"), JSON.stringify({ fixes: [], skipped: [] }));
console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
`);
    await fs.chmod(fake, 0o755);
    const root = JSON.parse((await get(`${base}/api/meta`, auth())).body).root as string;
    const lens = paths(root).dir;
    const now = new Date().toISOString();
    const review = JSON.parse(await fs.readFile(path.join(lens, "review.json"), "utf8").catch(() => "null")) ?? { generatedAt: now, report: "CODE_REVIEW.md", findings: [] };
    const index = review.findings.length;
    review.findings.push({ title: "Stale id finding", severity: "high", category: "bug", path: "main.py", line: 1, detail: "Still broken.", fix: "Fix it.", foundAt: now });
    review.stableSince = now;
    await fs.writeFile(path.join(lens, "review.json"), JSON.stringify(review));
    // Written before the ledger's ids were stable: its review-<index> named a different finding.
    const old = new Date(Date.parse(now) - 60_000).toISOString();
    await fs.writeFile(path.join(lens, "remediation-review.json"), JSON.stringify({ generatedAt: old, source: "review", fixes: [{ id: "old1", itemId: `review-${index}`, title: "Old fix", explanation: "Old.", status: "applied" }], skipped: [], edits: {} }));
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "health" }, auth())).status).toBe(202);
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.health;
      const reasons = new Map<string, string>(rec.skipped.map((x: { itemId: string; reason: string }) => [x.itemId, x.reason]));
      expect(reasons.get(`review-${index}`)).toBeTruthy();
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("Remediate fixes what the check of its own edits finds, and its edits don't leave files pending", async () => {
    const fake = path.join(os.tmpdir(), `fake-rounds-${process.pid}.mjs`);
    const counter = path.join(os.tmpdir(), `fake-rounds-count-${process.pid}`);
    await fs.rm(counter, { force: true });
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
const done = () => console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
if (get("Findings path")) {
  const ctx = JSON.parse(fs.readFileSync(get("Context"), "utf8"));
  let findings = [];
  if (ctx.mode === "changes") {
    const n = (fs.existsSync(${JSON.stringify(counter)}) ? Number(fs.readFileSync(${JSON.stringify(counter)}, "utf8")) : 0) + 1;
    fs.writeFileSync(${JSON.stringify(counter)}, String(n));
    if (n === 1) findings = [{ title: "Fix added untested code", severity: "low", category: "tests", path: "main.py", line: 1, detail: "Added by Lens.", fix: "Add a test." }];
  }
  fs.writeFileSync(get("Findings path"), JSON.stringify({ findings }));
  done();
} else {
  const items = JSON.parse(fs.readFileSync(get("Items"), "utf8")).items;
  const ws = get("Project copy \\\\(edit files here\\\\)");
  const fixes = [], skipped = [];
  for (const it of items) {
    if (it.id.startsWith("review-") && it.evidence[0].startsWith("main.py")) {
      fs.appendFileSync(ws + "/main.py", "# " + it.id + "\\n");
      fixes.push({ itemId: it.id, title: "Fix " + it.title, explanation: "Demo.", files: ["main.py"] });
    } else skipped.push({ itemId: it.id, reason: "Not something to change here." });
  }
  fs.writeFileSync(get("Report path"), JSON.stringify({ fixes, skipped }));
  done();
}
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    const wait = async () => {
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      return job;
    };
    try {
      // Start with every file reviewed.
      expect((await post(`${base}/api/enrich/review`, {}, auth())).status).toBe(202);
      expect((await wait()).error).toBeUndefined();
      expect(JSON.parse((await get(`${base}/api/meta`, auth())).body).reviewPending.files).toBe(0);

      expect((await post(`${base}/api/enrich/remediate`, { source: "health" }, auth())).status).toBe(202);
      const job = await wait();
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      const { review } = JSON.parse((await get(`${base}/api/review`, auth())).body);
      const added = review.findings.findIndex((f: { title: string }) => f.title === "Fix added untested code");
      expect(added).toBeGreaterThanOrEqual(0);
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.health;
      const appliedIds = rec.fixes.filter((f: { status: string }) => f.status === "applied").map((f: { itemId: string }) => f.itemId);
      expect(appliedIds).toContain(`review-${added}`); // low severity, still fixed
      expect(JSON.parse((await get(`${base}/api/meta`, auth())).body).reviewPending.files).toBe(0);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("Fixing one finding keeps fixing what each check of its edits finds, and retries a fix that changed nothing", async () => {
    const fake = path.join(os.tmpdir(), `fake-loop-${process.pid}.mjs`);
    const counter = path.join(os.tmpdir(), `fake-loop-count-${process.pid}`);
    await fs.rm(counter, { force: true });
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
const done = () => console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
const finding = (title) => ({ title, severity: "low", category: "bug", path: "main.py", line: 1, detail: title + ".", fix: "Fix it." });
if (get("Findings path")) {
  const ctx = JSON.parse(fs.readFileSync(get("Context"), "utf8"));
  let findings = [];
  if (ctx.mode === "changes") {
    const n = (fs.existsSync(${JSON.stringify(counter)}) ? Number(fs.readFileSync(${JSON.stringify(counter)}, "utf8")) : 0) + 1;
    fs.writeFileSync(${JSON.stringify(counter)}, String(n));
    if (n === 1) findings = [finding("First own bug")];
    if (n === 2) findings = [finding("Second own bug")];
  } else findings = [{ ...finding("Original bug"), severity: "medium" }];
  fs.writeFileSync(get("Findings path"), JSON.stringify({ findings }));
  done();
} else {
  const items = JSON.parse(fs.readFileSync(get("Items"), "utf8")).items;
  const ws = get("Project copy \\\\(edit files here\\\\)");
  const fixes = [];
  for (const it of items) {
    const told = it.evidence.some((e) => e.includes("changed no files"));
    // The first attempt at the first own bug claims a fix without editing anything.
    if (it.title === "First own bug" && !told) { fixes.push({ itemId: it.id, title: "Fix", explanation: "Demo.", files: [] }); continue; }
    fs.appendFileSync(ws + "/main.py", "# " + it.id + "\\n");
    fixes.push({ itemId: it.id, title: "Fix " + it.title, explanation: "Demo.", files: ["main.py"] });
  }
  fs.writeFileSync(get("Report path"), JSON.stringify({ fixes, skipped: [] }));
  done();
}
`);
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    const wait = async () => {
      let job: { state: string; error?: string } = { state: "running" };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      return job;
    };
    const index = async (title: string) => JSON.parse((await get(`${base}/api/review`, auth())).body).review.findings.findIndex((f: { title: string }) => f.title === title);
    // A new file gives the review something pending to report on.
    const root = JSON.parse((await get(`${base}/api/meta`, auth())).body).root as string;
    await fs.writeFile(path.join(root, "loop.py"), "def loop():\n    return 1\n");
    expect((await post(`${base}/api/project/open`, { path: root }, auth())).status).toBe(200);
    try {
      expect((await post(`${base}/api/enrich/review`, {}, auth())).status).toBe(202);
      expect((await wait()).error).toBeUndefined();
      const original = await index("Original bug");
      expect(original).toBeGreaterThanOrEqual(0);

      expect((await post(`${base}/api/enrich/remediate`, { source: "review", checkId: `review-${original}` }, auth())).status).toBe(202);
      const job = await wait();
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.review;
      const applied = rec.fixes.filter((f: { status: string }) => f.status === "applied").map((f: { itemId: string }) => f.itemId);
      for (const title of ["Original bug", "First own bug", "Second own bug"]) expect(applied).toContain(`review-${await index(title)}`);
      expect(rec.skipped).toEqual([]);
      expect(Number(await fs.readFile(counter, "utf8"))).toBe(3); // checked until a check came back clean
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("Remediate on review findings fixes them in batches and leaves them Open when the credit balance runs out", async () => {
    const fake = path.join(os.tmpdir(), `fake-credit-${process.pid}.mjs`);
    const calls = path.join(os.tmpdir(), `fake-credit-calls-${process.pid}`);
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
if (get("Findings path")) {
  fs.writeFileSync(get("Findings path"), JSON.stringify({ findings: [] }));
  console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
} else {
  fs.appendFileSync(${JSON.stringify(calls)}, "x");
  console.log(JSON.stringify({ type: "result", subtype: "success", is_error: true, total_cost_usd: 0, result: "Credit balance is too low" }));
}
`);
    await fs.chmod(fake, 0o755);
    await fs.rm(calls, { force: true });
    const root = JSON.parse((await get(`${base}/api/meta`, auth())).body).root as string;
    const lens = paths(root).dir;
    const now = new Date().toISOString();
    const review = JSON.parse(await fs.readFile(path.join(lens, "review.json"), "utf8").catch(() => "null")) ?? { generatedAt: now, report: "CODE_REVIEW.md", findings: [] };
    const first = review.findings.length;
    for (const title of ["Credit one", "Credit two"]) review.findings.push({ title, severity: "medium", category: "bug", path: "main.py", line: 1, detail: title, fix: "Fix it.", foundAt: now });
    await fs.writeFile(path.join(lens, "review.json"), JSON.stringify(review));
    process.env.LENS_CLAUDE_BIN = fake;
    try {
      expect((await post(`${base}/api/enrich/remediate`, { source: "review" }, auth())).status).toBe(202);
      let job: { state: string; error?: string; progress: string[] } = { state: "running", progress: [] };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      expect(job.error).toBeUndefined();
      expect(job.progress.some((p) => /^Batch 1: /.test(p))).toBe(true);
      expect(await fs.readFile(calls, "utf8")).toBe("x");
      const records = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records;
      const ids = [`review-${first}`, `review-${first + 1}`];
      for (const rec of [records.health, records.review]) expect((rec?.skipped ?? []).filter((x: { itemId: string }) => ids.includes(x.itemId))).toEqual([]);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });

  it("The re-review after a merge fixes the findings it adds", async () => {
    const fake = path.join(os.tmpdir(), `fake-merge-${process.pid}.mjs`);
    // An earlier test switched projects; the last job ran in the current one.
    const root: string = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body).root;
    await fs.writeFile(fake, `#!/usr/bin/env node
import fs from "node:fs";
const prompt = process.argv[process.argv.indexOf("-p") + 1];
const get = (k) => new RegExp(k + ": (.+)").exec(prompt)?.[1].trim();
const done = () => console.log(JSON.stringify({ type: "result", subtype: "success", is_error: false, total_cost_usd: 0.05 }));
if (get("Findings path")) {
  const main = fs.readFileSync(${JSON.stringify(path.join("__DIR__", "main.py"))}, "utf8");
  const merged = main.includes("MERGED") && !main.includes("# fixed");
  const findings = merged ? [{ title: "Merge left a bug", severity: "high", category: "correctness", path: "main.py", line: 1, detail: "Found after the merge.", fix: "Fix it." }] : [];
  fs.writeFileSync(get("Findings path"), JSON.stringify({ findings }));
  done();
} else {
  const items = JSON.parse(fs.readFileSync(get("Items"), "utf8")).items;
  const ws = get("Project copy \\\\(edit files here\\\\)");
  const fixes = [], skipped = [];
  for (const it of items) {
    if (it.title === "Merge left a bug") {
      fs.appendFileSync(ws + "/main.py", "# fixed " + it.id + "\\n");
      fixes.push({ itemId: it.id, title: "Fix " + it.title, explanation: "Demo.", files: ["main.py"] });
    } else skipped.push({ itemId: it.id, reason: "Not something to change here." });
  }
  fs.writeFileSync(get("Report path"), JSON.stringify({ fixes, skipped }));
  done();
}
`.replace("__DIR__", root));
    await fs.chmod(fake, 0o755);
    process.env.LENS_CLAUDE_BIN = fake;
    const wait = async () => {
      let job: { state: string; error?: string; fixAll?: unknown } = { state: "running" };
      for (let i = 0; i < 200 && job.state === "running"; i++) {
        await new Promise((r) => setTimeout(r, 50));
        job = JSON.parse((await get(`${base}/api/enrich/status`, auth())).body);
      }
      return job;
    };
    try {
      await fs.appendFile(path.join(root, "main.py"), "# MERGED\n");
      expect((await post(`${base}/api/enrich/review`, { fixNew: true }, auth())).status).toBe(202);
      const job = await wait();
      expect(job.error).toBeUndefined();
      expect(job.state).toBe("done");
      const { review } = JSON.parse((await get(`${base}/api/review`, auth())).body);
      const found = review.findings.findIndex((f: { title: string }) => f.title === "Merge left a bug");
      expect(found).toBeGreaterThanOrEqual(0);
      const rec = JSON.parse((await get(`${base}/api/remediation`, auth())).body).records.health;
      const applied = rec.fixes.filter((f: { status: string }) => f.status === "applied").map((f: { itemId: string }) => f.itemId);
      expect(applied).toContain(`review-${found}`);
      // Only the new finding was sent, not the rest of the Health page.
      expect(rec.skipped.some((x: { itemId: string }) => !x.itemId.startsWith("review-"))).toBe(false);
    } finally {
      delete process.env.LENS_CLAUDE_BIN;
    }
  });
});

describe("lens serve with a graph from an older Lens build", () => {
  it("rescans on start so the dashboard shows the current checks", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "lens-stale-"));
    await fs.cp(FIX, dir, { recursive: true });
    await scanAndSave(dir, { full: true });
    const saved = (await loadGraph(dir))!;
    expect(saved.health?.checks.length).toBeGreaterThan(0);
    const { scannerBuild: _current, ...olderProject } = saved.project;
    await saveGraph(dir, { ...saved, project: olderProject, health: { ...saved.health!, checks: [] } });

    const s = await startServer({ root: dir, port: 0, host: "127.0.0.1" });
    try {
      const r = await get(`${s.url.split("/#")[0]}/api/graph`, { "X-Lens-Token": s.token });
      const graph = JSON.parse(r.body) as { project: { scannerBuild?: string }; health?: { checks: unknown[] } };
      expect(graph.project.scannerBuild).toBe(scannerBuild());
      expect(graph.health?.checks.length).toBe(saved.health?.checks.length);
    } finally {
      await s.close();
    }
  });
});

describe("lens serve after new commits land", () => {
  it("rescans on Remediate's sync so Health matches the current commit", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "lens-moved-"));
    await fs.cp(FIX, dir, { recursive: true });
    const git = (...args: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdio: "pipe" }).toString().trim();
    git("init", "-q");
    git("add", "-A");
    git("commit", "-q", "-m", "start");
    await scanAndSave(dir, { full: true });

    const s = await startServer({ root: dir, port: 0, host: "127.0.0.1" });
    const base = s.url.split("/#")[0];
    const headers = { "X-Lens-Token": s.token };
    try {
      expect(JSON.parse((await post(`${base}/api/sync`, {}, headers)).body)).toEqual({ changed: false });
      await fs.writeFile(path.join(dir, "added.js"), "export const added = 1;\n");
      git("add", "added.js");
      git("commit", "-q", "-m", "add a file");

      expect(JSON.parse((await post(`${base}/api/sync`, {}, headers)).body)).toEqual({ changed: true });
      const graph = JSON.parse((await get(`${base}/api/graph`, headers)).body) as { project: { gitCommit?: string }; nodes: Array<{ path?: string }> };
      expect(graph.project.gitCommit).toBe(git("rev-parse", "HEAD"));
      expect(graph.nodes.some((n) => n.path === "added.js")).toBe(true);
    } finally {
      await s.close();
    }
  });
});
