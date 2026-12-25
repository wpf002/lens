import { describe, it, expect, afterAll, beforeAll, vi } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { scanAndSave } from "@lens/core";
import { CLIENT_FAILURES, GLOBAL_FAILURES, LOCKOUT_MS, LoginLimiter, SESSION_TTL_MS, SessionStore, clientAddress } from "../src/login-security.js";
import { revokeOAuthToken } from "../src/github.js";

const FIX = path.resolve(__dirname, "../../core/test/fixtures/vuln-app");
const LOGIN = { username: "will", password: "correct horse battery" };

async function tmp(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), "lens-login-"));
}

function post(url: string, body: unknown, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; json: Record<string, unknown> }>((resolve, reject) => {
    const u = new URL(url);
    const data = JSON.stringify(body);
    const req = http.request({ method: "POST", host: u.hostname, port: u.port, path: u.pathname, headers: { "Content-Type": "application/json", ...headers } }, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode!, json: b ? (JSON.parse(b) as Record<string, unknown>) : {} }));
    });
    req.on("error", reject);
    req.end(data);
  });
}

describe("SessionStore", () => {
  it("gives each sign-in its own token and keeps only a hash of it on disk", async () => {
    const ws = await tmp();
    const store = new SessionStore(ws, LOGIN);
    const a = await store.create();
    const b = await store.create();
    expect(a).not.toBe(b);
    expect(await store.valid(a)).toBe(true);
    expect(await store.valid(b)).toBe(true);
    expect(await store.valid("not-a-token")).toBe(false);
    expect(await store.valid("")).toBe(false);
    const onDisk = await fs.readFile(path.join(ws, "sessions.json"), "utf8");
    expect(onDisk).not.toContain(a);
    expect((await fs.stat(path.join(ws, "sessions.json"))).mode & 0o777).toBe(0o600);
  });

  it("survives a restart", async () => {
    const ws = await tmp();
    const token = await new SessionStore(ws, LOGIN).create();
    expect(await new SessionStore(ws, LOGIN).valid(token)).toBe(true);
  });

  it("expires a session after the time limit", async () => {
    const ws = await tmp();
    let now = 1_000_000;
    const store = new SessionStore(ws, LOGIN, () => now);
    const token = await store.create();
    now += SESSION_TTL_MS - 1;
    expect(await store.valid(token)).toBe(true);
    now += 2;
    expect(await store.valid(token)).toBe(false);
  });

  it("ends a session on sign-out without touching the others", async () => {
    const ws = await tmp();
    const store = new SessionStore(ws, LOGIN);
    const a = await store.create();
    const b = await store.create();
    await store.revoke(a);
    expect(await store.valid(a)).toBe(false);
    expect(await store.valid(b)).toBe(true);
    expect(await new SessionStore(ws, LOGIN).valid(a)).toBe(false);
  });

  it("signs everyone out when the password changes", async () => {
    const ws = await tmp();
    const token = await new SessionStore(ws, LOGIN).create();
    expect(await new SessionStore(ws, { ...LOGIN, password: "a brand new password" }).valid(token)).toBe(false);
  });

  it("treats a damaged sessions file as empty", async () => {
    const ws = await tmp();
    await fs.writeFile(path.join(ws, "sessions.json"), "{not json");
    const store = new SessionStore(ws, LOGIN);
    expect(await store.valid("anything")).toBe(false);
    const token = await store.create();
    expect(await store.valid(token)).toBe(true);
  });
});

describe("LoginLimiter", () => {
  it("locks one address out after repeated wrong passwords, then lets it back in", () => {
    let now = 0;
    const limiter = new LoginLimiter(() => now);
    for (let i = 0; i < CLIENT_FAILURES; i++) {
      expect(limiter.allowed("1.2.3.4")).toBe(true);
      limiter.fail("1.2.3.4");
    }
    expect(limiter.allowed("1.2.3.4")).toBe(false);
    expect(limiter.allowed("5.6.7.8")).toBe(true);
    now += LOCKOUT_MS + 1;
    expect(limiter.allowed("1.2.3.4")).toBe(true);
  });

  it("stops guesses spread over many addresses", () => {
    const limiter = new LoginLimiter(() => 0);
    for (let i = 0; i < GLOBAL_FAILURES; i++) limiter.fail(`10.0.0.${i}`);
    expect(limiter.allowed("10.0.1.1")).toBe(false);
  });

  it("clears an address's count when it signs in", () => {
    const limiter = new LoginLimiter(() => 0);
    for (let i = 0; i < CLIENT_FAILURES - 1; i++) limiter.fail("1.2.3.4");
    limiter.succeed("1.2.3.4");
    for (let i = 0; i < CLIENT_FAILURES - 1; i++) limiter.fail("1.2.3.4");
    expect(limiter.allowed("1.2.3.4")).toBe(true);
  });
});

describe("clientAddress", () => {
  const req = (xff: string | undefined, remote = "127.0.0.1") =>
    ({ headers: xff === undefined ? {} : { "x-forwarded-for": xff }, socket: { remoteAddress: remote } }) as unknown as http.IncomingMessage;

  it("uses the hop the proxy added, not what the client sent", () => {
    expect(clientAddress(req("6.6.6.6, 9.9.9.9"), true)).toBe("9.9.9.9");
  });

  it("falls back to the socket address", () => {
    expect(clientAddress(req(undefined, "4.4.4.4"), true)).toBe("4.4.4.4");
    expect(clientAddress(req("6.6.6.6", "4.4.4.4"), false)).toBe("4.4.4.4");
  });
});

describe("revokeOAuthToken", () => {
  afterAll(() => vi.unstubAllEnvs());

  it("asks GitHub to cancel the token with the app's client credentials", async () => {
    vi.stubEnv("GITHUB_CLIENT_ID", "Iv1.abc");
    vi.stubEnv("GITHUB_CLIENT_SECRET", "shh");
    const calls: { url: string; init: RequestInit }[] = [];
    const fetcher = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(null, { status: 204 });
    }) as unknown as typeof fetch;
    expect(await revokeOAuthToken("gho_old", fetcher)).toBe(true);
    expect(calls[0]!.url).toBe("https://api.github.com/applications/Iv1.abc/token");
    expect(calls[0]!.init.method).toBe("DELETE");
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({ access_token: "gho_old" });
    expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBe(`Basic ${Buffer.from("Iv1.abc:shh").toString("base64")}`);
  });

  it("reports failure when GitHub doesn't confirm, or the app isn't configured", async () => {
    vi.stubEnv("GITHUB_CLIENT_ID", "Iv1.abc");
    vi.stubEnv("GITHUB_CLIENT_SECRET", "shh");
    const refused = (async () => new Response("{}", { status: 422 })) as unknown as typeof fetch;
    expect(await revokeOAuthToken("gho_old", refused)).toBe(false);
    vi.stubEnv("GITHUB_CLIENT_SECRET", "");
    expect(await revokeOAuthToken("gho_old", refused)).toBe(false);
  });
});

describe("hosted sign-in", () => {
  let api = "";
  let close: (() => Promise<void>) | undefined;

  beforeAll(async () => {
    const ws = await tmp();
    const root = path.join(ws, "demo");
    await fs.cp(FIX, root, { recursive: true });
    await scanAndSave(root);
    const { startServer } = await import("../src/server.js");
    const s = await startServer({ root, port: 0, host: "127.0.0.1", cloud: { workspace: ws, login: LOGIN } });
    api = s.url.split("/#")[0]!;
    close = s.close;
  }, 60_000);

  afterAll(async () => {
    await close?.();
  });

  it("issues a session that works until sign-out", { timeout: 30_000 }, async () => {
    const signedIn = await post(`${api}/api/login`, LOGIN);
    expect(signedIn.status).toBe(200);
    const token = String(signedIn.json.token);
    expect(token.length).toBeGreaterThan(30);
    expect((await post(`${api}/api/logout`, {}, { "X-Lens-Token": token })).status).toBe(200);
    expect((await post(`${api}/api/logout`, {}, { "X-Lens-Token": token })).status).toBe(401);
  });

  it("stops answering after too many wrong passwords, even for the right one", { timeout: 60_000 }, async () => {
    const from = { "X-Forwarded-For": "203.0.113.9" };
    for (let i = 0; i < CLIENT_FAILURES; i++) {
      expect((await post(`${api}/api/login`, { ...LOGIN, password: "wrong guess" }, from)).status).toBe(403);
    }
    expect((await post(`${api}/api/login`, LOGIN, from)).status).toBe(429);
    expect((await post(`${api}/api/login`, LOGIN, { "X-Forwarded-For": "203.0.113.10" })).status).toBe(200);
  });
});
