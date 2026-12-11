/**
 * Hosted-server sign-in: one random token per login that expires, and a limit on
 * wrong passwords so the public login form can't be guessed at in bulk.
 */
import { createHash, randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import type http from "node:http";
import path from "node:path";

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/** How long a sign-in lasts before the dashboard asks for the password again. */
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

interface StoredSession {
  /** SHA-256 of the token, so the file on the volume can't be replayed as a login. */
  hash: string;
  expiresAt: number;
  /** SHA-256 of the login it was issued for; changing the password ends every session. */
  login: string;
}

/**
 * Sessions kept on the volume so they survive deploys. Tokens are random per sign-in
 * and stored only as hashes.
 */
export class SessionStore {
  private sessions: StoredSession[] = [];
  private loaded = false;
  private readonly file: string;
  private readonly loginHash: string;

  constructor(workspace: string, login: { username: string; password: string }, private readonly now: () => number = Date.now) {
    this.file = path.join(workspace, "sessions.json");
    this.loginHash = sha256(`${login.username}\0${login.password}`);
  }

  private async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await fs.readFile(this.file, "utf8").catch(() => "[]");
    try {
      const parsed = JSON.parse(raw) as unknown;
      this.sessions = Array.isArray(parsed) ? (parsed as StoredSession[]).filter((s) => typeof s?.hash === "string" && typeof s.expiresAt === "number") : [];
    } catch {
      this.sessions = [];
    }
    this.loaded = true;
  }

  private live(): StoredSession[] {
    const t = this.now();
    return this.sessions.filter((s) => s.expiresAt > t && s.login === this.loginHash);
  }

  private async save(): Promise<void> {
    this.sessions = this.live();
    await fs.mkdir(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(this.sessions), { mode: 0o600 });
    await fs.rename(tmp, this.file);
  }

  async create(): Promise<string> {
    await this.load();
    const token = randomBytes(32).toString("base64url");
    this.sessions = [...this.live(), { hash: sha256(token), expiresAt: this.now() + SESSION_TTL_MS, login: this.loginHash }];
    await this.save();
    return token;
  }

  async valid(token: string): Promise<boolean> {
    if (!token) return false;
    await this.load();
    const hash = sha256(token);
    return this.live().some((s) => s.hash === hash);
  }

  async revoke(token: string): Promise<void> {
    await this.load();
    const hash = sha256(token);
    this.sessions = this.sessions.filter((s) => s.hash !== hash);
    await this.save();
  }
}

/** Wrong passwords allowed per client before it's locked out, and how long the lockout lasts. */
export const CLIENT_FAILURES = 5;
/** Wrong passwords allowed from everyone together, so spreading guesses over many addresses doesn't help. */
export const GLOBAL_FAILURES = 50;
export const LOCKOUT_MS = 15 * 60 * 1000;

export class LoginLimiter {
  private failures = new Map<string, number[]>();

  constructor(private readonly now: () => number = Date.now) {}

  private recent(key: string): number[] {
    const since = this.now() - LOCKOUT_MS;
    const list = (this.failures.get(key) ?? []).filter((t) => t > since);
    if (list.length) this.failures.set(key, list);
    else this.failures.delete(key);
    return list;
  }

  /** Whether this client may try a password now. */
  allowed(client: string): boolean {
    return this.recent(client).length < CLIENT_FAILURES && this.recent("*").length < GLOBAL_FAILURES;
  }

  fail(client: string): void {
    // Drop addresses whose lockout has passed, so guesses from many addresses can't grow this without bound.
    if (this.failures.size > 10_000) for (const key of [...this.failures.keys()]) this.recent(key);
    for (const key of [client, "*"]) this.failures.set(key, [...this.recent(key), this.now()]);
  }

  succeed(client: string): void {
    this.failures.delete(client);
  }
}

/**
 * The client address. Behind Railway's proxy that's the last X-Forwarded-For entry, which the
 * proxy appends; earlier entries come from the client and can be anything.
 */
export function clientAddress(req: http.IncomingMessage, behindProxy: boolean): string {
  const xff = req.headers["x-forwarded-for"];
  const hops = (Array.isArray(xff) ? xff.join(",") : xff ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (behindProxy && hops.length) return hops[hops.length - 1]!;
  return req.socket.remoteAddress ?? "unknown";
}
