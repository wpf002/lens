/**
 * Installs, tests, builds, git hooks and some lockfile tools run code from the repo
 * being worked on. On the hosted server that code runs as the same user as Lens,
 * so it can read Lens's secrets (the GitHub App key, the Claude token, the stored
 * GitHub token and the session key) from the volume and from /proc. These helpers
 * keep that code away from repos the server's owner doesn't control.
 */
import os from "node:os";
import path from "node:path";
import { githubLogin } from "./github.js";

/** Only what a package manager, test runner or git needs. No server secrets. */
export function repoCodeEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME ?? os.homedir(),
    CI: "true",
    COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
  };
  // Locale, temp dir, and how to reach the package registry (proxy and CA settings).
  for (const key of ["LANG", "LC_ALL", "TZ", "TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return { ...env, ...extra };
}

const trustedOwners = (): string[] => {
  const login = githubLogin();
  const listed = (process.env.LENS_TRUSTED_OWNERS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return [...(login ? [login] : []), ...listed].map((s) => s.toLowerCase());
};

/** The GitHub owner of a cloned repo under `<LENS_WORKSPACE>/repos/<owner>/<name>`, or null outside it. */
export function cloudRepoOwner(root: string, workspace = process.env.LENS_WORKSPACE): string | null {
  if (!workspace) return null;
  const rel = path.relative(path.join(path.resolve(workspace), "repos"), path.resolve(root));
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return rel.split(path.sep)[0] ?? null;
}

/**
 * Whether Lens may run the repo's own code (installs, tests, builds, hooks, lockfile tools).
 * On a local machine the user chose to open the folder, so yes. On the hosted server only
 * for repos owned by the connected GitHub account or listed in LENS_TRUSTED_OWNERS.
 */
export function mayRunRepoCode(root: string, workspace = process.env.LENS_WORKSPACE): boolean {
  if (!workspace) return true;
  const owner = cloudRepoOwner(root, workspace);
  if (!owner) return false;
  return trustedOwners().includes(owner.toLowerCase());
}

export const UNTRUSTED_REASON = "this server only runs the code of repos owned by the connected GitHub account (or listed in LENS_TRUSTED_OWNERS)";
