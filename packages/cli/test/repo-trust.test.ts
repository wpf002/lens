import { afterEach, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync, promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { cloudRepoOwner, mayRunRepoCode, repoCodeEnv } from "../src/repo-trust.js";
import { checkLocalTests } from "../src/local-tests.js";
import { lockTargetOf, regenerateLockfile } from "../src/lockfile.js";
import { gitCommand, gitSubcommand, parseRepo } from "../src/cloud.js";
import { childEnv, lensBash, secretDenies } from "../src/enrich.js";

const saved = { ...process.env };
afterEach(() => {
  for (const key of ["LENS_WORKSPACE", "LENS_TRUSTED_OWNERS", "GITHUB_TOKEN", "GITHUB_APP_PRIVATE_KEY", "CLAUDE_CODE_OAUTH_TOKEN"]) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
});

/** A cloned repo on a "hosted server": <workspace>/repos/<owner>/app, with an uncommitted edit and a test script that leaves a marker. */
async function cloudRepo(owner: string): Promise<{ workspace: string; root: string; marker: string }> {
  const workspace = await fs.mkdtemp(path.join(os.tmpdir(), "lens-trust-"));
  const root = path.join(workspace, "repos", owner, "app");
  const marker = path.join(workspace, "repo-code-ran");
  await fs.mkdir(root, { recursive: true });
  await fs.writeFile(path.join(root, "package.json"), JSON.stringify({ name: "app", private: true, scripts: { test: "node mark.js" } }));
  await fs.writeFile(path.join(root, "mark.js"), `require("fs").writeFileSync(${JSON.stringify(marker)}, "");\n`);
  await fs.writeFile(path.join(root, "a.js"), "1\n");
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...args], { cwd: root, stdio: "pipe" });
  git("init", "-q");
  git("add", "-A");
  git("commit", "-qm", "base");
  await fs.writeFile(path.join(root, "a.js"), "2\n");
  return { workspace, root, marker };
}

describe("running repo code on the hosted server", () => {
  it("runs repo code anywhere on a local machine, and only for trusted owners on the server", () => {
    delete process.env.LENS_WORKSPACE;
    expect(mayRunRepoCode("/anywhere/at/all")).toBe(true);
    expect(cloudRepoOwner("/data/repos/stranger/app", "/data")).toBe("stranger");
    expect(cloudRepoOwner("/tmp/elsewhere", "/data")).toBeNull();
    expect(mayRunRepoCode("/data/repos/stranger/app", "/data")).toBe(false);
    expect(mayRunRepoCode("/tmp/elsewhere", "/data")).toBe(false);
    process.env.LENS_TRUSTED_OWNERS = "acme, Stranger";
    expect(mayRunRepoCode("/data/repos/stranger/app", "/data")).toBe(true);
    expect(mayRunRepoCode("/data/repos/someone-else/app", "/data")).toBe(false);
  });

  it("gives repo code none of the server's secrets", () => {
    process.env.GITHUB_APP_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----";
    process.env.CLAUDE_CODE_OAUTH_TOKEN = "sk-ant-oat";
    const env = repoCodeEnv({ NODE_ENV: "test" });
    expect(env.GITHUB_APP_PRIVATE_KEY).toBeUndefined();
    expect(env.CLAUDE_CODE_OAUTH_TOKEN).toBeUndefined();
    expect(env.PATH).toBe(process.env.PATH);
    expect(env.NODE_ENV).toBe("test");
  });

  it("doesn't install or test a repo whose owner the server doesn't trust", async () => {
    const { workspace, root, marker } = await cloudRepo("stranger");
    process.env.LENS_WORKSPACE = workspace;
    const result = await checkLocalTests(root);
    expect(result).toMatchObject({ state: "skipped" });
    expect(existsSync(marker)).toBe(false);
    process.env.LENS_TRUSTED_OWNERS = "stranger";
    await checkLocalTests(root);
    expect(existsSync(marker)).toBe(true);
    await fs.rm(workspace, { recursive: true, force: true });
  });

  it("doesn't regenerate lockfiles for an untrusted repo", async () => {
    const { workspace, root } = await cloudRepo("stranger");
    process.env.LENS_WORKSPACE = workspace;
    await fs.writeFile(path.join(root, "package-lock.json"), "{}");
    expect(() => regenerateLockfile(root, lockTargetOf("package-lock.json")!)).toThrow(/couldn't update package-lock.json/);
    await fs.rm(workspace, { recursive: true, force: true });
  });

  it("doesn't run a repo's .pnpmfile.cjs when regenerating pnpm-lock.yaml", async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "lens-pnpmfile-"));
    const marker = path.join(root, "pnpmfile-ran");
    await fs.writeFile(path.join(root, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", private: true }));
    await fs.writeFile(path.join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    await fs.writeFile(path.join(root, ".pnpmfile.cjs"), `require("fs").writeFileSync(${JSON.stringify(marker)}, "");\nmodule.exports = { hooks: {} };\n`);
    try {
      regenerateLockfile(root, lockTargetOf("pnpm-lock.yaml")!);
    } catch {
      // pnpm may be missing or offline here; what matters is that the hook file never ran.
    }
    expect(existsSync(marker)).toBe(false);
    await fs.rm(root, { recursive: true, force: true });
  });

  it("turns off git hooks for untrusted repos and sends the token only to commands that reach GitHub", async () => {
    process.env.GITHUB_TOKEN = "ghp_test";
    expect(gitSubcommand(["-c", "user.name=x", "-c", "user.email=y", "commit", "-q"])).toBe("commit");
    const commit = await gitCommand("/data/repos/stranger/app", ["-c", "user.name=x", "commit", "-q", "-m", "m"]);
    expect(JSON.stringify(commit)).not.toContain("extraheader");
    const fetch = await gitCommand("/tmp/x", ["fetch", "-q", "origin", "main"]);
    expect(fetch.env.GIT_CONFIG_KEY_0).toBe("http.https://github.com/.extraheader");
    expect(fetch.env.GIT_CONFIG_VALUE_0).toContain("Authorization: Basic ");
    // Never on the command line, where any process on the machine can read it.
    expect(fetch.argv.join(" ")).not.toContain("extraheader");
    expect(fetch.argv.join(" ")).not.toContain(Buffer.from("x-access-token:ghp_test").toString("base64"));
    process.env.LENS_WORKSPACE = "/data";
    expect((await gitCommand("/data/repos/stranger/app", ["commit", "-q"])).argv.join(" ")).toContain("core.hooksPath=/dev/null");
    process.env.LENS_TRUSTED_OWNERS = "stranger";
    expect((await gitCommand("/data/repos/stranger/app", ["commit", "-q"])).argv.join(" ")).not.toContain("core.hooksPath");
  });

  it("refuses repo names that git would read as options", () => {
    expect(parseRepo("-uattack/x")).toBeNull();
    expect(parseRepo("owner/-uattack")).toBeNull();
    expect(parseRepo("wpf002/lens")).toEqual({ owner: "wpf002", name: "lens" });
  });
});

describe("Claude runs over repo content", () => {
  it("get no GitHub credentials or Lens login", () => {
    const env = childEnv({ PATH: "/bin", CLAUDE_CODE_OAUTH_TOKEN: "keep", GITHUB_APP_PRIVATE_KEY: "k", GITHUB_APP_ID: "1", GITHUB_CLIENT_ID: "c", GITHUB_CLIENT_SECRET: "s", GITHUB_TOKEN: "t", GH_TOKEN: "t", LENS_PASSWORD: "p", LENS_USERNAME: "u", LENS_TOKEN: "x", LENS_CLAUDE_BIN: "claude" });
    expect(env).toEqual({ PATH: "/bin", CLAUDE_CODE_OAUTH_TOKEN: "keep", LENS_CLAUDE_BIN: "claude" });
  });

  it("can only query and apply with the Lens CLI, and can't read the server's secret files", () => {
    expect(lensBash("/app/bin/lens")).toEqual(["Bash(/app/bin/lens query:*)", "Bash(/app/bin/lens apply:*)"]);
    const denies = secretDenies("/data");
    expect(denies).toContain("Read(//data/github.json)");
    expect(denies).toContain("Read(//data/session.key)");
    expect(denies).toContain("Read(//proc/**)");
    expect(secretDenies(undefined)).toEqual(["Read(//proc/**)", "Edit(//proc/**)"]);
  });
});
