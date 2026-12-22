import { execFileSync } from "node:child_process";
import { existsSync, promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { clearStaleGitLocks, repoDir } from "../src/cloud.js";

describe("clearStaleGitLocks", () => {
  let workspace: string;
  beforeEach(async () => {
    workspace = await fs.mkdtemp(path.join(os.tmpdir(), "lens-locks-"));
  });
  afterEach(() => fs.rm(workspace, { recursive: true, force: true }));

  it("removes locks a killed git left, so git works again, and leaves the repo's own files", async () => {
    const root = repoDir(workspace, { owner: "octo", name: "app" });
    await fs.mkdir(root, { recursive: true });
    await fs.mkdir(path.join(workspace, "repos", "octo", "not-a-repo"));
    const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: "pipe" });
    git("init", "-q");
    await fs.writeFile(path.join(root, "yarn.lock"), "deps");
    await fs.writeFile(path.join(root, ".git", "shallow.lock"), "");
    await fs.writeFile(path.join(root, ".git", "index.lock"), "");
    await fs.writeFile(path.join(root, ".git", "refs", "heads", "main.lock"), "");
    expect(() => git("add", "yarn.lock")).toThrow(/index\.lock/);

    expect((await clearStaleGitLocks(workspace)).sort()).toEqual(["index.lock", "refs/heads/main.lock", "shallow.lock"].map((f) => path.join("octo", "app", ".git", f)));

    git("add", "yarn.lock");
    expect(git("ls-files").trim()).toBe("yarn.lock");
    expect(existsSync(path.join(root, "yarn.lock"))).toBe(true);
    expect(await clearStaleGitLocks(workspace)).toEqual([]);
  });
});
