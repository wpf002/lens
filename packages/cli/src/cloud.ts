/**
 * Hosted mode: projects are GitHub repos cloned into a workspace volume, and
 * applied fixes leave as a pushed branch. The GitHub token is passed per git
 * call as an auth header and never written to .git/config.
 */
import { execFile } from "node:child_process";
import { existsSync, promises as fs } from "node:fs";
import path from "node:path";
import { githubApi, githubAuthToken, githubConnected, githubIdentity, githubToken, type GitIdentity } from "./github.js";
import { branchNameFor, commitMessage, fixesTouching, pullRequestText, unshippedFixes, type AppliedFix } from "./commit-text.js";
import { brokenCount, testGate, type TestGate } from "./ci.js";
import { TestsBroken, checkLocalTests } from "./local-tests.js";
import { lockTargetOf, regenerateLockfile } from "./lockfile.js";
import { mayRunRepoCode, repoCodeEnv } from "./repo-trust.js";

/**
 * Edits `files` in the working tree until none has conflict markers, keeping what `base` changed
 * and re-applying the fixes branch's changes. Lens checks, commits and pushes the result.
 */
export type ConflictResolver = (root: string, files: string[], base: string) => Promise<void>;

export interface RepoRef {
  owner: string;
  name: string;
}

/** Accepts `owner/name`, `github.com/owner/name`, or an https/ssh GitHub URL. */
export function parseRepo(input: string): RepoRef | null {
  const s = input.trim().replace(/\.git$/, "").replace(/\/+$/, "");
  const m =
    /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+)$/i.exec(s) ??
    /^git@github\.com:([\w.-]+)\/([\w.-]+)$/i.exec(s) ??
    /^([\w.-]+)\/([\w.-]+)$/.exec(s);
  if (!m) return null;
  const [, owner, name] = m as unknown as [string, string, string];
  if (/^[.-]/.test(owner) || /^[.-]/.test(name)) return null;
  return { owner, name };
}

export const reposDir = (workspace: string) => path.join(workspace, "repos");
export const repoDir = (workspace: string, r: RepoRef) => path.join(reposDir(workspace), r.owner, r.name);

/**
 * The token as git config passed in the environment (GIT_CONFIG_COUNT/KEY/VALUE, git 2.31+),
 * not as a `-c` argument, so it never shows in the process list or /proc/<pid>/cmdline.
 */
async function authEnv(): Promise<Record<string, string>> {
  const t = await githubAuthToken();
  if (!t) return {};
  const basic = Buffer.from(`x-access-token:${t}`).toString("base64");
  return { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader", GIT_CONFIG_VALUE_0: `Authorization: Basic ${basic}` };
}

/** Git commands that talk to GitHub and need the token. */
const NETWORK_COMMANDS = new Set(["clone", "fetch", "pull", "push", "ls-remote"]);

/** The git subcommand in `args`, skipping leading `-c key=value` and `-C dir` options. Exported for tests. */
export function gitSubcommand(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "-c" || args[i] === "-C") i++;
    else if (!args[i]!.startsWith("-")) return args[i];
  }
  return undefined;
}

/**
 * The arguments and environment git runs with. The token goes only to commands that reach
 * GitHub, because hooks (installed by husky and the like) are repo code and inherit git's
 * environment. For repos the server doesn't trust, hooks are switched off. Exported for tests.
 */
export async function gitCommand(cwd: string, args: string[]): Promise<{ argv: string[]; env: NodeJS.ProcessEnv }> {
  const sub = gitSubcommand(args);
  const auth = sub && NETWORK_COMMANDS.has(sub) ? await authEnv() : {};
  const hooks = mayRunRepoCode(cwd) ? [] : ["-c", "core.hooksPath=/dev/null"];
  // HTTP/2 drops large pushes to GitHub ("RPC failed; curl 92"); HTTP/1.1 with a big buffer doesn't.
  const argv = [...hooks, "-c", "http.version=HTTP/1.1", "-c", "http.postBuffer=524288000", ...args];
  return { argv, env: repoCodeEnv({ GIT_TERMINAL_PROMPT: "0", ...auth }) };
}

async function git(cwd: string, args: string[], timeout = 5 * 60_000): Promise<string> {
  const { argv, env } = await gitCommand(cwd, args);
  return new Promise((resolve, reject) => {
    execFile(
      "git",
      argv,
      { cwd, timeout, maxBuffer: 20_000_000, env },
      (err, stdout, stderr) => {
        if (err) return reject(new Error(scrub(stderr.trim() || err.message)));
        resolve(stdout.trim());
      },
    );
  });
}

/** Fetch history back to `since` in a shallow clone, so renames older than the clone are visible. */
export async function deepenSince(root: string, since: string | undefined): Promise<void> {
  if ((await git(root, ["rev-parse", "--is-shallow-repository"])) !== "true") return;
  await git(root, ["fetch", "-q", "--no-tags", since ? `--shallow-since=${since}` : "--unshallow", "origin"]);
}

/** Keep tokens out of error messages that reach the browser. */
function scrub(msg: string): string {
  let out = msg;
  const t = githubToken();
  if (t) out = out.split(t).join("***");
  out = out.replace(/Basic [A-Za-z0-9+/=]+/g, "Basic ***");
  // The browser gets a short message; the server log keeps git's own (token-free) text.
  console.error(`[github] ${out.slice(0, 1000)}`);
  if (/workflow/i.test(out) && /refusing|scope|permission/i.test(out)) return WORKFLOW_REJECTED;
  if (/Authentication failed|could not read Username|Repository not found|403/i.test(out)) {
    out = t
      ? "GitHub refused access to this repo. Reconnect GitHub and try again."
      : "Repo not found or private. Connect GitHub to open private repos.";
  }
  return out.slice(0, 300);
}

/**
 * Run `update` with the tracked files under .lens set back to HEAD, then put the local copies back.
 * Repos that commit .lens otherwise refuse every merge or checkout of the base, and the local copy is the newer scan.
 */
async function withLensFilesAside<T>(root: string, update: () => Promise<T>): Promise<T> {
  const changed = (await git(root, ["diff", "--name-only", "HEAD", "--", ".lens"])).split("\n").filter(Boolean);
  const saved = await Promise.all(changed.map(async (rel) => ({ rel, content: existsSync(path.join(root, rel)) ? await fs.readFile(path.join(root, rel)) : null })));
  if (changed.length) await git(root, ["checkout", "HEAD", "--", ...changed]);
  try {
    return await update();
  } finally {
    for (const { rel, content } of saved) {
      const abs = path.join(root, rel);
      if (content === null) await fs.rm(abs, { force: true });
      else await fs.mkdir(path.dirname(abs), { recursive: true }).then(() => fs.writeFile(abs, content));
    }
  }
}

/**
 * Delete the lock files git leaves behind when the container stops mid-command; they block every
 * later fetch and commit in that repo. Only safe at startup, before this server runs git itself.
 */
export async function clearStaleGitLocks(workspace: string): Promise<string[]> {
  const removed: string[] = [];
  for (const owner of await subfolders(reposDir(workspace))) {
    for (const repo of await subfolders(owner)) {
      const gitDir = path.join(repo, ".git");
      if (!existsSync(gitDir)) continue;
      const refsDir = path.join(gitDir, "refs");
      const refs = existsSync(refsDir) ? await fs.readdir(refsDir, { recursive: true }) : [];
      const names = [...(await fs.readdir(gitDir)), ...refs.map((ref) => path.join("refs", ref))];
      for (const name of names.filter((n) => n.endsWith(".lock"))) {
        await fs.rm(path.join(gitDir, name));
        removed.push(path.relative(reposDir(workspace), path.join(gitDir, name)));
      }
    }
  }
  return removed;
}

async function subfolders(dir: string): Promise<string[]> {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  return entries.filter((e) => e.isDirectory()).map((e) => path.join(dir, e.name));
}

/** Clone the repo, or fast-forward it when the working tree is clean. Returns its folder. */
export async function cloneOrUpdate(workspace: string, r: RepoRef): Promise<string> {
  const dir = repoDir(workspace, r);
  const url = `https://github.com/${r.owner}/${r.name}.git`;
  if (!existsSync(path.join(dir, ".git"))) {
    await fs.mkdir(path.dirname(dir), { recursive: true });
    await git(path.dirname(dir), ["clone", "--depth", "200", "--no-tags", "--", url, r.name]);
    // Lens output stays out of commits Lens makes.
    await fs.appendFile(path.join(dir, ".git", "info", "exclude"), "\n.lens/\n");
    return dir;
  }
  const dirty = await git(dir, ["status", "--porcelain", "--", ".", ":(exclude).lens"]);
  const branch = await git(dir, ["rev-parse", "--abbrev-ref", "HEAD"]).catch(() => "");
  if (!dirty && !(await isFixesBranch(dir, branch))) {
    await withLensFilesAside(dir, () => git(dir, ["pull", "--ff-only", "--no-tags"])).catch((e: unknown) =>
      console.error(`[github] couldn't update ${r.owner}/${r.name}: ${e instanceof Error ? e.message.slice(0, 200) : e}`),
    );
  }
  return dir;
}

/** Branches named before Lens tracked its branch in git config. */
const LEGACY_PREFIX = "lens/fixes-";
const BRANCH_KEY = "lens.branch";
const MAX_RENAMES = 3;

/** A git config value, or "" when unset. `--default` keeps a missing key from failing and logging. */
const gitConfig = (root: string, key: string) => git(root, ["config", "--default", "", "--get", key]);

/** The branch Lens commits fixes to: the one recorded in git config, or an older `lens/fixes-*` branch. */
export async function isFixesBranch(root: string, branch: string): Promise<boolean> {
  if (!branch || branch === "HEAD") return false;
  if (branch.startsWith(LEGACY_PREFIX)) return true;
  return branch === (await gitConfig(root, BRANCH_KEY));
}

async function forgetBranch(root: string, branch: string): Promise<void> {
  if ((await gitConfig(root, BRANCH_KEY)) === branch) await git(root, ["config", "--unset", BRANCH_KEY]).catch(() => undefined);
}

const branchExists = async (root: string, name: string) => (await git(root, ["branch", "--list", name])) !== "";

/** `name`, or `name-2`, `name-3`… when a local branch already has it. */
async function freeBranchName(root: string, name: string, from = 1): Promise<string> {
  for (let n = from; ; n++) {
    const candidate = n === 1 ? name : `${name}-${n}`;
    if (!(await branchExists(root, candidate))) return candidate;
  }
}

/** Commits go out under the owner's name: the connected GitHub account, else the repo's git config, else the last author. */
export async function authorIdentity(root: string): Promise<GitIdentity> {
  const connected = await githubIdentity().catch((e: unknown) => {
    console.error(`[github] couldn't read the connected account: ${e instanceof Error ? e.message : e}`);
    return null;
  });
  if (connected) return connected;
  const name = await gitConfig(root, "user.name");
  const email = await gitConfig(root, "user.email");
  if (name && email) return { name, email };
  const [lastName, lastEmail] = (await git(root, ["log", "-1", "--format=%an%x00%ae"]).catch(() => "")).split("\0");
  if (lastName && lastEmail) return { name: lastName, email: lastEmail };
  throw new Error("No commit author for this repo. Connect GitHub or set git user.name and user.email.");
}

/** The origin URL as configured. `git remote get-url` applies url.insteadOf rewrites, which hide the GitHub repo name. */
const originUrl = (root: string) => gitConfig(root, "remote.origin.url");

const baseBranch = async (root: string) => (await git(root, ["config", "--get", "lens.base"]).catch(() => "")) || "main";

async function commit(root: string, message: string): Promise<void> {
  const author = await authorIdentity(root);
  await git(root, ["-c", `user.name=${author.name}`, "-c", `user.email=${author.email}`, "commit", "-q", "-m", message]);
}

/** Commit messages on the fixes branch since `base`, oldest first. */
async function branchMessages(root: string, base: string): Promise<string[]> {
  const log = await git(root, ["log", "--reverse", "--format=%B%x1e", `${base}..HEAD`]);
  return log.split("\x1e").map((m) => m.trim()).filter(Boolean);
}

const stagedPaths = async (root: string) => (await git(root, ["diff", "--cached", "--name-only"])).split("\n").filter(Boolean);

/**
 * Commit every change in the working tree and push it. The first push creates a
 * `fix/<topic>-<date>` branch, recorded as lens.branch, and the working copy stays
 * on it, so later fixes and pushes add commits to the same branch.
 */
export async function pushFixes(root: string, fixes: AppliedFix[] = [], resolveConflicts?: ConflictResolver): Promise<{ branch: string; compareUrl: string | null; files: number }> {
  const status = await git(root, ["status", "--porcelain", "--", ".", ":(exclude).lens"]);
  if (!status) throw new Error("No changes to push.");
  const tests = await checkLocalTests(root);
  if (tests.state === "broken") throw new TestsBroken(tests);
  if (tests.state === "skipped") console.error(`[tests] not run before push: ${tests.reason}`);
  await stageAll(root);
  const changed = await stagedPaths(root);
  const files = changed.length;
  let branch = await git(root, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const onFixesBranch = await isFixesBranch(root, branch);
  const history = onFixesBranch ? await branchMessages(root, await baseBranch(root)) : [];
  const touching = unshippedFixes(fixesTouching(fixes, changed), history);
  if (!onFixesBranch) {
    const next = await freeBranchName(root, branchNameFor(touching, changed));
    await git(root, ["config", "lens.base", branch]);
    await git(root, ["config", "--unset", "lens.merged"]).catch(() => undefined);
    await git(root, ["checkout", "-q", "-b", next]);
    await git(root, ["config", BRANCH_KEY, next]);
    branch = next;
  }
  const base = await baseBranch(root);
  await commit(root, commitMessage(touching, changed));
  const pushed = await pushBranch(root, branch, resolveConflicts);
  branch = pushed.branch;
  const dropped = pushed.dropped;
  await mergeLatestBase(root, branch, base, resolveConflicts);
  const origin = await originUrl(root);
  const r = parseRepo(origin);
  return { branch, compareUrl: r ? `https://github.com/${r.owner}/${r.name}/compare/${encodeURIComponent(base)}...${encodeURIComponent(branch)}?expand=1` : null, files: files - dropped };
}

/** Commit just `files` on the current fixes branch and push it. */
export async function commitFilesAndPush(root: string, files: string[], message: string, resolveConflicts?: ConflictResolver): Promise<void> {
  const branch = await git(root, ["rev-parse", "--abbrev-ref", "HEAD"]);
  if (!(await isFixesBranch(root, branch))) throw new Error("No fixes branch to push to.");
  await git(root, ["add", "--", ...files]);
  await commit(root, message);
  const pushed = await pushBranch(root, branch, resolveConflicts);
  await mergeLatestBase(root, pushed.branch, await baseBranch(root), resolveConflicts);
}

/**
 * Merge the latest base into a pushed fixes branch and push the merge, so its pull request
 * doesn't fall behind into conflicts. Runs after the fixes push so a workflow rejection only
 * ever sees the fixes commit. The fixes are already pushed, so a failed fetch or a conflict
 * is logged rather than thrown. A conflict goes to `resolveConflicts` when given; when that
 * fails, or leaves markers or broken tests, the merge is aborted and the pull request shows it.
 */
async function mergeLatestBase(root: string, branch: string, base: string, resolveConflicts?: ConflictResolver): Promise<void> {
  try {
    await git(root, ["fetch", "-q", "--no-tags", "origin", base]);
  } catch (e) {
    console.error(`[github] couldn't fetch ${base} to update ${branch}: ${e instanceof Error ? e.message.slice(0, 200) : e}`);
    return;
  }
  const author = await authorIdentity(root);
  const identity = ["-c", `user.name=${author.name}`, "-c", `user.email=${author.email}`];
  const before = await git(root, ["rev-parse", "HEAD"]);
  await withLensFilesAside(root, async () => {
    try {
      await git(root, [...identity, "merge", "-q", "--no-edit", "FETCH_HEAD"]);
    } catch (e) {
      const conflict = e instanceof Error ? e.message.slice(0, 200) : String(e);
      const unresolved = resolveConflicts ? await finishMerge(root, base, resolveConflicts).catch((err: unknown) => (err instanceof Error ? err.message : String(err))) : conflict;
      if (unresolved) {
        await git(root, ["merge", "--abort"]).catch((abortError: unknown) =>
          console.error(`[github] merge --abort failed on ${branch}: ${abortError instanceof Error ? abortError.message.slice(0, 200) : abortError}`),
        );
        console.error(`[github] ${branch} conflicts with ${base}: ${unresolved.slice(0, 300)}`);
        return;
      }
      await git(root, [...identity, "commit", "-q", "--no-edit"]);
      console.error(`[github] resolved ${branch}'s conflicts with ${base}`);
    }
  });
  if ((await git(root, ["rev-parse", "HEAD"])) !== before) await pushWithRetry(root, branch);
}

/**
 * Stage every change outside .lens. A `:(exclude).lens` pathspec can't do this: when the repo
 * gitignores .lens, git add names it as an ignored path and exits 1, which aborted every merge.
 */
async function stageAll(root: string): Promise<void> {
  await git(root, ["add", "-A"]);
  await git(root, ["reset", "-q", "--", ".lens"]);
}

const CONFLICT_MARKER = /^(<<<<<<<|>>>>>>>)( |$)/m;

/**
 * Resolve a stopped merge: lockfiles take the base's version and are regenerated, everything else
 * goes to the resolver. Returns why the merge can't be committed, or null when it's staged and ready.
 */
async function finishMerge(root: string, base: string, resolveConflicts: ConflictResolver): Promise<string | null> {
  const conflicted = (await git(root, ["diff", "--name-only", "--diff-filter=U"])).split("\n").filter(Boolean);
  if (!conflicted.length) return "the merge stopped without conflicted files";
  const locks = conflicted.filter((file) => lockTargetOf(file));
  const sources = conflicted.filter((file) => !lockTargetOf(file));
  // A failed resolver run leaves the markers in place, so those files take the base's version below instead of aborting the merge.
  if (sources.length) await resolveConflicts(root, sources, base).catch((e: unknown) => console.error(`[github] conflict resolver failed: ${e instanceof Error ? e.message.slice(0, 200) : e}`));
  const marked: string[] = [];
  for (const file of sources) {
    // A resolution may delete a file; only files still there can hold markers.
    const absolute = path.join(root, file);
    if (existsSync(absolute) && CONFLICT_MARKER.test(await fs.readFile(absolute, "utf8"))) marked.push(file);
  }
  // The base already changed these files further than the fixes did; its version wins and those fixes are dropped.
  if (marked.length) {
    console.error(`[github] resolver left markers in ${marked.length} file(s); taking ${base}'s version of ${marked.join(", ").slice(0, 300)}`);
    await takeBaseVersion(root, marked);
  }
  for (const lock of locks) {
    await git(root, ["checkout", "--theirs", "--", lock]);
    regenerateLockfile(root, lockTargetOf(lock)!);
  }
  await stageAll(root);
  return gateMerge(root, base, marked);
}

/** Put `files` back to MERGE_HEAD's version, removing the ones it doesn't have. */
async function takeBaseVersion(root: string, files: string[]): Promise<void> {
  for (const file of files) {
    const inBase = await git(root, ["cat-file", "-e", `MERGE_HEAD:${file}`]).then(() => true, () => false);
    if (inBase) await git(root, ["checkout", "MERGE_HEAD", "--", file]);
    else await git(root, ["rm", "-q", "-f", "--", file]);
  }
}

const MERGE_GATE_ROUNDS = 4;
/** A merge is judged against the base it merges in, as CI judges the pull request, so failures the fixes branch already had still count. */
const MERGE_BASELINE = "MERGE_HEAD";
const MAX_PATH_LENGTH = 400;

/** Files named in a failure excerpt that the merge still changes against the base. */
export function filesNamedIn(excerpt: string, changed: string[]): string[] {
  return changed.filter((file) => file.length <= MAX_PATH_LENGTH && excerpt.includes(file.split("/").slice(-2).join("/")));
}

const DROPPED_KEY = "lens.dropped";
/** Full test runs the culprit search may spend before it gives up and reverts what's left. */
const MAX_CULPRIT_TRIALS = 8;

/**
 * Files among `files` whose revert makes `passes` true, found by splitting the set in halves.
 * Out of trials, the candidates still in question are all returned, which still passes.
 * Null when reverting every file doesn't pass either. Exported for tests.
 */
export async function findCulprits(files: string[], passes: (reverted: string[]) => Promise<boolean>, maxTrials = MAX_CULPRIT_TRIALS): Promise<string[] | null> {
  let trials = 0;
  const trial = (reverted: string[]) => {
    trials++;
    return passes(reverted);
  };
  // Precondition: `fixed` plus all of `candidates` passes and `fixed` alone doesn't.
  const search = async (candidates: string[], fixed: string[]): Promise<string[]> => {
    if (candidates.length === 1 || trials >= maxTrials) return candidates;
    const half = Math.ceil(candidates.length / 2);
    const left = candidates.slice(0, half);
    const right = candidates.slice(half);
    if (await trial([...fixed, ...left])) return search(left, fixed);
    if (trials >= maxTrials) return candidates;
    if (await trial([...fixed, ...right])) return search(right, fixed);
    const fromRight = await search(right, [...fixed, ...left]);
    return [...(await search(left, [...fixed, ...fromRight])), ...fromRight];
  };
  if (!files.length || !(await trial(files))) return null;
  return search(files, []);
}

/** Put the staged merge back to `snapshot`, then give `files` the base's version. */
async function revertFrom(root: string, snapshot: string, files: string[]): Promise<void> {
  await git(root, ["read-tree", "-u", "--reset", snapshot]);
  await takeBaseVersion(root, files);
  await stageAll(root);
}

/** Fix files whose base version makes the staged merge pass, for failures that name no changed file. */
async function culpritsOf(root: string, changed: string[]): Promise<string[] | null> {
  const snapshot = await git(root, ["write-tree"]);
  const culprits = await findCulprits(changed, async (reverted) => {
    await revertFrom(root, snapshot, reverted);
    return (await checkLocalTests(root, MERGE_BASELINE)).state !== "broken";
  });
  await git(root, ["read-tree", "-u", "--reset", snapshot]);
  return culprits;
}

/** Files whose fixes a merge replaced with the base's version since the last call, then forget them. */
export async function takeDroppedFiles(root: string): Promise<string[]> {
  const files = (await git(root, ["config", "--get-all", DROPPED_KEY]).catch(() => "")).split("\n").filter(Boolean);
  if (files.length) await git(root, ["config", "--unset-all", DROPPED_KEY]);
  return [...new Set(files)];
}

/**
 * Check the staged merge. When it breaks typecheck, build or tests, fix files named in the failure
 * take the base's version and it runs again, so one stale fix doesn't block the rest. A failure that
 * names none of them is narrowed down by reverting halves of the changed files.
 */
async function gateMerge(root: string, base: string, dropped: string[]): Promise<string | null> {
  for (let round = 0; ; round++) {
    const tests = await checkLocalTests(root, MERGE_BASELINE);
    if (tests.state === "skipped") console.error(`[tests] not run on the merge with ${base}: ${tests.reason}`);
    if (tests.state !== "broken") {
      for (const file of dropped) await git(root, ["config", "--add", DROPPED_KEY, file]);
      return null;
    }
    if (round + 1 >= MERGE_GATE_ROUNDS) return new TestsBroken(tests).message;
    const changed = (await git(root, ["diff", "--cached", "--name-only", "MERGE_HEAD"])).split("\n").filter(Boolean);
    const named = filesNamedIn(`${tests.excerpt}\n${tests.tests.join("\n")}`, changed);
    const culprits = named.length ? named : await culpritsOf(root, changed);
    if (!culprits?.length) return new TestsBroken(tests).message;
    console.error(`[tests] merge with ${base} broke ${culprits.join(", ").slice(0, 300)}; taking ${base}'s version`);
    await takeBaseVersion(root, culprits);
    await stageAll(root);
    dropped.push(...culprits);
  }
}

const WORKFLOWS = ".github/workflows";
export const WORKFLOW_REJECTED = "GitHub won't accept changes to .github/workflows from Lens.";

const TRANSIENT = /RPC failed|remote end hung up|early EOF|Connection (reset|timed out)|Operation timed out|Could not resolve host|unexpected disconnect|returned error: 5\d\d|HTTP\/2/i;
const DIVERGED = /non-fast-forward|fetch first|\[rejected\]/i;
const PUSH_RETRY_DELAYS_MS = [2_000, 8_000, 20_000];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** `git push`, retried with backoff when the connection drops. */
async function pushWithRetry(root: string, branch: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      // The repo's own pre-push hook would rerun its full suite and fail on breakage that was already there; checkLocalTests already gated these fixes on new failures only.
      await git(root, ["push", "--no-verify", "-u", "origin", branch]);
      return;
    } catch (e) {
      const delay = PUSH_RETRY_DELAYS_MS[attempt];
      if (!(e instanceof Error) || !TRANSIENT.test(e.message) || delay === undefined) throw e;
      console.error(`[github] push attempt ${attempt + 1} failed, retrying in ${delay / 1000}s`);
      await sleep(delay);
    }
  }
}

/** Remove workflow-file changes from the last commit. Returns how many files were dropped. */
async function dropWorkflowChanges(root: string): Promise<number> {
  const touched = (await git(root, ["diff", "--name-only", "HEAD~1", "HEAD", "--", WORKFLOWS])).split("\n").filter(Boolean);
  if (!touched.length) return 0;
  const message = await git(root, ["log", "-1", "--format=%B"]);
  await git(root, ["reset", "-q", "--soft", "HEAD~1"]);
  await git(root, ["reset", "-q", "--", WORKFLOWS]);
  await git(root, ["checkout", "--", WORKFLOWS]).catch(() => undefined);
  await git(root, ["clean", "-fdq", "--", WORKFLOWS]);
  const left = await git(root, ["diff", "--cached", "--name-only"]);
  if (!left) throw new Error("The only changes were to .github/workflows, which GitHub won't accept from Lens.");
  await commit(root, message);
  return touched.length;
}

/**
 * Push the fixes branch. Retries dropped connections, drops workflow files if GitHub
 * refuses them, and when the remote branch has moved ahead merges it in, resolving conflicts through
 * `resolveConflicts`. Only when that fails does it move to a fresh branch name (never force-pushes),
 * closing the old branch's pull request so it doesn't stay open beside the new one.
 */
async function pushBranch(root: string, start: string, resolveConflicts?: ConflictResolver): Promise<{ branch: string; dropped: number }> {
  let branch = start;
  let dropped = 0;
  let renames = 0;
  let mergedRemote = false;
  for (;;) {
    try {
      await pushWithRetry(root, branch);
      if (branch !== start) await closeReplacedPr(root, start, branch);
      return { branch, dropped };
    } catch (e) {
      if (!(e instanceof Error)) throw e;
      if (e.message.startsWith(WORKFLOW_REJECTED) && dropped === 0) {
        dropped = await dropWorkflowChanges(root);
        if (!dropped) throw e;
      } else if (DIVERGED.test(e.message) && (!mergedRemote || renames < MAX_RENAMES)) {
        if (!mergedRemote) {
          mergedRemote = true;
          if (await mergeRemoteBranch(root, branch, resolveConflicts)) continue;
        }
        if (renames >= MAX_RENAMES) throw e;
        renames++;
        const legacy = start.startsWith(LEGACY_PREFIX);
        branch = await freeBranchName(root, legacy ? branchNameFor([], []) : start, legacy ? 1 : 2);
        await git(root, ["branch", "-m", branch]);
        await git(root, ["config", BRANCH_KEY, branch]);
      } else throw e;
    }
  }
}

/**
 * Merge commits someone else pushed to the fixes branch, such as a hand-resolved conflict, so the
 * pull request keeps them. Conflicts go to `resolveConflicts` when given. Returns false, with nothing
 * changed, when the merge can't be finished.
 */
async function mergeRemoteBranch(root: string, branch: string, resolveConflicts?: ConflictResolver): Promise<boolean> {
  const author = await authorIdentity(root);
  const why = (e: unknown) => (e instanceof Error ? e.message.slice(0, 200) : String(e));
  try {
    await git(root, ["fetch", "-q", "--no-tags", "origin", branch]);
  } catch (e) {
    console.error(`[github] couldn't fetch the newer ${branch} from GitHub: ${why(e)}`);
    return false;
  }
  const identity = ["-c", `user.name=${author.name}`, "-c", `user.email=${author.email}`];
  try {
    await git(root, [...identity, "merge", "-q", "--no-edit", "FETCH_HEAD"]);
    return true;
  } catch (e) {
    const unresolved = resolveConflicts ? await finishMerge(root, `the newer ${branch} on GitHub`, resolveConflicts).catch(why) : why(e);
    if (!unresolved) {
      await git(root, [...identity, "commit", "-q", "--no-edit"]);
      console.error(`[github] resolved the conflicts with the newer ${branch} on GitHub`);
      return true;
    }
    await git(root, ["merge", "--abort"]).catch((abortError: unknown) => console.error(`[github] merge --abort failed on ${branch}: ${why(abortError)}`));
    console.error(`[github] the newer ${branch} on GitHub conflicts with Lens's commits: ${unresolved.slice(0, 300)}`);
    return false;
  }
}

/** Close the open pull request of a fixes branch Lens moved off, pointing it at the branch that replaced it. */
async function closeReplacedPr(root: string, old: string, replacement: string): Promise<void> {
  if (!githubConnected()) return;
  try {
    const r = await repoOf(root);
    const pr = await findPr(root, r, old);
    if (pr?.state !== "open") return;
    await githubApi(`/repos/${r.owner}/${r.name}/issues/${pr.number}/comments`, "POST", { body: `Replaced by \`${replacement}\`: GitHub's copy of \`${old}\` couldn't be merged with Lens's commits.` });
    await githubApi(`/repos/${r.owner}/${r.name}/pulls/${pr.number}`, "PATCH", { state: "closed" });
    console.error(`[github] closed #${pr.number}, replaced by ${replacement}`);
  } catch (e) {
    console.error(`[github] couldn't close ${old}'s pull request: ${e instanceof Error ? e.message.slice(0, 200) : e}`);
  }
}

export interface PullRequest {
  number: number;
  url: string;
  state: "open" | "merged" | "closed";
  mergedAt?: string;
  /** Test results on the PR's head commit compared with the base; only for open PRs. */
  tests?: TestGate;
  /** GitHub can't merge it into the base without a conflict resolution; only for open PRs. */
  conflicts?: boolean;
}
export interface PushInfo {
  /** The branch holding the fixes, or null once merged. */
  branch: string | null;
  dirty: boolean;
  pr: PullRequest | null;
}

async function repoOf(root: string): Promise<RepoRef> {
  const r = parseRepo(await originUrl(root));
  if (!r) throw new Error("This project isn't a GitHub repo.");
  return r;
}

async function findPr(root: string, r: RepoRef, branch: string): Promise<PullRequest | null> {
  const rows = (await githubApi(`/repos/${r.owner}/${r.name}/pulls?state=all&head=${encodeURIComponent(`${r.owner}:${branch}`)}`)) as Array<{ number: number; html_url: string; state: string; merged_at: string | null; updated_at: string; head: { sha: string }; base: { sha: string } }>;
  const p = rows[0];
  if (!p) return null;
  const state = p.merged_at ? "merged" : p.state === "open" ? "open" : "closed";
  const tests = state === "open" ? await gateFor(root, r, p).catch((e: unknown) => (console.error(`[tests] ${e instanceof Error ? e.message : e}`), undefined)) : undefined;
  const conflicts = state === "open" && (await hasConflicts(r, p.number).catch((e: unknown) => (console.error(`[github] ${e instanceof Error ? e.message : e}`), false)));
  return { number: p.number, url: p.html_url, state, ...(p.merged_at ? { mergedAt: p.merged_at } : {}), ...(tests ? { tests } : {}), ...(conflicts ? { conflicts } : {}) };
}

/** The pulls list leaves out mergeability; only the single-PR endpoint has it. */
async function hasConflicts(r: RepoRef, n: number): Promise<boolean> {
  const p = (await githubApi(`/repos/${r.owner}/${r.name}/pulls/${n}`)) as { mergeable: boolean | null; mergeable_state?: string };
  return p.mergeable === false && p.mergeable_state === "dirty";
}

/**
 * When the PR's head commit reached GitHub, in ms, or 0 if unknown. A commit can be pushed long after
 * it was made (a failed push retried later), and every push updates the pull request.
 */
export function pushTime(committedMs: number, prUpdatedAt: string): number {
  return Math.max(committedMs || 0, Date.parse(prUpdatedAt) || 0);
}

async function gateFor(root: string, r: RepoRef, p: { number: number; updated_at: string; head: { sha: string }; base: { sha: string } }): Promise<TestGate> {
  const committed = Number(await git(root, ["log", "-1", "--format=%ct", p.head.sha]).catch(() => "")) * 1000;
  const pushedAt = pushTime(committed, p.updated_at);
  return testGate(root, { repo: `${r.owner}/${r.name}`, pr: p.number, headSha: p.head.sha, baseSha: p.base.sha, ...(pushedAt ? { pushedAt } : {}) });
}

/** Paths the open pull request changes, for the test-repair prompt. */
export async function pullRequestFiles(root: string, pr: number): Promise<string[]> {
  const r = await repoOf(root);
  const rows = (await githubApi(`/repos/${r.owner}/${r.name}/pulls/${pr}/files?per_page=100`)) as Array<{ filename: string }>;
  return rows.map((f) => f.filename);
}

async function mergedTime(root: string, n: number): Promise<string | undefined> {
  const r = await repoOf(root);
  const p = (await githubApi(`/repos/${r.owner}/${r.name}/pulls/${n}`)) as { html_url: string; merged_at: string | null };
  if (!p.merged_at) return undefined;
  await git(root, ["config", "lens.merged", `${n} ${p.html_url} ${p.merged_at}`]);
  return p.merged_at;
}

/** Project files changed or added since the last commit, Lens's own folder left out. */
export async function uncommittedPaths(root: string): Promise<Set<string>> {
  const [changed, added] = await Promise.all([git(root, ["diff", "--name-only", "HEAD"]), git(root, ["ls-files", "--others", "--exclude-standard"])]);
  return new Set(`${changed}\n${added}`.split("\n").filter((p) => p && !p.startsWith(".lens/")));
}

/** Where the fixes are: unpushed, pushed, in an open pull request, or merged. */
export async function pushState(root: string): Promise<PushInfo | null> {
  const branch = await git(root, ["rev-parse", "--abbrev-ref", "HEAD"]).catch(() => "");
  const dirty = !!(await git(root, ["status", "--porcelain", "--", ".", ":(exclude).lens"]).catch(() => ""));
  if (!(await isFixesBranch(root, branch))) {
    const merged = await git(root, ["config", "--get", "lens.merged"]).catch(() => "");
    const [n, url, saved] = merged.split(" ");
    if (!n || !url) return null;
    // Merges recorded before Lens saved the time: ask GitHub once and keep the answer.
    const mergedAt = saved || (githubConnected() ? await mergedTime(root, Number(n)).catch(() => undefined) : undefined);
    return { branch: null, dirty, pr: { number: Number(n), url, state: "merged", ...(mergedAt ? { mergedAt } : {}) } };
  }
  // Shallow clones are single-branch, so there's no local origin/<branch> ref to check. Ask GitHub.
  const pr = githubConnected() ? await findPr(root, await repoOf(root), branch).catch(() => null) : null;
  return { branch, dirty, pr };
}

/** Commit and push new fixes, or re-push a commit whose earlier push failed. */
export async function pushPending(root: string, fixes: AppliedFix[] = [], resolveConflicts?: ConflictResolver): Promise<void> {
  let st = await pushState(root);
  // That branch's pull request was merged or closed (maybe outside Lens); start the new fixes from the base branch.
  if (st?.branch && st.pr && st.pr.state !== "open") {
    await restartFromBase(root, st.branch);
    st = await pushState(root);
  }
  if (!st?.branch || st.dirty) await pushFixes(root, fixes, resolveConflicts);
  else {
    const pushed = await pushBranch(root, st.branch, resolveConflicts);
    await mergeLatestBase(root, pushed.branch, await baseBranch(root), resolveConflicts);
  }
}

/**
 * Before an AI run edits the code, and whenever the dashboard opens, move the clone onto the latest
 * base so scores match the repo on GitHub. Unpushed fixes ride along; a branch with an open pull
 * request takes the latest base in. Returns whether the code changed.
 */
export async function syncBeforeFixing(root: string): Promise<boolean> {
  const before = await git(root, ["rev-parse", "HEAD"]);
  const st = await pushState(root);
  const base = await baseBranch(root);
  if (st?.branch && st.pr?.state === "open") {
    if (st.dirty) return false;
    await mergeLatestBase(root, st.branch, base);
  } else if (st?.branch) {
    await restartFromBase(root, st.branch);
  } else if ((await git(root, ["rev-parse", "--abbrev-ref", "HEAD"])) !== base) {
    console.error(`[github] ${root} is on a branch Lens didn't make, leaving it there`);
    return false;
  } else if (await git(root, ["status", "--porcelain", "--", ".", ":(exclude).lens"])) {
    await moveOntoLatestBase(root, base, base);
  } else {
    await git(root, ["fetch", "-q", "--no-tags", "origin", base]);
    await withLensFilesAside(root, () => git(root, ["merge", "-q", "--ff-only", "FETCH_HEAD"]));
  }
  return (await git(root, ["rev-parse", "HEAD"])) !== before;
}

/** Fetch the base branch and return its latest commit. */
export async function fetchBaseCommit(root: string): Promise<string> {
  await git(root, ["fetch", "-q", "--no-tags", "origin", await baseBranch(root)]);
  return git(root, ["rev-parse", "FETCH_HEAD"]);
}

/** Commit every change outside .lens on the current branch and return the commit. */
async function carryCommit(root: string): Promise<string> {
  await stageAll(root);
  await git(root, ["-c", "user.name=Lens", "-c", "user.email=lens@localhost", "commit", "-q", "--no-verify", "-m", "Carry uncommitted fixes"]);
  return git(root, ["rev-parse", "HEAD"]);
}

/**
 * Put the carried fixes on `base`, uncommitted. When they conflict with it, `base` points at the
 * commit the fixes were made on instead, so they apply cleanly; the push then merges the real base
 * in and hands the conflicts to the resolver.
 */
async function moveCarried(root: string, base: string, carried: string): Promise<void> {
  try {
    await git(root, ["cherry-pick", "--no-commit", carried]);
  } catch (e) {
    console.error(`[github] fixes conflict with the latest ${base}, merging it after the push: ${e instanceof Error ? e.message.slice(0, 200) : e}`);
    await git(root, ["reset", "-q", "--hard"]);
    await git(root, ["checkout", "-q", "-B", base, `${carried}~1`]);
    await git(root, ["cherry-pick", "--no-commit", carried]);
  }
  await git(root, ["reset", "-q"]);
}

/** Put the tree on the latest `base`, carrying any uncommitted fixes; on failure go back to `old`. */
async function moveOntoLatestBase(root: string, base: string, old: string): Promise<void> {
  const dirty = !!(await git(root, ["status", "--porcelain", "--", ".", ":(exclude).lens"]));
  // A patch download leaves new files marked intent-to-add, which git add and cherry-pick refuse.
  await git(root, ["reset", "-q"]);
  // The fixes ride a temporary commit, not a stash: a stash pop refuses new files whose paths are already in the working tree.
  const carried = dirty ? await carryCommit(root) : null;
  try {
    await git(root, ["fetch", "-q", "--no-tags", "origin", base]);
    await withLensFilesAside(root, () => git(root, ["checkout", "-q", "-B", base, "FETCH_HEAD"]));
  } catch (e) {
    await git(root, ["checkout", "-q", "-f", old]);
    if (carried) await git(root, ["reset", "-q", "HEAD~1"]);
    throw new Error(`Couldn't fetch the latest ${base}. Try again. (${e instanceof Error ? e.message.slice(0, 200) : e})`);
  }
  if (carried) await moveCarried(root, base, carried);
}

export async function restartFromBase(root: string, old: string): Promise<void> {
  await moveOntoLatestBase(root, await baseBranch(root), old);
  await git(root, ["branch", "-D", old]).catch(() => undefined);
  await forgetBranch(root, old);
}

/** Push any new fixes, then open a pull request into the base branch. */
const PR_BODY_MAX = 60_000;

export async function createPullRequest(root: string, fixes: AppliedFix[], resolveConflicts?: ConflictResolver): Promise<PullRequest> {
  await pushPending(root, fixes, resolveConflicts);
  const branch = await git(root, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const r = await repoOf(root);
  const existing = await findPr(root, r, branch);
  if (existing?.state === "open") return existing;
  const base = await baseBranch(root);
  const changed = (await git(root, ["diff", "--name-only", `${base}...HEAD`]).catch(() => "")).split("\n").filter(Boolean);
  const applied = fixes.filter((f) => !f.undone);
  const { title, body } = pullRequestText(changed.length ? fixesTouching(applied, changed) : applied, changed);
  const p = (await githubApi(`/repos/${r.owner}/${r.name}/pulls`, "POST", { title, head: branch, base, body: body.slice(0, PR_BODY_MAX) })) as { number: number; html_url: string };
  return { number: p.number, url: p.html_url, state: "open" };
}

/** Why Merge is refused, or null. Only failures Lens's changes introduced block it. */
export function mergeBlock({ tests, conflicts }: Pick<PullRequest, "tests" | "conflicts">): string | null {
  if (conflicts) return "These fixes conflict with the base branch. Undo the conflicting fixes and run Fix again.";
  if (!tests) return "Couldn't read the test results from GitHub. Try again.";
  if (tests.state === "running") return "Tests are still running.";
  if (tests.state === "missing") return "GitHub didn't run this repo's checks on these fixes. Re-run CI on the pull request, then try again.";
  if (tests.state === "broken") return `These fixes break ${brokenCount(tests)} test${brokenCount(tests) === 1 ? "" : "s"}. Undo them or wait for Lens to repair them.`;
  return null;
}

/** Squash-merge the open pull request, then move the working copy back to the updated base branch. */
export async function mergePullRequest(root: string): Promise<PullRequest> {
  const branch = await git(root, ["rev-parse", "--abbrev-ref", "HEAD"]);
  if (!(await isFixesBranch(root, branch))) throw new Error("No fixes branch to merge.");
  if (await git(root, ["status", "--porcelain", "--", ".", ":(exclude).lens"])) throw new Error("There are fixes not in the pull request yet. Update it first.");
  const r = await repoOf(root);
  const pr = await findPr(root, r, branch);
  if (!pr || pr.state !== "open") throw new Error("There's no open pull request for these fixes.");
  const blocked = mergeBlock(pr);
  if (blocked) throw new Error(blocked);
  await githubApi(`/repos/${r.owner}/${r.name}/pulls/${pr.number}/merge`, "PUT", { merge_method: "squash" });
  await githubApi(`/repos/${r.owner}/${r.name}/git/refs/heads/${branch.split("/").map(encodeURIComponent).join("/")}`, "DELETE").catch(() => undefined);
  const base = await baseBranch(root);
  await withLensFilesAside(root, async () => {
    await git(root, ["checkout", base]);
    await git(root, ["pull", "--ff-only", "--no-tags", "origin", base]);
  });
  await git(root, ["branch", "-D", branch]).catch(() => undefined);
  await forgetBranch(root, branch);
  const mergedAt = new Date().toISOString();
  await git(root, ["config", "lens.merged", `${pr.number} ${pr.url} ${mergedAt}`]);
  return { number: pr.number, url: pr.url, state: "merged", mergedAt };
}

/** Repos already on the volume, as `owner/name`. */
export async function listRepos(workspace: string): Promise<string[]> {
  const out: string[] = [];
  const base = reposDir(workspace);
  for (const owner of await fs.readdir(base).catch(() => [] as string[])) {
    for (const name of await fs.readdir(path.join(base, owner)).catch(() => [] as string[])) {
      if (existsSync(path.join(base, owner, name, ".git"))) out.push(`${owner}/${name}`);
    }
  }
  return out.sort();
}

/** Unified diff of every change in the working tree, new files included. */
export async function fixesPatch(root: string): Promise<string> {
  await git(root, ["add", "-A", "-N", "--", "."]).catch(() => undefined);
  await git(root, ["reset", "-q", "--", ".lens"]).catch(() => undefined);
  try {
    return await git(root, ["diff", "--binary", "HEAD", "--", ".", ":(exclude).lens"]);
  } finally {
    // Drop the intent-to-add marks so later stashes and checkouts work.
    await git(root, ["reset", "-q"]);
  }
}

