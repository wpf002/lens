import { describe, expect, it } from "vitest";
import { EnrichRunner, editRule, noBatchReason } from "../src/enrich.js";

const quietRun = { code: 0, stderr: "", resultText: "", deniedTools: [], rejected: [] };

// Regression: a summaries run that wrote nothing only said "Claude didn't finish any batch", hiding why.
describe("noBatchReason", () => {
  it("names the tool calls Claude Code refused", () => {
    const reason = noBatchReason({ ...quietRun, deniedTools: ["Writing enrich-0.json", "Writing enrich-0.json"] });
    expect(reason).toBe("Claude Code was refused: Writing enrich-0.json");
  });

  it("names the first batch whose output failed validation", () => {
    const reason = noBatchReason({ ...quietRun, rejected: ["batch 1: files[0].summary too long", "batch 2: bad id"] });
    expect(reason).toBe("Claude's output was rejected: batch 1: files[0].summary too long");
  });

  it("quotes Claude's last line when nothing else explains the stop", () => {
    const reason = noBatchReason({ ...quietRun, resultText: "Started batch 1.\nThe input file is too large to read.\n" });
    expect(reason).toBe("Claude didn't finish any batch: The input file is too large to read.");
  });

  it("prefers the run's own error and exit code over everything else", () => {
    expect(noBatchReason({ ...quietRun, resultError: "stopped at the $1.00 safety limit", deniedTools: ["x"] })).toBe("stopped at the $1.00 safety limit");
    expect(noBatchReason({ ...quietRun, code: 1, stderr: "boom\nauth failed" })).toBe("Claude Code exited with code 1: auth failed");
    expect(noBatchReason(quietRun)).toBe("Claude didn't finish any batch");
  });
});

// Regression: Run waited on the repo sync and login check before the dashboard saw any job.
describe("EnrichRunner.start", () => {
  it("returns a running job before its preparation finishes", () => {
    const runner = new EnrichRunner();
    const job = runner.start("summaries", "/nonexistent", 1, { prepare: () => new Promise<void>(() => undefined) });
    expect(job.state).toBe("running");
    expect(runner.running).toBe(true);
  });

  it("ends the job with the preparation's error", async () => {
    const runner = new EnrichRunner();
    const job = runner.start("summaries", "/nonexistent", 1, { prepare: () => Promise.reject(new Error("Claude Code CLI (`claude`) is not installed or not on PATH.")) });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(job.state).toBe("error");
    expect(job.error).toBe("Claude Code CLI (`claude`) is not installed or not on PATH.");
  });
});

// Regression: `Edit(./...)` rules stopped matching writes under the repo in the server container, so every AI run's output was refused.
describe("editRule", () => {
  it("pins the rule to the absolute path under the project root", () => {
    expect(editRule("/data/repos/wpf002/gate_smart", ".lens/intermediate/enrich-*.json")).toBe("Edit(//data/repos/wpf002/gate_smart/.lens/intermediate/enrich-*.json)");
    expect(editRule("/data/repos/a/b", "src/app.ts")).toBe("Edit(//data/repos/a/b/src/app.ts)");
  });
});
