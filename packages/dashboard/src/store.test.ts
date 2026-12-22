import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useStore } from "./store";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

describe("watchAI", () => {
  const fetchMock = vi.fn<typeof fetch>();
  const running = { task: "summaries" as const, state: "running" as const, startedAt: 1 };

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", fetchMock);
    useStore.setState({ enrichJob: running });
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    fetchMock.mockReset();
  });

  it("keeps polling through failed requests and reports a run the restarted server lost", async () => {
    fetchMock
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(json({ error: "bad gateway" }, 502))
      .mockResolvedValueOnce(json({ state: "idle" }));
    useStore.getState().watchAI();
    await vi.advanceTimersByTimeAsync(1000);
    expect(useStore.getState().enrichJob).toEqual(running);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(useStore.getState().enrichJob).toEqual({ task: "summaries", state: "error", error: "Lens restarted and stopped this run. Start it again." });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("stops and asks for sign-in when the session is rejected", async () => {
    fetchMock.mockResolvedValue(json({}, 401));
    useStore.getState().watchAI();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(useStore.getState().status).toBe("unauthorized");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
