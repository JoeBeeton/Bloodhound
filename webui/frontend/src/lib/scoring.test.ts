import { QueryClient } from "@tanstack/react-query";
import { describe, expect, it } from "vitest";
import { invalidateScoreQueries, latestScanRunId } from "./scoring";
import type { ScoreSnapshot } from "./types";

function snapshot(scanRunId: string | null): ScoreSnapshot {
  return {
    id: crypto.randomUUID(),
    scanRunId,
    computedAt: "2026-01-01T00:00:00Z",
    overallScore: 80,
    grade: "B",
    categoryScores: {} as ScoreSnapshot["categoryScores"],
    findingCounts: {} as ScoreSnapshot["findingCounts"],
    tier1OverallScore: null,
    tier1Grade: null,
    tier1CategoryScores: null,
  };
}

describe("latestScanRunId", () => {
  it("skips snapshots recomputed after a triage action (no scan run) and returns the newest scan's run", () => {
    expect(latestScanRunId([snapshot("run1"), snapshot("run2"), snapshot(null), snapshot(null)])).toBe("run2");
  });

  it("is the latest snapshot's run when that came from a scan", () => {
    expect(latestScanRunId([snapshot("run1"), snapshot(null), snapshot("run3")])).toBe("run3");
  });

  it("is undefined with no history or only triage snapshots", () => {
    expect(latestScanRunId(undefined)).toBeUndefined();
    expect(latestScanRunId([])).toBeUndefined();
    expect(latestScanRunId([snapshot(null)])).toBeUndefined();
  });
});

describe("invalidateScoreQueries", () => {
  it("invalidates every score-bearing query and nothing unrelated", async () => {
    const queryClient = new QueryClient();
    const scoreKeys = [
      ["target", "t1"],
      ["targets"],
      ["score-history", "t1"],
      ["dashboard"],
      ["compare", "t1", ""],
      ["portfolio", "p1"],
      ["portfolios"],
      ["portfolios-with-members"],
    ];
    for (const key of scoreKeys) queryClient.setQueryData(key, {});
    queryClient.setQueryData(["api-keys"], {});

    await invalidateScoreQueries(queryClient);

    for (const key of scoreKeys) {
      expect(queryClient.getQueryState(key)?.isInvalidated, key.join("/")).toBe(true);
    }
    expect(queryClient.getQueryState(["api-keys"])?.isInvalidated).toBe(false);
  });
});
