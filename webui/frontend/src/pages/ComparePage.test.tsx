import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useSearchParams } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../lib/apiClient";
import { ComparePage } from "./ComparePage";

vi.mock("../lib/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../lib/apiClient")>("../lib/apiClient");
  return { ...actual, apiFetch: vi.fn() };
});
vi.mock("../components/Shell", () => ({ Shell: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }));
// Recharts' ResponsiveContainer needs a real layout/ResizeObserver jsdom doesn't provide - these
// tests are about ComparePage's own URL-persisted selection state, not the chart's rendering, so
// stub it out the same way Shell/AdminSubNav get stubbed elsewhere in this suite.
vi.mock("../components/CompareTrendChart", () => ({
  CompareTrendChart: ({ series, mode }: { series: unknown[]; mode: string }) => (
    <div data-testid="chart" data-mode={mode}>
      {series.length} series
    </div>
  ),
}));

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}) {
  return { ok: init.ok ?? true, status: init.status ?? 200, json: async () => body } as Response;
}

function target(id: string, hostname: string, targetType: "OWN" | "COMPETITOR" = "OWN") {
  return { id, hostname, targetType, ownershipStatus: "UNAUTHORIZED", scanCadenceSeconds: 3600, isActive: true, notes: null };
}

function portfolio(id: string, name: string, memberTargetIds: string[]) {
  return { id, name, createdAt: "2026-01-01T00:00:00Z", blendedScore: 80, blendedGrade: "B", memberCount: memberTargetIds.length, unscoredMemberCount: 0, memberTargetIds };
}

let capturedUrl = "";

function renderAt(path: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route
            path="/compare"
            element={
              <>
                <ComparePage />
                <UrlSpy />
              </>
            }
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

// MemoryRouter's history is in-memory, not window.location - so observing the current URL means
// reading useSearchParams itself from a sibling element, rather than window.location.search.
function UrlSpy() {
  const [params] = useSearchParams();
  capturedUrl = params.toString();
  return null;
}

const mockedApiFetch = vi.mocked(apiFetch);

describe("ComparePage URL-persisted selection", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    capturedUrl = "";
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("defaults to selecting OWN targets when the URL has no targetIds param", async () => {
    mockedApiFetch.mockImplementation(async (url) => {
      if (url.toString().includes("/compare")) return jsonResponse([]);
      return jsonResponse([target("t1", "own.example.com", "OWN"), target("t2", "rival.example.com", "COMPETITOR")]);
    });

    renderAt("/compare");

    await screen.findByText("own.example.com");
    await waitFor(() => expect(screen.getByRole("button", { name: /own\.example\.com/ })).toHaveAttribute("aria-pressed", "true"));
    expect(screen.getByRole("button", { name: /rival\.example\.com/ })).toHaveAttribute("aria-pressed", "false");
  });

  it("an explicit targetIds param in the URL overrides the OWN-targets default", async () => {
    mockedApiFetch.mockImplementation(async (url) => {
      if (url.toString().includes("/compare")) return jsonResponse([]);
      return jsonResponse([target("t1", "own.example.com", "OWN"), target("t2", "rival.example.com", "COMPETITOR")]);
    });

    renderAt("/compare?targetIds=t2");

    await screen.findByText("rival.example.com");
    await waitFor(() => expect(screen.getByRole("button", { name: /rival\.example\.com/ })).toHaveAttribute("aria-pressed", "true"));
    expect(screen.getByRole("button", { name: /own\.example\.com/ })).toHaveAttribute("aria-pressed", "false");
  });

  it("toggling a target writes the new selection into the URL, so a reload reproduces it", async () => {
    const user = userEvent.setup();
    mockedApiFetch.mockImplementation(async (url) => {
      if (url.toString().includes("/compare")) return jsonResponse([]);
      return jsonResponse([target("t1", "own.example.com", "OWN"), target("t2", "rival.example.com", "COMPETITOR")]);
    });

    renderAt("/compare");
    await screen.findByText("rival.example.com");

    await user.click(screen.getByRole("button", { name: /rival\.example\.com/ }));

    await waitFor(() => expect(capturedUrl).toContain("targetIds=t1%2Ct2"));
  });

  it("sends the selected range to the server rather than filtering history in the browser", async () => {
    const user = userEvent.setup();
    mockedApiFetch.mockImplementation(async (url) => {
      if (url.toString().includes("/compare")) return jsonResponse([]);
      return jsonResponse([target("t1", "own.example.com", "OWN")]);
    });

    renderAt("/compare");
    await screen.findByText("own.example.com");
    await waitFor(() =>
      expect(mockedApiFetch.mock.calls.map(([u]) => u.toString())).toContainEqual(expect.stringMatching(/\/compare\?range=all&targetIds=t1/)),
    );

    await user.click(screen.getByRole("button", { name: "30d" }));

    await waitFor(() =>
      expect(mockedApiFetch.mock.calls.map(([u]) => u.toString())).toContainEqual(expect.stringMatching(/\/compare\?range=30d&targetIds=t1/)),
    );
  });

  it("switching to Full picture mode persists mode=full in the URL", async () => {
    const user = userEvent.setup();
    mockedApiFetch.mockImplementation(async (url) => {
      if (url.toString().includes("/compare")) return jsonResponse([]);
      return jsonResponse([target("t1", "own.example.com", "OWN")]);
    });

    renderAt("/compare");
    await screen.findByText("own.example.com");

    await user.click(screen.getByRole("button", { name: "Full picture" }));

    await waitFor(() => expect(capturedUrl).toContain("mode=full"));
    expect(screen.getByTestId("chart")).toHaveAttribute("data-mode", "full");
  });

  it("a portfolio defaults to selected, and its own members default to unselected", async () => {
    // A portfolio's blended line already represents its members - defaulting both the portfolio
    // AND its members on at once would double them up in the same chart/table for no reason.
    mockedApiFetch.mockImplementation(async (url) => {
      const u = url.toString();
      if (u.includes("/api/v1/compare")) return jsonResponse([]);
      if (u.includes("/api/v1/portfolios")) return jsonResponse([portfolio("p1", "Main portfolio", ["t1"])]);
      return jsonResponse([target("t1", "own.example.com", "OWN"), target("t2", "second.example.com", "OWN")]);
    });

    renderAt("/compare");

    await screen.findByText("own.example.com");
    await waitFor(() => expect(screen.getByRole("button", { name: "Main portfolio" })).toHaveAttribute("aria-pressed", "true"));
    // t1 is a member of the default-selected portfolio - excluded from the targets default.
    expect(screen.getByRole("button", { name: /own\.example\.com/ })).toHaveAttribute("aria-pressed", "false");
    // t2 belongs to no portfolio - keeps the ordinary OWN-targets default.
    expect(screen.getByRole("button", { name: /second\.example\.com/ })).toHaveAttribute("aria-pressed", "true");
  });

  it("Fair comparison is the default and does not add a mode param to the URL", async () => {
    mockedApiFetch.mockImplementation(async (url) => {
      if (url.toString().includes("/compare")) return jsonResponse([]);
      return jsonResponse([target("t1", "own.example.com", "OWN")]);
    });

    renderAt("/compare");
    await screen.findByText("own.example.com");

    expect(screen.getByRole("button", { name: "Fair comparison" })).toHaveAttribute("aria-pressed", "true");
    expect(capturedUrl).not.toContain("mode=");
  });

  it("the leaderboard shows each target's and portfolio's post-quantum readiness side by side", async () => {
    const latest = {
      id: "s1",
      scanRunId: "run-1",
      computedAt: "2026-01-01T00:00:00Z",
      overallScore: 80,
      grade: "B",
      categoryScores: {},
      findingCounts: {},
      tier1OverallScore: 80,
      tier1Grade: "B",
      tier1CategoryScores: null,
    };
    const series = (targetId: string, hostname: string, targetType: string, percent: number | null, checked: number) => ({
      targetId,
      hostname,
      targetType,
      points: [],
      latest,
      postQuantumReadinessPercent: percent,
      postQuantumCheckedHosts: checked,
    });
    mockedApiFetch.mockImplementation(async (url) => {
      const u = url.toString();
      if (u.includes("/compare"))
        return jsonResponse([
          series("t1", "own.example.com", "OWN", 67, 3),
          series("t2", "rival.example.com", "COMPETITOR", null, 0),
          series("t3", "flaky.example.com", "COMPETITOR", null, 2),
          // Pooled over its members' hosts by the server: 10 of 13 assessed, 2 UNKNOWN.
          series("p1", "Main portfolio", "PORTFOLIO", 77, 15),
          series("p2", "Empty portfolio", "PORTFOLIO", null, 0),
        ]);
      if (u.includes("/portfolios"))
        return jsonResponse([portfolio("p1", "Main portfolio", []), portfolio("p2", "Empty portfolio", [])]);
      return jsonResponse([
        target("t1", "own.example.com", "OWN"),
        target("t2", "rival.example.com", "COMPETITOR"),
        target("t3", "flaky.example.com", "COMPETITOR"),
      ]);
    });

    renderAt("/compare?view=leaderboard&targetIds=t1,t2,t3");

    expect(await screen.findByRole("columnheader", { name: "PQ readiness" })).toBeInTheDocument();
    const row = (hostname: string) => screen.getByRole("cell", { name: new RegExp(hostname.replace(/\./g, "\\.")) }).closest("tr")!;
    expect(row("own.example.com")).toHaveTextContent("67%");
    expect(row("own.example.com")).toHaveTextContent("(3 hosts)");
    expect(row("rival.example.com")).toHaveTextContent("Not scanned");
    // Checked, but nothing could be assessed - a dash, not 0%.
    expect(row("flaky.example.com")).toHaveTextContent("—");
    expect(row("flaky.example.com")).not.toHaveTextContent("0%");
    expect(row("flaky.example.com")).toHaveTextContent("(2 hosts)");
    // A portfolio renders exactly like a target.
    expect(row("Main portfolio")).toHaveTextContent("77%");
    expect(row("Main portfolio")).toHaveTextContent("(15 hosts)");
    expect(row("Empty portfolio")).toHaveTextContent("Not scanned");
  });
});
