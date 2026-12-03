import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../lib/apiClient";
import type { PostQuantumReadiness } from "../lib/types";
import { PostQuantumReadinessPanel, PostQuantumReadinessView } from "./PostQuantumReadinessPanel";

vi.mock("../lib/apiClient", () => ({ apiFetch: vi.fn() }));
const mockedApiFetch = vi.mocked(apiFetch);

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}) {
  return { ok: init.ok ?? true, status: init.status ?? 200, json: async () => body } as Response;
}

function readiness(overrides: Partial<PostQuantumReadiness> = {}): PostQuantumReadiness {
  return {
    supported: 1,
    notSupported: 1,
    noTls13: 1,
    unknown: 1,
    totalHosts: 4,
    readinessPercent: 33,
    cutoff: "2026-11-19T12:00:00Z",
    windowDays: 14,
    hostLimit: 1000,
    hostsTruncated: false,
    hosts: [
      { hostname: "api.example.com", status: "NOT_SUPPORTED", group: null, checkedAt: "2026-12-02T10:00:00Z" },
      { hostname: "old.example.com", status: "NO_TLS13", group: null, checkedAt: "2026-12-02T10:00:00Z" },
      { hostname: "flaky.example.com", status: "UNKNOWN", group: null, checkedAt: "2026-12-02T10:00:00Z" },
      { hostname: "example.com", status: "SUPPORTED", group: "X25519MLKEM768", checkedAt: "2026-12-02T10:00:00Z" },
    ],
    ...overrides,
  };
}

function hostRows() {
  return screen.getAllByRole("row").slice(1);
}

describe("PostQuantumReadinessView", () => {
  it("shows the percentage as the headline, the four counts, the window note and every host", () => {
    render(<PostQuantumReadinessView data={readiness()} />);

    expect(screen.getByTestId("pq-readiness-percent")).toHaveTextContent("33%");
    for (const label of ["Supported", "Not supported", "No TLS 1.3", "Unknown"]) {
      const term = screen.getAllByText(label).find((el) => el.tagName === "DT")!;
      expect(term.nextElementSibling).toHaveTextContent("1");
    }
    expect(screen.getByText(/checked in the last 14 days/)).toBeInTheDocument();
    expect(hostRows()).toHaveLength(4);
    expect(hostRows()[0]).toHaveTextContent("api.example.com");
    expect(within(hostRows()[3]).getByText("X25519MLKEM768")).toBeInTheDocument();
  });

  it("the status filter narrows the host table", async () => {
    const user = userEvent.setup();
    render(<PostQuantumReadinessView data={readiness()} />);

    await user.selectOptions(screen.getByLabelText("Status"), "SUPPORTED");

    expect(hostRows()).toHaveLength(1);
    expect(hostRows()[0]).toHaveTextContent("example.com");

    await user.selectOptions(screen.getByLabelText("Status"), "ALL");
    expect(hostRows()).toHaveLength(4);
  });

  it("not scanned yet: an empty state instead of a 0% headline", () => {
    render(
      <PostQuantumReadinessView
        data={readiness({ supported: 0, notSupported: 0, noTls13: 0, unknown: 0, totalHosts: 0, readinessPercent: null, hosts: [] })}
      />,
    );

    expect(screen.getByText(/Not scanned yet/)).toBeInTheDocument();
    expect(screen.queryByTestId("pq-readiness-percent")).not.toBeInTheDocument();
  });

  it("null percentage (only inconclusive hosts): a dash and an explanation, not 0%", () => {
    render(
      <PostQuantumReadinessView
        data={readiness({
          supported: 0,
          notSupported: 0,
          noTls13: 0,
          unknown: 2,
          totalHosts: 2,
          readinessPercent: null,
          hosts: [
            { hostname: "a.example.com", status: "UNKNOWN", group: null, checkedAt: "2026-12-02T10:00:00Z" },
            { hostname: "b.example.com", status: "UNKNOWN", group: null, checkedAt: "2026-12-02T10:00:00Z" },
          ],
        })}
      />,
    );

    expect(screen.getByTestId("pq-readiness-percent")).toHaveTextContent("—");
    expect(screen.getByText(/No host could be assessed yet/)).toBeInTheDocument();
    expect(hostRows()).toHaveLength(2);
  });

  it("says when the host list was capped", () => {
    render(<PostQuantumReadinessView data={readiness({ totalHosts: 1500, hostsTruncated: true })} />);

    expect(screen.getByText(/Showing the first 1000 of 1500 hosts/)).toBeInTheDocument();
  });

  it("renders host data as text, never as markup", () => {
    render(
      <PostQuantumReadinessView
        data={readiness({
          hosts: [{ hostname: "<img src=x onerror=alert(1)>.example.com", status: "UNKNOWN", group: null, checkedAt: "2026-12-02T10:00:00Z" }],
        })}
      />,
    );

    expect(screen.getByText("<img src=x onerror=alert(1)>.example.com")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("PostQuantumReadinessPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  function renderPanel() {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    return render(
      <QueryClientProvider client={queryClient}>
        <PostQuantumReadinessPanel targetId="t1" />
      </QueryClientProvider>,
    );
  }

  it("fetches the target's readiness and renders it", async () => {
    mockedApiFetch.mockResolvedValue(jsonResponse(readiness()));

    renderPanel();

    expect(await screen.findByTestId("pq-readiness-percent")).toHaveTextContent("33%");
    expect(mockedApiFetch).toHaveBeenCalledWith("/api/v1/targets/t1/post-quantum-readiness");
  });

  it("shows an error state when the request fails", async () => {
    mockedApiFetch.mockResolvedValue(jsonResponse({}, { ok: false, status: 404 }));

    renderPanel();

    expect(await screen.findByText("Failed to load post-quantum readiness.")).toBeInTheDocument();
  });
});
