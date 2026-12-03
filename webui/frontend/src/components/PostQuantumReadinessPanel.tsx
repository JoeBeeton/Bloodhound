import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../lib/apiClient";
import { ErrorState } from "./ErrorState";
import type { PostQuantumReadiness, PostQuantumStatus } from "../lib/types";

async function fetchPostQuantumReadiness(targetId: string): Promise<PostQuantumReadiness> {
  const res = await apiFetch(`/api/v1/targets/${targetId}/post-quantum-readiness`);
  if (!res.ok) throw new Error("Failed to load post-quantum readiness.");
  return res.json();
}

const STATUS_ORDER: PostQuantumStatus[] = ["NOT_SUPPORTED", "NO_TLS13", "UNKNOWN", "SUPPORTED"];

export const POST_QUANTUM_STATUS_LABELS: Record<PostQuantumStatus, string> = {
  SUPPORTED: "Supported",
  NOT_SUPPORTED: "Not supported",
  NO_TLS13: "No TLS 1.3",
  UNKNOWN: "Unknown",
};

/** Same cyan/amber/magenta "healthy → critical" language as TlsGradePanel. */
const STATUS_STYLES: Record<PostQuantumStatus, string> = {
  SUPPORTED: "text-neon-cyan",
  NOT_SUPPORTED: "text-severity-high",
  NO_TLS13: "text-neon-amber",
  UNKNOWN: "text-slate-400",
};

/** Headline color for a readiness percentage - also used by the Compare leaderboard's column. */
export function readinessStyle(percent: number | null): string {
  if (percent === null) return "text-slate-400";
  if (percent >= 80) return "text-neon-cyan";
  if (percent >= 40) return "text-neon-amber";
  return "text-severity-high";
}

type StatusFilter = PostQuantumStatus | "ALL";

/** The presentational half: one already-fetched readiness response. */
export function PostQuantumReadinessView({ data }: { data: PostQuantumReadiness }) {
  const [filter, setFilter] = useState<StatusFilter>("ALL");

  if (data.totalHosts === 0) {
    return (
      <p className="font-mono text-sm text-slate-400">
        Not scanned yet — no host has had its TLS key exchange checked in the last {data.windowDays} days. Run a scan
        to assess post-quantum readiness.
      </p>
    );
  }

  const counts: Record<PostQuantumStatus, number> = {
    SUPPORTED: data.supported,
    NOT_SUPPORTED: data.notSupported,
    NO_TLS13: data.noTls13,
    UNKNOWN: data.unknown,
  };
  const hosts = filter === "ALL" ? data.hosts : data.hosts.filter((h) => h.status === filter);

  return (
    <div className="rounded-lg border border-neon-cyan/20 bg-panel/60 p-4">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <span
          data-testid="pq-readiness-percent"
          className={`font-mono text-2xl font-bold ${readinessStyle(data.readinessPercent)}`}
        >
          {data.readinessPercent === null ? "—" : `${data.readinessPercent}%`}
        </span>
        <span className="font-mono text-xs uppercase tracking-widest text-slate-400">
          {data.readinessPercent === null
            ? "No host could be assessed yet — every checked host was inconclusive"
            : "of assessed hosts negotiate a hybrid post-quantum key exchange"}
        </span>
      </div>

      <dl className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {STATUS_ORDER.map((status) => (
          <div key={status} className="rounded border border-neon-cyan/10 px-3 py-2">
            <dt className="font-mono text-[10px] uppercase tracking-widest text-slate-500">
              {POST_QUANTUM_STATUS_LABELS[status]}
            </dt>
            <dd className={`font-mono text-lg ${STATUS_STYLES[status]}`}>{counts[status]}</dd>
          </div>
        ))}
      </dl>

      <p className="mb-3 font-mono text-[11px] leading-tight text-slate-500">
        Only hosts checked in the last {data.windowDays} days (since {new Date(data.cutoff).toLocaleDateString()}) are
        counted — scans rotate through a subset of subdomains each run. Unknown hosts are left out of the percentage.
      </p>

      <div className="border-t border-neon-cyan/10 pt-3">
        <div className="mb-2 flex items-center gap-2">
          <label htmlFor="pq-status-filter" className="font-mono text-xs uppercase tracking-widest text-slate-400">
            Status
          </label>
          <select
            id="pq-status-filter"
            value={filter}
            onChange={(e) => setFilter(e.target.value as StatusFilter)}
            className="select-cyber rounded border border-slate-700 bg-void px-2 py-1 font-mono text-xs text-slate-200 outline-none focus:border-neon-cyan"
          >
            <option value="ALL">All ({data.hosts.length})</option>
            {STATUS_ORDER.map((status) => (
              <option key={status} value={status}>
                {POST_QUANTUM_STATUS_LABELS[status]}
              </option>
            ))}
          </select>
        </div>
        {hosts.length === 0 ? (
          <p className="font-mono text-xs text-slate-500">No hosts with this status.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-neon-cyan/20 uppercase tracking-widest text-slate-400">
                  <th className="px-2 py-2 font-normal">Hostname</th>
                  <th className="px-2 py-2 font-normal">Status</th>
                  <th className="px-2 py-2 font-normal">Group</th>
                  <th className="px-2 py-2 font-normal">Last checked</th>
                </tr>
              </thead>
              <tbody>
                {hosts.map((host) => (
                  <tr key={host.hostname} className="border-b border-neon-cyan/10 last:border-0">
                    <td className="px-2 py-2 text-slate-200">{host.hostname}</td>
                    <td className={`px-2 py-2 ${STATUS_STYLES[host.status] ?? "text-slate-300"}`}>
                      {POST_QUANTUM_STATUS_LABELS[host.status] ?? host.status}
                    </td>
                    <td className="px-2 py-2 text-slate-300">{host.group ?? "—"}</td>
                    <td className="px-2 py-2 text-slate-500">{new Date(host.checkedAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data.hostsTruncated && (
          <p className="mt-2 font-mono text-[11px] text-slate-500">
            Showing the first {data.hostLimit} of {data.totalHosts} hosts; the counts above cover all of them.
          </p>
        )}
      </div>
    </div>
  );
}

/** A target's post-quantum readiness: share of recently checked TLS hosts offering hybrid ML-KEM key exchange. */
export function PostQuantumReadinessPanel({ targetId }: { targetId: string }) {
  const query = useQuery({
    queryKey: ["post-quantum-readiness", targetId],
    queryFn: () => fetchPostQuantumReadiness(targetId),
  });

  if (query.isLoading) {
    return <p className="font-mono text-sm text-slate-400">Loading post-quantum readiness…</p>;
  }
  if (query.isError || !query.data) {
    return <ErrorState message="Failed to load post-quantum readiness." onRetry={() => query.refetch()} />;
  }
  return <PostQuantumReadinessView data={query.data} />;
}
