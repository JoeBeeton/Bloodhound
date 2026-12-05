import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AuthorizationPanel } from "../components/AuthorizationPanel";
import { BrandProtectionPanel } from "../components/BrandProtectionPanel";
import { CategoryBreakdown } from "../components/CategoryBreakdown";
import { ErrorState } from "../components/ErrorState";
import { FindingCard } from "../components/FindingCard";
import { dismissFinding, FindingDetailModal } from "../components/FindingDetailModal";
import { FindingDiffView } from "../components/FindingDiffView";
import { FindingsFilterBar, type FindingsFilterState } from "../components/FindingsFilterBar";
import { GradeBadge } from "../components/GradeBadge";
import { Modal } from "../components/Modal";
import { PostQuantumReadinessPanel } from "../components/PostQuantumReadinessPanel";
import { TechHostingPanel } from "../components/TechHostingPanel";
import { ScanRunDrilldown } from "../components/ScanRunDrilldown";
import { ScoreTrendChart } from "../components/ScoreTrendChart";
import { Shell } from "../components/Shell";
import { apiFetch, totalCountFromResponse } from "../lib/apiClient";
import { SCHEDULE_OPTIONS } from "../lib/schedule";
import { invalidateScoreQueries, latestScanRunId } from "../lib/scoring";
import type { Finding, FindingCategory, ScanRunDetail, Severity, ScoreSnapshot, Target, TargetType } from "../lib/types";
import { useAuth } from "../lib/useAuth";
import { usePageTitle } from "../lib/usePageTitle";
import { useUnsavedChangesWarning } from "../lib/useUnsavedChangesWarning";

/** Server-capped page of results plus the true match count (see X-Total-Count / totalCountFromResponse) - the count can exceed items.length when the server truncated a large result set. */
interface FindingsPage {
  items: Finding[];
  totalCount: number;
}

async function updateSchedule(targetId: string, scanCadenceSeconds: number): Promise<Target> {
  const res = await apiFetch(`/api/v1/targets/${targetId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scanCadenceSeconds }),
  });
  if (!res.ok) throw new Error("Failed to update schedule.");
  return res.json();
}

/**
 * A product review found targetType was set once at creation and never editable again - a
 * target mis-picked as WATCHLIST when it's actually OWN (which gates the "Deep scan" button and
 * /compare's default OWN-vs-competitors framing) had no fix short of the ADMIN-only, cascading
 * hard delete and recreating the target from scratch. See TargetRepository#updateTargetType for
 * why this is safe: purely a categorization label, completely independent of the target's
 * authorization_status (the actual Tier 2 security boundary).
 */
async function updateTargetType(targetId: string, targetType: TargetType): Promise<Target> {
  const res = await apiFetch(`/api/v1/targets/${targetId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targetType }),
  });
  if (!res.ok) throw new Error("Failed to update target type.");
  return res.json();
}

/** Matches UpdateTargetRequest's own @Size(max = 2000) server-side - enforced here too (via the textarea's maxLength) so a user hits the limit as they type, not as a rejected save after the fact. */
const NOTES_MAX_LENGTH = 2000;

/** notes always sent explicitly, blank included - see UpdateTargetRequest's own javadoc for why omitting the field (rather than sending "") would mean something different server-side (leave unchanged, not clear). */
async function updateNotes(targetId: string, notes: string): Promise<Target> {
  const res = await apiFetch(`/api/v1/targets/${targetId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ notes }),
  });
  if (!res.ok) throw new Error("Failed to save notes.");
  return res.json();
}

async function fetchTarget(id: string): Promise<Target> {
  const res = await apiFetch(`/api/v1/targets/${id}`);
  if (!res.ok) throw new Error("Failed to load target.");
  return res.json();
}

export function findingsFilterParams(filters: FindingsFilterState): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.severities.length > 0) params.set("severity", filters.severities.join(","));
  if (filters.categories.length > 0) params.set("category", filters.categories.join(","));
  // OPEN is the server's own default (FindingRepository#appendFilters) - only a non-default value
  // needs to be sent. Same bug FindingsPage's own orgFindingsFilterParams had (see its comment):
  // this only ever forwarded the literal string "RESOLVED", so once FindingsFilterBar gained its
  // third "Dismissed" toggle, clicking it here silently kept showing Open findings too.
  if (filters.status && filters.status !== "OPEN") params.set("status", filters.status);
  if (filters.search) params.set("search", filters.search);
  return params;
}

/** Same bug class findingsFilterParams above documents - reads the raw URL value back, defaulting to OPEN for anything unrecognized. */
export function parseStatusParam(value: string | null): FindingsFilterState["status"] {
  return value === "RESOLVED" || value === "DISMISSED" ? value : "OPEN";
}

async function fetchFindings(targetId: string, filters: FindingsFilterState): Promise<FindingsPage> {
  const params = findingsFilterParams(filters);
  params.set("limit", "500");
  const res = await apiFetch(`/api/v1/targets/${targetId}/findings?${params.toString()}`);
  if (!res.ok) throw new Error("Failed to load findings.");
  const items: Finding[] = await res.json();
  return { items, totalCount: totalCountFromResponse(res, items.length) };
}

/**
 * A plain `<a href>` pointed at the export endpoint can't work - it requires the bearer token
 * apiFetch attaches, which a bare link has no way to send (same constraint ScreenshotThumbnail
 * hit for images). So this fetches the CSV as a blob and drives the download through a
 * synthetic, immediately-revoked object URL instead. Respects the currently-applied
 * severity/category filters - exporting "everything currently visible", not always the
 * unfiltered full set.
 */
async function downloadFindingsCsv(targetId: string, filters: FindingsFilterState): Promise<void> {
  const params = findingsFilterParams(filters);
  const res = await apiFetch(`/api/v1/targets/${targetId}/findings/export?${params.toString()}`);
  if (!res.ok) throw new Error("Failed to export findings.");
  const blob = await res.blob();
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const filenameMatch = disposition.match(/filename="([^"]+)"/);
  const filename = filenameMatch ? filenameMatch[1] : "findings.csv";

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

interface BulkDismissOutcome {
  findingId: string;
  ok: boolean;
}

/**
 * A product review found triaging a scan with dozens of low-severity/false-positive findings
 * meant dismissing each one individually through FindingDetailModal, the same one-at-a-time gap
 * TargetsPage's own bulk-scan/bulk-remove actions already closed for targets. Same
 * Promise.allSettled-over-N-real-requests pattern as those two - reuses the exact single-finding
 * dismiss endpoint (see FindingDetailModal's own exported dismissFinding) rather than adding a
 * dedicated bulk backend endpoint, so one failure (e.g. a finding that resolved itself between
 * page load and the click) doesn't block the rest from dismissing.
 */
export async function triggerBulkDismiss(findingIds: string[]): Promise<BulkDismissOutcome[]> {
  const results = await Promise.allSettled(findingIds.map((id) => dismissFinding(id)));
  return results.map((r, i) => ({ findingId: findingIds[i], ok: r.status === "fulfilled" }));
}

/** A 409 means TargetController's own in-flight check rejected this - a real, expected outcome
 * (a cadence-scheduled scan already running, or a near-simultaneous second click) worth telling
 * the user apart from an actual failure, not a generic error. */
async function triggerScan(targetId: string): Promise<{ id: string }> {
  const res = await apiFetch(`/api/v1/targets/${targetId}/scan`, { method: "POST" });
  if (!res.ok) throw new Error(res.status === 409 ? "A scan is already running for this target." : "Failed to start scan.");
  return res.json();
}

async function triggerDeepScan(targetId: string): Promise<{ id: string }> {
  const res = await apiFetch(`/api/v1/targets/${targetId}/scan/deep`, { method: "POST" });
  if (!res.ok) throw new Error(res.status === 409 ? "A scan is already running for this target." : "Failed to start deep scan.");
  return res.json();
}

async function fetchRun(runId: string): Promise<ScanRunDetail> {
  const res = await apiFetch(`/api/v1/runs/${runId}`);
  if (!res.ok) throw new Error("Failed to load scan run.");
  return res.json();
}

async function fetchSubdomainCount(targetId: string): Promise<number> {
  // Only the count is needed here (the full list lives on SubdomainsPage) - limit=1 avoids
  // pulling a real page of rows just to throw them away. The list endpoint caps its own body at
  // DEFAULT_LIMIT (200) regardless of what's asked for beyond MAX_LIMIT, and carries the real
  // total in X-Total-Count specifically so a caller like this one doesn't have to fetch
  // everything to know how many there are - found live against americanexpress.com (59,192
  // subdomains): the old `.length` of a 200-row response was displayed as the total everywhere
  // on this page, instead of reading that header.
  const res = await apiFetch(`/api/v1/targets/${targetId}/subdomains?limit=1`);
  if (!res.ok) throw new Error("Failed to load subdomains.");
  const items: unknown[] = await res.json();
  return totalCountFromResponse(res, items.length);
}

async function fetchScoreHistory(targetId: string): Promise<ScoreSnapshot[]> {
  const res = await apiFetch(`/api/v1/targets/${targetId}/score/history`);
  if (!res.ok) throw new Error("Failed to load score history.");
  return res.json();
}

// A single target can legitimately carry hundreds of findings/subdomains
// (e.g. a large real domain's subdomain enumeration) - rendering all of them
// unbounded turns the page into a multi-thousand-pixel scroll (found via
// Milestone 9's real screenshot review: 24,800px tall against real data).
// Cap the initial render and let the analyst expand on demand.
const DISPLAY_CAP = 25;

/** Quick-jump nav for this page - it's the longest single-column screen in the app (Tier 2
 * authorization -> posture -> tech -> findings -> brand protection -> subdomains -> diff, each
 * its own fetch/section), so a sticky in-page nav is a genuine navigation aid, not decoration. */
const SECTIONS: { id: string; label: string }[] = [
  { id: "authorization", label: "Authorization" },
  { id: "posture", label: "Posture" },
  { id: "tech", label: "Tech & Hosting" },
  { id: "post-quantum", label: "Post-quantum" },
  { id: "findings", label: "Findings" },
  { id: "brand", label: "Brand" },
  { id: "subdomains", label: "Subdomains" },
  { id: "diff", label: "Diff" },
];

// Mirrors ScanRunService's TIER1_SUBDOMAIN_CAP / TIER2_SUBDOMAIN_CAP on
// central-server - purely informational text here, the real caps are
// enforced server-side when building each scan's job payload.
const TIER1_SUBDOMAIN_CAP = 40;
const TIER2_SUBDOMAIN_CAP = 15;

function ShowMoreToggle({
  fetchedCount,
  totalCount,
  expanded,
  onToggle,
}: {
  /** How many rows are actually available client-side to expand into - may be less than totalCount if the server capped the response (see FindingController's X-Total-Count). */
  fetchedCount: number;
  totalCount: number;
  expanded: boolean;
  onToggle: () => void;
}) {
  if (fetchedCount <= DISPLAY_CAP) return null;
  const truncated = totalCount > fetchedCount;
  return (
    <div className="mt-3">
      <button
        onClick={onToggle}
        className="font-mono text-xs uppercase tracking-widest text-neon-cyan transition hover:text-neon-cyan/70"
      >
        {expanded ? "Show fewer ▴" : `Show all ${fetchedCount} ▾`}
      </button>
      {truncated && expanded && (
        <p className="mt-1 font-mono text-[11px] text-slate-500">
          Showing {fetchedCount} of {totalCount} total — narrow with filters above to see more.
        </p>
      )}
    </div>
  );
}

/**
 * A product review found no way to leave context on a target beyond the bare hostname and
 * OWN/COMPETITOR/WATCHLIST type - which environment it is, who owns it, why it's being tracked,
 * all lived in someone's head or a separate doc. Click-to-edit rather than always-editable: most
 * views of this page are someone checking on a target, not annotating one, so a read view that
 * doesn't invite accidental edits (and doesn't need its own explicit "not editing" state) is the
 * better default.
 */
export function TargetNotes({ targetId, notes }: { targetId: string; notes: string | null }) {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(notes ?? "");
  // A note lives only in whoever's typing it's head - unlike a re-copyable webhook URL or a
  // certificate that still exists in some IdP's admin console, an in-progress note has no source
  // to go back to if it's lost to a stray tab close or refresh mid-edit. Only warns while the
  // draft actually differs from the last-saved value, same derivation AdminSsoPage's own warning
  // uses - Cancel or a successful save both naturally clear it.
  useUnsavedChangesWarning(editing && draft !== (notes ?? ""));

  const saveMutation = useMutation({
    mutationFn: (text: string) => updateNotes(targetId, text),
    onSuccess: () => {
      setEditing(false);
      queryClient.invalidateQueries({ queryKey: ["target", targetId] });
    },
  });

  if (editing) {
    return (
      <div className="mb-6 rounded-lg border border-neon-cyan/20 bg-panel/60 p-4">
        <label htmlFor="target-notes" className="mb-1 block font-mono text-xs uppercase tracking-widest text-slate-400">
          Notes
        </label>
        <textarea
          id="target-notes"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          autoFocus
          rows={3}
          maxLength={NOTES_MAX_LENGTH}
          placeholder="Which environment is this? Who owns it? Why is it being tracked?"
          className="w-full rounded border border-slate-700 bg-void px-3 py-2 font-mono text-sm text-slate-200 outline-none focus:border-neon-cyan"
        />
        <p
          className={`mt-1 text-right font-mono text-[10px] ${
            draft.length >= NOTES_MAX_LENGTH ? "text-neon-amber" : "text-muted"
          }`}
        >
          {draft.length} / {NOTES_MAX_LENGTH}
        </p>
        {saveMutation.isError && (
          <p role="alert" className="mt-1 font-mono text-xs text-severity-critical">
            Failed to save notes.
          </p>
        )}
        <div className="mt-2 flex gap-2">
          <button
            onClick={() => saveMutation.mutate(draft)}
            disabled={saveMutation.isPending}
            className="rounded bg-neon-cyan/90 px-3 py-1.5 font-mono text-xs font-bold uppercase tracking-widest text-void transition hover:bg-neon-cyan disabled:opacity-50"
          >
            {saveMutation.isPending ? "Saving…" : "Save"}
          </button>
          <button
            onClick={() => {
              setDraft(notes ?? "");
              setEditing(false);
            }}
            disabled={saveMutation.isPending}
            className="rounded border border-slate-700 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-slate-300 hover:border-slate-500"
          >
            Cancel
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="mb-6 rounded-lg border border-neon-cyan/10 bg-panel/40 p-4">
      <div className="flex items-start justify-between gap-3">
        <p className="whitespace-pre-wrap font-mono text-sm text-slate-300">
          {notes || <span className="text-slate-500">No notes yet.</span>}
        </p>
        <button
          onClick={() => {
            setDraft(notes ?? "");
            setEditing(true);
          }}
          className="shrink-0 font-mono text-[11px] uppercase tracking-widest text-neon-cyan hover:underline"
        >
          {notes ? "Edit" : "Add notes"}
        </button>
      </div>
    </div>
  );
}

export function TargetDetailPage() {
  const { id } = useParams<{ id: string }>();
  const targetId = id!;
  const queryClient = useQueryClient();

  const [searchParams, setSearchParams] = useSearchParams();
  const filters: FindingsFilterState = {
    severities: (searchParams.get("severity")?.split(",").filter(Boolean) ?? []) as Severity[],
    categories: (searchParams.get("category")?.split(",").filter(Boolean) ?? []) as FindingCategory[],
    status: parseStatusParam(searchParams.get("status")),
    search: searchParams.get("search") ?? undefined,
  };
  const setFilters = (next: FindingsFilterState) => {
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        next.severities.length > 0 ? params.set("severity", next.severities.join(",")) : params.delete("severity");
        next.categories.length > 0 ? params.set("category", next.categories.join(",")) : params.delete("category");
        next.status && next.status !== "OPEN" ? params.set("status", next.status) : params.delete("status");
        next.search ? params.set("search", next.search) : params.delete("search");
        return params;
      },
      { replace: true },
    );
  };

  const targetQuery = useQuery({ queryKey: ["target", targetId], queryFn: () => fetchTarget(targetId) });
  usePageTitle(targetQuery.data?.hostname);
  const findingsQuery = useQuery({
    queryKey: ["findings", targetId, filters],
    queryFn: () => fetchFindings(targetId, filters),
  });
  const subdomainsQuery = useQuery({
    queryKey: ["subdomain-count", targetId],
    queryFn: () => fetchSubdomainCount(targetId),
  });
  const subdomainCount = subdomainsQuery.data ?? 0;
  const scoreHistoryQuery = useQuery({
    queryKey: ["score-history", targetId],
    queryFn: () => fetchScoreHistory(targetId),
  });

  const [activeRunId, setActiveRunId] = useState<string | undefined>(undefined);
  const runQuery = useQuery({
    queryKey: ["run", activeRunId],
    queryFn: () => fetchRun(activeRunId!),
    enabled: !!activeRunId,
    refetchInterval: (query) => (query.state.data?.status === "RUNNING" ? 2000 : false),
  });

  const scanNow = useMutation({
    mutationFn: () => triggerScan(targetId),
    onSuccess: (run) => setActiveRunId(run.id),
  });

  const deepScanNow = useMutation({
    mutationFn: () => triggerDeepScan(targetId),
    onSuccess: (run) => setActiveRunId(run.id),
  });

  const updateScheduleMutation = useMutation({
    mutationFn: (scanCadenceSeconds: number) => updateSchedule(targetId, scanCadenceSeconds),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["target", targetId] }),
  });

  const updateTargetTypeMutation = useMutation({
    mutationFn: (targetType: TargetType) => updateTargetType(targetId, targetType),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["target", targetId] }),
  });

  const exportCsvMutation = useMutation({
    mutationFn: () => downloadFindingsCsv(targetId, filters),
  });

  // Once a run completes, findings/subdomains/score are all stale - refresh them.
  useEffect(() => {
    if (runQuery.data?.status && runQuery.data.status !== "RUNNING" && activeRunId === runQuery.data.id) {
      queryClient.invalidateQueries({ queryKey: ["findings", targetId] });
      queryClient.invalidateQueries({ queryKey: ["subdomains", targetId] });
      queryClient.invalidateQueries({ queryKey: ["score-history", targetId] });
      queryClient.invalidateQueries({ queryKey: ["target", targetId] });
      queryClient.invalidateQueries({ queryKey: ["diff", targetId] });
      queryClient.invalidateQueries({ queryKey: ["post-quantum-readiness", targetId] });
    }
  }, [runQuery.data?.status, runQuery.data?.id, activeRunId, targetId, queryClient]);

  const status = runQuery.data?.status;
  const target = targetQuery.data;

  const [findingsExpanded, setFindingsExpanded] = useState(false);
  const [sortByScoreImpact, setSortByScoreImpact] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [selectedFindingIds, setSelectedFindingIds] = useState<Set<string>>(new Set());
  const [pendingBulkDismiss, setPendingBulkDismiss] = useState<Finding[] | null>(null);
  const [bulkDismissSummary, setBulkDismissSummary] = useState<{ dismissed: number; failed: number } | null>(null);
  const { user } = useAuth();
  // Same ADMIN/ANALYST gate FindingDetailModal's own single-dismiss button already uses -
  // ROLE_VIEWER can read findings but never mutate them.
  const canDismissFindings = user?.role === "ADMIN" || user?.role === "ANALYST";

  const bulkDismiss = useMutation({
    mutationFn: triggerBulkDismiss,
    onSuccess: (outcomes) => {
      const dismissed = outcomes.filter((o) => o.ok).length;
      const failed = outcomes.length - dismissed;
      setBulkDismissSummary({ dismissed, failed });
      setPendingBulkDismiss(null);
      setSelectedFindingIds(new Set());
      queryClient.invalidateQueries({ queryKey: ["findings", targetId] });
      // Every dismiss request has returned by now, and the backend recomputes the score within
      // those requests, so the refetched score includes the whole batch.
      invalidateScoreQueries(queryClient);
    },
  });
  // Server-ordered by severity by default; "sort by score impact" answers the
  // actual question this feature exists for - "what should I fix first for the
  // biggest score improvement" - findings that don't affect the score (null/NaN
  // delta) sink to the bottom rather than interleaving confusingly with real deltas.
  const sortedFindings = sortByScoreImpact
    ? findingsQuery.data?.items
        .slice()
        .sort((a, b) => (b.scoreImpact?.overallScoreDelta ?? -1) - (a.scoreImpact?.overallScoreDelta ?? -1))
    : findingsQuery.data?.items;
  const visibleFindings = findingsExpanded ? sortedFindings : sortedFindings?.slice(0, DISPLAY_CAP);

  return (
    <Shell>
      <div className="w-full max-w-3xl text-left">
        <div className="mb-6 flex items-center justify-between">
          <div>
            <p className="font-mono text-sm uppercase tracking-[0.3em] text-neon-magenta">Target</p>
            <h1 className="font-display text-2xl font-bold text-neon-cyan">{target?.hostname ?? "…"}</h1>
            {target && (
              <div className="mt-1 flex items-center gap-3">
                <div className="flex items-center gap-1.5">
                  <label htmlFor="target-type" className="sr-only">
                    Target type
                  </label>
                  <select
                    id="target-type"
                    value={target.targetType}
                    disabled={updateTargetTypeMutation.isPending}
                    onChange={(e) => updateTargetTypeMutation.mutate(e.target.value as TargetType)}
                    className="select-cyber rounded border border-transparent bg-transparent px-0 font-mono text-xs uppercase tracking-widest text-slate-400 outline-none hover:border-slate-700 focus:border-neon-cyan disabled:opacity-40"
                  >
                    <option value="OWN">OWN</option>
                    <option value="COMPETITOR">COMPETITOR</option>
                    <option value="WATCHLIST">WATCHLIST</option>
                  </select>
                  <span className="font-mono text-xs uppercase tracking-widest text-slate-400">
                    · {target.isActive ? "active" : "paused"}
                  </span>
                </div>
                <GradeBadge grade={target.grade} score={target.overallScore} />
                {target.tier1OverallScore !== null && (
                  <span className="flex items-center gap-1 opacity-70" title="Tier 1 only — excludes findings from authorized deep scans, which only run on this domain and not on competitors. This is the score used for fair /compare comparisons.">
                    <span className="font-mono text-[10px] uppercase tracking-widest text-slate-500">fair:</span>
                    <GradeBadge grade={target.tier1Grade} score={target.tier1OverallScore} />
                  </span>
                )}
              </div>
            )}
          </div>
          <Link to="/targets" className="font-mono text-xs uppercase tracking-widest text-slate-400 hover:text-neon-cyan">
            ← Targets
          </Link>
        </div>
        {updateTargetTypeMutation.isError && (
          <p role="alert" className="mb-2 font-mono text-xs text-severity-critical">
            Failed to update target type. Try again.
          </p>
        )}

        {target && <TargetNotes targetId={targetId} notes={target.notes} />}

        {target && (
          <nav className="sticky top-0 z-10 mb-8 flex flex-wrap gap-x-5 gap-y-1 border-b border-neon-cyan/10 bg-void/90 py-2 backdrop-blur-sm">
            {SECTIONS.map((s) => (
              <a
                key={s.id}
                href={`#${s.id}`}
                className="font-mono text-[11px] uppercase tracking-widest text-slate-500 transition hover:text-neon-cyan"
              >
                {s.label}
              </a>
            ))}
          </nav>
        )}

        <div className="mb-8 flex flex-col gap-3 rounded-lg border border-neon-cyan/20 bg-panel/80 p-4">
          <div className="flex items-center gap-4">
            {status && (
              <span
                className={`font-mono text-xs uppercase tracking-widest ${
                  status === "RUNNING"
                    ? "animate-pulse text-neon-amber"
                    : status === "COMPLETE"
                      ? "text-neon-cyan"
                      : "text-severity-critical"
                }`}
              >
                {status.replace("_", " ")}
              </span>
            )}
            <span
              title={`Scans ${target?.hostname ?? "the root domain"} plus ${Math.min(
                subdomainCount,
                TIER1_SUBDOMAIN_CAP,
              )} known subdomain(s)${subdomainCount > TIER1_SUBDOMAIN_CAP ? ` (of ${subdomainCount} discovered)` : ""}.`}
            >
              <button
                onClick={() => scanNow.mutate()}
                disabled={scanNow.isPending || status === "RUNNING"}
                className="rounded border border-neon-cyan/40 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-neon-cyan transition hover:bg-neon-cyan/10 disabled:opacity-40"
              >
                {status === "RUNNING" ? "Scanning…" : "Scan now"}
              </button>
            </span>
            <span
              title={
                target?.authorizationStatus !== "AUTHORIZED"
                  ? "Authorize this target below before running a Tier 2 deep scan."
                  : `Deep-scans ${target?.hostname ?? "the root domain"} plus up to ${Math.min(
                      subdomainCount,
                      TIER2_SUBDOMAIN_CAP,
                    )} of ${subdomainCount} known subdomain(s), sequentially, within an overall time budget.`
              }
            >
              <button
                onClick={() => deepScanNow.mutate()}
                disabled={deepScanNow.isPending || status === "RUNNING" || target?.authorizationStatus !== "AUTHORIZED"}
                className="rounded border border-neon-amber/40 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-neon-amber transition hover:bg-neon-amber/10 disabled:opacity-30"
              >
                {status === "RUNNING" ? "Scanning…" : "Deep scan (Tier 2)"}
              </button>
            </span>
          </div>
          <p className="font-mono text-xs text-slate-400">
            Scans cover {target?.hostname ?? "the root domain"} and up to {TIER1_SUBDOMAIN_CAP} known subdomains
            (deep scans: up to {TIER2_SUBDOMAIN_CAP}, scanned sequentially within a time budget)
            {subdomainCount > 0 ? ` — ${subdomainCount} currently discovered.` : "."}
          </p>
          {/* Neither mutation ever surfaced a failure before - a 409 ("already running", see
              TargetController#requireNoRunInFlight) is a real, expected outcome, not something
              that should fail silently. */}
          {(scanNow.isError || deepScanNow.isError) && (
            <p className="mt-1 font-mono text-xs text-severity-critical">
              {((scanNow.error ?? deepScanNow.error) as Error).message}
            </p>
          )}
          {runQuery.data && status !== "RUNNING" && <ScanRunDrilldown run={runQuery.data} />}
        </div>

        {target && (
          <div className="mb-8 flex flex-wrap items-center gap-3 rounded-lg border border-neon-cyan/10 bg-panel/60 px-4 py-3">
            <label htmlFor="scan-schedule" className="font-mono text-xs uppercase tracking-widest text-slate-400">
              Scan schedule
            </label>
            <select
              id="scan-schedule"
              value={target.scanCadenceSeconds}
              disabled={updateScheduleMutation.isPending}
              onChange={(e) => updateScheduleMutation.mutate(Number(e.target.value))}
              className="select-cyber rounded border border-slate-700 bg-void px-2 py-1 font-mono text-xs text-slate-200 outline-none focus:border-neon-cyan disabled:opacity-40"
            >
              {SCHEDULE_OPTIONS.map((opt) => (
                <option key={opt.seconds} value={opt.seconds}>
                  {opt.label}
                </option>
              ))}
            </select>
            <span className="font-mono text-xs text-slate-500">
              Next scheduled scan: {new Date(target.nextScanAt).toLocaleString()}
            </span>
            {updateScheduleMutation.isError && (
              <p role="alert" className="w-full font-mono text-xs text-severity-critical">
                Failed to update scan schedule. Try again.
              </p>
            )}
          </div>
        )}

        <h2 id="authorization" className="mb-3 scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
          Tier 2 authorization
        </h2>
        <div className="mb-10">
          <AuthorizationPanel targetId={targetId} />
        </div>

        <h2 id="posture" className="mb-3 scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
          Security posture
        </h2>
        <div className="mb-10 grid gap-4 sm:grid-cols-2">
          <CategoryBreakdown categoryScores={scoreHistoryQuery.data?.at(-1)?.categoryScores} />
          <ScoreTrendChart history={scoreHistoryQuery.data} />
        </div>

        <h2 id="tech" className="mb-3 scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
          Technology &amp; hosting
        </h2>
        <div className="mb-10">
          <TechHostingPanel targetId={targetId} rootHostname={target?.hostname} />
        </div>

        <h2 id="post-quantum" className="mb-3 scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
          Post-quantum readiness
        </h2>
        <div className="mb-10">
          <PostQuantumReadinessPanel targetId={targetId} />
        </div>

        <div className="mb-3 flex items-center justify-between gap-3">
          <h2 id="findings" className="scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
            {filters.status === "RESOLVED" ? "Resolved findings" : filters.status === "DISMISSED" ? "Dismissed findings" : "Open findings"}{" "}
            {findingsQuery.data ? `(${findingsQuery.data.totalCount})` : ""}
          </h2>
          <div className="flex items-center gap-3">
            {findingsQuery.data && findingsQuery.data.totalCount > 0 && (
              <button
                onClick={() => exportCsvMutation.mutate()}
                disabled={exportCsvMutation.isPending}
                className="font-mono text-[10px] uppercase tracking-widest text-slate-400 transition hover:text-neon-cyan disabled:opacity-50"
                title="Export the currently filtered findings as CSV"
              >
                {exportCsvMutation.isPending ? "Exporting…" : "Export CSV ↓"}
              </button>
            )}
            {findingsQuery.data && findingsQuery.data.items.length > 1 && filters.status === "OPEN" && (
              <button
                onClick={() => setSortByScoreImpact((v) => !v)}
                className="font-mono text-[10px] uppercase tracking-widest text-slate-400 transition hover:text-neon-cyan"
              >
                Sort: {sortByScoreImpact ? "Score impact ▾" : "Severity ▾"}
              </button>
            )}
          </div>
        </div>
        {exportCsvMutation.isError && (
          <p role="alert" className="mb-2 font-mono text-xs text-severity-critical">
            Failed to export findings. Try again.
          </p>
        )}

        <FindingsFilterBar value={filters} onChange={setFilters} resultCount={findingsQuery.data?.totalCount} />

        {findingsQuery.isLoading && <p className="font-mono text-sm text-slate-400">Loading findings…</p>}
        {findingsQuery.isError && (
          <ErrorState message="Failed to load findings." onRetry={() => findingsQuery.refetch()} />
        )}
        {findingsQuery.data?.totalCount === 0 && (
          <p className="font-mono text-sm text-slate-400">
            {filters.severities.length > 0 || filters.categories.length > 0 || filters.search
              ? "No findings match the selected filters."
              : filters.status === "RESOLVED"
                ? "Nothing resolved yet."
                : filters.status === "DISMISSED"
                  ? "Nothing dismissed yet."
                  : "No open findings — run a scan to check this target."}
          </p>
        )}

        {bulkDismissSummary && (
          <p
            className="mb-3 flex items-center justify-between gap-3 rounded border border-neon-cyan/20 bg-panel/40 px-3 py-2 font-mono text-xs text-neon-cyan"
            role="status"
          >
            <span>
              Dismissed {bulkDismissSummary.dismissed} finding{bulkDismissSummary.dismissed === 1 ? "" : "s"}
              {bulkDismissSummary.failed > 0 && (
                <span className="text-severity-critical"> · {bulkDismissSummary.failed} failed</span>
              )}
              .
            </span>
            <button onClick={() => setBulkDismissSummary(null)} className="text-slate-500 hover:text-slate-300">
              ✕
            </button>
          </p>
        )}

        {/* Bulk dismiss only makes sense on the Open view - Resolved/Dismissed findings aren't
            eligible (dismiss() itself only transitions from OPEN, see FindingRepository's own
            javadoc), so selection would just be a dead end on those two filter views. */}
        {canDismissFindings && filters.status === "OPEN" && visibleFindings && visibleFindings.length > 1 && (
          <div className="mb-3 flex items-center justify-between gap-3 rounded-lg border border-neon-cyan/10 bg-panel/40 px-4 py-2">
            <label className="flex items-center gap-2 font-mono text-xs text-slate-300">
              <input
                type="checkbox"
                className="checkbox-cyber"
                checked={visibleFindings.every((f) => selectedFindingIds.has(f.id))}
                onChange={() =>
                  setSelectedFindingIds((prev) =>
                    visibleFindings.every((f) => prev.has(f.id)) ? new Set() : new Set(visibleFindings.map((f) => f.id)),
                  )
                }
                aria-label="Select all visible findings"
              />
              {selectedFindingIds.size > 0 ? `${selectedFindingIds.size} selected` : "Select all"}
            </label>
            {selectedFindingIds.size > 0 && (
              <div className="flex items-center gap-3">
                <button
                  onClick={() => setSelectedFindingIds(new Set())}
                  className="font-mono text-xs uppercase tracking-widest text-slate-400 hover:text-slate-200"
                >
                  Clear
                </button>
                <button
                  onClick={() =>
                    setPendingBulkDismiss(visibleFindings.filter((f) => selectedFindingIds.has(f.id)))
                  }
                  className="rounded border border-slate-700 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-slate-400 transition hover:border-neon-cyan/50 hover:text-neon-cyan"
                >
                  Dismiss {selectedFindingIds.size} selected
                </button>
              </div>
            )}
          </div>
        )}

        <div className="flex flex-col gap-3">
          {visibleFindings?.map((finding) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              onSelect={() => setSelectedFinding(finding)}
              selectable={canDismissFindings && filters.status === "OPEN"}
              selected={selectedFindingIds.has(finding.id)}
              onToggleSelect={() =>
                setSelectedFindingIds((prev) => {
                  const next = new Set(prev);
                  next.has(finding.id) ? next.delete(finding.id) : next.add(finding.id);
                  return next;
                })
              }
            />
          ))}
        </div>
        {findingsQuery.data && (
          <ShowMoreToggle
            fetchedCount={findingsQuery.data.items.length}
            totalCount={findingsQuery.data.totalCount}
            expanded={findingsExpanded}
            onToggle={() => setFindingsExpanded((v) => !v)}
          />
        )}

        <h2 id="brand" className="mb-3 mt-10 scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
          Brand protection
        </h2>
        <div className="mb-10">
          <BrandProtectionPanel targetId={targetId} realDomainHostname={target?.hostname ?? ""} />
        </div>

        <div id="subdomains" className="mt-10 scroll-mt-14 flex items-center justify-between gap-3 rounded-lg border border-neon-cyan/20 bg-panel/60 p-4">
          <div>
            <h2 className="font-mono text-sm uppercase tracking-widest text-slate-400">
              Subdomains {subdomainsQuery.data !== undefined ? `(${subdomainsQuery.data})` : ""}
            </h2>
            <p className="mt-1 font-mono text-xs text-slate-500">
              Full list with fingerprint data and per-subdomain findings.
            </p>
          </div>
          <Link
            to={`/targets/${targetId}/subdomains`}
            className="shrink-0 rounded border border-neon-cyan/40 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-neon-cyan transition hover:bg-neon-cyan/10"
          >
            View subdomains →
          </Link>
        </div>

        <h2 id="diff" className="mb-3 mt-10 scroll-mt-14 font-mono text-sm uppercase tracking-widest text-slate-400">
          Compare with previous scan
        </h2>
        <FindingDiffView
          targetId={targetId}
          runId={latestScanRunId(scoreHistoryQuery.data)}
          onSelectFinding={setSelectedFinding}
        />
      </div>
      {selectedFinding && <FindingDetailModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />}
      {pendingBulkDismiss && (
        <Modal title="Dismiss findings" onClose={() => setPendingBulkDismiss(null)}>
          <p className="mb-3 text-sm text-slate-300">
            Dismiss these {pendingBulkDismiss.length} findings? Each stays dismissed - hidden from the Open view,
            skipped by future scan reconciliation - until you reopen it individually, even if a later scan still
            detects the same issue.
          </p>
          <ul className="mb-4 max-h-48 overflow-y-auto rounded border border-slate-700 bg-void px-3 py-2 font-mono text-xs text-slate-300">
            {pendingBulkDismiss.map((f) => (
              <li key={f.id} className="truncate py-0.5">
                {f.title} <span className="text-muted">· {f.affectedAsset}</span>
              </li>
            ))}
          </ul>
          {bulkDismiss.isError && (
            <p role="alert" className="mb-3 font-mono text-xs text-severity-critical">
              Failed to dismiss findings.
            </p>
          )}
          <div className="flex justify-end gap-3">
            <button
              onClick={() => setPendingBulkDismiss(null)}
              className="rounded border border-slate-700 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-slate-300 hover:border-slate-500"
            >
              Cancel
            </button>
            <button
              onClick={() => bulkDismiss.mutate(pendingBulkDismiss.map((f) => f.id))}
              disabled={bulkDismiss.isPending}
              className="rounded border border-neon-cyan/40 px-3 py-1.5 font-mono text-xs uppercase tracking-widest text-neon-cyan transition hover:bg-neon-cyan/10 disabled:opacity-40"
            >
              {bulkDismiss.isPending ? "Dismissing…" : `Dismiss ${pendingBulkDismiss.length}`}
            </button>
          </div>
        </Modal>
      )}
    </Shell>
  );
}
