import { GradeBadge } from "./GradeBadge";
import { readinessStyle } from "./PostQuantumReadinessPanel";
import { TargetTypeBadge } from "./TargetTypeBadge";
import type { CompareScoreMode } from "./CompareTrendChart";
import type { CompareSeries, Grade, ScoreSnapshot, TrendPoint } from "../lib/types";

interface Row {
  series: CompareSeries;
  score: number;
  grade: Grade;
  deltaSinceFirst: number | null;
}

function scoreAndGrade(mode: CompareScoreMode, snapshot: ScoreSnapshot) {
  if (mode === "tier1") {
    return {
      score: snapshot.tier1OverallScore ?? snapshot.overallScore,
      grade: snapshot.tier1Grade ?? snapshot.grade,
    };
  }
  return { score: snapshot.overallScore, grade: snapshot.grade };
}

function pointScore(mode: CompareScoreMode, point: TrendPoint) {
  return mode === "tier1" ? (point.tier1OverallScore ?? point.overallScore) : point.overallScore;
}

/** Score and grade are the latest snapshot's; "change" anchors on the first daily point in the
 * selected range, so it reads as "since the start of this window". */
function buildRows(series: CompareSeries[], mode: CompareScoreMode): Row[] {
  return series
    .flatMap((s) => (s.latest ? [{ s, latest: s.latest }] : []))
    .map(({ s, latest }) => {
      const { score, grade } = scoreAndGrade(mode, latest);
      return {
        series: s,
        score,
        grade,
        deltaSinceFirst: s.points.length > 1 ? score - pointScore(mode, s.points[0]) : null,
      };
    })
    .sort((a, b) => b.score - a.score);
}

/** The target's post-quantum readiness percentage plus how many hosts it rests on; a dash for a portfolio. */
function PostQuantumCell({ series }: { series: CompareSeries }) {
  const checked = series.postQuantumCheckedHosts;
  if (checked === null || checked === undefined) {
    return <span className="font-mono text-xs text-slate-500">—</span>;
  }
  if (checked === 0) {
    return <span className="font-mono text-xs text-slate-500">Not scanned</span>;
  }
  const percent = series.postQuantumReadinessPercent ?? null;
  return (
    <span className="font-mono text-xs">
      <span className={readinessStyle(percent)}>{percent === null ? "—" : `${percent}%`}</span>
      <span className="ml-1 text-slate-500">
        ({checked} host{checked === 1 ? "" : "s"})
      </span>
    </span>
  );
}

function DeltaBadge({ delta }: { delta: number | null }) {
  if (delta === null) {
    return <span className="font-mono text-xs text-slate-500">—</span>;
  }
  if (Math.abs(delta) < 0.5) {
    return <span className="font-mono text-xs text-slate-400">flat</span>;
  }
  const up = delta > 0;
  return (
    <span
      className={`font-mono text-xs ${up ? "text-neon-cyan" : "text-severity-critical"}`}
    >
      {up ? "▲" : "▼"} {Math.abs(delta).toFixed(0)}
    </span>
  );
}

/**
 * A straight ranked table - the plain alternative every chart on this page
 * needs (a bar/line chart is read by sighted users eyeballing geometry; a
 * table is the one view a screen reader and a quick skim both use
 * natively). Doubles as the most legible view once enough targets are
 * selected that the trend chart's legend and lines start overlapping -
 * ranking by score needs no decoding at all, unlike reading it off a dense
 * line chart.
 */
export function CompareLeaderboard({
  series,
  mode,
}: {
  series: CompareSeries[];
  mode: CompareScoreMode;
}) {
  if (series.length === 0) {
    return (
      <p className="font-mono text-sm text-slate-400">
        Select at least one target to compare.
      </p>
    );
  }
  const rows = buildRows(series, mode);
  if (rows.length === 0) {
    return (
      <p className="font-mono text-sm text-slate-400">
        No scan history yet for the selected targets — run a scan to start the
        trend.
      </p>
    );
  }

  return (
    <div className="w-full overflow-hidden rounded-lg border border-neon-cyan/20 bg-panel/60">
      <table className="w-full text-left font-mono text-sm">
        <thead>
          <tr className="border-b border-neon-cyan/20 text-xs uppercase tracking-widest text-slate-400">
            <th className="px-4 py-3 font-normal">Rank</th>
            <th className="px-4 py-3 font-normal">Target</th>
            <th className="px-4 py-3 font-normal">Grade</th>
            <th className="px-4 py-3 font-normal">Change</th>
            <th className="px-4 py-3 font-normal" title="Share of assessed TLS hosts offering hybrid post-quantum key exchange, last 14 days">
              PQ readiness
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr
              key={row.series.targetId}
              // A competitor-UX review (ShadowMap's own benchmark view ranks peers with "your
              // organization" visually picked out) found a plain ranked list left OWN targets no
              // more visible than any competitor's row once the list got long - a faint cyan wash
              // (not a border, which would compete with the row separators) now sets them apart
              // without needing a legend to explain it.
              className={`border-b border-neon-cyan/10 last:border-0 ${
                row.series.targetType === "OWN" ? "bg-neon-cyan/5" : ""
              }`}
            >
              <td className="px-4 py-3 text-slate-500">{i + 1}</td>
              <td className="px-4 py-3">
                <span className="text-slate-200">{row.series.hostname}</span>{" "}
                {row.series.targetType === "PORTFOLIO" ? (
                  <span className="rounded border border-neon-magenta/50 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-widest text-neon-magenta">
                    PORTFOLIO
                  </span>
                ) : (
                  <TargetTypeBadge targetType={row.series.targetType} />
                )}
              </td>
              <td className="px-4 py-3">
                <GradeBadge grade={row.grade} score={row.score} />
              </td>
              <td className="px-4 py-3">
                <DeltaBadge delta={row.deltaSinceFirst} />
              </td>
              <td className="px-4 py-3">
                <PostQuantumCell series={row.series} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
