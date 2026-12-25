import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertOctagon,
  Boxes,
  Radio,
  ScanLine,
  ShieldCheck,
  TrendingDown,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import type { DashboardSummary } from '../types/api';
import { EmptyState, ErrorState, Skeleton, StatusBadge } from '../components/ui/Primitives';
import { formatDateTime, humanizeLabel } from '../lib/format';

export default function DashboardPage() {
  const navigate = useNavigate();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['dashboard-summary'],
    queryFn: () => apiRequest<DashboardSummary>('/dashboard/summary'),
    refetchInterval: 30000,
  });

  const tierCards = useMemo(() => {
    if (!data) return [];
    return [
      { tier: 'P1', label: 'Critical / Active Exploit', value: data.tier_counts.P1, open: data.open_tier_counts.P1, accent: 'text-red-400 border-red-500/30 bg-red-500/10' },
      { tier: 'P2', label: 'High Risk', value: data.tier_counts.P2, open: data.open_tier_counts.P2, accent: 'text-orange-400 border-orange-500/30 bg-orange-500/10' },
      { tier: 'P3', label: 'Medium Risk', value: data.tier_counts.P3, open: data.open_tier_counts.P3, accent: 'text-amber-400 border-amber-500/30 bg-amber-500/10' },
      { tier: 'P4', label: 'Low / Backlog', value: data.tier_counts.P4, open: data.open_tier_counts.P4, accent: 'text-slate-400 border-slate-500/30 bg-slate-500/10' },
    ];
  }, [data]);

  if (isLoading) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="card p-5 space-y-3">
              <Skeleton className="h-4 w-24" />
              <Skeleton className="h-8 w-20" />
              <Skeleton className="h-3 w-36" />
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="card p-6 xl:col-span-2"><Skeleton className="h-64 w-full" /></div>
          <div className="card p-6"><Skeleton className="h-64 w-full" /></div>
        </div>
      </div>
    );
  }

  if (isError || !data) {
    return (
      <ErrorState
        message={error instanceof Error ? error.message : 'Failed to load dashboard metrics.'}
        onRetry={() => void refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* KPI row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="card p-5">
          <div className="flex items-center justify-between text-ink-muted text-xs font-medium">
            <span>Noise Reduction</span>
            <TrendingDown className="w-4 h-4 text-emerald-400" />
          </div>
          <p className="text-3xl font-bold text-ink mt-2">{data.kpis.noise_reduction_pct}%</p>
          <p className="text-xs text-ink-faint mt-1">
            {data.kpis.actionable_p1_p2} P1–P2 of {data.kpis.total_findings} total findings
          </p>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between text-ink-muted text-xs font-medium">
            <span>CISA KEV Matches</span>
            <AlertOctagon className="w-4 h-4 text-red-400" />
          </div>
          <p className="text-3xl font-bold text-ink mt-2">{data.kpis.kev_findings}</p>
          <p className="text-xs text-ink-faint mt-1">
            {data.kpis.kev_cache_count.toLocaleString()} CVEs cached locally
          </p>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between text-ink-muted text-xs font-medium">
            <span>Tracked Components</span>
            <Boxes className="w-4 h-4 text-cyan-400" />
          </div>
          <p className="text-3xl font-bold text-ink mt-2">
            {data.kpis.total_components.toLocaleString()}
          </p>
          <p className="text-xs text-ink-faint mt-1">
            Across {data.kpis.total_projects} active project(s)
          </p>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between text-ink-muted text-xs font-medium">
            <span>Completed Scans</span>
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
          </div>
          <p className="text-3xl font-bold text-ink mt-2">{data.kpis.total_scans}</p>
          <p className="text-xs text-ink-faint mt-1">
            <Link to="/scans/new" className="text-cyan-400 hover:underline">
              Launch a new scan →
            </Link>
          </p>
        </div>
      </div>

      {/* P1–P4 breakdown */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {tierCards.map((card) => (
          <Link
            key={card.tier}
            to={`/vulnerabilities?priority_tier=${card.tier}`}
            className={`card p-4 border transition hover:scale-[1.01] ${card.accent}`}
          >
            <div className="flex items-baseline justify-between">
              <span className="text-xs font-semibold uppercase tracking-wide">{card.tier}</span>
              <span className="text-xs opacity-80">{card.open} open</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-ink">{card.value}</p>
            <p className="text-xs text-ink-muted mt-0.5">{card.label}</p>
          </Link>
        ))}
      </div>

      {/* Noise-reduction chart + feed health */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="card p-5 xl:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-ink">Alert Fatigue Reduction by Scan</h2>
              <p className="text-xs text-ink-muted">
                Comparing raw vulnerability volume vs. prioritized P1–P2 findings
              </p>
            </div>
          </div>
          {data.noise_reduction_series.length === 0 ? (
            <EmptyState
              icon={ScanLine}
              title="No scans yet"
              description="Ingest an SBOM or lockfile to visualize how VulnPulse cuts raw alert noise into prioritized P1–P2 queues."
              actionLabel="Start First Scan"
              onAction={() => navigate('/scans/new')}
            />
          ) : (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.noise_reduction_series} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.18)" />
                  <XAxis dataKey="label" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                  <Bar dataKey="raw_findings" name="Raw Findings" fill="#475569" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="actionable_p1_p2" name="Actionable (P1–P2)" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card p-5 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-ink">Threat Feeds Health</h2>
            <Link to="/feeds" className="text-xs text-cyan-400 hover:underline">
              Manage →
            </Link>
          </div>
          <div className="space-y-3">
            {data.feed_health.map((feed) => (
              <div key={feed.feed_name} className="rounded-lg border border-line bg-surface-subtle p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-ink flex items-center gap-1.5">
                    <Radio className="w-3.5 h-3.5 text-cyan-400" />
                    {humanizeLabel(feed.feed_name)}
                  </span>
                  <StatusBadge status={feed.status} />
                </div>
                <p className="text-xs text-ink-muted mt-1.5">
                  Records: <strong className="text-ink">{feed.records_processed.toLocaleString()}</strong>
                </p>
                <p className="text-[11px] text-ink-faint mt-0.5">
                  Last run: {formatDateTime(feed.last_synced_at)}
                </p>
                {feed.error_message && (
                  <p className="text-[11px] text-amber-400 mt-1 line-clamp-2">{feed.error_message}</p>
                )}
              </div>
            ))}
          </div>

          <div className="pt-2 border-t border-line">
            <p className="text-xs font-semibold text-ink mb-2">Optional CLI Scanners</p>
            <div className="grid grid-cols-3 gap-2">
              {data.cli_scanners.map((sc) => (
                <div
                  key={sc.name}
                  className={`rounded-md border px-2 py-1.5 text-center text-[11px] font-medium ${
                    sc.available
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                      : 'border-line bg-surface-subtle text-ink-faint'
                  }`}
                >
                  {sc.name}
                  <div className="text-[10px] opacity-80">
                    {sc.available ? 'Ready' : 'Absent'}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Recent scans */}
      <div className="card overflow-hidden">
        <div className="px-5 py-4 border-b border-line flex items-center justify-between">
          <h2 className="text-sm font-semibold text-ink">Recent Scans</h2>
          <Link to="/scans/new" className="btn-secondary px-3 py-1.5 text-xs">
            New Scan
          </Link>
        </div>
        {data.recent_scans.length === 0 ? (
          <EmptyState
            icon={ScanLine}
            title="No scans recorded"
            description="Upload a CycloneDX JSON, SPDX JSON, package-lock.json, requirements.txt, or go.mod to begin."
            actionLabel="Go to Scan Wizard"
            onAction={() => navigate('/scans/new')}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-surface-subtle text-ink-muted text-xs uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-3 text-left">Scan</th>
                  <th className="px-4 py-3 text-left">Project</th>
                  <th className="px-4 py-3 text-left">Source</th>
                  <th className="px-4 py-3 text-left">Status</th>
                  <th className="px-4 py-3 text-right">Components</th>
                  <th className="px-4 py-3 text-right">Findings</th>
                  <th className="px-4 py-3 text-left">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.recent_scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-surface-subtle/60 transition">
                    <td className="px-4 py-3 font-mono text-xs text-ink">#{scan.id}</td>
                    <td className="px-4 py-3">
                      <Link
                        to={`/projects/${scan.project_id}`}
                        className="font-medium text-cyan-400 hover:underline"
                      >
                        {scan.project_name}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-xs text-ink-muted max-w-xs truncate">
                      {scan.source_ref}
                    </td>
                    <td className="px-4 py-3"><StatusBadge status={scan.status} /></td>
                    <td className="px-4 py-3 text-right font-mono text-xs">{scan.component_count}</td>
                    <td className="px-4 py-3 text-right font-mono text-xs">{scan.finding_count}</td>
                    <td className="px-4 py-3 text-xs text-ink-muted">{formatDateTime(scan.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
