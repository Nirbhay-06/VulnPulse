import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Save, SlidersHorizontal } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { RiskPolicy, SimulationResult } from '../types/api';
import { ErrorState, PriorityBadge, Skeleton } from '../components/ui/Primitives';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export default function RiskPoliciesPage() {
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === 'admin';

  const activeQuery = useQuery({
    queryKey: ['active-policy'],
    queryFn: () => apiRequest<RiskPolicy>('/policies/active'),
  });

  const [p1Epss, setP1Epss] = useState(0.7);
  const [p2Epss, setP2Epss] = useState(0.3);
  const [p1Cvss, setP1Cvss] = useState(9.0);
  const [p2Cvss, setP2Cvss] = useState(7.0);
  const [kevAutoP1, setKevAutoP1] = useState(true);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);

  useEffect(() => {
    if (activeQuery.data) {
      setP1Epss(activeQuery.data.p1_epss_threshold);
      setP2Epss(activeQuery.data.p2_epss_threshold);
      setP1Cvss(activeQuery.data.p1_cvss_threshold);
      setP2Cvss(activeQuery.data.p2_cvss_threshold);
      setKevAutoP1(activeQuery.data.kev_auto_p1);
    }
  }, [activeQuery.data]);

  const simulateMutation = useMutation({
    mutationFn: () =>
      apiRequest<SimulationResult>('/policies/simulate', {
        method: 'POST',
        body: JSON.stringify({
          p1_epss_threshold: p1Epss,
          p2_epss_threshold: p2Epss,
          p1_cvss_threshold: p1Cvss,
          p2_cvss_threshold: p2Cvss,
          kev_auto_p1: kevAutoP1,
        }),
      }),
    onSuccess: (res) => {
      setSimResult(res);
      pushToast('info', 'Simulation complete', `${res.changed_count} finding(s) would change tier (database unchanged).`);
    },
    onError: (err) => pushToast('error', 'Simulation failed', err instanceof Error ? err.message : undefined),
  });

  const saveMutation = useMutation({
    mutationFn: () =>
      apiRequest<RiskPolicy>(`/policies/${activeQuery.data?.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          p1_epss_threshold: p1Epss,
          p2_epss_threshold: p2Epss,
          p1_cvss_threshold: p1Cvss,
          p2_cvss_threshold: p2Cvss,
          kev_auto_p1: kevAutoP1,
          reprioritize: true,
        }),
      }),
    onSuccess: () => {
      setSimResult(null);
      void queryClient.invalidateQueries({ queryKey: ['active-policy'] });
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      pushToast('success', 'Policy saved', 'Existing findings have been re-prioritized.');
    },
    onError: (err) => pushToast('error', 'Save failed', err instanceof Error ? err.message : undefined),
  });

  if (activeQuery.isLoading) {
    return (
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="card p-6"><Skeleton className="h-64 w-full" /></div>
        <div className="card p-6"><Skeleton className="h-64 w-full" /></div>
      </div>
    );
  }

  if (activeQuery.isError || !activeQuery.data) {
    return (
      <ErrorState
        message={activeQuery.error instanceof Error ? activeQuery.error.message : 'Unable to load risk policy.'}
        onRetry={() => void activeQuery.refetch()}
      />
    );
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      <div className="card p-6 space-y-5">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
              <SlidersHorizontal className="w-4 h-4 text-cyan-400" />
              {activeQuery.data.name}
            </h2>
            <p className="text-xs text-ink-muted mt-0.5">
              Adjust thresholds and run a non-mutating simulation before applying changes.
            </p>
          </div>
          <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
            Active
          </span>
        </div>

        <div className="space-y-4">
          <label className="flex items-center justify-between rounded-lg border border-line bg-surface-subtle p-3 cursor-pointer">
            <div>
              <span className="text-xs font-semibold text-ink block">Auto-promote CISA KEV to P1</span>
              <span className="text-[11px] text-ink-muted">
                Any actively exploited CVE listed in CISA KEV immediately routes to P1.
              </span>
            </div>
            <input
              type="checkbox"
              checked={kevAutoP1}
              onChange={(e) => setKevAutoP1(e.target.checked)}
              className="w-4 h-4"
            />
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-ink-muted mb-1">
                P1 EPSS Threshold: <strong className="font-mono text-ink">{p1Epss.toFixed(2)}</strong>
              </label>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={p1Epss}
                onChange={(e) => setP1Epss(Number(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-ink-muted mb-1">
                P2 EPSS Threshold: <strong className="font-mono text-ink">{p2Epss.toFixed(2)}</strong>
              </label>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={p2Epss}
                onChange={(e) => setP2Epss(Number(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-ink-muted mb-1">
                P1 CVSS Threshold: <strong className="font-mono text-ink">{p1Cvss.toFixed(1)}</strong>
              </label>
              <input
                type="range"
                min={0}
                max={10}
                step={0.1}
                value={p1Cvss}
                onChange={(e) => setP1Cvss(Number(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-ink-muted mb-1">
                P2 CVSS Threshold: <strong className="font-mono text-ink">{p2Cvss.toFixed(1)}</strong>
              </label>
              <input
                type="range"
                min={0}
                max={10}
                step={0.1}
                value={p2Cvss}
                onChange={(e) => setP2Cvss(Number(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-3 pt-2">
          <button
            type="button"
            disabled={simulateMutation.isPending}
            onClick={() => simulateMutation.mutate()}
            className="btn-secondary"
          >
            <Play className="w-4 h-4" />
            {simulateMutation.isPending ? 'Simulating...' : 'Simulate Impact (Safe)'}
          </button>

          {isAdmin && (
            <button
              type="button"
              disabled={saveMutation.isPending}
              onClick={() => saveMutation.mutate()}
              className="btn-primary"
            >
              <Save className="w-4 h-4" />
              {saveMutation.isPending ? 'Applying...' : 'Save & Re-prioritize'}
            </button>
          )}
        </div>
        {!isAdmin && (
          <p className="text-[11px] text-ink-faint">
            Analysts can run simulations freely. Only admins can save policy changes.
          </p>
        )}
      </div>

      {/* Simulation Preview */}
      <div className="card p-6 space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-ink">Impact Simulation Preview</h2>
          <p className="text-xs text-ink-muted mt-0.5">
            Shows how candidate thresholds re-bucket existing findings without modifying the database.
          </p>
        </div>

        {!simResult ? (
          <div className="rounded-lg border border-dashed border-line p-8 text-center text-xs text-ink-muted">
            Adjust the sliders on the left and click <strong>Simulate Impact</strong> to preview tier transitions.
          </div>
        ) : (
          <div className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {(['P1', 'P2', 'P3', 'P4'] as const).map((tier) => {
                const delta = simResult.deltas[tier];
                return (
                  <div key={tier} className="rounded-lg border border-line bg-surface-subtle p-3">
                    <PriorityBadge tier={tier} />
                    <div className="text-lg font-bold font-mono text-ink mt-2">
                      {simResult.before_counts[tier]} → {simResult.after_counts[tier]}
                    </div>
                    <div
                      className={`text-xs font-mono ${
                        delta > 0 ? 'text-red-400' : delta < 0 ? 'text-emerald-400' : 'text-ink-faint'
                      }`}
                    >
                      {delta > 0 ? `+${delta}` : delta}
                    </div>
                  </div>
                );
              })}
            </div>

            <p className="text-xs text-ink-muted">
              <strong className="text-ink">{simResult.changed_count}</strong> of{' '}
              <strong className="text-ink">{simResult.total_findings}</strong> findings would change tier.
            </p>

            {simResult.transitions.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold text-ink-muted uppercase tracking-wider mb-2">
                  Transitions
                </h3>
                <div className="flex flex-wrap gap-2">
                  {simResult.transitions.map((tr) => (
                    <span
                      key={tr.transition}
                      className="text-xs font-mono px-2.5 py-1 rounded-md bg-surface-subtle border border-line"
                    >
                      {tr.transition}: <strong>{tr.count}</strong>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {simResult.sample_changes.length > 0 && (
              <div className="overflow-x-auto max-h-64 border border-line rounded-lg">
                <table className="w-full text-xs">
                  <thead className="bg-surface-subtle text-ink-muted sticky top-0">
                    <tr>
                      <th className="px-3 py-2 text-left">Advisory</th>
                      <th className="px-3 py-2 text-left">Component</th>
                      <th className="px-3 py-2 text-left">Change</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {simResult.sample_changes.map((c) => (
                      <tr key={c.finding_id}>
                        <td className="px-3 py-2 font-mono">{c.vulnerability_id}</td>
                        <td className="px-3 py-2 truncate max-w-[160px]">{c.component}</td>
                        <td className="px-3 py-2 font-mono">
                          {c.before_tier} → <strong className="text-cyan-400">{c.after_tier}</strong>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
