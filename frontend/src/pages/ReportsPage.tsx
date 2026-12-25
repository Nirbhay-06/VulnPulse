import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { Download, FileBarChart2, GitCompare } from 'lucide-react';
import { apiRequest, downloadExport } from '../api/client';
import type { PaginatedResponse, Project, Scan, ScanDeltaResponse } from '../types/api';
import { EmptyState, PriorityBadge } from '../components/ui/Primitives';
import { useToast } from '../context/ToastContext';

export default function ReportsPage() {
  const [searchParams] = useSearchParams();
  const { pushToast } = useToast();

  const [projectId, setProjectId] = useState(searchParams.get('project_id') || '');
  const [tierFilter, setTierFilter] = useState('');
  const [downloading, setDownloading] = useState<string | null>(null);

  const [baseScanId, setBaseScanId] = useState('');
  const [targetScanId, setTargetScanId] = useState('');

  const projectsQuery = useQuery({
    queryKey: ['projects', false, ''],
    queryFn: () => apiRequest<Project[]>('/projects'),
  });

  const scansQuery = useQuery({
    queryKey: ['delta-scans', projectId],
    queryFn: () =>
      apiRequest<PaginatedResponse<Scan>>(
        `/scans?page_size=50${projectId ? `&project_id=${projectId}` : ''}`,
      ),
  });

  useEffect(() => {
    const items = scansQuery.data?.items || [];
    if (projectId && items.length >= 2) {
      if (!targetScanId) setTargetScanId(String(items[0].id));
      if (!baseScanId) setBaseScanId(String(items[1].id));
    }
  }, [projectId, scansQuery.data, baseScanId, targetScanId]);

  const deltaQuery = useQuery({
    queryKey: ['scan-delta', baseScanId, targetScanId],
    queryFn: () =>
      apiRequest<ScanDeltaResponse>(
        `/scans/delta?base_scan_id=${baseScanId}&target_scan_id=${targetScanId}`,
      ),
    enabled: Boolean(baseScanId && targetScanId && baseScanId !== targetScanId),
  });

  const handleExport = async (format: 'csv' | 'json' | 'sarif') => {
    setDownloading(format);
    try {
      const params = new URLSearchParams({ format });
      if (projectId) params.set('project_id', projectId);
      if (tierFilter) params.set('priority_tier', tierFilter);
      const ext = format === 'sarif' ? 'sarif' : format;
      await downloadExport(`/exports/findings?${params.toString()}`, `vulnpulse-findings.${ext}`);
      pushToast('success', `${format.toUpperCase()} exported`, 'Download started and recorded in audit logs.');
    } catch (err) {
      pushToast('error', 'Export failed', err instanceof Error ? err.message : undefined);
    } finally {
      setDownloading(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Export center */}
      <div className="card p-6 space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
            <FileBarChart2 className="w-4 h-4 text-cyan-400" />
            Export Prioritized Reports
          </h2>
          <p className="text-xs text-ink-muted mt-0.5">
            Download findings in CSV (spreadsheet-safe), structured JSON, or SARIF v2.1.0 (GitHub Code Scanning compatible).
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <select
            value={projectId}
            onChange={(e) => {
              setProjectId(e.target.value);
              setBaseScanId('');
              setTargetScanId('');
            }}
            className="input-field"
          >
            <option value="">All Projects</option>
            {(projectsQuery.data || []).map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>

          <select
            value={tierFilter}
            onChange={(e) => setTierFilter(e.target.value)}
            className="input-field"
          >
            <option value="">All Priority Tiers (P1–P4)</option>
            <option value="P1">P1 Only</option>
            <option value="P1,P2">P1 &amp; P2 Actionable</option>
            <option value="P3">P3 Medium</option>
            <option value="P4">P4 Low</option>
          </select>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {([
            { id: 'csv', title: 'CSV Report', desc: 'Formula-safe spreadsheet export' },
            { id: 'json', title: 'JSON Report', desc: 'Structured machine-readable payload' },
            { id: 'sarif', title: 'SARIF v2.1.0', desc: 'GitHub Code Scanning / CI standard' },
          ] as const).map((fmt) => (
            <button
              key={fmt.id}
              type="button"
              disabled={downloading !== null}
              onClick={() => void handleExport(fmt.id)}
              className="card p-4 text-left hover:border-cyan-500/50 transition flex items-start justify-between gap-3"
            >
              <div>
                <p className="text-sm font-semibold text-ink">{fmt.title}</p>
                <p className="text-xs text-ink-muted mt-0.5">{fmt.desc}</p>
              </div>
              <Download className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            </button>
          ))}
        </div>
      </div>

      {/* Scan Delta */}
      <div className="card p-6 space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-cyan-400" />
            Scan Delta Comparison
          </h2>
          <p className="text-xs text-ink-muted mt-0.5">
            Select a project with at least two scans to compare new, persisting, and resolved findings.
          </p>
        </div>

        {!projectId ? (
          <EmptyState
            icon={GitCompare}
            title="Select a project above"
            description="Choose a specific project to compare any two scans inside it."
          />
        ) : (scansQuery.data?.items || []).length < 2 ? (
          <EmptyState
            icon={GitCompare}
            title="Need at least two scans"
            description="Run another scan on this project to inspect new, persisting, and resolved vulnerabilities."
          />
        ) : (
          <div className="space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-ink-muted mb-1">Base Scan (Older)</label>
                <select
                  value={baseScanId}
                  onChange={(e) => setBaseScanId(e.target.value)}
                  className="input-field"
                >
                  {(scansQuery.data?.items || []).map((s) => (
                    <option key={s.id} value={s.id}>
                      Scan #{s.id} — {s.source_ref} ({s.finding_count} findings)
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-ink-muted mb-1">Target Scan (Newer)</label>
                <select
                  value={targetScanId}
                  onChange={(e) => setTargetScanId(e.target.value)}
                  className="input-field"
                >
                  {(scansQuery.data?.items || []).map((s) => (
                    <option key={s.id} value={s.id}>
                      Scan #{s.id} — {s.source_ref} ({s.finding_count} findings)
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {deltaQuery.data && (
              <div className="space-y-4">
                <div className="grid grid-cols-3 gap-4">
                  <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4">
                    <p className="text-xs text-red-400 font-medium">New Findings</p>
                    <p className="text-2xl font-bold mt-1">{deltaQuery.data.summary.new_count}</p>
                  </div>
                  <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4">
                    <p className="text-xs text-amber-400 font-medium">Persisting</p>
                    <p className="text-2xl font-bold mt-1">{deltaQuery.data.summary.persisting_count}</p>
                  </div>
                  <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4">
                    <p className="text-xs text-emerald-400 font-medium">Resolved</p>
                    <p className="text-2xl font-bold mt-1">{deltaQuery.data.summary.resolved_count}</p>
                  </div>
                </div>

                {deltaQuery.data.new.length > 0 && (
                  <div className="border border-line rounded-lg overflow-hidden">
                    <div className="bg-surface-subtle px-4 py-2 text-xs font-semibold text-red-400">
                      New Findings ({deltaQuery.data.new.length})
                    </div>
                    <div className="divide-y divide-line">
                      {deltaQuery.data.new.map((item) => (
                        <div key={item.finding_id} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs">
                          <div>
                            <span className="font-mono font-semibold text-ink">{item.vulnerability_id}</span>{' '}
                            <span className="text-ink-muted">
                              {item.component_name}@{item.component_version}
                            </span>
                          </div>
                          <PriorityBadge tier={item.priority_tier} />
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {deltaQuery.data.resolved.length > 0 && (
                  <div className="border border-line rounded-lg overflow-hidden">
                    <div className="bg-surface-subtle px-4 py-2 text-xs font-semibold text-emerald-400">
                      Resolved Findings ({deltaQuery.data.resolved.length})
                    </div>
                    <div className="divide-y divide-line">
                      {deltaQuery.data.resolved.map((item) => (
                        <div key={item.finding_id} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs">
                          <div>
                            <span className="font-mono font-semibold text-ink">{item.vulnerability_id}</span>{' '}
                            <span className="text-ink-muted">
                              {item.component_name}@{item.component_version}
                            </span>
                          </div>
                          <PriorityBadge tier={item.priority_tier} />
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
