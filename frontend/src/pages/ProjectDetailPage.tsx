import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, ScanLine, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { PaginatedResponse, Project, Scan } from '../types/api';
import { EmptyState, ErrorState, PriorityBadge, Skeleton, StatusBadge } from '../components/ui/Primitives';
import { formatDateTime } from '../lib/format';

export default function ProjectDetailPage() {
  const { projectId } = useParams();
  const navigate = useNavigate();

  const projectQuery = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => apiRequest<Project>(`/projects/${projectId}`),
    enabled: Boolean(projectId),
  });

  const scansQuery = useQuery({
    queryKey: ['project-scans', projectId],
    queryFn: () => apiRequest<PaginatedResponse<Scan>>(`/scans?project_id=${projectId}&page_size=25`),
    enabled: Boolean(projectId),
  });

  if (projectQuery.isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  if (projectQuery.isError || !projectQuery.data) {
    return (
      <ErrorState
        message={projectQuery.error instanceof Error ? projectQuery.error.message : 'Project not found.'}
        onRetry={() => void projectQuery.refetch()}
      />
    );
  }

  const project = projectQuery.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <Link to="/projects" className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-cyan-400 mb-2">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Projects
          </Link>
          <h2 className="text-xl font-bold text-ink">{project.name}</h2>
          <p className="text-sm text-ink-muted mt-0.5">{project.description || 'No description.'}</p>
        </div>
        <div className="flex items-center gap-2">
          <Link to={`/vulnerabilities?project_id=${project.id}`} className="btn-secondary">
            <ShieldAlert className="w-4 h-4" /> View Findings
          </Link>
          <Link to={`/scans/new?project_id=${project.id}`} className="btn-primary">
            <ScanLine className="w-4 h-4" /> New Scan
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="card p-4">
          <p className="text-xs text-ink-muted">Components</p>
          <p className="text-2xl font-bold mt-1">{project.component_count}</p>
        </div>
        {(['P1', 'P2', 'P3', 'P4'] as const).map((tier) => (
          <div key={tier} className="card p-4">
            <PriorityBadge tier={tier} />
            <p className="text-2xl font-bold mt-2">{project.tier_counts[tier]}</p>
          </div>
        ))}
      </div>

      <div className="card overflow-hidden">
        <div className="px-5 py-4 border-b border-line flex items-center justify-between">
          <h3 className="text-sm font-semibold">Scan History</h3>
          <Link to={`/reports?project_id=${project.id}`} className="text-xs text-cyan-400 hover:underline">
            Compare Scans & Export →
          </Link>
        </div>
        {scansQuery.isLoading ? (
          <div className="p-5 space-y-3"><Skeleton className="h-8 w-full" /><Skeleton className="h-8 w-full" /></div>
        ) : !scansQuery.data || scansQuery.data.items.length === 0 ? (
          <EmptyState
            icon={ScanLine}
            title="No scans for this project"
            description="Upload an SBOM or lockfile to generate risk-prioritized findings."
            actionLabel="Start Scan"
            onAction={() => navigate(`/scans/new?project_id=${project.id}`)}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-surface-subtle text-xs text-ink-muted uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-3 text-left">ID</th>
                  <th className="px-4 py-3 text-left">Source</th>
                  <th className="px-4 py-3 text-left">Format / Scanner</th>
                  <th className="px-4 py-3 text-left">Status</th>
                  <th className="px-4 py-3 text-right">Components</th>
                  <th className="px-4 py-3 text-right">Findings</th>
                  <th className="px-4 py-3 text-left">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {scansQuery.data.items.map((scan) => (
                  <tr key={scan.id} className="hover:bg-surface-subtle/60">
                    <td className="px-4 py-3 font-mono text-xs">#{scan.id}</td>
                    <td className="px-4 py-3 text-xs text-ink">{scan.source_ref}</td>
                    <td className="px-4 py-3 text-xs text-ink-muted">{scan.source_type}</td>
                    <td className="px-4 py-3">
                      <StatusBadge status={scan.status} />
                      {scan.error_message && (
                        <p className="text-[11px] text-amber-400 mt-1 max-w-xs truncate" title={scan.error_message}>
                          {scan.error_message}
                        </p>
                      )}
                    </td>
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
