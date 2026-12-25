import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ExternalLink, Search, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../api/client';
import type {
  Finding,
  FindingDetail,
  PaginatedResponse,
  Project,
  TriageStatus,
} from '../types/api';
import {
  Drawer,
  EmptyState,
  ErrorState,
  Pagination,
  PriorityBadge,
  Skeleton,
  StatusBadge,
  TableSkeleton,
} from '../components/ui/Primitives';
import { formatCvss, formatDateTime, formatEpss, humanizeLabel } from '../lib/format';
import { useToast } from '../context/ToastContext';

const TRIAGE_OPTIONS: TriageStatus[] = [
  'open',
  'in_progress',
  'mitigated',
  'accepted_risk',
  'false_positive',
];

export default function VulnerabilitiesPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const [search, setSearch] = useState('');
  const [projectId, setProjectId] = useState(searchParams.get('project_id') || '');
  const [scanId] = useState(searchParams.get('scan_id') || '');
  const [priorityTier, setPriorityTier] = useState(searchParams.get('priority_tier') || '');
  const [triageStatus, setTriageStatus] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [sortBy, setSortBy] = useState('priority');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(1);

  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkStatus, setBulkStatus] = useState<TriageStatus>('in_progress');
  const [bulkNote, setBulkNote] = useState('');

  const [drawerFindingId, setDrawerFindingId] = useState<number | null>(null);
  const [drawerStatus, setDrawerStatus] = useState<TriageStatus>('open');
  const [drawerNote, setDrawerNote] = useState('');

  const projectsQuery = useQuery({
    queryKey: ['projects', false, ''],
    queryFn: () => apiRequest<Project[]>('/projects'),
  });

  const queryString = useMemo(() => {
    const params = new URLSearchParams();
    params.set('page', String(page));
    params.set('page_size', '25');
    params.set('sort_by', sortBy);
    params.set('sort_dir', sortDir);
    if (projectId) params.set('project_id', projectId);
    if (scanId) params.set('scan_id', scanId);
    if (priorityTier) params.set('priority_tier', priorityTier);
    if (triageStatus) params.set('triage_status', triageStatus);
    if (kevOnly) params.set('is_kev', 'true');
    if (search.trim()) params.set('search', search.trim());
    return params.toString();
  }, [page, sortBy, sortDir, projectId, scanId, priorityTier, triageStatus, kevOnly, search]);

  const findingsQuery = useQuery({
    queryKey: ['findings', queryString],
    queryFn: () => apiRequest<PaginatedResponse<Finding>>(`/findings?${queryString}`),
  });

  const detailQuery = useQuery({
    queryKey: ['finding-detail', drawerFindingId],
    queryFn: () => apiRequest<FindingDetail>(`/findings/${drawerFindingId}`),
    enabled: drawerFindingId !== null,
  });

  const openDrawer = (finding: Finding) => {
    setDrawerFindingId(finding.id);
    setDrawerStatus(finding.triage_status);
    setDrawerNote(finding.triage_note || '');
  };

  const singleTriageMutation = useMutation({
    mutationFn: () =>
      apiRequest<Finding>(`/findings/${drawerFindingId}`, {
        method: 'PATCH',
        body: JSON.stringify({ triage_status: drawerStatus, triage_note: drawerNote }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
      void queryClient.invalidateQueries({ queryKey: ['finding-detail', drawerFindingId] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      pushToast('success', 'Finding updated');
    },
    onError: (err) => pushToast('error', 'Update failed', err instanceof Error ? err.message : undefined),
  });

  const bulkTriageMutation = useMutation({
    mutationFn: () =>
      apiRequest<{ message: string }>('/findings/bulk-triage', {
        method: 'POST',
        body: JSON.stringify({
          finding_ids: selectedIds,
          triage_status: bulkStatus,
          triage_note: bulkNote,
        }),
      }),
    onSuccess: (res) => {
      setSelectedIds([]);
      setBulkNote('');
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      pushToast('success', 'Bulk triage complete', res.message);
    },
    onError: (err) => pushToast('error', 'Bulk triage failed', err instanceof Error ? err.message : undefined),
  });

  const items = findingsQuery.data?.items || [];
  const allVisibleSelected = items.length > 0 && items.every((i) => selectedIds.includes(i.id));

  const toggleAll = () => {
    if (allVisibleSelected) {
      setSelectedIds([]);
    } else {
      setSelectedIds(items.map((i) => i.id));
    }
  };

  const toggleOne = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="card p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-center">
        <div className="relative lg:col-span-2">
          <Search className="w-4 h-4 text-ink-faint absolute left-3 top-2.5" />
          <input
            type="search"
            placeholder="Search CVE, OSV ID, package, reason..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="input-field pl-9"
          />
        </div>

        <select
          aria-label="Filter by project"
          value={projectId}
          onChange={(e) => {
            setProjectId(e.target.value);
            setPage(1);
          }}
          className="input-field"
        >
          <option value="">All Projects</option>
          {(projectsQuery.data || []).map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>

        <select
          aria-label="Filter by priority"
          value={priorityTier}
          onChange={(e) => {
            setPriorityTier(e.target.value);
            setPage(1);
          }}
          className="input-field"
        >
          <option value="">All Priorities</option>
          <option value="P1">P1 Critical</option>
          <option value="P2">P2 High</option>
          <option value="P3">P3 Medium</option>
          <option value="P4">P4 Low</option>
        </select>

        <select
          aria-label="Filter by triage status"
          value={triageStatus}
          onChange={(e) => {
            setTriageStatus(e.target.value);
            setPage(1);
          }}
          className="input-field"
        >
          <option value="">All Statuses</option>
          {TRIAGE_OPTIONS.map((st) => (
            <option key={st} value={st}>{humanizeLabel(st)}</option>
          ))}
        </select>

        <div className="flex items-center justify-between gap-2">
          <label className="inline-flex items-center gap-1.5 text-xs text-ink-muted cursor-pointer">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => {
                setKevOnly(e.target.checked);
                setPage(1);
              }}
            />
            KEV only
          </label>
          <select
            aria-label="Sort findings"
            value={`${sortBy}:${sortDir}`}
            onChange={(e) => {
              const [col, dir] = e.target.value.split(':');
              setSortBy(col);
              setSortDir(dir as 'asc' | 'desc');
            }}
            className="input-field py-1.5 text-xs w-auto"
          >
            <option value="priority:asc">Priority ↑</option>
            <option value="epss:desc">EPSS ↓</option>
            <option value="cvss:desc">CVSS ↓</option>
            <option value="updated_at:desc">Updated ↓</option>
          </select>
        </div>
      </div>

      {/* Bulk triage bar */}
      {selectedIds.length > 0 && (
        <div className="card border-cyan-500/40 bg-cyan-500/5 p-3 flex flex-wrap items-center gap-3">
          <span className="text-xs font-semibold text-cyan-400">
            {selectedIds.length} selected
          </span>
          <select
            value={bulkStatus}
            onChange={(e) => setBulkStatus(e.target.value as TriageStatus)}
            className="input-field w-auto py-1.5 text-xs"
          >
            {TRIAGE_OPTIONS.map((st) => (
              <option key={st} value={st}>{humanizeLabel(st)}</option>
            ))}
          </select>
          <input
            type="text"
            placeholder="Optional bulk triage note..."
            value={bulkNote}
            onChange={(e) => setBulkNote(e.target.value)}
            className="input-field py-1.5 text-xs flex-1 min-w-[180px]"
          />
          <button
            type="button"
            disabled={bulkTriageMutation.isPending}
            onClick={() => bulkTriageMutation.mutate()}
            className="btn-primary py-1.5 text-xs"
          >
            {bulkTriageMutation.isPending ? 'Updating...' : 'Apply Bulk Update'}
          </button>
          <button
            type="button"
            onClick={() => setSelectedIds([])}
            className="btn-secondary py-1.5 text-xs"
          >
            Clear
          </button>
        </div>
      )}

      {/* Findings table */}
      <div className="card overflow-hidden">
        {findingsQuery.isLoading ? (
          <TableSkeleton rows={8} cols={7} />
        ) : findingsQuery.isError ? (
          <div className="p-4">
            <ErrorState
              message={findingsQuery.error instanceof Error ? findingsQuery.error.message : 'Failed to load findings.'}
              onRetry={() => void findingsQuery.refetch()}
            />
          </div>
        ) : items.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title="No matching findings"
            description="Adjust your filters or run a scan to populate prioritized vulnerability findings."
            actionLabel="Start New Scan"
            onAction={() => navigate('/scans/new')}
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-surface-subtle text-xs text-ink-muted uppercase tracking-wider">
                  <tr>
                    <th className="px-3 py-3 w-10">
                      <input
                        type="checkbox"
                        checked={allVisibleSelected}
                        onChange={toggleAll}
                        aria-label="Select all findings on page"
                      />
                    </th>
                    <th className="px-3 py-3 text-left">Priority</th>
                    <th className="px-3 py-3 text-left">Advisory</th>
                    <th className="px-3 py-3 text-left">Component</th>
                    <th className="px-3 py-3 text-right">CVSS</th>
                    <th className="px-3 py-3 text-right">EPSS</th>
                    <th className="px-3 py-3 text-left">Status</th>
                    <th className="px-3 py-3 text-left">Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {items.map((f) => (
                    <tr
                      key={f.id}
                      className="hover:bg-surface-subtle/60 transition cursor-pointer"
                      onClick={() => openDrawer(f)}
                    >
                      <td className="px-3 py-3" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(f.id)}
                          onChange={() => toggleOne(f.id)}
                          aria-label={`Select finding ${f.id}`}
                        />
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-1.5">
                          <PriorityBadge tier={f.priority_tier} />
                          {f.is_kev && (
                            <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-red-600/20 text-red-400 border border-red-500/40">
                              KEV
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        <div className="font-mono text-xs font-semibold text-ink">
                          {f.cve_id || f.osv_id}
                        </div>
                        <div className="text-[11px] text-ink-faint truncate max-w-[160px]">
                          {f.project_name}
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        <div className="text-xs font-medium text-ink">
                          {f.component_name}
                          {f.component_version && (
                            <span className="text-ink-faint font-mono">@{f.component_version}</span>
                          )}
                        </div>
                        <div className="text-[11px] text-ink-faint">{f.ecosystem}</div>
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-xs">{formatCvss(f.cvss_score)}</td>
                      <td className="px-3 py-3 text-right font-mono text-xs">{formatEpss(f.epss_score)}</td>
                      <td className="px-3 py-3"><StatusBadge status={f.triage_status} /></td>
                      <td className="px-3 py-3 text-xs text-ink-muted max-w-xs truncate">
                        {f.priority_reason}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={findingsQuery.data?.page || 1}
              pages={findingsQuery.data?.pages || 0}
              total={findingsQuery.data?.total || 0}
              onPageChange={setPage}
            />
          </>
        )}
      </div>

      {/* Detail Slide-Over Drawer */}
      <Drawer
        open={drawerFindingId !== null}
        title={
          detailQuery.data
            ? detailQuery.data.cve_id || detailQuery.data.osv_id
            : 'Finding Details'
        }
        subtitle={
          detailQuery.data
            ? `${detailQuery.data.component_name}@${detailQuery.data.component_version} (${detailQuery.data.ecosystem})`
            : undefined
        }
        onClose={() => setDrawerFindingId(null)}
      >
        {detailQuery.isLoading ? (
          <div className="space-y-4">
            <Skeleton className="h-6 w-32" />
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-32 w-full" />
          </div>
        ) : detailQuery.isError || !detailQuery.data ? (
          <ErrorState
            message={detailQuery.error instanceof Error ? detailQuery.error.message : 'Unable to load details.'}
            onRetry={() => void detailQuery.refetch()}
          />
        ) : (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center gap-2">
              <PriorityBadge tier={detailQuery.data.priority_tier} />
              <StatusBadge status={detailQuery.data.triage_status} />
              {detailQuery.data.is_kev && (
                <span className="text-xs font-semibold px-2 py-0.5 rounded bg-red-600/20 text-red-400 border border-red-500/40">
                  CISA KEV Listed
                </span>
              )}
            </div>

            <div className="rounded-lg bg-surface-subtle border border-line p-4 space-y-2 text-xs">
              <p className="font-semibold text-ink">Prioritization Explanation</p>
              <p className="text-ink-muted">{detailQuery.data.priority_reason}</p>
              <div className="grid grid-cols-3 gap-3 pt-2 border-t border-line">
                <div>
                  <span className="text-ink-faint block">CVSS</span>
                  <span className="font-mono font-semibold text-ink">{formatCvss(detailQuery.data.cvss_score)}</span>
                </div>
                <div>
                  <span className="text-ink-faint block">EPSS</span>
                  <span className="font-mono font-semibold text-ink">{formatEpss(detailQuery.data.epss_score)}</span>
                </div>
                <div>
                  <span className="text-ink-faint block">OSV ID</span>
                  <span className="font-mono text-ink truncate block">{detailQuery.data.osv_id}</span>
                </div>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-ink-faint mb-1.5">
                Summary
              </h3>
              <p className="text-sm text-ink leading-relaxed">{detailQuery.data.summary}</p>
            </div>

            {detailQuery.data.kev_entry && (
              <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 space-y-1.5 text-xs">
                <p className="font-semibold text-red-400">
                  CISA KEV: {detailQuery.data.kev_entry.vulnerability_name}
                </p>
                <p className="text-ink-muted">{detailQuery.data.kev_entry.short_description}</p>
                <p className="text-ink-faint">
                  Added: {detailQuery.data.kev_entry.date_added} · Due: {detailQuery.data.kev_entry.due_date} · Ransomware:{' '}
                  {detailQuery.data.kev_entry.known_ransomware_campaign_use}
                </p>
              </div>
            )}

            {/* Triage workflow form */}
            <div className="border-t border-line pt-5 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-ink-faint">
                Update Triage Status
              </h3>
              <select
                value={drawerStatus}
                onChange={(e) => setDrawerStatus(e.target.value as TriageStatus)}
                className="input-field"
              >
                {TRIAGE_OPTIONS.map((st) => (
                  <option key={st} value={st}>{humanizeLabel(st)}</option>
                ))}
              </select>
              <textarea
                rows={3}
                value={drawerNote}
                onChange={(e) => setDrawerNote(e.target.value)}
                placeholder="Add remediation ticket link, compensating control, or risk justification..."
                className="input-field"
              />
              <button
                type="button"
                disabled={singleTriageMutation.isPending}
                onClick={() => singleTriageMutation.mutate()}
                className="btn-primary w-full"
              >
                {singleTriageMutation.isPending ? 'Saving...' : 'Save Triage Decision'}
              </button>
              <p className="text-[11px] text-ink-faint">
                Last updated: {formatDateTime(detailQuery.data.updated_at)}
              </p>
            </div>

            {detailQuery.data.references.length > 0 && (
              <div className="border-t border-line pt-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-ink-faint mb-2">
                  References
                </h3>
                <ul className="space-y-1.5">
                  {detailQuery.data.references.slice(0, 8).map((ref) => (
                    <li key={ref}>
                      <a
                        href={ref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-xs text-cyan-400 hover:underline inline-flex items-center gap-1 break-all"
                      >
                        {ref}
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
