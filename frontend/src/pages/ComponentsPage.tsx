import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Boxes, Search } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { ComponentItem, PaginatedResponse, Project } from '../types/api';
import { EmptyState, ErrorState, Pagination, TableSkeleton } from '../components/ui/Primitives';

export default function ComponentsPage() {
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const [projectId, setProjectId] = useState('');
  const [ecosystem, setEcosystem] = useState('');
  const [page, setPage] = useState(1);

  const projectsQuery = useQuery({
    queryKey: ['projects', false, ''],
    queryFn: () => apiRequest<Project[]>('/projects'),
  });

  const params = new URLSearchParams({ page: String(page), page_size: '25' });
  if (projectId) params.set('project_id', projectId);
  if (ecosystem.trim()) params.set('ecosystem', ecosystem.trim());
  if (search.trim()) params.set('search', search.trim());

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['components', params.toString()],
    queryFn: () => apiRequest<PaginatedResponse<ComponentItem>>(`/components?${params.toString()}`),
  });

  return (
    <div className="space-y-4">
      <div className="card p-4 grid grid-cols-1 sm:grid-cols-4 gap-3">
        <div className="relative sm:col-span-2">
          <Search className="w-4 h-4 text-ink-faint absolute left-3 top-2.5" />
          <input
            type="search"
            placeholder="Search package name, version, purl, source file..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="input-field pl-9"
          />
        </div>
        <select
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
          value={ecosystem}
          onChange={(e) => {
            setEcosystem(e.target.value);
            setPage(1);
          }}
          className="input-field"
        >
          <option value="">All Ecosystems</option>
          <option value="PyPI">PyPI</option>
          <option value="npm">npm</option>
          <option value="Go">Go</option>
          <option value="Maven">Maven</option>
          <option value="crates.io">crates.io</option>
        </select>
      </div>

      <div className="card overflow-hidden">
        {isLoading ? (
          <TableSkeleton rows={8} cols={6} />
        ) : isError ? (
          <div className="p-4">
            <ErrorState
              message={error instanceof Error ? error.message : 'Unable to load components.'}
              onRetry={() => void refetch()}
            />
          </div>
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            icon={Boxes}
            title="No components indexed"
            description="Ingest an SBOM or lockfile to build your searchable software component inventory."
            actionLabel="New Scan"
            onAction={() => navigate('/scans/new')}
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-surface-subtle text-xs text-ink-muted uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-3 text-left">Component</th>
                    <th className="px-4 py-3 text-left">Version</th>
                    <th className="px-4 py-3 text-left">Ecosystem</th>
                    <th className="px-4 py-3 text-left">Project</th>
                    <th className="px-4 py-3 text-left">Source File</th>
                    <th className="px-4 py-3 text-right">Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {data.items.map((comp) => (
                    <tr key={comp.id} className="hover:bg-surface-subtle/60">
                      <td className="px-4 py-3">
                        <div className="font-medium text-ink">{comp.name}</div>
                        {comp.purl && (
                          <div className="font-mono text-[11px] text-ink-faint truncate max-w-xs">
                            {comp.purl}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink-muted">{comp.version || '—'}</td>
                      <td className="px-4 py-3 text-xs">
                        <span className="px-2 py-0.5 rounded bg-surface-subtle border border-line text-ink-muted">
                          {comp.ecosystem}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-xs text-ink-muted">{comp.project_name}</td>
                      <td className="px-4 py-3 font-mono text-xs text-ink-faint truncate max-w-[180px]">
                        {comp.source_file || '—'}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs">
                        {comp.finding_count > 0 ? (
                          <span className="text-red-400 font-semibold">{comp.finding_count}</span>
                        ) : (
                          <span className="text-ink-faint">0</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={data.page}
              pages={data.pages}
              total={data.total}
              onPageChange={setPage}
            />
          </>
        )}
      </div>
    </div>
  );
}
