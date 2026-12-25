import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ScrollText, Search } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { AuditLogItem, PaginatedResponse } from '../types/api';
import { EmptyState, ErrorState, Pagination, TableSkeleton } from '../components/ui/Primitives';
import { formatDateTime } from '../lib/format';

export default function AuditLogsPage() {
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);

  const params = new URLSearchParams({ page: String(page), page_size: '30' });
  if (search.trim()) params.set('search', search.trim());

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['audit-logs', params.toString()],
    queryFn: () => apiRequest<PaginatedResponse<AuditLogItem>>(`/audit-logs?${params.toString()}`),
  });

  return (
    <div className="space-y-4">
      <div className="card p-4 flex items-center gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-ink-faint absolute left-3 top-2.5" />
          <input
            type="search"
            placeholder="Filter by action, resource, details..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="input-field pl-9"
          />
        </div>
      </div>

      <div className="card overflow-hidden">
        {isLoading ? (
          <TableSkeleton rows={8} cols={5} />
        ) : isError ? (
          <div className="p-4">
            <ErrorState
              message={error instanceof Error ? error.message : 'Unable to load audit logs.'}
              onRetry={() => void refetch()}
            />
          </div>
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            icon={ScrollText}
            title="No audit events found"
            description="Sensitive actions such as logins, scans, triage updates, policy changes, and exports are logged here."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-surface-subtle text-ink-muted uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-3 text-left">Timestamp</th>
                    <th className="px-4 py-3 text-left">User</th>
                    <th className="px-4 py-3 text-left">Action</th>
                    <th className="px-4 py-3 text-left">Resource</th>
                    <th className="px-4 py-3 text-left">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {data.items.map((log) => (
                    <tr key={log.id} className="hover:bg-surface-subtle/50">
                      <td className="px-4 py-2.5 whitespace-nowrap text-ink-muted">
                        {formatDateTime(log.created_at)}
                      </td>
                      <td className="px-4 py-2.5 text-ink">{log.user_email || 'system'}</td>
                      <td className="px-4 py-2.5 font-mono font-semibold text-cyan-400">
                        {log.action}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-ink-muted">
                        {log.resource_type}
                        {log.resource_id ? `:${log.resource_id}` : ''}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-ink-faint max-w-md truncate">
                        {JSON.stringify(log.details)}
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
