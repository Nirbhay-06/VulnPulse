import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Radio, RefreshCw, Search } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { FeedHealth, FeedSyncLog, KevEntry, PaginatedResponse } from '../types/api';
import {
  EmptyState,
  ErrorState,
  Pagination,
  Skeleton,
  StatusBadge,
  TableSkeleton,
} from '../components/ui/Primitives';
import { formatDateTime, humanizeLabel } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export default function ThreatFeedsPage() {
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [kevSearch, setKevSearch] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [kevPage, setKevPage] = useState(1);

  const statusQuery = useQuery({
    queryKey: ['feeds-status'],
    queryFn: () => apiRequest<{ kev_cache_count: number; feeds: FeedHealth[] }>('/feeds/status'),
    refetchInterval: 10000,
  });

  const historyQuery = useQuery({
    queryKey: ['feeds-history'],
    queryFn: () => apiRequest<PaginatedResponse<FeedSyncLog>>('/feeds/history?page_size=15'),
  });

  const kevParams = new URLSearchParams({
    page: String(kevPage),
    page_size: '20',
    ransomware_only: String(ransomwareOnly),
  });
  if (kevSearch.trim()) kevParams.set('search', kevSearch.trim());

  const kevQuery = useQuery({
    queryKey: ['kev-browser', kevParams.toString()],
    queryFn: () => apiRequest<PaginatedResponse<KevEntry>>(`/feeds/kev?${kevParams.toString()}`),
  });

  const syncMutation = useMutation({
    mutationFn: (feed: 'kev' | 'epss') =>
      apiRequest(`/feeds/sync/${feed}`, { method: 'POST' }),
    onSuccess: (_data, feed) => {
      pushToast('info', `${feed.toUpperCase()} sync triggered`, 'Running in the background. Cached data stays active if offline.');
      setTimeout(() => {
        void queryClient.invalidateQueries({ queryKey: ['feeds-status'] });
        void queryClient.invalidateQueries({ queryKey: ['feeds-history'] });
        void queryClient.invalidateQueries({ queryKey: ['kev-browser'] });
      }, 2500);
    },
    onError: (err) => pushToast('error', 'Sync failed', err instanceof Error ? err.message : undefined),
  });

  const isAdmin = user?.role === 'admin';

  return (
    <div className="space-y-6">
      {/* Feed cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {statusQuery.isLoading ? (
          <>
            <div className="card p-5"><Skeleton className="h-24 w-full" /></div>
            <div className="card p-5"><Skeleton className="h-24 w-full" /></div>
          </>
        ) : statusQuery.isError ? (
          <div className="md:col-span-2">
            <ErrorState
              message={statusQuery.error instanceof Error ? statusQuery.error.message : 'Unable to load feeds.'}
              onRetry={() => void statusQuery.refetch()}
            />
          </div>
        ) : (
          (statusQuery.data?.feeds || []).map((feed) => (
            <div key={feed.feed_name} className="card p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
                    <Radio className="w-4 h-4 text-cyan-400" />
                    {humanizeLabel(feed.feed_name)}
                  </h2>
                  <StatusBadge status={feed.status} />
                </div>
                <p className="text-xs text-ink-muted mt-2">
                  {feed.feed_name === 'cisa_kev'
                    ? `${statusQuery.data?.kev_cache_count.toLocaleString() || 0} CVEs cached in local database`
                    : `Last sync updated ${feed.records_processed} vulnerability EPSS score(s)`}
                </p>
                <p className="text-[11px] text-ink-faint mt-1">
                  Last run: {formatDateTime(feed.completed_at || feed.started_at)}
                </p>
                {feed.error_message && (
                  <p className="text-xs text-amber-400 mt-2 rounded bg-amber-500/10 border border-amber-500/30 p-2">
                    {feed.error_message}
                  </p>
                )}
              </div>
              {isAdmin ? (
                <button
                  type="button"
                  disabled={syncMutation.isPending}
                  onClick={() => syncMutation.mutate(feed.feed_name === 'cisa_kev' ? 'kev' : 'epss')}
                  className="btn-secondary self-start text-xs"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${syncMutation.isPending ? 'animate-spin' : ''}`} />
                  Sync {feed.feed_name === 'cisa_kev' ? 'CISA KEV' : 'FIRST EPSS'} Now
                </button>
              ) : (
                <p className="text-[11px] text-ink-faint">Read-only access (admin required to sync).</p>
              )}
            </div>
          ))
        )}
      </div>

      {/* Sync history */}
      <div className="card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-line">
          <h3 className="text-sm font-semibold text-ink">Sync History</h3>
        </div>
        {historyQuery.isLoading ? (
          <TableSkeleton rows={4} cols={5} />
        ) : !historyQuery.data || historyQuery.data.items.length === 0 ? (
          <EmptyState
            icon={Radio}
            title="No sync runs yet"
            description="Admins can trigger CISA KEV and FIRST EPSS feed updates above. Offline runs preserve cached records."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-surface-subtle text-ink-muted uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-2.5 text-left">Feed</th>
                  <th className="px-4 py-2.5 text-left">Status</th>
                  <th className="px-4 py-2.5 text-right">Records</th>
                  <th className="px-4 py-2.5 text-left">Started</th>
                  <th className="px-4 py-2.5 text-left">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {historyQuery.data.items.map((log) => (
                  <tr key={log.id} className="hover:bg-surface-subtle/50">
                    <td className="px-4 py-2.5 font-medium">{humanizeLabel(log.feed_name)}</td>
                    <td className="px-4 py-2.5"><StatusBadge status={log.status} /></td>
                    <td className="px-4 py-2.5 text-right font-mono">{log.records_processed}</td>
                    <td className="px-4 py-2.5 text-ink-muted">{formatDateTime(log.started_at)}</td>
                    <td className="px-4 py-2.5 text-ink-muted max-w-md truncate">{log.error_message || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* CISA KEV browser */}
      <div className="card overflow-hidden">
        <div className="px-5 py-4 border-b border-line flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-ink">Cached CISA KEV Browser</h3>
          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-ink-faint absolute left-2.5 top-2.5" />
              <input
                type="search"
                placeholder="Search CVE, vendor, product..."
                value={kevSearch}
                onChange={(e) => {
                  setKevSearch(e.target.value);
                  setKevPage(1);
                }}
                className="input-field pl-8 py-1.5 text-xs w-60"
              />
            </div>
            <label className="inline-flex items-center gap-1.5 text-xs text-ink-muted cursor-pointer">
              <input
                type="checkbox"
                checked={ransomwareOnly}
                onChange={(e) => {
                  setRansomwareOnly(e.target.checked);
                  setKevPage(1);
                }}
              />
              Ransomware only
            </label>
          </div>
        </div>

        {kevQuery.isLoading ? (
          <TableSkeleton rows={6} cols={5} />
        ) : !kevQuery.data || kevQuery.data.items.length === 0 ? (
          <EmptyState
            icon={Radio}
            title="No cached KEV entries"
            description="Sync the CISA KEV feed when online to browse known exploited vulnerabilities locally."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-surface-subtle text-ink-muted uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-2.5 text-left">CVE ID</th>
                    <th className="px-4 py-2.5 text-left">Vendor / Product</th>
                    <th className="px-4 py-2.5 text-left">Vulnerability</th>
                    <th className="px-4 py-2.5 text-left">Added</th>
                    <th className="px-4 py-2.5 text-left">Ransomware</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {kevQuery.data.items.map((k) => (
                    <tr key={k.cve_id} className="hover:bg-surface-subtle/50">
                      <td className="px-4 py-2.5 font-mono font-semibold text-red-400">{k.cve_id}</td>
                      <td className="px-4 py-2.5">
                        <div className="text-ink font-medium">{k.vendor_project}</div>
                        <div className="text-ink-faint">{k.product}</div>
                      </td>
                      <td className="px-4 py-2.5 max-w-md">
                        <div className="text-ink font-medium truncate">{k.vulnerability_name}</div>
                        <div className="text-ink-muted line-clamp-1">{k.short_description}</div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-ink-muted">{k.date_added}</td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                            k.known_ransomware_campaign_use.toLowerCase() === 'known'
                              ? 'bg-red-500/15 text-red-400'
                              : 'bg-slate-500/15 text-ink-faint'
                          }`}
                        >
                          {k.known_ransomware_campaign_use}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={kevQuery.data.page}
              pages={kevQuery.data.pages}
              total={kevQuery.data.total}
              onPageChange={setKevPage}
            />
          </>
        )}
      </div>
    </div>
  );
}
