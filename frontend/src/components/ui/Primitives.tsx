import React, { useEffect } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight, RefreshCw, X } from 'lucide-react';
import type { PriorityTier, TriageStatus } from '../../types/api';
import { humanizeLabel } from '../../lib/format';

export function PriorityBadge({ tier }: { tier: PriorityTier | string }) {
  const styles: Record<string, string> = {
    P1: 'bg-red-500/15 text-red-400 border-red-500/40 dark:text-red-300',
    P2: 'bg-orange-500/15 text-orange-600 border-orange-500/40 dark:text-orange-300',
    P3: 'bg-amber-500/15 text-amber-700 border-amber-500/40 dark:text-amber-300',
    P4: 'bg-slate-500/15 text-slate-600 border-slate-500/40 dark:text-slate-300',
  };
  const labels: Record<string, string> = {
    P1: 'P1 Critical',
    P2: 'P2 High',
    P3: 'P3 Medium',
    P4: 'P4 Low',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${
        styles[tier] || styles.P4
      }`}
    >
      {labels[tier] || tier}
    </span>
  );
}

export function StatusBadge({ status }: { status: TriageStatus | string }) {
  const map: Record<string, string> = {
    open: 'bg-red-500/10 text-red-500 border-red-500/30',
    in_progress: 'bg-cyan-500/10 text-cyan-500 border-cyan-500/30',
    mitigated: 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30',
    accepted_risk: 'bg-amber-500/10 text-amber-500 border-amber-500/30',
    false_positive: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    completed: 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30',
    success: 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30',
    completed_with_warnings: 'bg-amber-500/10 text-amber-500 border-amber-500/30',
    running: 'bg-cyan-500/10 text-cyan-500 border-cyan-500/30',
    queued: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    failed: 'bg-red-500/10 text-red-500 border-red-500/30',
    never_synced: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${
        map[status] || 'bg-slate-500/10 text-slate-400 border-slate-500/30'
      }`}
    >
      {humanizeLabel(status)}
    </span>
  );
}

export function Skeleton({ className = 'h-4 w-full' }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-surface-subtle ${className}`} aria-hidden="true" />;
}

export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div className="space-y-3 p-4" role="status" aria-label="Loading data">
      {Array.from({ length: rows }).map((_, rIdx) => (
        <div key={rIdx} className="grid gap-4" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
          {Array.from({ length: cols }).map((__, cIdx) => (
            <Skeleton key={cIdx} className="h-5 w-full" />
          ))}
        </div>
      ))}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  actionLabel,
  onAction,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-14 px-6">
      <div className="w-12 h-12 rounded-xl bg-surface-subtle border border-line flex items-center justify-center mb-4">
        <Icon className="w-6 h-6 text-ink-faint" />
      </div>
      <h3 className="text-base font-semibold text-ink">{title}</h3>
      <p className="text-sm text-ink-muted max-w-md mt-1">{description}</p>
      {actionLabel && onAction && (
        <button type="button" onClick={onAction} className="btn-primary mt-5">
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="card border-red-500/30 p-8 flex flex-col items-center text-center">
      <div className="w-11 h-11 rounded-xl bg-red-500/10 flex items-center justify-center mb-3">
        <AlertTriangle className="w-5 h-5 text-red-400" />
      </div>
      <h3 className="text-base font-semibold text-ink">Unable to load data</h3>
      <p className="text-sm text-ink-muted max-w-md mt-1">{message}</p>
      {onRetry && (
        <button type="button" onClick={onRetry} className="btn-secondary mt-4">
          <RefreshCw className="w-4 h-4" />
          Try again
        </button>
      )}
    </div>
  );
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error.message || 'Unexpected rendering error.' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="p-8 max-w-lg mx-auto">
          <ErrorState
            message={this.state.message}
            onRetry={() => this.setState({ hasError: false, message: '' })}
          />
        </div>
      );
    }
    return this.props.children;
  }
}

export function Drawer({
  open,
  title,
  subtitle,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true">
      <div className="fixed inset-0 bg-slate-950/60 backdrop-blur-sm" onClick={onClose} />
      <div className="relative z-10 w-full max-w-xl bg-surface border-l border-line h-full flex flex-col shadow-2xl">
        <div className="px-6 py-4 border-b border-line flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-ink truncate">{title}</h2>
            {subtitle && <p className="text-xs text-ink-muted mt-0.5 truncate">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-surface-subtle text-ink-muted hover:text-ink transition"
            aria-label="Close drawer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-6">{children}</div>
      </div>
    </div>
  );
}

export function Modal({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
      <div className="fixed inset-0 bg-slate-950/60 backdrop-blur-sm" onClick={onClose} />
      <div className="relative z-10 w-full max-w-lg card shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-line flex items-center justify-between">
          <h2 className="text-base font-semibold text-ink">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-surface-subtle text-ink-muted hover:text-ink transition"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-6">{children}</div>
      </div>
    </div>
  );
}

export function Pagination({
  page,
  pages,
  total,
  onPageChange,
}: {
  page: number;
  pages: number;
  total: number;
  onPageChange: (nextPage: number) => void;
}) {
  if (total === 0) return null;
  return (
    <div className="flex items-center justify-between px-4 py-3 border-t border-line text-xs text-ink-muted">
      <span>
        Page <strong className="text-ink">{page}</strong> of{' '}
        <strong className="text-ink">{Math.max(1, pages)}</strong> ({total.toLocaleString()} total)
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          className="btn-secondary px-2.5 py-1.5 text-xs"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          <ChevronLeft className="w-3.5 h-3.5" /> Prev
        </button>
        <button
          type="button"
          className="btn-secondary px-2.5 py-1.5 text-xs"
          disabled={page >= pages}
          onClick={() => onPageChange(page + 1)}
        >
          Next <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
