import React, { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, Info, X, XCircle } from 'lucide-react';

type ToastKind = 'success' | 'error' | 'info';

interface ToastItem {
  id: number;
  kind: ToastKind;
  title: string;
  message?: string;
}

interface ToastContextValue {
  pushToast: (kind: ToastKind, title: string, message?: string) => void;
}

const ToastContext = createContext<ToastContextValue | undefined>(undefined);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (kind: ToastKind, title: string, message?: string) => {
      const id = Date.now() + Math.floor(Math.random() * 1000);
      setToasts((prev) => [...prev.slice(-3), { id, kind, title, message }]);
      setTimeout(() => dismiss(id), 4500);
    },
    [dismiss],
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-full max-w-sm pointer-events-none px-4 sm:px-0"
        aria-live="polite"
      >
        {toasts.map((toast) => {
          const Icon =
            toast.kind === 'success'
              ? CheckCircle2
              : toast.kind === 'error'
                ? XCircle
                : Info;
          const borderClass =
            toast.kind === 'success'
              ? 'border-emerald-500/40'
              : toast.kind === 'error'
                ? 'border-red-500/40'
                : 'border-cyan-500/40';
          const iconClass =
            toast.kind === 'success'
              ? 'text-emerald-400'
              : toast.kind === 'error'
                ? 'text-red-400'
                : 'text-cyan-400';

          return (
            <div
              key={toast.id}
              className={`pointer-events-auto card ${borderClass} p-3.5 shadow-lg flex items-start gap-3`}
              role="status"
            >
              <Icon className={`w-5 h-5 mt-0.5 shrink-0 ${iconClass}`} />
              <div className="flex-1 min-w-0">
                <p className="text-sm font-medium text-ink">{toast.title}</p>
                {toast.message && (
                  <p className="text-xs text-ink-muted mt-0.5 break-words">{toast.message}</p>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismiss(toast.id)}
                className="text-ink-faint hover:text-ink transition"
                aria-label="Dismiss notification"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}
