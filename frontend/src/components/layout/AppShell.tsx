import React, { useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Activity,
  Boxes,
  FileBarChart2,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Radio,
  ScanLine,
  ScrollText,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  X,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { useToast } from '../../context/ToastContext';

interface NavItem {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: 'Overview',
    items: [{ label: 'Dashboard', to: '/', icon: LayoutDashboard }],
  },
  {
    title: 'Operations',
    items: [
      { label: 'Projects', to: '/projects', icon: FolderKanban },
      { label: 'New Scan', to: '/scans/new', icon: ScanLine },
      { label: 'Vulnerabilities', to: '/vulnerabilities', icon: ShieldAlert },
      { label: 'Components', to: '/components', icon: Boxes },
    ],
  },
  {
    title: 'Intelligence & Risk',
    items: [
      { label: 'Threat Feeds', to: '/feeds', icon: Radio },
      { label: 'Risk Policies', to: '/policies', icon: SlidersHorizontal },
      { label: 'Reports', to: '/reports', icon: FileBarChart2 },
    ],
  },
  {
    title: 'Administration',
    items: [
      { label: 'Audit Logs', to: '/audit-logs', icon: ScrollText, adminOnly: true },
      { label: 'Settings', to: '/settings', icon: Settings },
    ],
  },
];

const ROUTE_TITLES: Array<{ match: (p: string) => boolean; title: string }> = [
  { match: (p) => p === '/', title: 'Executive Dashboard' },
  { match: (p) => p.startsWith('/projects/'), title: 'Project Detail' },
  { match: (p) => p === '/projects', title: 'Projects' },
  { match: (p) => p.startsWith('/scans/new'), title: 'New Scan Wizard' },
  { match: (p) => p.startsWith('/vulnerabilities'), title: 'Vulnerabilities Workbench' },
  { match: (p) => p.startsWith('/components'), title: 'Components Explorer' },
  { match: (p) => p.startsWith('/feeds'), title: 'Threat Feeds Center' },
  { match: (p) => p.startsWith('/policies'), title: 'Risk Policies & Simulator' },
  { match: (p) => p.startsWith('/reports'), title: 'Reports & Exports' },
  { match: (p) => p.startsWith('/audit-logs'), title: 'Audit Logs' },
  { match: (p) => p.startsWith('/settings'), title: 'Settings' },
];

export function AppShell() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { pushToast } = useToast();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);

  const pageTitle =
    ROUTE_TITLES.find((entry) => entry.match(location.pathname))?.title || 'VulnPulse';

  const handleLogout = async () => {
    await logout();
    pushToast('info', 'Signed out', 'Your session has ended.');
  };

  const renderNav = (onSelect?: () => void) => (
    <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Primary navigation">
      {NAV_GROUPS.map((group) => {
        const visible = group.items.filter((item) => !item.adminOnly || user?.role === 'admin');
        if (visible.length === 0) return null;
        return (
          <div key={group.title}>
            <p className="px-3 mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">
              {group.title}
            </p>
            <ul className="space-y-1">
              {visible.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.to === '/'}
                      onClick={onSelect}
                      className={({ isActive }) =>
                        `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                          isActive
                            ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                            : 'text-ink-muted hover:text-ink hover:bg-surface-subtle border border-transparent'
                        }`
                      }
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span>{item.label}</span>
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen flex bg-canvas text-ink">
      {/* Desktop persistent sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-surface border-r border-line">
        <div className="h-16 px-5 border-b border-line flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
            <Activity className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <p className="font-bold text-sm tracking-tight text-ink leading-none">VulnPulse</p>
            <p className="text-[11px] text-ink-faint mt-0.5 leading-none">Risk Prioritizer</p>
          </div>
        </div>
        {renderNav()}
        <div className="p-4 border-t border-line">
          <div className="text-xs text-ink-faint flex items-center justify-between">
            <span>FOSS v1.0.0</span>
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              Ready
            </span>
          </div>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-950/60" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 w-72 max-w-[85vw] bg-surface border-r border-line flex flex-col">
            <div className="h-16 px-5 border-b border-line flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Activity className="w-5 h-5 text-cyan-400" />
                <span className="font-bold text-sm">VulnPulse</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                className="p-1.5 rounded-lg hover:bg-surface-subtle text-ink-muted"
                aria-label="Close navigation"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {renderNav(() => setMobileOpen(false))}
          </aside>
        </div>
      )}

      {/* Main content area */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-64">
        <header className="sticky top-0 z-30 h-16 bg-surface/85 backdrop-blur border-b border-line px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg hover:bg-surface-subtle text-ink-muted"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-base sm:text-lg font-semibold text-ink truncate">{pageTitle}</h1>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <button
              type="button"
              onClick={toggleTheme}
              className="p-2 rounded-lg border border-line bg-surface-subtle hover:bg-surface-elevated text-ink-muted hover:text-ink transition"
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {user && (
              <div className="flex items-center gap-2.5 pl-2 border-l border-line">
                <div className="hidden sm:block text-right">
                  <p className="text-xs font-medium text-ink leading-tight">{user.full_name}</p>
                  <span
                    className={`inline-block text-[10px] font-semibold uppercase tracking-wide px-1.5 py-0.5 rounded mt-0.5 ${
                      user.role === 'admin'
                        ? 'bg-cyan-500/15 text-cyan-400'
                        : 'bg-slate-500/15 text-ink-muted'
                    }`}
                  >
                    {user.role}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleLogout()}
                  className="btn-secondary px-2.5 py-1.5 text-xs"
                  title="Sign out"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">Logout</span>
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
