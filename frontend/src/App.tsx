import React, { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { AppShell } from './components/layout/AppShell';
import { ErrorBoundary, Skeleton } from './components/ui/Primitives';

const SetupPage = lazy(() => import('./pages/SetupPage'));
const LoginPage = lazy(() => import('./pages/LoginPage'));
const DashboardPage = lazy(() => import('./pages/DashboardPage'));
const ProjectsPage = lazy(() => import('./pages/ProjectsPage'));
const ProjectDetailPage = lazy(() => import('./pages/ProjectDetailPage'));
const NewScanPage = lazy(() => import('./pages/NewScanPage'));
const VulnerabilitiesPage = lazy(() => import('./pages/VulnerabilitiesPage'));
const ComponentsPage = lazy(() => import('./pages/ComponentsPage'));
const ThreatFeedsPage = lazy(() => import('./pages/ThreatFeedsPage'));
const RiskPoliciesPage = lazy(() => import('./pages/RiskPoliciesPage'));
const ReportsPage = lazy(() => import('./pages/ReportsPage'));
const AuditLogsPage = lazy(() => import('./pages/AuditLogsPage'));
const SettingsPage = lazy(() => import('./pages/SettingsPage'));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function PageLoader() {
  return (
    <div className="space-y-4 p-2">
      <Skeleton className="h-8 w-52" />
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
      </div>
      <Skeleton className="h-64 w-full" />
    </div>
  );
}

function RequireAuth({ children, adminOnly = false }: { children: React.ReactNode; adminOnly?: boolean }) {
  const { loading, needsSetup, user } = useAuth();
  if (loading) return <div className="p-8"><PageLoader /></div>;
  if (needsSetup) return <Navigate to="/setup" replace />;
  if (!user) return <Navigate to="/login" replace />;
  if (adminOnly && user.role !== 'admin') return <Navigate to="/" replace />;
  return <>{children}</>;
}

function SetupRoute() {
  const { loading, needsSetup, user } = useAuth();
  if (loading) return <div className="p-8"><PageLoader /></div>;
  if (!needsSetup) return <Navigate to={user ? '/' : '/login'} replace />;
  return <SetupPage />;
}

function LoginRoute() {
  const { loading, needsSetup, user } = useAuth();
  if (loading) return <div className="p-8"><PageLoader /></div>;
  if (needsSetup) return <Navigate to="/setup" replace />;
  if (user) return <Navigate to="/" replace />;
  return <LoginPage />;
}

export function AppRoutes() {
  return (
    <Suspense fallback={<PageLoader />}>
      <Routes>
        <Route path="/setup" element={<SetupRoute />} />
        <Route path="/login" element={<LoginRoute />} />
        <Route
          path="/"
          element={
            <RequireAuth>
              <AppShell />
            </RequireAuth>
          }
        >
          <Route index element={<DashboardPage />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/:projectId" element={<ProjectDetailPage />} />
          <Route path="scans/new" element={<NewScanPage />} />
          <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="components" element={<ComponentsPage />} />
          <Route path="feeds" element={<ThreatFeedsPage />} />
          <Route path="policies" element={<RiskPoliciesPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route
            path="audit-logs"
            element={
              <RequireAuth adminOnly>
                <AuditLogsPage />
              </RequireAuth>
            }
          />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <ThemeProvider>
        <ToastProvider>
          <QueryClientProvider client={queryClient}>
            <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
              <AuthProvider>
                <AppRoutes />
              </AuthProvider>
            </BrowserRouter>
          </QueryClientProvider>
        </ToastProvider>
      </ThemeProvider>
    </ErrorBoundary>
  );
}
