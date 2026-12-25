import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { ShieldAlert } from 'lucide-react';
import { MemoryRouter } from 'react-router-dom';
import { EmptyState, ErrorState, PriorityBadge, TableSkeleton } from '../components/ui/Primitives';
import { AppShell } from '../components/layout/AppShell';
import { ThemeProvider } from '../context/ThemeContext';
import { ToastProvider } from '../context/ToastContext';

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    loading: false,
    needsSetup: false,
    user: {
      id: 1,
      email: 'admin@test.local',
      full_name: 'Admin Tester',
      role: 'admin',
      is_active: true,
      created_at: new Date().toISOString(),
    },
    logout: vi.fn(),
  }),
}));

describe('UI primitives and AppShell navigation', () => {
  it('renders skeleton, empty, and recoverable error states', () => {
    const onRetry = vi.fn();
    const { rerender } = render(<TableSkeleton rows={3} cols={4} />);
    expect(screen.getByRole('status', { name: /Loading data/i })).toBeInTheDocument();

    rerender(
      <EmptyState
        icon={ShieldAlert}
        title="No items"
        description="Nothing here yet"
        actionLabel="Create"
        onAction={onRetry}
      />,
    );
    expect(screen.getByText('No items')).toBeInTheDocument();

    rerender(<ErrorState message="Network timeout" onRetry={onRetry} />);
    expect(screen.getByText('Network timeout')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Try again/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('renders semantic P1-P4 badges', () => {
    render(
      <div>
        <PriorityBadge tier="P1" />
        <PriorityBadge tier="P4" />
      </div>,
    );
    expect(screen.getByText('P1 Critical')).toBeInTheDocument();
    expect(screen.getByText('P4 Low')).toBeInTheDocument();
  });

  it('renders persistent sidebar with all 10 admin navigation links', () => {
    render(
      <ThemeProvider>
        <ToastProvider>
          <MemoryRouter initialEntries={['/vulnerabilities']}>
            <AppShell />
          </MemoryRouter>
        </ToastProvider>
      </ThemeProvider>,
    );
    for (const label of [
      'Dashboard',
      'Projects',
      'New Scan',
      'Vulnerabilities',
      'Components',
      'Threat Feeds',
      'Risk Policies',
      'Reports',
      'Audit Logs',
      'Settings',
    ]) {
      expect(screen.getByRole('link', { name: label })).toBeInTheDocument();
    }
  });
});
