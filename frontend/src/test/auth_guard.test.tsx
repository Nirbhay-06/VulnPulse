import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../context/AuthContext';
import { ThemeProvider } from '../context/ThemeContext';
import { ToastProvider } from '../context/ToastContext';
import { AppRoutes } from '../App';

function renderWithRoute(initialRoute: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <ThemeProvider>
      <ToastProvider>
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={[initialRoute]}>
            <AuthProvider>
              <AppRoutes />
            </AuthProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('Auth guards', () => {
  it('redirects to /setup when no users exist', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ needs_setup: true, authenticated: false, user: null }),
      }),
    );

    renderWithRoute('/');
    await waitFor(() => {
      expect(screen.getByText(/VulnPulse Setup/i)).toBeInTheDocument();
    });
    vi.unstubAllGlobals();
  });

  it('redirects to /login when setup is done but unauthenticated', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ needs_setup: false, authenticated: false, user: null }),
      }),
    );

    renderWithRoute('/projects');
    await waitFor(() => {
      expect(screen.getByText(/Sign in to your security workspace/i)).toBeInTheDocument();
    });
    vi.unstubAllGlobals();
  });
});
