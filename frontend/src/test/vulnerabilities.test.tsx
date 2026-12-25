import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import VulnerabilitiesPage from '../pages/VulnerabilitiesPage';
import { ToastProvider } from '../context/ToastContext';

const sampleFinding = {
  id: 42,
  project_id: 1,
  project_name: 'payments-api',
  scan_id: 7,
  component_id: 9,
  ecosystem: 'PyPI',
  component_name: 'requests',
  component_version: '2.28.1',
  purl: 'pkg:pypi/requests@2.28.1',
  source_file: 'requirements.txt',
  vulnerability_id: 3,
  osv_id: 'GHSA-j8r2-6x86-q33q',
  cve_id: 'CVE-2023-32681',
  summary: 'Leak of Proxy-Authorization header',
  severity: 'HIGH',
  cvss_score: 7.5,
  epss_score: 0.91,
  is_kev: true,
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-32681'],
  priority_tier: 'P1',
  priority_reason: 'P1: Listed in CISA KEV with EPSS 0.91',
  triage_status: 'open',
  triage_note: '',
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

describe('VulnerabilitiesPage', () => {
  it('renders findings and opens detail drawer when row is clicked', async () => {
    const fetchMock = vi.fn().mockImplementation(async (input: string) => {
      if (input.includes('/projects')) {
        return { ok: true, status: 200, json: async () => [{ id: 1, name: 'payments-api' }] };
      }
      if (input.includes('/findings/42')) {
        return { ok: true, status: 200, json: async () => ({ ...sampleFinding, kev_entry: null }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({ items: [sampleFinding], total: 1, page: 1, page_size: 25, pages: 1 }),
      };
    });
    vi.stubGlobal('fetch', fetchMock);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <ToastProvider>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <VulnerabilitiesPage />
          </MemoryRouter>
        </QueryClientProvider>
      </ToastProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('CVE-2023-32681')).toBeInTheDocument();
    });

    // Click row to open detail slide-over drawer
    fireEvent.click(screen.getByText('CVE-2023-32681'));
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
      expect(screen.getByText(/Prioritization Explanation/i)).toBeInTheDocument();
    });

    // Change priority filter triggers query
    fireEvent.change(screen.getByLabelText('Filter by priority'), { target: { value: 'P1' } });
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([url]) => String(url).includes('priority_tier=P1'))).toBe(true);
    });

    vi.unstubAllGlobals();
  });
});
