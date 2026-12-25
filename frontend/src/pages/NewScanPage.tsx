import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Container, FolderOpen, Loader2, Upload } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { Project, Scan, SystemStatus } from '../types/api';
import { EmptyState, StatusBadge } from '../components/ui/Primitives';
import { useToast } from '../context/ToastContext';

type Mode = 'upload' | 'local' | 'docker';

export default function NewScanPage() {
  const [searchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const [mode, setMode] = useState<Mode>('upload');
  const [projectId, setProjectId] = useState<string>(searchParams.get('project_id') || '');
  const [file, setFile] = useState<File | null>(null);
  const [localPath, setLocalPath] = useState('');
  const [imageRef, setImageRef] = useState('');
  const [dockerScanner, setDockerScanner] = useState<'syft' | 'trivy'>('syft');
  const [activeScanId, setActiveScanId] = useState<number | null>(null);

  const projectsQuery = useQuery({
    queryKey: ['projects', false, ''],
    queryFn: () => apiRequest<Project[]>('/projects'),
  });

  const systemQuery = useQuery({
    queryKey: ['system-status'],
    queryFn: () => apiRequest<SystemStatus>('/system/status'),
  });

  useEffect(() => {
    if (!projectId && projectsQuery.data && projectsQuery.data.length > 0) {
      setProjectId(String(projectsQuery.data[0].id));
    }
  }, [projectId, projectsQuery.data]);

  const pollQuery = useQuery({
    queryKey: ['scan-poll', activeScanId],
    queryFn: () => apiRequest<Scan>(`/scans/${activeScanId}`),
    enabled: activeScanId !== null,
    refetchInterval: (query) => {
      const st = query.state.data?.status;
      return st === 'queued' || st === 'running' ? 1500 : false;
    },
  });

  useEffect(() => {
    const st = pollQuery.data?.status;
    if (st === 'completed' || st === 'completed_with_warnings') {
      void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      void queryClient.invalidateQueries({ queryKey: ['projects'] });
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
    }
  }, [pollQuery.data?.status, queryClient]);

  const uploadMutation = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error('Please choose an SBOM or lockfile to upload.');
      const fd = new FormData();
      fd.append('project_id', projectId);
      fd.append('file', file);
      return apiRequest<Scan>('/scans/upload', { method: 'POST', body: fd });
    },
    onSuccess: (scan) => {
      setActiveScanId(scan.id);
      pushToast('success', 'Scan queued', `Processing ${scan.source_ref}...`);
    },
    onError: (err) => pushToast('error', 'Upload failed', err instanceof Error ? err.message : undefined),
  });

  const localMutation = useMutation({
    mutationFn: () =>
      apiRequest<Scan>('/scans/local-path', {
        method: 'POST',
        body: JSON.stringify({ project_id: Number(projectId), path: localPath.trim() }),
      }),
    onSuccess: (scan) => {
      setActiveScanId(scan.id);
      pushToast('success', 'Local scan queued', `Analyzing ${scan.source_ref}...`);
    },
    onError: (err) => pushToast('error', 'Local scan failed', err instanceof Error ? err.message : undefined),
  });

  const dockerMutation = useMutation({
    mutationFn: () =>
      apiRequest<Scan>('/scans/docker', {
        method: 'POST',
        body: JSON.stringify({
          project_id: Number(projectId),
          image_ref: imageRef.trim(),
          scanner: dockerScanner,
        }),
      }),
    onSuccess: (scan) => {
      setActiveScanId(scan.id);
      pushToast('success', 'Docker scan queued', `Scanning ${scan.source_ref} with ${dockerScanner}...`);
    },
    onError: (err) => pushToast('error', 'Docker scan failed', err instanceof Error ? err.message : undefined),
  });

  const isSubmitting =
    uploadMutation.isPending || localMutation.isPending || dockerMutation.isPending;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!projectId) {
      pushToast('error', 'Select a project first');
      return;
    }
    if (mode === 'upload') uploadMutation.mutate();
    else if (mode === 'local') localMutation.mutate();
    else dockerMutation.mutate();
  };

  if (projectsQuery.data && projectsQuery.data.length === 0) {
    return (
      <div className="card">
        <EmptyState
          icon={FolderOpen}
          title="Create a project first"
          description="Every scan belongs to a project so findings, deltas, and triage workflows stay organized."
          actionLabel="Go to Projects"
          onAction={() => (window.location.href = '/projects')}
        />
      </div>
    );
  }

  const cliMap = Object.fromEntries(
    (systemQuery.data?.cli_scanners || []).map((s) => [s.name, s]),
  );

  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
      <div className="card p-6 xl:col-span-2">
        <h2 className="text-base font-semibold text-ink">Configure Scan Target</h2>
        <p className="text-xs text-ink-muted mt-1">
          Supports pure-Python CycloneDX JSON, SPDX JSON, package-lock.json, requirements.txt, and go.mod (max{' '}
          {systemQuery.data?.max_upload_mb ?? 15} MB).
        </p>

        {/* Source mode selector */}
        <div className="grid grid-cols-3 gap-2 mt-5 p-1 rounded-xl bg-surface-subtle border border-line">
          {([
            { id: 'upload', label: 'Upload File', icon: Upload },
            { id: 'local', label: 'Local Path', icon: FolderOpen },
            { id: 'docker', label: 'Docker Image', icon: Container },
          ] as const).map((tab) => {
            const Icon = tab.icon;
            const active = mode === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setMode(tab.id)}
                className={`flex items-center justify-center gap-2 rounded-lg py-2 text-xs font-semibold transition ${
                  active
                    ? 'bg-surface text-cyan-400 shadow-sm border border-line'
                    : 'text-ink-muted hover:text-ink'
                }`}
              >
                <Icon className="w-4 h-4" />
                {tab.label}
              </button>
            );
          })}
        </div>

        <form onSubmit={handleSubmit} className="space-y-5 mt-5">
          <div>
            <label htmlFor="scan-project" className="block text-xs font-medium text-ink-muted mb-1">
              Target Project
            </label>
            <select
              id="scan-project"
              required
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              className="input-field"
            >
              {(projectsQuery.data || []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          {mode === 'upload' && (
            <div>
              <label htmlFor="scan-file" className="block text-xs font-medium text-ink-muted mb-1">
                SBOM or Lockfile
              </label>
              <input
                id="scan-file"
                type="file"
                accept=".json,.txt,.mod"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="block w-full text-xs text-ink-muted file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border file:border-line file:bg-surface-subtle file:text-ink file:font-medium hover:file:bg-surface-elevated cursor-pointer"
              />
              {file && (
                <p className="text-xs text-ink-faint mt-2">
                  Selected: <strong className="text-ink">{file.name}</strong> ({(file.size / 1024).toFixed(1)} KB)
                </p>
              )}
            </div>
          )}

          {mode === 'local' && (
            <div>
              <label htmlFor="scan-local-path" className="block text-xs font-medium text-ink-muted mb-1">
                Relative Path Inside SCAN_ALLOWED_ROOT ({systemQuery.data?.scan_allowed_root || 'scan_root'})
              </label>
              <input
                id="scan-local-path"
                required
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                className="input-field font-mono"
                placeholder="my-service/requirements.txt or my-service"
              />
              <p className="text-[11px] text-ink-faint mt-1">
                Path traversal outside SCAN_ALLOWED_ROOT is strictly blocked server-side.
              </p>
            </div>
          )}

          {mode === 'docker' && (
            <div className="space-y-4">
              <div>
                <label htmlFor="scan-docker-scanner" className="block text-xs font-medium text-ink-muted mb-1">
                  CLI Scanner Engine
                </label>
                <select
                  id="scan-docker-scanner"
                  value={dockerScanner}
                  onChange={(e) => setDockerScanner(e.target.value as 'syft' | 'trivy')}
                  className="input-field"
                >
                  <option value="syft">
                    syft {cliMap.syft?.available ? '(installed)' : '(not installed)'}
                  </option>
                  <option value="trivy">
                    trivy {cliMap.trivy?.available ? '(installed)' : '(not installed)'}
                  </option>
                </select>
                {!cliMap[dockerScanner]?.available && (
                  <p className="text-xs text-amber-400 mt-1.5">
                    {dockerScanner} is not detected on this server. Install it or upload a CycloneDX/SPDX JSON SBOM instead.
                  </p>
                )}
              </div>
              <div>
                <label htmlFor="scan-image-ref" className="block text-xs font-medium text-ink-muted mb-1">
                  Image Reference
                </label>
                <input
                  id="scan-image-ref"
                  required
                  value={imageRef}
                  onChange={(e) => setImageRef(e.target.value)}
                  className="input-field font-mono"
                  placeholder="python:3.11-slim"
                />
              </div>
            </div>
          )}

          <button type="submit" disabled={isSubmitting} className="btn-primary">
            {isSubmitting && <Loader2 className="w-4 h-4 animate-spin" />}
            {isSubmitting ? 'Submitting Scan...' : 'Start Vulnerability Scan'}
          </button>
        </form>
      </div>

      {/* Live job status panel */}
      <div className="card p-6 space-y-4">
        <h2 className="text-sm font-semibold text-ink">Live Scan Status</h2>
        {!pollQuery.data ? (
          <p className="text-xs text-ink-muted leading-relaxed">
            Submit a scan to track live component extraction, OSV.dev batch matching, CISA KEV/EPSS enrichment, and deterministic P1–P4 prioritization.
          </p>
        ) : (
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-ink-muted">Scan ID</span>
              <span className="font-mono font-semibold text-ink">#{pollQuery.data.id}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-ink-muted">Status</span>
              <StatusBadge status={pollQuery.data.status} />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-ink-muted">Components</span>
              <span className="font-mono text-ink">{pollQuery.data.component_count}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-ink-muted">Findings</span>
              <span className="font-mono text-ink">{pollQuery.data.finding_count}</span>
            </div>
            {pollQuery.data.error_message && (
              <div className="rounded-lg bg-amber-500/10 border border-amber-500/30 p-3 text-amber-300">
                {pollQuery.data.error_message}
              </div>
            )}
            {(pollQuery.data.status === 'queued' || pollQuery.data.status === 'running') && (
              <div className="flex items-center gap-2 text-cyan-400 pt-2">
                <Loader2 className="w-4 h-4 animate-spin" />
                Polling job progress...
              </div>
            )}
            {(pollQuery.data.status === 'completed' ||
              pollQuery.data.status === 'completed_with_warnings') && (
              <Link
                to={`/vulnerabilities?scan_id=${pollQuery.data.id}`}
                className="btn-primary w-full mt-2"
              >
                Inspect Prioritized Findings →
              </Link>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
