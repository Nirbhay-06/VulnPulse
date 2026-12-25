import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Archive, ArchiveRestore, FolderKanban, Pencil, Plus, Search } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { Project } from '../types/api';
import {
  EmptyState,
  ErrorState,
  Modal,
  PriorityBadge,
  Skeleton,
  StatusBadge,
} from '../components/ui/Primitives';
import { formatDateTime } from '../lib/format';
import { useToast } from '../context/ToastContext';

export default function ProjectsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const [search, setSearch] = useState('');
  const [includeArchived, setIncludeArchived] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['projects', includeArchived, search],
    queryFn: () =>
      apiRequest<Project[]>(
        `/projects?include_archived=${includeArchived}${search.trim() ? `&search=${encodeURIComponent(search.trim())}` : ''}`,
      ),
  });

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (editing) {
        return apiRequest<Project>(`/projects/${editing.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ name: name.trim(), description: description.trim() }),
        });
      }
      return apiRequest<Project>('/projects', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), description: description.trim() }),
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      pushToast('success', editing ? 'Project updated' : 'Project created');
      setModalOpen(false);
      setEditing(null);
      setName('');
      setDescription('');
    },
    onError: (err) => pushToast('error', 'Save failed', err instanceof Error ? err.message : undefined),
  });

  const archiveMutation = useMutation({
    mutationFn: (project: Project) =>
      apiRequest<Project>(`/projects/${project.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_archived: !project.is_archived }),
      }),
    onSuccess: (updated) => {
      void queryClient.invalidateQueries({ queryKey: ['projects'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      pushToast('info', updated.is_archived ? 'Project archived' : 'Project restored');
    },
    onError: (err) => pushToast('error', 'Action failed', err instanceof Error ? err.message : undefined),
  });

  const openCreate = () => {
    setEditing(null);
    setName('');
    setDescription('');
    setModalOpen(true);
  };

  const openEdit = (p: Project) => {
    setEditing(p);
    setName(p.name);
    setDescription(p.description);
    setModalOpen(true);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    saveMutation.mutate();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-1 items-center gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-ink-faint absolute left-3 top-2.5" />
            <input
              type="search"
              placeholder="Search projects..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input-field pl-9"
            />
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-ink-muted cursor-pointer select-none">
            <input
              type="checkbox"
              checked={includeArchived}
              onChange={(e) => setIncludeArchived(e.target.checked)}
              className="rounded border-line"
            />
            Show archived
          </label>
        </div>
        <button type="button" onClick={openCreate} className="btn-primary">
          <Plus className="w-4 h-4" />
          New Project
        </button>
      </div>

      {isLoading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="card p-5 space-y-3">
              <Skeleton className="h-5 w-40" />
              <Skeleton className="h-4 w-full" />
              <Skeleton className="h-8 w-3/4" />
            </div>
          ))}
        </div>
      ) : isError ? (
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load projects.'}
          onRetry={() => void refetch()}
        />
      ) : !data || data.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={FolderKanban}
            title="No projects found"
            description="Create a project to organize your SBOM scans, track risk trends, and manage triage workflows."
            actionLabel="Create First Project"
            onAction={openCreate}
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {data.map((project) => (
            <div key={project.id} className="card p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <Link
                    to={`/projects/${project.id}`}
                    className="text-base font-semibold text-ink hover:text-cyan-400 transition truncate"
                  >
                    {project.name}
                  </Link>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => openEdit(project)}
                      className="p-1.5 rounded-lg hover:bg-surface-subtle text-ink-muted hover:text-ink"
                      title="Edit project"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => archiveMutation.mutate(project)}
                      className="p-1.5 rounded-lg hover:bg-surface-subtle text-ink-muted hover:text-ink"
                      title={project.is_archived ? 'Restore project' : 'Archive project'}
                    >
                      {project.is_archived ? (
                        <ArchiveRestore className="w-3.5 h-3.5" />
                      ) : (
                        <Archive className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>
                <p className="text-xs text-ink-muted mt-1 line-clamp-2 min-h-[2rem]">
                  {project.description || 'No description provided.'}
                </p>

                <div className="flex flex-wrap gap-1.5 mt-3">
                  <PriorityBadge tier="P1" />
                  <span className="text-xs font-mono mr-2">{project.tier_counts.P1}</span>
                  <PriorityBadge tier="P2" />
                  <span className="text-xs font-mono mr-2">{project.tier_counts.P2}</span>
                  <PriorityBadge tier="P3" />
                  <span className="text-xs font-mono mr-2">{project.tier_counts.P3}</span>
                  <PriorityBadge tier="P4" />
                  <span className="text-xs font-mono">{project.tier_counts.P4}</span>
                </div>
              </div>

              <div className="pt-3 border-t border-line flex items-center justify-between text-xs text-ink-muted">
                <div>
                  <strong className="text-ink">{project.component_count}</strong> components
                  {project.last_scan_at && (
                    <div className="text-[11px] text-ink-faint mt-0.5">
                      Last: {formatDateTime(project.last_scan_at)}
                    </div>
                  )}
                </div>
                <div>
                  {project.is_archived ? (
                    <span className="text-xs px-2 py-0.5 rounded bg-slate-500/20 text-ink-faint">
                      Archived
                    </span>
                  ) : project.last_scan_status ? (
                    <StatusBadge status={project.last_scan_status} />
                  ) : (
                    <Link to={`/scans/new?project_id=${project.id}`} className="text-cyan-400 hover:underline">
                      Scan now →
                    </Link>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal
        open={modalOpen}
        title={editing ? 'Edit Project' : 'Create Project'}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="proj-name" className="block text-xs font-medium text-ink-muted mb-1">
              Project Name
            </label>
            <input
              id="proj-name"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="input-field"
              placeholder="payments-api"
            />
          </div>
          <div>
            <label htmlFor="proj-desc" className="block text-xs font-medium text-ink-muted mb-1">
              Description
            </label>
            <textarea
              id="proj-desc"
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="input-field"
              placeholder="Core payment processing microservice SBOMs and lockfiles"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="btn-secondary">
              Cancel
            </button>
            <button type="submit" disabled={saveMutation.isPending} className="btn-primary">
              {saveMutation.isPending ? 'Saving...' : editing ? 'Save Changes' : 'Create Project'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
