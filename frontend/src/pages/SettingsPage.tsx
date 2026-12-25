import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Server, Trash2, UserPlus, Users } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { RoleType, SystemStatus, User } from '../types/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Modal, Skeleton } from '../components/ui/Primitives';

export default function SettingsPage() {
  const { user, refreshAuth } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === 'admin';

  // Profile
  const [fullName, setFullName] = useState(user?.full_name || '');

  // Password
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');

  // Create user modal (admin)
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserName, setNewUserName] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState<RoleType>('analyst');

  const systemQuery = useQuery({
    queryKey: ['system-status'],
    queryFn: () => apiRequest<SystemStatus>('/system/status'),
  });

  const usersQuery = useQuery({
    queryKey: ['admin-users'],
    queryFn: () => apiRequest<User[]>('/users'),
    enabled: isAdmin,
  });

  const profileMutation = useMutation({
    mutationFn: () =>
      apiRequest<User>('/auth/me', {
        method: 'PATCH',
        body: JSON.stringify({ full_name: fullName.trim() }),
      }),
    onSuccess: () => {
      void refreshAuth();
      pushToast('success', 'Profile updated');
    },
    onError: (err) => pushToast('error', 'Update failed', err instanceof Error ? err.message : undefined),
  });

  const passwordMutation = useMutation({
    mutationFn: () =>
      apiRequest('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      }),
    onSuccess: () => {
      setCurrentPassword('');
      setNewPassword('');
      pushToast('success', 'Password changed');
    },
    onError: (err) => pushToast('error', 'Password change failed', err instanceof Error ? err.message : undefined),
  });

  const createUserMutation = useMutation({
    mutationFn: () =>
      apiRequest<User>('/users', {
        method: 'POST',
        body: JSON.stringify({
          email: newUserEmail.trim(),
          full_name: newUserName.trim(),
          password: newUserPassword,
          role: newUserRole,
        }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] });
      setUserModalOpen(false);
      setNewUserEmail('');
      setNewUserName('');
      setNewUserPassword('');
      setNewUserRole('analyst');
      pushToast('success', 'User created');
    },
    onError: (err) => pushToast('error', 'Creation failed', err instanceof Error ? err.message : undefined),
  });

  const deleteUserMutation = useMutation({
    mutationFn: (id: number) => apiRequest(`/users/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] });
      pushToast('info', 'User removed');
    },
    onError: (err) => pushToast('error', 'Delete failed', err instanceof Error ? err.message : undefined),
  });

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Profile */}
        <form
          onSubmit={(e: React.FormEvent) => {
            e.preventDefault();
            profileMutation.mutate();
          }}
          className="card p-6 space-y-4"
        >
          <h2 className="text-sm font-semibold text-ink">Profile</h2>
          <div>
            <label className="block text-xs text-ink-muted mb-1">Email</label>
            <input disabled value={user?.email || ''} className="input-field opacity-70" />
          </div>
          <div>
            <label className="block text-xs text-ink-muted mb-1">Full Name</label>
            <input
              required
              minLength={2}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="input-field"
            />
          </div>
          <button type="submit" disabled={profileMutation.isPending} className="btn-primary">
            {profileMutation.isPending ? 'Saving...' : 'Save Profile'}
          </button>
        </form>

        {/* Security */}
        <form
          onSubmit={(e: React.FormEvent) => {
            e.preventDefault();
            passwordMutation.mutate();
          }}
          className="card p-6 space-y-4"
        >
          <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-cyan-400" />
            Change Password
          </h2>
          <div>
            <label className="block text-xs text-ink-muted mb-1">Current Password</label>
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="input-field"
            />
          </div>
          <div>
            <label className="block text-xs text-ink-muted mb-1">New Password (10+ chars, upper, lower, digit)</label>
            <input
              type="password"
              required
              minLength={10}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="input-field"
            />
          </div>
          <button type="submit" disabled={passwordMutation.isPending} className="btn-secondary">
            {passwordMutation.isPending ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      {/* Admin User Management */}
      {isAdmin && (
        <div className="card overflow-hidden">
          <div className="px-6 py-4 border-b border-line flex items-center justify-between">
            <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
              <Users className="w-4 h-4 text-cyan-400" />
              User Management
            </h2>
            <button type="button" onClick={() => setUserModalOpen(true)} className="btn-primary text-xs">
              <UserPlus className="w-3.5 h-3.5" /> Add User
            </button>
          </div>
          {usersQuery.isLoading ? (
            <div className="p-6"><Skeleton className="h-24 w-full" /></div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-surface-subtle text-ink-muted uppercase tracking-wider">
                  <tr>
                    <th className="px-5 py-3 text-left">Name</th>
                    <th className="px-5 py-3 text-left">Email</th>
                    <th className="px-5 py-3 text-left">Role</th>
                    <th className="px-5 py-3 text-left">Status</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {(usersQuery.data || []).map((u) => (
                    <tr key={u.id}>
                      <td className="px-5 py-3 font-medium text-ink">{u.full_name}</td>
                      <td className="px-5 py-3 text-ink-muted">{u.email}</td>
                      <td className="px-5 py-3 uppercase font-semibold text-cyan-400">{u.role}</td>
                      <td className="px-5 py-3">{u.is_active ? 'Active' : 'Inactive'}</td>
                      <td className="px-5 py-3 text-right">
                        {u.id !== user?.id && (
                          <button
                            type="button"
                            onClick={() => deleteUserMutation.mutate(u.id)}
                            className="p-1.5 rounded hover:bg-red-500/15 text-red-400"
                            title="Delete user"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* System & CLI Scanner Status */}
      <div className="card p-6 space-y-4">
        <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
          <Server className="w-4 h-4 text-cyan-400" />
          System &amp; CLI Scanner Status
        </h2>
        {systemQuery.isLoading || !systemQuery.data ? (
          <Skeleton className="h-24 w-full" />
        ) : (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="rounded-lg bg-surface-subtle border border-line p-3">
                <span className="text-ink-faint block">Version</span>
                <strong className="text-ink font-mono">{systemQuery.data.version}</strong>
              </div>
              <div className="rounded-lg bg-surface-subtle border border-line p-3">
                <span className="text-ink-faint block">Database</span>
                <strong className="text-ink font-mono">{systemQuery.data.database_engine}</strong>
              </div>
              <div className="rounded-lg bg-surface-subtle border border-line p-3">
                <span className="text-ink-faint block">Max Upload</span>
                <strong className="text-ink font-mono">{systemQuery.data.max_upload_mb} MB</strong>
              </div>
              <div className="rounded-lg bg-surface-subtle border border-line p-3">
                <span className="text-ink-faint block">KEV Cache</span>
                <strong className="text-ink font-mono">{systemQuery.data.kev_cache_count}</strong>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              {systemQuery.data.cli_scanners.map((sc) => (
                <div key={sc.name} className="rounded-lg border border-line bg-surface-subtle p-3">
                  <div className="flex items-center justify-between">
                    <strong className="font-mono text-ink">{sc.name}</strong>
                    <span
                      className={`text-[10px] font-semibold px-2 py-0.5 rounded ${
                        sc.available
                          ? 'bg-emerald-500/15 text-emerald-400'
                          : 'bg-slate-500/20 text-ink-faint'
                      }`}
                    >
                      {sc.available ? 'Detected' : 'Not Installed'}
                    </span>
                  </div>
                  <p className="text-[11px] text-ink-faint mt-1 font-mono truncate">
                    {sc.path || 'Pure-Python parsers remain active'}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <Modal open={userModalOpen} title="Add User Account" onClose={() => setUserModalOpen(false)}>
        <form
          onSubmit={(e: React.FormEvent) => {
            e.preventDefault();
            createUserMutation.mutate();
          }}
          className="space-y-4"
        >
          <div>
            <label className="block text-xs text-ink-muted mb-1">Full Name</label>
            <input
              required
              minLength={2}
              value={newUserName}
              onChange={(e) => setNewUserName(e.target.value)}
              className="input-field"
            />
          </div>
          <div>
            <label className="block text-xs text-ink-muted mb-1">Email</label>
            <input
              type="email"
              required
              value={newUserEmail}
              onChange={(e) => setNewUserEmail(e.target.value)}
              className="input-field"
            />
          </div>
          <div>
            <label className="block text-xs text-ink-muted mb-1">Password</label>
            <input
              type="password"
              required
              minLength={10}
              value={newUserPassword}
              onChange={(e) => setNewUserPassword(e.target.value)}
              className="input-field"
            />
          </div>
          <div>
            <label className="block text-xs text-ink-muted mb-1">Role</label>
            <select
              value={newUserRole}
              onChange={(e) => setNewUserRole(e.target.value as RoleType)}
              className="input-field"
            >
              <option value="analyst">Analyst</option>
              <option value="admin">Admin</option>
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setUserModalOpen(false)} className="btn-secondary">
              Cancel
            </button>
            <button type="submit" disabled={createUserMutation.isPending} className="btn-primary">
              {createUserMutation.isPending ? 'Creating...' : 'Create User'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
