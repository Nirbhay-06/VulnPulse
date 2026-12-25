import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Activity, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export default function SetupPage() {
  const { setupAdmin } = useAuth();
  const { pushToast } = useToast();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      await setupAdmin({ full_name: fullName.trim(), email: email.trim(), password });
      pushToast('success', 'Administrator created', 'Setup is now permanently locked.');
      navigate('/', { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Setup failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-canvas px-4 py-12">
      <div className="w-full max-w-md card p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
            <Activity className="w-6 h-6 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-ink">VulnPulse Setup</h1>
            <p className="text-xs text-ink-muted">One-time initial administrator creation</p>
          </div>
        </div>

        <div className="rounded-lg bg-cyan-500/10 border border-cyan-500/30 p-3 mb-6 flex items-start gap-2.5 text-xs text-cyan-300">
          <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
          <p>
            No accounts exist yet. Create your first <strong>admin</strong> account to unlock
            VulnPulse. This endpoint permanently locks (403) once completed.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="setup-name" className="block text-xs font-medium text-ink-muted mb-1">
              Full Name
            </label>
            <input
              id="setup-name"
              type="text"
              required
              minLength={2}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="input-field"
              placeholder="Security Admin"
            />
          </div>

          <div>
            <label htmlFor="setup-email" className="block text-xs font-medium text-ink-muted mb-1">
              Email Address
            </label>
            <input
              id="setup-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="input-field"
              placeholder="admin@organization.org"
            />
          </div>

          <div>
            <label htmlFor="setup-password" className="block text-xs font-medium text-ink-muted mb-1">
              Password (10+ chars, upper, lower, digit)
            </label>
            <input
              id="setup-password"
              type="password"
              required
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input-field"
              placeholder="••••••••••••"
            />
          </div>

          <div>
            <label htmlFor="setup-confirm" className="block text-xs font-medium text-ink-muted mb-1">
              Confirm Password
            </label>
            <input
              id="setup-confirm"
              type="password"
              required
              minLength={10}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="input-field"
              placeholder="••••••••••••"
            />
          </div>

          {error && (
            <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3 py-2 text-xs text-red-400">
              {error}
            </div>
          )}

          <button type="submit" disabled={submitting} className="btn-primary w-full">
            {submitting ? 'Creating Administrator...' : 'Complete Setup & Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
}
