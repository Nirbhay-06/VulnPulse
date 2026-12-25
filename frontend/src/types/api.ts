export type RoleType = 'admin' | 'analyst';
export type PriorityTier = 'P1' | 'P2' | 'P3' | 'P4';
export type TriageStatus = 'open' | 'in_progress' | 'mitigated' | 'accepted_risk' | 'false_positive';

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: RoleType;
  is_active: boolean;
  created_at: string;
}

export interface AuthStatus {
  needs_setup: boolean;
  authenticated: boolean;
  user: User | null;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  user: User;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface TierCounts {
  P1: number;
  P2: number;
  P3: number;
  P4: number;
}

export interface Project {
  id: number;
  name: string;
  description: string;
  owner_id: number | null;
  is_archived: boolean;
  created_at: string;
  updated_at: string;
  component_count: number;
  finding_count: number;
  tier_counts: TierCounts;
  last_scan_id: number | null;
  last_scan_status: string | null;
  last_scan_at: string | null;
}

export interface Scan {
  id: number;
  project_id: number;
  project_name: string | null;
  source_type: string;
  source_ref: string;
  status: string;
  error_message: string | null;
  component_count: number;
  finding_count: number;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  created_by: number | null;
}

export interface Finding {
  id: number;
  project_id: number;
  project_name: string;
  scan_id: number;
  component_id: number;
  ecosystem: string;
  component_name: string;
  component_version: string;
  purl: string | null;
  source_file: string;
  vulnerability_id: number;
  osv_id: string;
  cve_id: string | null;
  summary: string;
  severity: string;
  cvss_score: number | null;
  epss_score: number | null;
  is_kev: boolean;
  references: string[];
  priority_tier: PriorityTier;
  priority_reason: string;
  triage_status: TriageStatus;
  triage_note: string;
  created_at: string;
  updated_at: string;
}

export interface KevEntry {
  cve_id: string;
  vendor_project: string;
  product: string;
  vulnerability_name: string;
  date_added: string;
  due_date: string;
  short_description: string;
  known_ransomware_campaign_use: string;
  synced_at: string;
}

export interface FindingDetail extends Finding {
  kev_entry: KevEntry | null;
}

export interface ComponentItem {
  id: number;
  scan_id: number;
  project_id: number;
  project_name: string;
  ecosystem: string;
  name: string;
  version: string;
  purl: string | null;
  source_file: string;
  finding_count: number;
}

export interface FeedHealth {
  feed_name: string;
  status: string;
  records_processed: number;
  error_message: string | null;
  last_synced_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface FeedSyncLog {
  id: number;
  feed_name: string;
  status: string;
  records_processed: number;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface CliScanner {
  name: string;
  available: boolean;
  path: string | null;
  version: string | null;
}

export interface DashboardSummary {
  kpis: {
    total_projects: number;
    total_components: number;
    total_scans: number;
    total_findings: number;
    actionable_p1_p2: number;
    kev_findings: number;
    noise_reduction_pct: number;
    kev_cache_count: number;
  };
  tier_counts: TierCounts;
  open_tier_counts: TierCounts;
  noise_reduction_series: Array<{
    label: string;
    raw_findings: number;
    actionable_p1_p2: number;
  }>;
  recent_scans: Array<{
    id: number;
    project_id: number;
    project_name: string;
    source_type: string;
    source_ref: string;
    status: string;
    component_count: number;
    finding_count: number;
    created_at: string;
    completed_at: string | null;
  }>;
  feed_health: FeedHealth[];
  cli_scanners: CliScanner[];
}

export interface RiskPolicy {
  id: number;
  name: string;
  is_active: boolean;
  p1_epss_threshold: number;
  p2_epss_threshold: number;
  p1_cvss_threshold: number;
  p2_cvss_threshold: number;
  kev_auto_p1: boolean;
  updated_by: number | null;
  updated_at: string;
}

export interface SimulationResult {
  total_findings: number;
  changed_count: number;
  before_counts: TierCounts;
  after_counts: TierCounts;
  deltas: TierCounts;
  transitions: Array<{ transition: string; count: number }>;
  sample_changes: Array<{
    finding_id: number;
    component: string;
    vulnerability_id: string;
    before_tier: PriorityTier;
    after_tier: PriorityTier;
    after_reason: string;
  }>;
}

export interface ScanDeltaItem {
  finding_id: number;
  ecosystem: string;
  component_name: string;
  component_version: string;
  vulnerability_id: string;
  osv_id: string;
  priority_tier: PriorityTier;
  priority_reason: string;
  triage_status: TriageStatus;
  cvss_score: number | null;
  epss_score: number | null;
  is_kev: boolean;
}

export interface ScanDeltaResponse {
  base_scan_id: number;
  target_scan_id: number;
  summary: {
    new_count: number;
    persisting_count: number;
    resolved_count: number;
  };
  new: ScanDeltaItem[];
  persisting: ScanDeltaItem[];
  resolved: ScanDeltaItem[];
}

export interface AuditLogItem {
  id: number;
  user_id: number | null;
  user_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface SystemStatus {
  app_name: string;
  version: string;
  environment: string;
  database_engine: string;
  max_upload_mb: number;
  scan_allowed_root: string;
  kev_cache_count: number;
  pure_python_parsers: string[];
  cli_scanners: CliScanner[];
}
