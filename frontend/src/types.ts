// The server -> client contract. window.BOOT is rendered by app.py's
// index(); search, classify and the CWE catalog are JSON from /api/*.

/** One bug class, exactly as app.py's index() builds it. */
export interface BugClass {
  key: string;
  code: string;
  group: string;
  label: string;
  description: string;
  terms: string[];
  core: string[];
  extended: string[];
}

export interface Boot {
  POPULAR: Record<string, string[]>;
  CLASSES: BugClass[];
  OSV_SUPPORTED: string[];
  AI_CONFIGURED: boolean;
  AI_CALL_BUDGET: number;
  /** Per-account namespace for recent searches; a hash, not the account. */
  HISTORY_SCOPE: string;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export interface Verdict {
  is_match?: boolean | null;
  confidence?: number;
  vuln_type?: string | null;
  reason?: string | null;
  error?: string;
  has_errors?: boolean;
  cached?: boolean;
  scored_categories?: string[];
  matched_category?: string | null;
}

export interface Package {
  ecosystem: string;
  name: string;
  vulnerable_version_range?: string | null;
  first_patched_version?: string | null;
}

export interface Advisory {
  advisory_id: string;
  ghsa_id?: string;
  cve_id?: string | null;
  summary?: string;
  description?: string;
  severity?: string;
  cvss_score?: number | string | null;
  cvss_vector?: string | null;
  cwes?: string[];
  cwe_labels?: { id: string; label: string }[];
  packages?: Package[];
  ecosystems?: string[];
  html_url?: string;
  references?: string[];
  published_at?: string | null;
  updated_at?: string | null;
  withdrawn_at?: string | null;
  source?: string;
  sources?: string[];
  native?: boolean;
  kev?: boolean | null;
  nvd_status?: string;
  severity_by_source?: Record<string, string>;
  cvss_by_source?: Record<string, number>;
  epss_percentage?: number | string | null;
  epss_percentile?: number | string | null;
  ai?: Verdict | null;
}

/** The whole query form as plain data: the API payload and a history entry. */
export interface SearchState {
  categories: string[];
  include_extended: boolean;
  ecosystem: string;
  severity: string;
  affects: string;
  published: string;
  max_results: number;
  sort: string;
  direction: string;
  type: string;
  sources: string[];
}

export interface HistoryEntry {
  sig: string;
  at: number;
  count: number;
  matches?: number;
  label?: string;
  query: SearchState;
}

/** A row the finder can match: a curated class or one CWE. */
export interface CatalogEntry {
  kind: 'class' | 'cwe';
  key: string;
  id?: string;
  code: string;
  label: string;
  note: string;
  aliases: string[];
  hay: string;
}
