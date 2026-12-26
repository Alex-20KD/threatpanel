// Tipos de la API de ThreatPanel (docs/API.md).

export interface AuthStatus {
  auth_required: boolean
  authenticated: boolean
  version: string
}

export interface Health {
  status: string
  version: string
  time: string
}

export interface IOC {
  value: string
  normalized: string
  kind: string
}

export interface Item {
  id: string
  source_id: string
  external_id: string
  fingerprint: string
  type: string
  title: string
  summary: string
  url: string
  published_at: string
  ingested_at: string
  severity: string
  base_score: number
  priority: number
  confidence: number
  is_kev: boolean
  kev_ransomware: boolean
  epss_score?: number
  epss_percentile?: number
  tags: string[]
  cves: string[]
  iocs: IOC[]
  details: Record<string, unknown>
  triage_status: string
  triage_note: string
  triaged_at?: string
}

export interface ItemPage {
  items: Item[]
  total: number
  limit: number
  offset: number
}

export interface KEVRecord {
  cve_id: string
  vendor: string
  product: string
  name: string
  date_added: string
  due_date: string
  known_ransomware: string
  ransomware: boolean
  short_description: string
  required_action: string
  notes: string
  cwes: string[]
  catalog_version: string
}

export interface EPSSRecord {
  cve_id: string
  score: number
  percentile: number
  scored_at: string
}

export interface ItemDetail {
  item: Item
  raw?: unknown
  kev?: KEVRecord[]
  epss?: EPSSRecord[]
  corroboration: number
}

export interface IOCLookup {
  input: string
  kind: string
  normalized: string
  items: Item[]
  total: number
}

export interface Tactic {
  shortname: string
  external_id: string
  name: string
  description: string
  sort_order: number
}

export interface Technique {
  external_id: string
  stix_id: string
  name: string
  description: string
  tactics: string[]
  platforms: string[]
  is_subtechnique: boolean
  deprecated: boolean
  url: string
  modified: string
}

export interface WatchRule {
  id: string
  name: string
  keyword: string
  type: string
  source_id: string
  min_priority: number
  enabled: boolean
  created_at: string
}

export interface Alert {
  id: string
  rule_id: string
  rule_name: string
  item_id: string
  item_title: string
  item_type: string
  source_id: string
  source_name: string
  severity: string
  priority: number
  created_at: string
  read_at?: string
}

export interface SourceState {
  source_id: string
  name: string
  category: string
  description: string
  requires_key: boolean
  credential_env: string
  docs_url: string
  enabled: boolean
  interval_seconds: number
  feed_kind: string
  sort_order: number
  status: string
  last_attempt_at?: string
  last_success_at?: string
  last_item_at?: string
  next_poll_at?: string
  last_error: string
  error_code: string
  consecutive_failures: number
  items_last_run: number
  total_items: number
  items_24h: number
  note: string
  duration_ms: number
  credentials_configured: boolean
  updated_at?: string
}

export interface Stats {
  generated_at: string
  items_total: number
  items_24h: number
  items_7d: number
  by_severity: Record<string, number>
  by_type: Record<string, number>
  by_source: Record<string, number>
  triage: Record<string, number>
  alerts_total: number
  alerts_unread: number
  rules_total: number
  kev_count: number
  epss_count: number
  techniques_count: number
  tactics_count: number
  sources_total: number
  sources_ok: number
  sources_error: number
  sources_needs_credentials: number
  sources_disabled: number
  sources_pending: number
  last_item_at?: string
}

export interface GeoCountry {
  code: string
  name: string
  ransomware: number
  phishing: number
  total: number
  items_24h: number
  last_at?: string
}

export interface GeoSummary {
  generated_at: string
  countries: GeoCountry[]
  records_total: number
  records_with_country: number
  records_without_country: number
  ransomware: number
  phishing: number
}

export interface ListResponse<T> {
  items: T[]
  total: number
}

export interface AlertListResponse {
  items: Alert[]
  total: number
  unread: number
}

export interface PruneResult {
  deleted_items: number
  cleared_raw: number
}

export interface RulePayload {
  name: string
  keyword: string
  type: string
  source_id: string
  min_priority: number
  enabled: boolean
}

export const TYPE_OPTIONS = [
  'exploited_vulnerability',
  'vulnerability',
  'campaign',
  'c2',
  'malware',
  'malicious_url',
  'phishing',
  'ransomware',
  'advisory',
] as const

export const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'info'] as const

export const TRIAGE_OPTIONS = ['new', 'reviewing', 'relevant', 'dismissed'] as const

export const SORT_OPTIONS = ['priority', 'published', 'ingested'] as const
