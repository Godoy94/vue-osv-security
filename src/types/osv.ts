export type Ecosystem = "npm" | "PyPI" | "Go" | "crates.io" | "Maven" | "RubyGems" | "Packagist" | "NuGet";

export type SeverityLevel = "CRITICAL" | "HIGH" | "MODERATE" | "LOW" | "UNKNOWN";

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type: string;
  events?: OsvEvent[];
}

export interface OsvAffected {
  package?: { name?: string; ecosystem?: string; purl?: string };
  ranges?: OsvRange[];
  versions?: string[];
  ecosystem_specific?: Record<string, unknown>;
  database_specific?: Record<string, unknown>;
}

export interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified?: string;
  published?: string;
  withdrawn?: string;
  severity?: { type: string; score: string }[];
  affected?: OsvAffected[];
  references?: { type: string; url: string }[];
  database_specific?: { severity?: string; cwe_ids?: string[] } & Record<string, unknown>;
}

export interface ScanQuery {
  ecosystem: Ecosystem;
  name: string;
  version: string;
}

export interface AuditRecord extends ScanQuery {
  id: string;
  scannedAt: string;
  total: number;
  counts: Record<SeverityLevel, number>;
}
