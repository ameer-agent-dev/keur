export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO';

export type AuditMode = 'single-tenant' | 'agency';

export type OutputFormat = 'table' | 'json' | 'md' | 'sarif';

export interface Finding {
  ruleId: string;
  severity: Severity;
  category?: 'ADVISORY_HEURISTIC';
  scope: 'host' | 'workflow' | 'credential' | 'model';
  targetRef: string;
  file: string;
  evidenceHash: string;
  message: string;
  remediation: string;
  suppressed?: boolean;
}

export interface AuditSummary {
  critical: number;
  high: number;
  medium: number;
  info: number;
  suppressed: number;
}

export interface AuditReport {
  tool: 'keur';
  version: string;
  generatedAtUtc: string;
  mode: AuditMode;
  summary: AuditSummary;
  notices: string[];
  findings: Finding[];
}

export interface KeurReceiptUnsigned {
  receiptVersion: '1.0';
  receiptId: string;
  issuedAtUtc: string;
  reportSha256: string;
  prevReceiptSha256: string | null;
  publicKeyId: string;
}

export interface KeurReceipt extends KeurReceiptUnsigned {
  signatureEd25519: string;
}

export interface KeurIgnoreEntry {
  ruleId: string;
  targetRef: string;
  reason: string;
  expiresAt: string;
}

export interface KeurIgnoreFile {
  entries: KeurIgnoreEntry[];
}

export interface ModelEolEntry {
  id: string;
  provider: string;
  eolDate: string;
  replacement: string;
}

export interface ModelEolRegistry {
  lastUpdated: string;
  models: ModelEolEntry[];
}

export interface WorkflowNode {
  id?: string;
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, { id?: string; name?: string } | string>;
}

export interface LoadedWorkflow {
  file: string;
  name: string;
  active: boolean;
  settings: Record<string, unknown>;
  nodes: WorkflowNode[];
  raw: Record<string, unknown>;
}

export interface ComposeService {
  name: string;
  image?: string;
  environment: Record<string, string>;
  command: string[];
  volumes: string[];
}

export interface LoadedCompose {
  file: string;
  services: ComposeService[];
}

export interface LoadedEnv {
  file: string;
  values: Record<string, string>;
}

export interface AuditInput {
  workflows: LoadedWorkflow[];
  compose?: LoadedCompose;
  env?: LoadedEnv;
  ramMb?: number;
  mode: AuditMode;
  registry: ModelEolRegistry;
  ignore?: KeurIgnoreFile;
  asOfDate: string;
  version: string;
  generatedAtUtc?: string;
}
