export interface ScannerBinaryStatus {
  name: string;
  installed: boolean;
  path: string | null;
  version: string | null;
  installHint: string;
}

export interface ScanTargetOption {
  id: string;
  label: string;
  description: string;
}

export interface EnvironmentInfo {
  pythonVersion: string | null;
  pythonModules: Record<string, boolean>;
  hasPytest: boolean;
  scanners: ScannerBinaryStatus[];
  targets: ScanTargetOption[];
}

export interface SecurityFinding {
  id: string;
  scanner: string;
  rule_id: string;
  title: string;
  description: string;
  severity: string;
  confidence: string | null;
  file_path: string | null;
  line_number: number | null;
  package_name: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  vulnerability_reference: string | null;
  remediation: string;
  redacted_evidence: string | null;
}

export interface ScannerExecutionResult {
  scanner: string;
  display_name: string;
  status: 'passed' | 'failed' | 'incomplete' | 'not_performed';
  scanner_version: string | null;
  binary_path: string | null;
  findings: SecurityFinding[];
  errors: string[];
  warnings: string[];
  duration_ms: number;
  install_hint: string | null;
}

export interface ScanReport {
  tool_name: string;
  brand: string;
  tool_version: string;
  project_name: string;
  target_path: string;
  scan_date: string;
  overall_status: 'NO_ISSUES_DETECTED' | 'REVIEW_REQUIRED' | 'INCOMPLETE';
  summary_statement: string;
  checks_performed: string[];
  checks_passed: string[];
  checks_failed: string[];
  checks_not_performed: string[];
  checks_incomplete: string[];
  total_findings: number;
  findings_by_severity: Record<string, number>;
  module_results: ScannerExecutionResult[];
  findings: SecurityFinding[];
  errors: string[];
  threshold_exceeded: boolean;
}

export interface ScanApiResponse {
  exitCode: number;
  command: string;
  report: ScanReport;
  terminalOutput: string;
  htmlReport: string;
  stderr: string | null;
}

export interface TestCaseResult {
  name: string;
  suite: string;
  status: 'passed' | 'failed' | 'skipped';
}

export interface TestRunResponse {
  exitCode: number;
  passed: boolean;
  total: number;
  passedCount: number;
  failedCount: number;
  durationMs: number;
  pythonDuration: string | null;
  runner: string;
  tests: TestCaseResult[];
  rawOutput: string;
}

export interface RepoFileItem {
  path: string;
  size: number;
}
