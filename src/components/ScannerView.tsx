import { useState } from 'react';
import { Play, RefreshCw, Download, Copy, Check } from 'lucide-react';
import type { EnvironmentInfo, ScanApiResponse } from '../types';

interface ScannerViewProps {
  env: EnvironmentInfo | null;
  envLoading: boolean;
  envError: string | null;
  onRefreshEnv: () => void;
  configYaml: string;
}

function statusLabel(status: string): { text: string; colorClass: string } {
  switch (status) {
    case 'passed':
    case 'NO_ISSUES_DETECTED':
      return { text: 'Passed', colorClass: 'text-emerald-700' };
    case 'failed':
    case 'REVIEW_REQUIRED':
      return { text: 'Review required', colorClass: 'text-red-700' };
    case 'incomplete':
    case 'INCOMPLETE':
      return { text: 'Incomplete', colorClass: 'text-amber-700' };
    case 'not_performed':
      return { text: 'Not performed', colorClass: 'text-slate-500' };
    default:
      return { text: status, colorClass: 'text-slate-700' };
  }
}

export default function ScannerView({
  env,
  envLoading,
  envError,
  onRefreshEnv,
  configYaml,
}: ScannerViewProps) {
  const [targetId, setTargetId] = useState<string>('ai-codeguard');
  const [enableSecrets, setEnableSecrets] = useState(true);
  const [enableDependencies, setEnableDependencies] = useState(true);
  const [enableSast, setEnableSast] = useState(true);
  const [useCustomConfig, setUseCustomConfig] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanApiResponse | null>(null);
  const [viewFormat, setViewFormat] = useState<'summary' | 'terminal' | 'json' | 'html'>('summary');
  const [copied, setCopied] = useState(false);

  const runScan = async () => {
    setScanning(true);
    setScanError(null);
    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetId,
          modules: {
            secrets: enableSecrets,
            dependencies: enableDependencies,
            sast: enableSast,
          },
          configYaml: useCustomConfig ? configYaml : undefined,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        setScanError(data.error || 'Scan execution failed.');
        setScanResult(null);
      } else {
        setScanResult(data as ScanApiResponse);
      }
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to reach scan backend.');
    } finally {
      setScanning(false);
    }
  };

  const downloadReport = (type: 'json' | 'html') => {
    if (!scanResult) return;
    const content =
      type === 'json'
        ? JSON.stringify(scanResult.report, null, 2) + '\n'
        : scanResult.htmlReport;
    const mime = type === 'json' ? 'application/json' : 'text/html';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-codeguard-report.${type}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const copyCommand = async () => {
    const flags: string[] = [];
    if (!(enableSecrets && enableDependencies && enableSast)) {
      if (enableSecrets) flags.push('--secrets');
      if (enableDependencies) flags.push('--dependencies');
      if (enableSast) flags.push('--sast');
    }
    const cmd = `ai-codeguard scan ${targetId === 'workspace' ? '.' : targetId}${flags.length ? ' ' + flags.join(' ') : ''}${useCustomConfig ? ' --config .codeguard.yaml' : ''}`;
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  const cliPreview = (() => {
    const flags: string[] = [];
    if (!(enableSecrets && enableDependencies && enableSast)) {
      if (enableSecrets) flags.push('--secrets');
      if (enableDependencies) flags.push('--dependencies');
      if (enableSast) flags.push('--sast');
    }
    return `ai-codeguard scan ${targetId === 'workspace' ? '.' : targetId}${flags.length ? ' ' + flags.join(' ') : ''}${useCustomConfig ? ' --config .codeguard.yaml' : ''}`;
  })();

  return (
    <div className="space-y-10">
      {/* Intro & Execution Controls */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        <div className="lg:col-span-7 space-y-6">
          <div className="space-y-2">
            <h1 className="text-3xl font-bold tracking-tight text-slate-900" style={{ textWrap: 'balance' }}>
              Automated developer security scanning
            </h1>
            <p className="text-sm text-slate-600 leading-relaxed max-w-2xl">
              Execute the real Python AI CodeGuard CLI against repository directories. Unavailable external scanner binaries are reported honestly as incomplete rather than producing simulated findings.
            </p>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700">Target directory</span>
                <select
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value)}
                  className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-500"
                >
                  {(env?.targets ?? [
                    { id: 'ai-codeguard', label: 'ai-codeguard/', description: '' },
                    { id: 'examples', label: 'ai-codeguard/examples/', description: '' },
                    { id: 'workspace', label: './ (workspace root)', description: '' },
                  ]).map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </label>

              <div className="space-y-1.5">
                <span className="block text-xs font-medium text-slate-700">Configuration source</span>
                <label className="flex items-center gap-2.5 h-10 px-3 border border-slate-200 rounded-md cursor-pointer hover:bg-slate-50 transition-colors">
                  <input
                    type="checkbox"
                    checked={useCustomConfig}
                    onChange={(e) => setUseCustomConfig(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                  />
                  <span className="text-sm text-slate-700 whitespace-nowrap">Use editor .codeguard.yaml</span>
                </label>
              </div>
            </div>

            <div className="space-y-2">
              <span className="block text-xs font-medium text-slate-700">Security modules</span>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="flex items-start gap-2.5 p-3 border border-slate-200 rounded-md cursor-pointer hover:bg-slate-50 transition-colors">
                  <input
                    type="checkbox"
                    checked={enableSecrets}
                    onChange={(e) => setEnableSecrets(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                  />
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-900">Secrets</div>
                    <div className="text-xs text-slate-500">Gitleaks</div>
                  </div>
                </label>

                <label className="flex items-start gap-2.5 p-3 border border-slate-200 rounded-md cursor-pointer hover:bg-slate-50 transition-colors">
                  <input
                    type="checkbox"
                    checked={enableDependencies}
                    onChange={(e) => setEnableDependencies(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                  />
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-900">Dependencies</div>
                    <div className="text-xs text-slate-500">OSV-Scanner</div>
                  </div>
                </label>

                <label className="flex items-start gap-2.5 p-3 border border-slate-200 rounded-md cursor-pointer hover:bg-slate-50 transition-colors">
                  <input
                    type="checkbox"
                    checked={enableSast}
                    onChange={(e) => setEnableSast(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                  />
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-900">Static analysis</div>
                    <div className="text-xs text-slate-500">Semgrep adapter</div>
                  </div>
                </label>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-slate-100">
              <div className="flex items-center gap-2 min-w-0">
                <code className="text-xs font-mono text-slate-600 truncate">{cliPreview}</code>
                <button
                  type="button"
                  onClick={copyCommand}
                  aria-label="Copy CLI command"
                  className="p-1.5 text-slate-500 hover:text-slate-900 rounded transition-colors shrink-0"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
              <button
                type="button"
                onClick={runScan}
                disabled={scanning || (!enableSecrets && !enableDependencies && !enableSast)}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
              >
                <Play className="w-4 h-4" />
                {scanning ? 'Running scan...' : 'Run scan'}
              </button>
            </div>
          </div>
        </div>

        {/* Host Environment Inspection */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Host runtime and scanners</h2>
            <button
              type="button"
              onClick={onRefreshEnv}
              disabled={envLoading}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${envLoading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>

          {envError ? (
            <div className="p-5 text-sm text-red-700">{envError}</div>
          ) : !env ? (
            <div className="p-5 space-y-3">
              <div className="h-4 bg-slate-100 rounded w-2/3 animate-pulse" />
              <div className="h-4 bg-slate-100 rounded w-full animate-pulse" />
              <div className="h-4 bg-slate-100 rounded w-5/6 animate-pulse" />
            </div>
          ) : (
            <div className="divide-y divide-slate-100 text-sm">
              <div className="px-5 py-3 flex items-center justify-between">
                <span className="text-slate-600">Python runtime</span>
                <span className="font-mono text-xs tabular-nums text-slate-900">
                  {env.pythonVersion ? `Python ${env.pythonVersion}` : 'Not found'}
                </span>
              </div>
              <div className="px-5 py-3 flex items-center justify-between">
                <span className="text-slate-600">Optional Python libraries</span>
                <span className="font-mono text-xs text-slate-700">
                  {Object.entries(env.pythonModules)
                    .filter(([, present]) => present)
                    .map(([name]) => name)
                    .join(', ') || 'stdlib fallback'}
                </span>
              </div>
              {env.scanners.map((bin) => (
                <div key={bin.name} className="px-5 py-3.5 space-y-1">
                  <div className="flex items-center justify-between gap-4">
                    <span className="font-mono text-xs font-medium text-slate-900">{bin.name}</span>
                    <span
                      className={`text-xs font-medium ${
                        bin.installed ? 'text-emerald-700' : 'text-amber-700'
                      }`}
                    >
                      {bin.installed ? `Installed${bin.version ? ` (${bin.version})` : ''}` : 'Not installed'}
                    </span>
                  </div>
                  {!bin.installed && (
                    <p className="text-xs text-slate-500 leading-relaxed">{bin.installHint}</p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Scan Error */}
      {scanError && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-4 text-sm text-red-800">
          <span className="font-semibold">Scan error: </span>
          {scanError}
        </div>
      )}

      {/* Results Section */}
      {scanResult ? (
        <section className="space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <span>{scanResult.report.project_name}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">Exit code {scanResult.exitCode}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{scanResult.report.total_findings} findings</span>
              </div>
              <h2 className="text-xl font-semibold text-slate-900">
                <span className={statusLabel(scanResult.report.overall_status).colorClass}>
                  {statusLabel(scanResult.report.overall_status).text}
                </span>
                {' — '}
                <span className="font-normal text-slate-700 text-base">
                  {scanResult.report.summary_statement}
                </span>
              </h2>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md" role="tablist" aria-label="Report format">
                {(['summary', 'terminal', 'json', 'html'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    role="tab"
                    aria-selected={viewFormat === fmt}
                    onClick={() => setViewFormat(fmt)}
                    className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                      viewFormat === fmt
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {fmt === 'summary' ? 'Summary' : fmt === 'terminal' ? 'Terminal' : fmt.toUpperCase()}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => downloadReport('json')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                JSON
              </button>
              <button
                type="button"
                onClick={() => downloadReport('html')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                HTML
              </button>
            </div>
          </div>

          {viewFormat === 'summary' && (
            <div className="space-y-8">
              <div className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
                <table className="w-full text-sm text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                      <th className="py-2.5 px-4">Module</th>
                      <th className="py-2.5 px-4">Status</th>
                      <th className="py-2.5 px-4">Scanner version</th>
                      <th className="py-2.5 px-4 text-right">Findings</th>
                      <th className="py-2.5 px-4">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {scanResult.report.module_results.map((mod) => {
                      const st = statusLabel(mod.status);
                      return (
                        <tr key={mod.scanner} className="hover:bg-slate-50/60">
                          <td className="py-3 px-4 font-medium text-slate-900 whitespace-nowrap">
                            {mod.display_name}
                          </td>
                          <td className={`py-3 px-4 font-medium whitespace-nowrap ${st.colorClass}`}>
                            {st.text}
                          </td>
                          <td className="py-3 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                            {mod.scanner_version || '—'}
                          </td>
                          <td className="py-3 px-4 font-mono text-xs text-slate-900 text-right tabular-nums">
                            {mod.findings.length}
                          </td>
                          <td className="py-3 px-4 text-xs text-slate-600 leading-relaxed min-w-[260px]">
                            {mod.errors.length > 0 ? (
                              <div className="space-y-1">
                                {mod.errors.map((err, i) => (
                                  <div key={i}>{err}</div>
                                ))}
                                {mod.install_hint && (
                                  <div className="text-slate-500">{mod.install_hint}</div>
                                )}
                              </div>
                            ) : mod.warnings.length > 0 ? (
                              mod.warnings.join(' ')
                            ) : mod.status === 'not_performed' ? (
                              'Disabled for this run.'
                            ) : (
                              'Completed without execution errors.'
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {scanResult.report.findings.length > 0 && (
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-slate-900">Normalized findings</h3>
                  <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                    {scanResult.report.findings.map((finding) => (
                      <div key={finding.id} className="p-4 space-y-2">
                        <div className="flex items-baseline justify-between gap-4">
                          <div className="font-medium text-sm text-slate-900">{finding.title}</div>
                          <span className="font-mono text-xs font-semibold text-slate-700 shrink-0">
                            {finding.severity}
                          </span>
                        </div>
                        <div className="text-xs text-slate-500">
                          {finding.scanner} · {finding.rule_id}
                          {finding.file_path ? ` · ${finding.file_path}${finding.line_number ? `:${finding.line_number}` : ''}` : ''}
                        </div>
                        <p className="text-sm text-slate-700">{finding.description}</p>
                        {finding.redacted_evidence && (
                          <pre className="p-2.5 bg-slate-50 border border-slate-200 rounded text-xs font-mono text-slate-800 overflow-x-auto">
                            {finding.redacted_evidence}
                          </pre>
                        )}
                        <div className="text-xs text-slate-600">
                          <span className="font-medium text-slate-800">Remediation: </span>
                          {finding.remediation}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {viewFormat === 'terminal' && (
            <pre className="p-5 bg-slate-950 text-slate-100 border border-slate-800 rounded-lg text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap">
              {scanResult.terminalOutput}
            </pre>
          )}

          {viewFormat === 'json' && (
            <pre className="p-5 bg-white text-slate-800 border border-slate-200 rounded-lg text-xs font-mono leading-relaxed overflow-x-auto max-h-[540px]">
              {JSON.stringify(scanResult.report, null, 2)}
            </pre>
          )}

          {viewFormat === 'html' && (
            <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-4 py-2 bg-slate-50 border-b border-slate-200 text-xs text-slate-600">
                Sandboxed report preview (scripts disabled via iframe sandbox and report Content-Security-Policy)
              </div>
              <iframe
                title="AI CodeGuard HTML Report Preview"
                sandbox=""
                srcDoc={scanResult.htmlReport}
                className="w-full h-[560px] bg-white border-0"
              />
            </div>
          )}
        </section>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg p-10 text-center space-y-3">
          <h2 className="text-base font-semibold text-slate-900">Ready to run a live scan</h2>
          <p className="text-sm text-slate-600 max-w-md mx-auto">
            Select a target directory and modules above, then click Run scan to execute the Python CLI and inspect real module status and reports.
          </p>
        </section>
      )}
    </div>
  );
}
