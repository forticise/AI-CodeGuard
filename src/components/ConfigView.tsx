import { useState } from 'react';
import { Check, Download, RotateCcw } from 'lucide-react';

interface ConfigViewProps {
  yaml: string;
  onChange: (value: string) => void;
  defaultYaml: string;
}

export default function ConfigView({ yaml, onChange, defaultYaml }: ConfigViewProps) {
  const [validating, setValidating] = useState(false);
  const [validation, setValidation] = useState<{
    valid: boolean;
    error?: string;
    config?: Record<string, unknown>;
  } | null>(null);

  const validate = async () => {
    setValidating(true);
    try {
      const res = await fetch('/api/config/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml }),
      });
      const data = await res.json();
      setValidation(data);
    } catch (err) {
      setValidation({
        valid: false,
        error: err instanceof Error ? err.message : 'Unable to reach validator.',
      });
    } finally {
      setValidating(false);
    }
  };

  const downloadConfig = () => {
    const blob = new Blob([yaml], { type: 'text/yaml' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = '.codeguard.yaml';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Configuration builder</h1>
          <p className="text-sm text-slate-600 max-w-2xl">
            Edit <span className="font-mono text-xs">.codeguard.yaml</span> and validate it directly with the Python configuration loader. Inline credentials and full source-file sharing are rejected automatically.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              onChange(defaultYaml);
              setValidation(null);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset
          </button>
          <button
            type="button"
            onClick={downloadConfig}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Download YAML
          </button>
          <button
            type="button"
            onClick={validate}
            disabled={validating}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Check className="w-3.5 h-3.5" />
            {validating ? 'Validating...' : 'Validate'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 space-y-2">
          <label htmlFor="yaml-editor" className="block text-xs font-medium text-slate-700">
            .codeguard.yaml
          </label>
          <textarea
            id="yaml-editor"
            value={yaml}
            onChange={(e) => onChange(e.target.value)}
            spellCheck={false}
            className="w-full h-[460px] p-4 font-mono text-xs leading-relaxed bg-white border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-500 resize-y"
          />
        </div>

        <div className="lg:col-span-5 space-y-3">
          <div className="text-xs font-medium text-slate-700">Validation output</div>
          {!validation ? (
            <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-600">
              Click Validate to parse this YAML through <span className="font-mono text-xs">ai_codeguard.core.config</span>.
            </div>
          ) : validation.valid ? (
            <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 text-sm font-medium text-emerald-700">
                Valid configuration
              </div>
              <pre className="p-4 text-xs font-mono text-slate-800 overflow-x-auto max-h-[410px]">
                {JSON.stringify(validation.config, null, 2)}
              </pre>
            </div>
          ) : (
            <div className="bg-red-50 border border-red-200 rounded-lg p-4 space-y-1">
              <div className="text-sm font-semibold text-red-800">Configuration rejected</div>
              <p className="text-xs text-red-700 leading-relaxed">{validation.error}</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
