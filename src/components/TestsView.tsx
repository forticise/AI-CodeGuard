import { useState } from 'react';
import { Play } from 'lucide-react';
import type { TestRunResponse } from '../types';

export default function TestsView() {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TestRunResponse | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const runTests = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await fetch('/api/tests', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Failed to run automated tests.');
      } else {
        setResult(data as TestRunResponse);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach test runner.');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Automated test suite</h1>
          <p className="text-sm text-slate-600 max-w-2xl">
            Executes the real Python test suite in <span className="font-mono text-xs">ai-codeguard/tests/</span> covering CLI commands, scanner JSON parsing, secret redaction, configuration rejection rules, and HTML escaping.
          </p>
        </div>

        <button
          type="button"
          onClick={runTests}
          disabled={running}
          className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
        >
          <Play className="w-4 h-4" />
          {running ? 'Running tests...' : 'Run test suite'}
        </button>
      </div>

      {error && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-4 text-sm text-red-800">
          {error}
        </div>
      )}

      {!result ? (
        <div className="bg-white border border-slate-200 rounded-lg p-10 text-center space-y-2">
          <h2 className="text-base font-semibold text-slate-900">No test run yet</h2>
          <p className="text-sm text-slate-600">
            Click Run test suite to execute the Python unit tests against the live codebase.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Outcome</div>
              <div className={`mt-1 text-lg font-semibold ${result.passed ? 'text-emerald-700' : 'text-red-700'}`}>
                {result.passed ? 'Passed' : 'Failed'}
              </div>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Tests passed</div>
              <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-900">
                {result.passedCount} / {result.total}
              </div>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Tests failed</div>
              <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-900">
                {result.failedCount}
              </div>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Python runtime</div>
              <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-900">
                {result.pythonDuration || `${result.durationMs}ms`}
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between">
            <div className="text-xs text-slate-500">
              Runner: <span className="font-mono">{result.runner}</span>
            </div>
            <button
              type="button"
              onClick={() => setShowRaw((prev) => !prev)}
              className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-4"
            >
              {showRaw ? 'Show structured table' : 'Show raw runner output'}
            </button>
          </div>

          {showRaw ? (
            <pre className="p-5 bg-slate-950 text-slate-100 border border-slate-800 rounded-lg text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap">
              {result.rawOutput}
            </pre>
          ) : (
            <div className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
              <table className="w-full text-sm text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                    <th className="py-2.5 px-4">Test name</th>
                    <th className="py-2.5 px-4">Suite</th>
                    <th className="py-2.5 px-4 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {result.tests.map((test) => (
                    <tr key={`${test.suite}.${test.name}`} className="hover:bg-slate-50/60">
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-900 whitespace-nowrap">
                        {test.name}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-500 whitespace-nowrap">
                        {test.suite}
                      </td>
                      <td
                        className={`py-2.5 px-4 text-xs font-medium text-right whitespace-nowrap ${
                          test.status === 'passed'
                            ? 'text-emerald-700'
                            : test.status === 'skipped'
                            ? 'text-amber-700'
                            : 'text-red-700'
                        }`}
                      >
                        {test.status === 'passed' ? 'Passed' : test.status === 'skipped' ? 'Skipped' : 'Failed'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
