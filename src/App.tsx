import { useCallback, useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import ScannerView from './components/ScannerView';
import TestsView from './components/TestsView';
import ConfigView from './components/ConfigView';
import RepoView from './components/RepoView';
import type { EnvironmentInfo } from './types';

type Tab = 'scanner' | 'tests' | 'config' | 'repository';

const DEFAULT_CONFIG_YAML = `version: 1

scanners:
  secrets: true
  dependencies: true
  sast: true
  sast_rules_paths: []

exclude:
  - .git
  - node_modules
  - .venv
  - venv
  - dist
  - build
  - __pycache__

output:
  format: terminal
  directory: ./codeguard-reports

severity_threshold: LOW

timeouts:
  secrets: 120
  dependencies: 180
  sast: 180

ai:
  enabled: false
  provider: none
  model: null
  endpoint: null
  api_key_env: null
  send_full_source: false
`;

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('scanner');
  const [env, setEnv] = useState<EnvironmentInfo | null>(null);
  const [envLoading, setEnvLoading] = useState(false);
  const [envError, setEnvError] = useState<string | null>(null);
  const [configYaml, setConfigYaml] = useState<string>(DEFAULT_CONFIG_YAML);

  const loadEnvironment = useCallback(async () => {
    setEnvLoading(true);
    setEnvError(null);
    try {
      const res = await fetch('/api/environment');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to inspect environment.');
      setEnv(data as EnvironmentInfo);
    } catch (err) {
      setEnvError(err instanceof Error ? err.message : 'Unable to probe host environment.');
    } finally {
      setEnvLoading(false);
    }
  }, []);

  useEffect(() => {
    loadEnvironment();
  }, [loadEnvironment]);

  const navItems: Array<{ id: Tab; label: string }> = [
    { id: 'scanner', label: 'Scanner' },
    { id: 'tests', label: 'Tests' },
    { id: 'config', label: 'Config' },
    { id: 'repository', label: 'Repository' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Three-zone Top Bar Contract */}
      <header className="sticky top-0 z-20 bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => setActiveTab('scanner')}
            className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Forticise AI CodeGuard
          </button>

          <nav className="flex items-center gap-6 text-sm font-medium text-slate-600" aria-label="Workspace navigation">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`py-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer border-b-2 ${
                    isActive
                      ? 'text-slate-900 border-slate-900'
                      : 'text-slate-600 border-transparent hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <a
            href="/api/download"
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Download archive
          </a>
        </div>
      </header>

      <main className="flex-1 w-full max-w-7xl mx-auto px-6 py-8">
        {activeTab === 'scanner' && (
          <ScannerView
            env={env}
            envLoading={envLoading}
            envError={envError}
            onRefreshEnv={loadEnvironment}
            configYaml={configYaml}
          />
        )}
        {activeTab === 'tests' && <TestsView />}
        {activeTab === 'config' && (
          <ConfigView
            yaml={configYaml}
            onChange={setConfigYaml}
            defaultYaml={DEFAULT_CONFIG_YAML}
          />
        )}
        {activeTab === 'repository' && <RepoView />}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="max-w-7xl mx-auto px-6 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-500">
          <span>AI CodeGuard is a free developer security project by Forticise.</span>
          <span>Version 0.1.0 · Apache License 2.0</span>
        </div>
      </footer>
    </div>
  );
}
