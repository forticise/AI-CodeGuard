import { useEffect, useState } from 'react';
import { FileText, Search } from 'lucide-react';
import type { RepoFileItem } from '../types';

export default function RepoView() {
  const [files, setFiles] = useState<RepoFileItem[]>([]);
  const [filter, setFilter] = useState('');
  const [selectedPath, setSelectedPath] = useState<string>('README.md');
  const [content, setContent] = useState<string>('');
  const [loadingList, setLoadingList] = useState(true);
  const [loadingFile, setLoadingFile] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoadingList(true);
    fetch('/api/files')
      .then((res) => res.json())
      .then((data) => {
        if (!active) return;
        const list = (data.files ?? []) as RepoFileItem[];
        setFiles(list);
        if (list.length > 0 && !list.some((f) => f.path === 'README.md')) {
          setSelectedPath(list[0].path);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load file list.');
      })
      .finally(() => {
        if (active) setLoadingList(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedPath) return;
    let active = true;
    setLoadingFile(true);
    setError(null);
    fetch(`/api/file?path=${encodeURIComponent(selectedPath)}`)
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Unable to load file.');
        return data;
      })
      .then((data) => {
        if (active) setContent(data.content as string);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to read file.');
      })
      .finally(() => {
        if (active) setLoadingFile(false);
      });
    return () => {
      active = false;
    };
  }, [selectedPath]);

  const filtered = files.filter((f) =>
    f.path.toLowerCase().includes(filter.trim().toLowerCase()),
  );

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-5 space-y-1.5">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Repository explorer</h1>
        <p className="text-sm text-slate-600">
          Inspect the files packaged inside <span className="font-mono text-xs">ai-codeguard/</span> ({files.length} files, Apache License 2.0).
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="p-3 border-b border-slate-200">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter files..."
                className="w-full h-9 pl-8 pr-3 text-xs bg-slate-50 border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:bg-white focus:border-slate-400"
              />
            </div>
          </div>

          <div className="max-h-[540px] overflow-y-auto divide-y divide-slate-100">
            {loadingList ? (
              <div className="p-4 text-xs text-slate-500">Loading repository files...</div>
            ) : filtered.length === 0 ? (
              <div className="p-4 text-xs text-slate-500">No files match "{filter}".</div>
            ) : (
              filtered.map((item) => {
                const active = item.path === selectedPath;
                return (
                  <button
                    key={item.path}
                    type="button"
                    onClick={() => setSelectedPath(item.path)}
                    className={`w-full px-3.5 py-2.5 flex items-center justify-between gap-3 text-left transition-colors ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <FileText className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-slate-300' : 'text-slate-400'}`} />
                      <span className="font-mono text-xs truncate">{item.path}</span>
                    </span>
                    <span className={`font-mono text-[11px] tabular-nums shrink-0 ${active ? 'text-slate-300' : 'text-slate-400'}`}>
                      {item.size < 1024 ? `${item.size} B` : `${(item.size / 1024).toFixed(1)} KB`}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </div>

        <div className="lg:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-4">
            <span className="font-mono text-xs font-medium text-slate-800 truncate">{selectedPath}</span>
          </div>

          {error ? (
            <div className="p-5 text-sm text-red-700">{error}</div>
          ) : loadingFile ? (
            <div className="p-5 text-xs text-slate-500">Loading file contents...</div>
          ) : (
            <pre className="p-5 text-xs font-mono leading-relaxed text-slate-800 overflow-x-auto max-h-[540px] whitespace-pre">
              {content}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
