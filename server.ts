import express, { type Request, type Response } from 'express';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

dotenv.config();

const execFileAsync = promisify(execFile);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKSPACE_ROOT = fs.realpathSync(path.resolve(__dirname));
const REPO_ROOT = fs.realpathSync(path.resolve(WORKSPACE_ROOT, 'ai-codeguard'));
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

const MAX_BUFFER_BYTES = 12 * 1024 * 1024;
const MAX_FILE_READ_BYTES = 512 * 1024;
const MAX_CONFIG_BYTES = 64 * 1024;

interface BinaryStatus {
  name: string;
  installed: boolean;
  path: string | null;
  version: string | null;
  installHint: string;
}

const ALLOWED_SCAN_TARGETS: Record<string, { label: string; absPath: string; description: string }> = {
  'ai-codeguard': {
    label: 'ai-codeguard/',
    absPath: REPO_ROOT,
    description: 'The Forticise AI CodeGuard Python repository itself',
  },
  'examples': {
    label: 'ai-codeguard/examples/',
    absPath: path.join(REPO_ROOT, 'examples'),
    description: 'Example configuration directory',
  },
  'workspace': {
    label: './ (workspace root)',
    absPath: WORKSPACE_ROOT,
    description: 'Current full-stack project workspace',
  },
};

function isInsideDir(candidate: string, baseDir: string): boolean {
  const normalizedBase = baseDir.endsWith(path.sep) ? baseDir : baseDir + path.sep;
  return candidate === baseDir || candidate.startsWith(normalizedBase);
}

function resolveRepoFile(relPath: string): string | null {
  if (!relPath || relPath.includes('\0') || path.isAbsolute(relPath)) {
    return null;
  }
  const resolved = path.resolve(REPO_ROOT, relPath);
  if (!isInsideDir(resolved, REPO_ROOT) || resolved === REPO_ROOT) {
    return null;
  }
  if (!fs.existsSync(resolved)) {
    return null;
  }
  const real = fs.realpathSync(resolved);
  if (!isInsideDir(real, REPO_ROOT)) {
    return null;
  }
  const stat = fs.statSync(real);
  if (!stat.isFile()) {
    return null;
  }
  return real;
}

function walkRepoFiles(dir: string, prefix = ''): Array<{ path: string; size: number }> {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => {
    if (a.isDirectory() && !b.isDirectory()) return -1;
    if (!a.isDirectory() && b.isDirectory()) return 1;
    return a.name.localeCompare(b.name);
  });
  const results: Array<{ path: string; size: number }> = [];
  for (const entry of entries) {
    if (entry.name === '__pycache__' || entry.name === '.pytest_cache' || entry.name.endsWith('.pyc')) {
      continue;
    }
    const full = path.join(dir, entry.name);
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      results.push(...walkRepoFiles(full, rel));
    } else if (entry.isFile()) {
      const stat = fs.statSync(full);
      results.push({ path: rel, size: stat.size });
    }
  }
  return results;
}

async function probeBinary(
  name: string,
  versionArgs: string[],
  installHint: string,
): Promise<BinaryStatus> {
  try {
    const { stdout: whichOut } = await execFileAsync('which', [name], {
      timeout: 4000,
      maxBuffer: 64 * 1024,
    });
    const binPath = whichOut.trim().split('\n')[0]?.trim() || null;
    if (!binPath) {
      return { name, installed: false, path: null, version: null, installHint };
    }
    let version: string | null = null;
    try {
      const { stdout, stderr } = await execFileAsync(binPath, versionArgs, {
        timeout: 6000,
        maxBuffer: 64 * 1024,
      });
      const raw = (stdout || stderr).trim().split('\n')[0] || '';
      const match = raw.match(/v?\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?/);
      version = match ? match[0] : raw.slice(0, 48) || null;
    } catch {
      version = null;
    }
    return { name, installed: true, path: binPath, version, installHint };
  } catch {
    return { name, installed: false, path: null, version: null, installHint };
  }
}

async function probePythonModules(): Promise<{
  pythonVersion: string | null;
  modules: Record<string, boolean>;
  hasPytest: boolean;
}> {
  const script = [
    'import json, sys, importlib.util',
    'mods = {m: importlib.util.find_spec(m) is not None for m in ["typer", "rich", "pydantic", "yaml", "pytest"]}',
    'print(json.dumps({"python": sys.version.split()[0], "modules": mods}))',
  ].join('\n');
  try {
    const { stdout } = await execFileAsync('python3', ['-c', script], {
      timeout: 5000,
      maxBuffer: 64 * 1024,
    });
    const parsed = JSON.parse(stdout) as { python: string; modules: Record<string, boolean> };
    return {
      pythonVersion: parsed.python,
      modules: {
        typer: Boolean(parsed.modules.typer),
        rich: Boolean(parsed.modules.rich),
        pydantic: Boolean(parsed.modules.pydantic),
        yaml: Boolean(parsed.modules.yaml),
      },
      hasPytest: Boolean(parsed.modules.pytest),
    };
  } catch {
    return {
      pythonVersion: null,
      modules: { typer: false, rich: false, pydantic: false, yaml: false },
      hasPytest: false,
    };
  }
}

async function runCli(args: string[], timeoutMs = 45000): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync('python3', ['-m', 'ai_codeguard', ...args], {
      cwd: WORKSPACE_ROOT,
      env: { ...process.env, PYTHONPATH: REPO_ROOT, PYTHONDONTWRITEBYTECODE: '1' },
      timeout: timeoutMs,
      maxBuffer: MAX_BUFFER_BYTES,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err: unknown) {
    const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 2,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? (e.message || 'Execution failed'),
    };
  }
}

function createServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/environment', async (_req: Request, res: Response) => {
    try {
      const [pyInfo, gitleaks, osv, semgrep] = await Promise.all([
        probePythonModules(),
        probeBinary(
          'gitleaks',
          ['version'],
          'macOS: brew install gitleaks · Windows: winget install Gitleaks.Gitleaks · Linux: GitHub Releases',
        ),
        probeBinary(
          'osv-scanner',
          ['--version'],
          'macOS: brew install osv-scanner · Go: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest',
        ),
        probeBinary(
          'semgrep',
          ['--version'],
          'pip install semgrep or brew install semgrep (requires local compatible rules)',
        ),
      ]);

      res.json({
        pythonVersion: pyInfo.pythonVersion,
        pythonModules: pyInfo.modules,
        hasPytest: pyInfo.hasPytest,
        scanners: [gitleaks, osv, semgrep],
        targets: Object.entries(ALLOWED_SCAN_TARGETS).map(([id, meta]) => ({
          id,
          label: meta.label,
          description: meta.description,
        })),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Environment probe failed.' });
    }
  });

  app.post('/api/scan', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      targetId?: string;
      modules?: { secrets?: boolean; dependencies?: boolean; sast?: boolean };
      configYaml?: string;
    };

    const targetId = typeof body.targetId === 'string' ? body.targetId : 'ai-codeguard';
    const targetEntry = ALLOWED_SCAN_TARGETS[targetId];
    if (!targetEntry) {
      res.status(400).json({ error: 'Invalid scan target selection.' });
      return;
    }

    const wantSecrets = body.modules?.secrets !== false;
    const wantDeps = body.modules?.dependencies !== false;
    const wantSast = body.modules?.sast !== false;

    const moduleFlags: string[] = [];
    if (!(wantSecrets && wantDeps && wantSast)) {
      if (wantSecrets) moduleFlags.push('--secrets');
      if (wantDeps) moduleFlags.push('--dependencies');
      if (wantSast) moduleFlags.push('--sast');
    }

    if (!wantSecrets && !wantDeps && !wantSast) {
      res.status(400).json({ error: 'Select at least one scanner module to execute.' });
      return;
    }

    let tmpDir: string | null = null;
    try {
      const configArgs: string[] = [];
      if (typeof body.configYaml === 'string' && body.configYaml.trim().length > 0) {
        if (Buffer.byteLength(body.configYaml, 'utf8') > MAX_CONFIG_BYTES) {
          res.status(400).json({ error: 'Configuration YAML exceeds the 64 KiB limit.' });
          return;
        }
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'codeguard-cfg-'));
        const cfgFile = path.join(tmpDir, '.codeguard.yaml');
        fs.writeFileSync(cfgFile, body.configYaml, { encoding: 'utf8', mode: 0o600 });
        configArgs.push('--config', cfgFile);
      }

      const baseArgs = ['scan', targetEntry.absPath, ...moduleFlags, ...configArgs];
      const [jsonRun, termRun, htmlRun] = await Promise.all([
        runCli([...baseArgs, '--format', 'json']),
        runCli([...baseArgs, '--format', 'terminal']),
        runCli([...baseArgs, '--format', 'html']),
      ]);

      if (!jsonRun.stdout.trim()) {
        res.status(400).json({
          error: jsonRun.stderr.trim() || 'Scan failed to produce a report.',
          exitCode: jsonRun.exitCode,
        });
        return;
      }

      let report: unknown;
      try {
        report = JSON.parse(jsonRun.stdout);
      } catch {
        res.status(500).json({
          error: 'CLI returned malformed JSON output.',
          stderr: jsonRun.stderr.trim(),
        });
        return;
      }

      res.json({
        exitCode: jsonRun.exitCode,
        command: `ai-codeguard scan ${targetEntry.label}${moduleFlags.length ? ' ' + moduleFlags.join(' ') : ''}`,
        report,
        terminalOutput: termRun.stdout || termRun.stderr,
        htmlReport: htmlRun.stdout,
        stderr: jsonRun.stderr.trim() || null,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unexpected scan error.' });
    } finally {
      if (tmpDir) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  app.post('/api/tests', async (_req: Request, res: Response) => {
    const start = Date.now();
    try {
      const args = ['-m', 'unittest', 'discover', '-s', path.join(REPO_ROOT, 'tests'), '-t', REPO_ROOT, '-v'];
      let stdout = '';
      let stderr = '';
      let exitCode = 0;

      try {
        const result = await execFileAsync('python3', args, {
          cwd: WORKSPACE_ROOT,
          env: { ...process.env, PYTHONPATH: REPO_ROOT, PYTHONDONTWRITEBYTECODE: '1' },
          timeout: 30000,
          maxBuffer: MAX_BUFFER_BYTES,
        });
        stdout = result.stdout;
        stderr = result.stderr;
      } catch (err: unknown) {
        const e = err as { code?: number; stdout?: string; stderr?: string };
        exitCode = typeof e.code === 'number' ? e.code : 1;
        stdout = e.stdout ?? '';
        stderr = e.stderr ?? '';
      }

      const combined = `${stdout}\n${stderr}`.trim();
      const testLines = combined
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => /^(test_[A-Za-z0-9_]+)\s+\(([^)]+)\)\s+\.\.\.\s+(ok|FAIL|ERROR|skipped.*)$/.test(line))
        .map((line) => {
          const m = line.match(/^(test_[A-Za-z0-9_]+)\s+\(([^)]+)\)\s+\.\.\.\s+(ok|FAIL|ERROR|skipped.*)$/);
          return {
            name: m?.[1] ?? line,
            suite: m?.[2] ?? '',
            status: m?.[3] === 'ok' ? 'passed' : m?.[3]?.startsWith('skipped') ? 'skipped' : 'failed',
          };
        });

      const summaryMatch = combined.match(/Ran\s+(\d+)\s+tests?\s+in\s+([0-9.]+s)/);
      res.json({
        exitCode,
        passed: exitCode === 0,
        total: summaryMatch ? Number(summaryMatch[1]) : testLines.length,
        passedCount: testLines.filter((t) => t.status === 'passed').length,
        failedCount: testLines.filter((t) => t.status === 'failed').length,
        durationMs: Date.now() - start,
        pythonDuration: summaryMatch?.[2] ?? null,
        runner: 'python3 -m unittest',
        tests: testLines,
        rawOutput: combined,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Test execution failed.' });
    }
  });

  app.post('/api/config/validate', async (req: Request, res: Response) => {
    const yamlText = typeof req.body?.yaml === 'string' ? req.body.yaml : '';
    if (Buffer.byteLength(yamlText, 'utf8') > MAX_CONFIG_BYTES) {
      res.status(400).json({ valid: false, error: 'Configuration exceeds 64 KiB limit.' });
      return;
    }
    const script = [
      'import json, sys',
      'from ai_codeguard.core.config import parse_yaml_text, validate_config_dict',
      'from ai_codeguard.core.exceptions import ConfigError',
      'text = sys.stdin.read()',
      'try:',
      '    cfg = validate_config_dict(parse_yaml_text(text))',
      '    print(json.dumps({"valid": True, "config": cfg.to_dict()}))',
      'except ConfigError as exc:',
      '    print(json.dumps({"valid": False, "error": str(exc)}))',
      'except Exception as exc:',
      '    print(json.dumps({"valid": False, "error": f"Unexpected validation error: {exc}"}))',
    ].join('\n');

    await new Promise<void>((resolve) => {
      const child = execFile(
        'python3',
        ['-c', script],
        {
          cwd: WORKSPACE_ROOT,
          env: { ...process.env, PYTHONPATH: REPO_ROOT, PYTHONDONTWRITEBYTECODE: '1' },
          timeout: 8000,
          maxBuffer: 256 * 1024,
        },
        (error, stdout, stderr) => {
          if (error && !stdout.trim()) {
            res.status(500).json({ valid: false, error: stderr.trim() || error.message });
            resolve();
            return;
          }
          try {
            const payload = JSON.parse(stdout);
            res.json(payload);
          } catch {
            res.status(500).json({ valid: false, error: stderr.trim() || 'Could not parse validation result.' });
          }
          resolve();
        },
      );
      child.stdin?.write(yamlText);
      child.stdin?.end();
    });
  });

  app.get('/api/files', (_req: Request, res: Response) => {
    try {
      const files = walkRepoFiles(REPO_ROOT);
      res.json({ root: 'ai-codeguard', files });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to list files.' });
    }
  });

  app.get('/api/file', (req: Request, res: Response) => {
    const relPath = typeof req.query.path === 'string' ? req.query.path : '';
    const resolved = resolveRepoFile(relPath);
    if (!resolved) {
      res.status(404).json({ error: 'File not found or outside allowed repository directory.' });
      return;
    }
    const stat = fs.statSync(resolved);
    if (stat.size > MAX_FILE_READ_BYTES) {
      res.status(413).json({ error: 'File exceeds the preview size limit.' });
      return;
    }
    const content = fs.readFileSync(resolved, 'utf8');
    res.json({ path: relPath, size: stat.size, content });
  });

  app.get('/api/download', async (_req: Request, res: Response) => {
    let tmpDir: string | null = null;
    try {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'codeguard-export-'));
      const archivePath = path.join(tmpDir, 'ai-codeguard-v0.1.0.tar.gz');
      await execFileAsync(
        'tar',
        [
          '-czf',
          archivePath,
          '-C',
          WORKSPACE_ROOT,
          '--exclude=__pycache__',
          '--exclude=.pytest_cache',
          '--exclude=*.pyc',
          'ai-codeguard',
        ],
        { timeout: 15000, maxBuffer: MAX_BUFFER_BYTES },
      );

      res.setHeader('Content-Type', 'application/gzip');
      res.setHeader('Content-Disposition', 'attachment; filename="ai-codeguard-v0.1.0.tar.gz"');
      const stream = fs.createReadStream(archivePath);
      stream.pipe(res);
      stream.on('close', () => {
        if (tmpDir) {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      });
    } catch (err) {
      if (tmpDir) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
      res.status(500).json({ error: err instanceof Error ? err.message : 'Archive creation failed.' });
    }
  });

  return app;
}

async function start() {
  const app = createServer();

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(WORKSPACE_ROOT, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Forticise AI CodeGuard workbench listening on http://localhost:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
