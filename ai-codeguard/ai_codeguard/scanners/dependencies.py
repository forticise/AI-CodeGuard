"""OSV-Scanner dependency vulnerability scanning adapter.

Invokes the real `osv-scanner` binary safely via subprocess argument arrays.
Never invents CVEs, GHSA IDs, severities, or fixed versions.
"""

from __future__ import annotations

from pathlib import Path
import json
import re

from ai_codeguard.core.config import CodeGuardConfig
from ai_codeguard.core.exceptions import (
    ScannerNotFoundError,
    ScannerOutputError,
    ScannerTimeoutError,
)
from ai_codeguard.core.models import (
    CheckStatus,
    ScannerExecutionResult,
    SecurityFinding,
    make_finding_id,
)
from ai_codeguard.core.severity import Severity, normalize_severity
from ai_codeguard.scanners.base import BaseScanner
from ai_codeguard.utils.filesystem import sanitize_display_path
from ai_codeguard.utils.redaction import redact_text
from ai_codeguard.utils.subprocess_runner import run_safe_command

OSV_INSTALL_HINT = (
    "Install OSV-Scanner: macOS `brew install osv-scanner`, "
    "Go `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`, "
    "or releases at https://github.com/google/osv-scanner/releases."
)


def _extract_severity(vuln: dict[str, object], group: dict[str, object] | None) -> Severity:
    """Use only authoritative severity ratings supplied by OSV-Scanner."""
    # Prefer max_severity if OSV-Scanner computed a CVSS score string.
    if group:
        max_sev = group.get("max_severity")
        if max_sev is not None and str(max_sev).strip():
            parsed = normalize_severity(max_sev)
            if parsed != Severity.UNKNOWN:
                return parsed

    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict) and db_specific.get("severity"):
        parsed = normalize_severity(db_specific.get("severity"))
        if parsed != Severity.UNKNOWN:
            return parsed

    return Severity.UNKNOWN


def _extract_fixed_version(vuln: dict[str, object], package_name: str, ecosystem: str) -> str | None:
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return None
    fixed_versions: list[str] = []
    for item in affected:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package")
        if isinstance(pkg, dict):
            pkg_name = str(pkg.get("name") or "")
            pkg_eco = str(pkg.get("ecosystem") or "")
            if package_name and pkg_name and pkg_name != package_name:
                continue
            if ecosystem and pkg_eco and pkg_eco != ecosystem:
                continue
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for r in ranges:
            if not isinstance(r, dict):
                continue
            events = r.get("events")
            if not isinstance(events, list):
                continue
            for ev in events:
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str) and ev["fixed"].strip():
                    fixed_versions.append(ev["fixed"].strip())
    if not fixed_versions:
        return None
    return ", ".join(dict.fromkeys(fixed_versions))


def _extract_reference(vuln: dict[str, object]) -> str | None:
    refs = vuln.get("references")
    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, dict):
                url = ref.get("url")
                if isinstance(url, str) and url.startswith(("https://", "http://")):
                    return url
    vuln_id = vuln.get("id")
    if isinstance(vuln_id, str) and re.fullmatch(r"[A-Za-z0-9\-_.]+", vuln_id):
        return f"https://osv.dev/vulnerability/{vuln_id}"
    return None


def parse_osv_json(raw_json: str, target_root: Path) -> list[SecurityFinding]:
    """Parse OSV-Scanner JSON output into normalized SecurityFinding objects."""
    stripped = raw_json.strip()
    if not stripped:
        return []
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ScannerOutputError(f"Malformed OSV-Scanner JSON output: {exc}") from exc

    if not isinstance(payload, dict):
        raise ScannerOutputError("Expected OSV-Scanner JSON output to be an object.")

    results = payload.get("results")
    if results is None:
        return []
    if not isinstance(results, list):
        raise ScannerOutputError("Expected OSV-Scanner 'results' field to be a list.")

    findings: list[SecurityFinding] = []
    seen_ids: set[str] = set()

    for res_entry in results:
        if not isinstance(res_entry, dict):
            continue
        source = res_entry.get("source")
        source_path = None
        if isinstance(source, dict) and isinstance(source.get("path"), str):
            source_path = sanitize_display_path(source["path"], base_dir=target_root)

        packages = res_entry.get("packages")
        if not isinstance(packages, list):
            continue

        for pkg_entry in packages:
            if not isinstance(pkg_entry, dict):
                continue
            pkg_info = pkg_entry.get("package") or {}
            if not isinstance(pkg_info, dict):
                pkg_info = {}
            pkg_name = str(pkg_info.get("name") or "").strip() or None
            installed_ver = str(pkg_info.get("version") or "").strip() or None
            ecosystem = str(pkg_info.get("ecosystem") or "").strip()

            group_by_id: dict[str, dict[str, object]] = {}
            for grp in pkg_entry.get("groups") or []:
                if isinstance(grp, dict):
                    for gid in grp.get("ids") or []:
                        if isinstance(gid, str):
                            group_by_id[gid] = grp

            for vuln in pkg_entry.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "").strip()
                if not vuln_id:
                    continue
                aliases = [
                    str(a) for a in (vuln.get("aliases") or []) if isinstance(a, str) and a.strip()
                ]
                summary = str(vuln.get("summary") or "").strip()
                details = str(vuln.get("details") or "").strip()
                description = summary or details[:300] or f"Known vulnerability {vuln_id} reported by OSV."
                severity = _extract_severity(vuln, group_by_id.get(vuln_id))
                fixed_ver = _extract_fixed_version(vuln, pkg_name or "", ecosystem)
                reference = _extract_reference(vuln)

                if fixed_ver:
                    remediation = f"Upgrade {pkg_name or 'the affected package'} to a patched version ({fixed_ver}) and re-run dependency scanning."
                else:
                    remediation = (
                        f"Review the advisory for {vuln_id} and check whether a patched release, "
                        "mitigation, or alternative package is available."
                    )

                finding_id = make_finding_id(
                    scanner="dependencies",
                    rule_id=vuln_id,
                    file_path=source_path,
                    package_name=pkg_name,
                    installed_version=installed_ver,
                )
                if finding_id in seen_ids:
                    continue
                seen_ids.add(finding_id)

                title_pkg = f" in {pkg_name}" if pkg_name else ""
                if installed_ver:
                    title_pkg += f"@{installed_ver}"

                raw_meta: dict[str, object] = {}
                if aliases:
                    raw_meta["aliases"] = aliases
                if ecosystem:
                    raw_meta["ecosystem"] = ecosystem

                findings.append(
                    SecurityFinding(
                        id=finding_id,
                        scanner="dependencies",
                        rule_id=vuln_id,
                        title=f"{vuln_id}{title_pkg}",
                        description=redact_text(description),
                        severity=severity,
                        confidence=None,
                        file_path=source_path,
                        line_number=None,
                        package_name=pkg_name,
                        installed_version=installed_ver,
                        fixed_version=fixed_ver,
                        vulnerability_reference=reference,
                        remediation=remediation,
                        redacted_evidence=f"{pkg_name or 'unknown'}=={installed_ver or 'unknown'} ({ecosystem or 'unspecified'})",
                        raw_metadata=raw_meta,
                    )
                )
    return findings


class OSVScanner(BaseScanner):
    """Dependency vulnerability scanning module powered by OSV-Scanner."""

    name = "dependencies"
    display_name = "Dependency Vulnerability Scanning (OSV-Scanner)"
    binary_name = "osv-scanner"
    install_hint = OSV_INSTALL_HINT

    def scan(self, target: Path, config: CodeGuardConfig) -> ScannerExecutionResult:
        binary = self.locate_binary()
        if not binary:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                errors=[
                    "OSV-Scanner binary ('osv-scanner') is not installed or not on PATH. "
                    "Dependency scanning was not executed."
                ],
                install_hint=self.install_hint,
            )

        version = self.get_version(binary)
        timeout = config.timeouts.dependencies
        args = [binary, "scan", "--format", "json"]

        if target.is_dir():
            args.extend(["--recursive", str(target)])
        else:
            args.extend(["--lockfile", str(target)])

        try:
            result = run_safe_command(args, timeout=timeout)

            # osv-scanner exit codes:
            # 0 = no vulnerabilities found
            # 1 = vulnerabilities found
            # 128 = no package sources found
            if result.returncode == 128:
                return ScannerExecutionResult(
                    scanner=self.name,
                    display_name=self.display_name,
                    status=CheckStatus.PASSED,
                    scanner_version=version,
                    binary_path=binary,
                    warnings=["No supported dependency lockfiles or manifests were found in the target."],
                    duration_ms=result.duration_ms,
                )

            if result.returncode not in (0, 1):
                err_msg = redact_text(result.stderr.strip() or result.stdout.strip())
                hint = (
                    " Check network connectivity to api.osv.dev or use an offline OSV database."
                    if any(k in err_msg.lower() for k in ("network", "connection", "timeout", "dns", "tls", "api.osv.dev"))
                    else ""
                )
                return ScannerExecutionResult(
                    scanner=self.name,
                    display_name=self.display_name,
                    status=CheckStatus.INCOMPLETE,
                    scanner_version=version,
                    binary_path=binary,
                    errors=[
                        f"OSV-Scanner exited with code {result.returncode}: "
                        f"{err_msg[:400] or 'no error output'}.{hint}"
                    ],
                    duration_ms=result.duration_ms,
                )

            findings = parse_osv_json(result.stdout, target_root=target if target.is_dir() else target.parent)
            status = CheckStatus.FAILED if findings else CheckStatus.PASSED
            warnings: list[str] = []
            if result.truncated:
                warnings.append("OSV-Scanner output exceeded the maximum buffer cap and was truncated.")

            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=status,
                scanner_version=version,
                binary_path=binary,
                findings=findings,
                warnings=warnings,
                duration_ms=result.duration_ms,
            )

        except ScannerNotFoundError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                errors=[str(exc)],
                install_hint=self.install_hint,
            )
        except ScannerTimeoutError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                scanner_version=version,
                binary_path=binary,
                errors=[str(exc)],
            )
        except ScannerOutputError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                scanner_version=version,
                binary_path=binary,
                errors=[redact_text(str(exc))],
            )
