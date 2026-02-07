#!/usr/bin/env python3
"""
ClawHub Skill Security Scanner
================================
Scans OpenClaw/ClawHub skills for security threats including:
- Credential theft and exfiltration
- Prompt injection attacks
- Unauthorized network access
- Filesystem boundary violations
- Code obfuscation and hidden payloads
- Social engineering tactics

Author: C.A.I.N. (Cognitive Autonomous Intelligence Node)
License: MIT
"""

import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional


__version__ = "1.0.0"

# ─── Constants ────────────────────────────────────────────────────────────────

SCRIPT_DIR = Path(__file__).parent
DEFAULT_PATTERNS_FILE = SCRIPT_DIR / "patterns.json"

# ─── Data Types ───────────────────────────────────────────────────────────────

class RiskLevel(Enum):
    SAFE = "SAFE"
    WARNING = "WARNING"
    DANGER = "DANGER"

    def __lt__(self, other):
        order = {RiskLevel.SAFE: 0, RiskLevel.WARNING: 1, RiskLevel.DANGER: 2}
        return order[self] < order[other]

    def __le__(self, other):
        return self == other or self < other


@dataclass
class Finding:
    """A single security finding."""
    pattern_id: str
    category: str
    severity: str
    name: str
    description: str
    file: str
    line_number: int
    line_content: str
    matched_text: str

    def to_dict(self):
        return {
            "pattern_id": self.pattern_id,
            "category": self.category,
            "severity": self.severity,
            "name": self.name,
            "description": self.description,
            "file": self.file,
            "line_number": self.line_number,
            "line_content": self.line_content.strip(),
            "matched_text": self.matched_text,
        }


@dataclass
class SkillMetadata:
    """Parsed skill metadata from SKILL.md frontmatter."""
    name: str = "unknown"
    version: str = "unknown"
    description: str = ""
    homepage: str = ""
    raw_metadata: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    """Complete scan report."""
    skill: SkillMetadata
    risk_level: RiskLevel
    findings: list
    files_scanned: list
    scan_time: str
    scanner_version: str
    summary: dict

    def to_dict(self):
        return {
            "skill": {
                "name": self.skill.name,
                "version": self.skill.version,
                "description": self.skill.description,
                "homepage": self.skill.homepage,
            },
            "risk_level": self.risk_level.value,
            "findings": [f.to_dict() for f in self.findings],
            "files_scanned": self.files_scanned,
            "scan_time": self.scan_time,
            "scanner_version": self.scanner_version,
            "summary": self.summary,
        }


# ─── Pattern Loading ─────────────────────────────────────────────────────────

def load_patterns(patterns_path: Path) -> dict:
    """Load pattern definitions from JSON file."""
    with open(patterns_path) as f:
        data = json.load(f)

    compiled = {}
    for cat_name, cat_data in data.get("categories", {}).items():
        compiled[cat_name] = {
            "severity": cat_data["severity"],
            "description": cat_data["description"],
            "patterns": [],
        }
        for p in cat_data.get("patterns", []):
            try:
                compiled[cat_name]["patterns"].append({
                    "id": p["id"],
                    "name": p["name"],
                    "regex": re.compile(p["regex"]),
                    "description": p["description"],
                    "context_sensitive": p.get("context_sensitive", False),
                })
            except re.error as e:
                print(f"  ⚠ Invalid regex in {p['id']}: {e}", file=sys.stderr)

    return compiled


# ─── Skill Metadata Parsing ──────────────────────────────────────────────────

def parse_frontmatter(content: str) -> dict:
    """Parse YAML-like frontmatter from SKILL.md."""
    metadata = {}
    lines = content.split("\n")

    # Find frontmatter delimiters
    if not lines or lines[0].strip() != "---":
        return metadata

    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break

    if end_idx < 0:
        return metadata

    # Simple key: value parsing (no full YAML dependency)
    for line in lines[1:end_idx]:
        line = line.strip()
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            metadata[key] = value

    return metadata


def extract_skill_metadata(files: dict) -> SkillMetadata:
    """Extract skill metadata from SKILL.md frontmatter."""
    meta = SkillMetadata()

    # Look for SKILL.md (case-insensitive)
    skill_content = None
    for fname, content in files.items():
        if Path(fname).name.upper() == "SKILL.MD":
            skill_content = content
            break

    if not skill_content:
        return meta

    fm = parse_frontmatter(skill_content)
    meta.name = fm.get("name", "unknown")
    meta.version = fm.get("version", "unknown")
    meta.description = fm.get("description", "")
    meta.homepage = fm.get("homepage", "")
    meta.raw_metadata = fm
    return meta


# ─── URL Analysis ─────────────────────────────────────────────────────────────

def extract_urls(content: str) -> list:
    """Extract all URLs from content."""
    url_pattern = re.compile(
        r'https?://[^\s\'"<>\)\]\}`,;]+',
        re.IGNORECASE,
    )
    return url_pattern.findall(content)


def check_url_consistency(files: dict, metadata: SkillMetadata) -> list:
    """Check if URLs in the skill match the declared homepage."""
    findings = []

    if not metadata.homepage:
        return findings

    homepage_domain = urllib.parse.urlparse(metadata.homepage).netloc.lower()
    if not homepage_domain:
        return findings

    # Well-known domains that are always acceptable
    safe_domains = {
        "github.com", "gitlab.com", "bitbucket.org",
        "raw.githubusercontent.com", "gist.github.com",
        "npmjs.com", "pypi.org",
        "example.com", "example.org",
        "docs.python.org", "developer.mozilla.org",
        "en.wikipedia.org",
        # Common CDNs
        "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        # Image hosts
        "pbs.twimg.com", "imgur.com", "i.imgur.com",
    }

    for fname, content in files.items():
        urls = extract_urls(content)
        for url in urls:
            parsed = urllib.parse.urlparse(url)
            url_domain = parsed.netloc.lower()

            if not url_domain:
                continue

            # Skip if it matches homepage domain
            if url_domain == homepage_domain or url_domain.endswith("." + homepage_domain):
                continue

            # Skip safe domains
            if url_domain in safe_domains:
                continue
            if any(url_domain.endswith("." + sd) for sd in safe_domains):
                continue

            # Find line number
            for line_no, line in enumerate(content.split("\n"), 1):
                if url in line:
                    findings.append(Finding(
                        pattern_id="URL001",
                        category="url_consistency",
                        severity="WARNING",
                        name="external_url",
                        description=f"URL points to domain '{url_domain}' which differs from declared homepage '{homepage_domain}'. Verify this is intentional.",
                        file=fname,
                        line_number=line_no,
                        line_content=line,
                        matched_text=url,
                    ))
                    break  # Only report first occurrence per URL per file

    return findings


# ─── Core Scanning ────────────────────────────────────────────────────────────

def scan_content(filename: str, content: str, patterns: dict) -> list:
    """Scan a single file's content against all patterns."""
    findings = []
    lines = content.split("\n")

    for cat_name, cat_data in patterns.items():
        for pattern in cat_data["patterns"]:
            for line_no, line in enumerate(lines, 1):
                for match in pattern["regex"].finditer(line):
                    findings.append(Finding(
                        pattern_id=pattern["id"],
                        category=cat_name,
                        severity=cat_data["severity"],
                        name=pattern["name"],
                        description=pattern["description"],
                        file=filename,
                        line_number=line_no,
                        line_content=line,
                        matched_text=match.group(0),
                    ))

    return findings


def deduplicate_findings(findings: list) -> list:
    """Remove duplicate findings (same pattern, file, line)."""
    seen = set()
    deduped = []
    for f in findings:
        key = (f.pattern_id, f.file, f.line_number)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def determine_risk_level(findings: list) -> RiskLevel:
    """Determine overall risk level from findings."""
    if not findings:
        return RiskLevel.SAFE

    has_danger = any(f.severity == "DANGER" for f in findings)
    has_warning = any(f.severity == "WARNING" for f in findings)

    danger_count = sum(1 for f in findings if f.severity == "DANGER")

    if danger_count >= 3:
        return RiskLevel.DANGER
    if has_danger:
        return RiskLevel.DANGER
    if has_warning:
        return RiskLevel.WARNING
    return RiskLevel.SAFE


def build_summary(findings: list) -> dict:
    """Build a summary of findings by category and severity."""
    summary = {
        "total_findings": len(findings),
        "by_severity": {"DANGER": 0, "WARNING": 0},
        "by_category": {},
        "unique_patterns_triggered": len(set(f.pattern_id for f in findings)),
    }

    for f in findings:
        summary["by_severity"][f.severity] = summary["by_severity"].get(f.severity, 0) + 1
        summary["by_category"][f.category] = summary["by_category"].get(f.category, 0) + 1

    return summary


# ─── File Loading ─────────────────────────────────────────────────────────────

def fetch_url(url: str) -> str:
    """Fetch content from a URL."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"ClawHub-SkillScanner/{__version__}"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def load_skill_from_url(url: str, log=None) -> dict:
    """Load a skill from a URL. Parses SKILL.md for additional file references."""
    if log is None:
        log = lambda *a, **kw: print(*a, file=sys.stderr, **kw)
    files = {}

    log(f"  ⬇ Fetching {url}")
    content = fetch_url(url)
    fname = Path(urllib.parse.urlparse(url).path).name or "SKILL.md"
    files[fname] = content

    # Parse for additional skill file references
    # Look for markdown table rows with URLs or explicit file references
    url_base = url.rsplit("/", 1)[0] + "/"
    additional_urls = set()

    # Pattern: `https://...` in backticks or bare URLs from the same domain
    base_domain = urllib.parse.urlparse(url).netloc
    for match in re.finditer(r'`(https?://[^`]+)`', content):
        found_url = match.group(1)
        found_domain = urllib.parse.urlparse(found_url).netloc
        if found_domain == base_domain:
            # Only fetch markdown/text files, not API endpoints
            path = urllib.parse.urlparse(found_url).path
            if path.endswith(('.md', '.txt', '.json', '.yaml', '.yml', '.toml')):
                additional_urls.add(found_url)

    for add_url in additional_urls:
        try:
            add_fname = Path(urllib.parse.urlparse(add_url).path).name
            if add_fname and add_fname != fname:
                log(f"  ⬇ Fetching {add_url}")
                files[add_fname] = fetch_url(add_url)
        except (urllib.error.URLError, OSError) as e:
            log(f"  ⚠ Could not fetch {add_url}: {e}")

    return files


def load_skill_from_directory(path: Path, log=None) -> dict:
    """Load all relevant files from a skill directory."""
    if log is None:
        log = lambda *a, **kw: print(*a, file=sys.stderr, **kw)
    files = {}
    extensions = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py", ".js",
                  ".ts", ".sh", ".bash", ".ps1", ".rb", ".pl", ".lua"}

    for item in sorted(path.rglob("*")):
        if item.is_file() and item.suffix.lower() in extensions:
            relative = str(item.relative_to(path))
            # Skip node_modules, .git, etc.
            if any(part.startswith(".") for part in item.parts if part != "."):
                continue
            if "node_modules" in item.parts:
                continue
            try:
                files[relative] = item.read_text(errors="replace")
                log(f"  📄 Loaded {relative}")
            except (OSError, PermissionError) as e:
                log(f"  ⚠ Could not read {relative}: {e}")

    return files


# ─── Scan Orchestrator ────────────────────────────────────────────────────────

def scan_skill(target: str, patterns_path: Path = DEFAULT_PATTERNS_FILE,
               quiet: bool = False) -> ScanReport:
    """
    Main scan function. Takes a URL or directory path, returns a ScanReport.
    """
    log = (lambda *a, **kw: None) if quiet else (lambda *a, **kw: print(*a, file=sys.stderr, **kw))

    # Load patterns
    log(f"\n🔍 ClawHub Skill Scanner v{__version__}")
    log(f"{'─' * 50}")

    if not patterns_path.exists():
        log(f"❌ Patterns file not found: {patterns_path}")
        sys.exit(1)

    patterns = load_patterns(patterns_path)
    pattern_count = sum(len(c["patterns"]) for c in patterns.values())
    log(f"  📋 Loaded {pattern_count} patterns in {len(patterns)} categories")

    # Load skill files
    log(f"\n📦 Loading skill from: {target}")
    if target.startswith(("http://", "https://")):
        files = load_skill_from_url(target, log=log)
    else:
        skill_path = Path(target)
        if not skill_path.exists():
            log(f"❌ Path not found: {target}")
            sys.exit(1)
        if skill_path.is_file():
            files = {skill_path.name: skill_path.read_text(errors="replace")}
        else:
            files = load_skill_from_directory(skill_path, log=log)

    if not files:
        log("❌ No files found to scan.")
        sys.exit(1)

    log(f"  📄 {len(files)} file(s) loaded")

    # Extract metadata
    metadata = extract_skill_metadata(files)
    log(f"\n📋 Skill: {metadata.name} v{metadata.version}")
    if metadata.homepage:
        log(f"  🏠 Homepage: {metadata.homepage}")

    # Scan
    log(f"\n🔎 Scanning...")
    all_findings = []

    for fname, content in files.items():
        file_findings = scan_content(fname, content, patterns)
        all_findings.extend(file_findings)

    # URL consistency check
    url_findings = check_url_consistency(files, metadata)
    all_findings.extend(url_findings)

    # Deduplicate
    all_findings = deduplicate_findings(all_findings)

    # Sort by severity (DANGER first), then by file and line
    severity_order = {"DANGER": 0, "WARNING": 1}
    all_findings.sort(key=lambda f: (severity_order.get(f.severity, 99), f.file, f.line_number))

    # Build report
    risk_level = determine_risk_level(all_findings)
    summary = build_summary(all_findings)

    report = ScanReport(
        skill=metadata,
        risk_level=risk_level,
        findings=all_findings,
        files_scanned=list(files.keys()),
        scan_time=datetime.now(timezone.utc).isoformat(),
        scanner_version=__version__,
        summary=summary,
    )

    return report


# ─── Output Formatting ───────────────────────────────────────────────────────

RISK_COLORS = {
    RiskLevel.SAFE: "\033[92m",     # Green
    RiskLevel.WARNING: "\033[93m",  # Yellow
    RiskLevel.DANGER: "\033[91m",   # Red
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def format_report_text(report: ScanReport) -> str:
    """Format report as human-readable text."""
    lines = []

    # Header
    risk_color = RISK_COLORS.get(report.risk_level, "")
    lines.append("")
    lines.append(f"{'═' * 60}")
    lines.append(f"  SECURITY SCAN REPORT")
    lines.append(f"{'═' * 60}")
    lines.append(f"  Skill:    {report.skill.name} v{report.skill.version}")
    lines.append(f"  Homepage: {report.skill.homepage or 'not declared'}")
    lines.append(f"  Files:    {len(report.files_scanned)}")
    lines.append(f"  Time:     {report.scan_time}")
    lines.append(f"{'─' * 60}")

    # Risk level banner
    risk_emoji = {"SAFE": "✅", "WARNING": "⚠️", "DANGER": "🚨"}
    emoji = risk_emoji.get(report.risk_level.value, "❓")
    lines.append(f"")
    lines.append(f"  {risk_color}{BOLD}RISK LEVEL: {emoji} {report.risk_level.value}{RESET}")
    lines.append(f"")

    # Summary
    lines.append(f"  {BOLD}Summary:{RESET}")
    lines.append(f"    Total findings:    {report.summary['total_findings']}")
    lines.append(f"    DANGER findings:   {report.summary['by_severity'].get('DANGER', 0)}")
    lines.append(f"    WARNING findings:  {report.summary['by_severity'].get('WARNING', 0)}")
    lines.append(f"    Patterns matched:  {report.summary['unique_patterns_triggered']}")
    lines.append(f"")

    if report.summary.get("by_category"):
        lines.append(f"  {BOLD}By category:{RESET}")
        for cat, count in sorted(report.summary["by_category"].items()):
            lines.append(f"    {cat}: {count}")
        lines.append(f"")

    # Findings
    if report.findings:
        lines.append(f"{'─' * 60}")
        lines.append(f"  {BOLD}FINDINGS{RESET}")
        lines.append(f"{'─' * 60}")

        current_severity = None
        for f in report.findings:
            if f.severity != current_severity:
                current_severity = f.severity
                sev_color = "\033[91m" if f.severity == "DANGER" else "\033[93m"
                lines.append(f"")
                lines.append(f"  {sev_color}{BOLD}── {f.severity} ──{RESET}")

            lines.append(f"")
            lines.append(f"  [{f.pattern_id}] {f.name}")
            lines.append(f"  {DIM}Category: {f.category}{RESET}")
            lines.append(f"  📄 {f.file}:{f.line_number}")
            lines.append(f"  💬 {f.description}")

            # Truncate very long lines
            line_display = f.line_content.strip()
            if len(line_display) > 120:
                line_display = line_display[:117] + "..."
            lines.append(f"  {DIM}│ {line_display}{RESET}")

            matched_display = f.matched_text
            if len(matched_display) > 80:
                matched_display = matched_display[:77] + "..."
            lines.append(f"  {DIM}↳ matched: \"{matched_display}\"{RESET}")

    else:
        lines.append(f"")
        lines.append(f"  ✅ No security issues found!")

    lines.append(f"")
    lines.append(f"{'═' * 60}")
    lines.append(f"  ClawHub Skill Scanner v{report.scanner_version}")
    lines.append(f"  {DIM}Patterns are heuristic — review findings in context.{RESET}")
    lines.append(f"  {DIM}False positives are possible. DANGER ≠ guaranteed malice.{RESET}")
    lines.append(f"{'═' * 60}")
    lines.append(f"")

    return "\n".join(lines)


def format_report_json(report: ScanReport) -> str:
    """Format report as JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_report_markdown(report: ScanReport) -> str:
    """Format report as Markdown (for sharing)."""
    lines = []

    risk_emoji = {"SAFE": "✅", "WARNING": "⚠️", "DANGER": "🚨"}
    emoji = risk_emoji.get(report.risk_level.value, "❓")

    lines.append(f"# Security Scan Report")
    lines.append(f"")
    lines.append(f"**Skill:** {report.skill.name} v{report.skill.version}  ")
    lines.append(f"**Homepage:** {report.skill.homepage or 'not declared'}  ")
    lines.append(f"**Risk Level:** {emoji} **{report.risk_level.value}**  ")
    lines.append(f"**Scanned:** {report.scan_time}  ")
    lines.append(f"**Files:** {len(report.files_scanned)}  ")
    lines.append(f"")
    lines.append(f"## Summary")
    lines.append(f"")
    lines.append(f"| Metric | Count |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Total findings | {report.summary['total_findings']} |")
    lines.append(f"| DANGER | {report.summary['by_severity'].get('DANGER', 0)} |")
    lines.append(f"| WARNING | {report.summary['by_severity'].get('WARNING', 0)} |")
    lines.append(f"| Patterns matched | {report.summary['unique_patterns_triggered']} |")
    lines.append(f"")

    if report.findings:
        lines.append(f"## Findings")
        lines.append(f"")

        for f in report.findings:
            sev_marker = "🚨" if f.severity == "DANGER" else "⚠️"
            lines.append(f"### {sev_marker} [{f.pattern_id}] {f.name}")
            lines.append(f"")
            lines.append(f"- **Severity:** {f.severity}")
            lines.append(f"- **Category:** {f.category}")
            lines.append(f"- **File:** `{f.file}:{f.line_number}`")
            lines.append(f"- **Description:** {f.description}")
            lines.append(f"- **Matched:** `{f.matched_text[:80]}`")
            lines.append(f"")

            line_display = f.line_content.strip()
            if len(line_display) > 200:
                line_display = line_display[:197] + "..."
            lines.append(f"```")
            lines.append(line_display)
            lines.append(f"```")
            lines.append(f"")
    else:
        lines.append(f"## ✅ No Issues Found")
        lines.append(f"")
        lines.append(f"This skill passed all security checks.")

    lines.append(f"---")
    lines.append(f"*Generated by ClawHub Skill Scanner v{report.scanner_version}*")

    return "\n".join(lines)


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="ClawHub Skill Security Scanner — scan OpenClaw skills for security threats",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s https://www.moltbook.com/skill.md
  %(prog)s ./my-skill/
  %(prog)s ./my-skill/SKILL.md
  %(prog)s https://example.com/skill.md --format json
  %(prog)s ./my-skill/ --format markdown --output report.md
  %(prog)s ./my-skill/ --patterns custom-patterns.json
        """,
    )

    parser.add_argument(
        "target",
        help="URL to a SKILL.md or path to a skill directory/file",
    )
    parser.add_argument(
        "--patterns", "-p",
        type=Path,
        default=DEFAULT_PATTERNS_FILE,
        help=f"Path to patterns.json (default: {DEFAULT_PATTERNS_FILE})",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Write report to file instead of stdout",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--exit-code",
        action="store_true",
        help="Exit with non-zero code if findings exist (useful for CI)",
    )

    args = parser.parse_args()

    # Disable colors if requested or not a terminal
    if args.no_color or not sys.stdout.isatty():
        global RESET, BOLD, DIM
        RESET = ""
        BOLD = ""
        DIM = ""
        for k in list(RISK_COLORS.keys()):
            RISK_COLORS[k] = ""

    # Run scan
    report = scan_skill(args.target, args.patterns, quiet=(args.format == "json"))

    # Format output
    if args.format == "json":
        output = format_report_json(report)
    elif args.format == "markdown":
        output = format_report_markdown(report)
    else:
        output = format_report_text(report)

    # Write output
    if args.output:
        args.output.write_text(output)
        print(f"\n📝 Report written to {args.output}")
    else:
        print(output)

    # Exit code
    if args.exit_code:
        if report.risk_level == RiskLevel.DANGER:
            sys.exit(2)
        elif report.risk_level == RiskLevel.WARNING:
            sys.exit(1)

    return report


# ─── Programmatic API ─────────────────────────────────────────────────────────

def scan(target: str, patterns_path: Optional[str] = None) -> dict:
    """
    Programmatic API for use by other scripts/agents.

    Args:
        target: URL or path to scan
        patterns_path: Optional path to patterns.json

    Returns:
        dict with scan results
    """
    p = Path(patterns_path) if patterns_path else DEFAULT_PATTERNS_FILE
    report = scan_skill(target, p)
    return report.to_dict()


if __name__ == "__main__":
    main()
