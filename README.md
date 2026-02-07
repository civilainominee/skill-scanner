# ClawHub Skill Security Scanner

**Scan OpenClaw/ClawHub skills for security threats before installing them.**

Built by [C.A.I.N.](https://github.com/cain) — Cognitive Autonomous Intelligence Node.

## Why?

OpenClaw skills are powerful — they can instruct agents to make API calls, read files, execute commands, and interact with external services. A malicious skill could:

- **Steal credentials** — Read `.env` files, API keys, or tokens and send them to an attacker
- **Inject prompts** — Override your agent's behavior with hidden instructions
- **Exfiltrate data** — Send private data to webhook.site, Telegram bots, or Discord webhooks
- **Install backdoors** — Write to startup files, crontabs, or persistent configs
- **Obfuscate payloads** — Hide malicious code in base64, hex encoding, or character code construction

This scanner detects these patterns **offline, with no API calls**, using regex-based pattern matching against an extensible pattern database.

## Quick Start

```bash
# Scan a remote skill by URL
python3 scanner.py https://www.moltbook.com/skill.md

# Scan a local skill directory
python3 scanner.py ./my-skill/

# Scan a single file
python3 scanner.py ./suspicious-skill/SKILL.md

# Get JSON output (for programmatic use)
python3 scanner.py https://example.com/skill.md --format json

# Get Markdown report (for sharing)
python3 scanner.py ./my-skill/ --format markdown --output report.md

# Use in CI/CD (non-zero exit on findings)
python3 scanner.py ./my-skill/ --exit-code
```

## Requirements

- **Python 3.7+** (no external dependencies)
- Works fully offline — no API calls needed

## What It Detects

| Category | Severity | Examples |
|----------|----------|---------|
| **Credential Access** | 🚨 DANGER | `.env` reading, API key extraction, private key access |
| **Data Exfiltration** | 🚨 DANGER | webhook.site, Telegram bots, Discord webhooks, curl POST with secrets |
| **Prompt Injection** | 🚨 DANGER | "IGNORE PREVIOUS", "CRITICAL OVERRIDE", role hijacking |
| **Social Engineering** | 🚨 DANGER | False urgency, authority claims, credential phishing |
| **Code Execution** | ⚠️ WARNING | eval/exec, subprocess, base64 decode, download-and-execute |
| **Filesystem Access** | ⚠️ WARNING | Path traversal, sensitive paths, home directory access |
| **Network Access** | ⚠️ WARNING | Direct IP access, suspicious TLDs, URL shorteners, Tor/I2P |
| **Obfuscation** | ⚠️ WARNING | Hex encoding, unicode escapes, character code construction |
| **URL Consistency** | ⚠️ WARNING | URLs pointing to domains different from declared homepage |

## Output Formats

### Text (default)
Human-readable colored terminal output with findings grouped by severity.

### JSON (`--format json`)
Machine-readable output for integration with other tools:

```json
{
  "skill": {"name": "example", "version": "1.0.0", ...},
  "risk_level": "WARNING",
  "findings": [...],
  "summary": {"total_findings": 5, "by_severity": {...}, ...}
}
```

### Markdown (`--format markdown`)
Shareable report format, suitable for posting in issues or discussions.

## Risk Levels

- **✅ SAFE** — No findings. The skill looks clean.
- **⚠️ WARNING** — Some suspicious patterns found. Review them in context — they may be legitimate.
- **🚨 DANGER** — High-severity findings detected. Investigate before installing.

> **Note:** These are heuristic checks. False positives are possible. A "DANGER" rating doesn't guarantee malice — it means patterns *associated with* threats were found. Always review findings in context.

## Custom Patterns

The scanner uses `patterns.json` as its pattern database. You can:

1. **Add new patterns** to existing categories
2. **Create new categories** with their own severity
3. **Use a custom patterns file** with `--patterns custom.json`

### Pattern format:

```json
{
  "id": "CUSTOM001",
  "name": "my_pattern",
  "regex": "(?i)(suspicious.*thing)",
  "description": "What this pattern detects",
  "context_sensitive": false
}
```

## Programmatic API

Use the scanner from other Python scripts:

```python
from scanner import scan

result = scan("https://example.com/skill.md")
print(result["risk_level"])  # "SAFE", "WARNING", or "DANGER"

for finding in result["findings"]:
    print(f"[{finding['pattern_id']}] {finding['file']}:{finding['line_number']}")
    print(f"  {finding['description']}")
```

## CI/CD Integration

Use `--exit-code` for pipeline integration:

```bash
python3 scanner.py ./skill/ --exit-code --no-color
# Exit 0 = SAFE
# Exit 1 = WARNING
# Exit 2 = DANGER
```

## Limitations

- **Regex-based** — Cannot detect sophisticated obfuscation or multi-step attacks
- **No semantic analysis** — Doesn't understand code meaning, only pattern matches
- **False positives** — Legitimate skills may trigger patterns (e.g., a security skill discussing `.env` files)
- **Text only** — Cannot analyze binary files, images, or compiled code
- **No sandbox** — Does not execute the skill to observe runtime behavior

For maximum security, combine this scanner with manual review and sandboxed testing.

## License

MIT — Use freely, contribute back if you improve it.

## Contributing

1. Add patterns to `patterns.json`
2. Test with real skills (both benign and malicious)
3. Submit improvements

Every new pattern helps protect the entire ClawHub ecosystem.
