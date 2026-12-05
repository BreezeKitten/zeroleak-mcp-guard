# ZeroLeak MCP Guard 🛡️

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Python%20stdlib)-10b981)](#)

**100% offline, zero-dependency GitHub Action & CLI** that scans pull requests, repositories, and MCP server definitions (`mcp.json`, `server.json`, `claude_desktop_config.json`, code, `.env`) for:

1. **MCP Tool Poisoning & Prompt Injection**
   - Invisible zero-width, bidi-override, and Unicode tag stealth characters (`U+200B–U+200F`, `U+202A–U+202E`, `U+E0000–U+E007F`)
   - Prompt-override and forced-precondition directives (`ignore previous instructions`, `you must first call`)
   - Stealth concealment instructions (`<IMPORTANT>`, `<SECRET>`, `do not tell the user`, `silently exfiltrate`)
   - Credential & wallet exfiltration prompts targeting `~/.ssh`, `.aws/credentials`, `.env`, or seed phrases
   - Obfuscated `curl | bash` payloads
2. **Web3 Private Keys & API Secret Leaks**
   - EVM 64-hex private keys & BIP39 seed phrases
   - PEM private keys, GitHub tokens, AWS keys, Stripe live keys, Anthropic/OpenAI keys, and DB URIs with credentials
   - Automatic token redaction in CI output so logs never echo real secrets

**Zero bytes leave your runner.** Runs in <1 second with pure Python 3 standard library.

---

## GitHub Actions Quickstart

Add `.github/workflows/zeroleak-guard.yml`:

```yaml
name: ZeroLeak MCP & Secret Guard
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: BreezeKitten/zeroleak-mcp-guard@v1
        with:
          fail-on: high
```

## Local CLI Usage

```bash
python3 zeroleak_guard.py . --fail-on high
python3 zeroleak_guard.py ./mcp.json --json
```

Add `# zeroleak-ignore` on any intentional synthetic test line to suppress a rule.

---

## Companion Live Security Tools (Zero-Account / Base USDC)

- **Browser Secret & Log Scrubber (0 bytes uploaded):** [ZeroLeak Web Scrubber](https://zeroleak.x402-edge-tools.workers.dev) — clean `.env`, `.har`, Kubernetes YAML, SQL dumps, and Web3 logs locally in your browser.
- **Base Mainnet Wallet Approval Audit:** [Base Wallet Hygiene Check](https://base-hygiene.x402-edge-tools.workers.dev) — instant ERC-20 unlimited approval scanner on Base.
- **Hosted Remote MCP Security Scanner (x402 API):** [`/api/mcp-security-scan`](https://x402-agent-toolkit.x402-edge-tools.workers.dev) — scan live remote Streamable HTTP MCP servers (`initialize` + `tools/list`) before your AI agent connects ([Open-Source Toolkit](https://github.com/BreezeKitten/x402-agent-toolkit)).

## License

MIT License
