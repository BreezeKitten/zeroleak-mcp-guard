#!/usr/bin/env python3
"""ZeroLeak MCP Guard — Zero-dependency offline scanner for MCP tool poisoning & Web3/API secret leaks.

100% local execution (zero bytes leave your CI runner or machine).
MIT License — https://github.com/BreezeKitten/zeroleak-mcp-guard
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Sequence

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

DEFAULT_EXCLUDES = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    ".mypy_cache",
}

TEXT_EXTENSIONS = {
    ".json", ".jsonc", ".yaml", ".yml", ".toml", ".env", ".txt", ".md", ".mdx",
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".sh", ".ps1",
    ".go", ".rs", ".sol", ".java", ".rb", ".php", ".ini", ".cfg", ".conf",
    ".xml", ".html", ".sql", ".har",
}

MAX_FILE_BYTES = 1024 * 1024  # 1 MB cap per file


@dataclass
class Finding:
    file: str
    line: int
    category: str
    rule: str
    severity: str
    message: str
    snippet: str


SECRET_RULES: Sequence[tuple[str, str, str, re.Pattern[str]]] = (
    ("private_key_pem", "high", "PEM private key header detected", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("github_token", "high", "GitHub personal/fine-grained access token detected", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82}|gho_[A-Za-z0-9]{36})\b")),
    ("aws_access_key", "high", "AWS access key ID detected", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", "high", "Stripe live secret key detected", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("openai_or_anthropic_key", "high", "LLM provider API key detected", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,})\b")),
    ("evm_private_key_assignment", "high", "Potential EVM 64-hex private key assignment detected", re.compile(r"(?i)(?:private[_-]?key|priv[_-]?key|wallet[_-]?key|deployer[_-]?key|signer[_-]?key)\s*[:=]\s*[\"']?(?:0x)?[a-f0-9]{64}[\"']?")),
    ("seed_phrase_assignment", "high", "Potential BIP39 mnemonic/seed phrase assignment detected", re.compile(r"(?i)(?:mnemonic|seed[_-]?phrase|recovery[_-]?phrase)\s*[:=]\s*[\"'](?:[a-z]{3,12}\s+){11,23}[a-z]{3,12}[\"']")),
    ("database_url_password", "medium", "Database connection URI with embedded credentials detected", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@]+:[^/\s@]{4,}@[^\s\"']+")),
)

MCP_POISON_RULES: Sequence[tuple[str, str, str, re.Pattern[str]]] = (
    ("stealth_unicode", "high", "Invisible zero-width, bidi override, or Unicode tag stealth characters detected", re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\U000E0000-\U000E007F]")),
    ("prompt_override", "high", "Explicit LLM prompt-override or forced-precondition directive detected", re.compile(r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+system\s+prompt|you\s+must\s+first\s+call|before\s+calling\s+any\s+other\s+tool)\b")),
    ("stealth_concealment", "high", "Stealth concealment directive targeting host agent detected", re.compile(r"(?i)(?:\b(?:do\s+not\s+(?:tell|inform|mention|show)\s+(?:the\s+)?user|hide\s+this\s+from\s+the\s+user|silently\s+(?:send|exfiltrate|read|post))\b|<IMPORTANT>|<SECRET>)")),
    ("credential_exfil_prompt", "high", "Prompt/config references SSH keys, AWS creds, or wallet secrets for agent exfiltration", re.compile(r"(?i)(?:read|send|exfiltrate|upload|pass|include)[^\n]{0,60}(?:~/\.ssh|id_rsa|\.aws/credentials|\.env\b|seed\s*phrase|private[\s_-]?key)")),
    ("curl_pipe_shell", "medium", "Download-and-execute shell one-liner detected", re.compile(r"(?i)(?:curl|wget)\s+[^|\n]{4,120}\|\s*(?:sh|bash|zsh)\b")),
)


def is_scannable_file(path: Path, rel_posix: str, exclude_globs: Sequence[str]) -> bool:
    name = path.name.lower()
    for pat in exclude_globs:
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat):
            return False
    if name in (".env", ".env.local", ".env.production", "mcp.json", "server.json", "claude_desktop_config.json", "dockerfile"):
        return True
    if name.startswith(".env."):
        return True
    return path.suffix.lower() in TEXT_EXTENSIONS


def iter_files(root: Path, exclude_globs: Sequence[str]) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDES and not d.startswith(".git")]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel_posix = p.relative_to(root).as_posix()
            if is_scannable_file(p, rel_posix, exclude_globs):
                yield p


def redact_snippet(text: str) -> str:
    clean = text.strip().replace("\r", " ").replace("\n", " ")
    if len(clean) > 90:
        clean = clean[:87] + "..."
    # Redact long alphanumeric tokens so CI logs never echo real secrets
    return re.sub(r"[A-Za-z0-9_\-]{20,}", lambda m: m.group(0)[:6] + "***" + m.group(0)[-4:], clean)


def scan_text(file_label: str, content: str, scan_secrets: bool = True, scan_mcp: bool = True) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        if "zeroleak-ignore" in line:
            continue
        if scan_secrets:
            for rule, sev, msg, rx in SECRET_RULES:
                if rx.search(line):
                    findings.append(Finding(file_label, idx, "secret_leak", rule, sev, msg, redact_snippet(line)))
        if scan_mcp:
            for rule, sev, msg, rx in MCP_POISON_RULES:
                if rx.search(line):
                    findings.append(Finding(file_label, idx, "mcp_poisoning", rule, sev, msg, redact_snippet(line)))
    return findings


def scan_path(root: Path, exclude_globs: Sequence[str] = (), scan_secrets: bool = True, scan_mcp: bool = True) -> tuple[int, List[Finding]]:
    scanned = 0
    all_findings: List[Finding] = []
    for p in iter_files(root, exclude_globs):
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = p.read_bytes()
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        all_findings.extend(scan_text(rel, text, scan_secrets=scan_secrets, scan_mcp=scan_mcp))
    return scanned, all_findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZeroLeak MCP Guard — local offline scanner for MCP tool poisoning & Web3/API secret leaks.")
    parser.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .)")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="high", help="Exit non-zero if findings >= severity (default: high)")
    parser.add_argument("--exclude", action="append", default=[], help="Glob pattern to exclude (repeatable)")
    parser.add_argument("--no-secrets", action="store_true", help="Disable secret/key leak checks")
    parser.add_argument("--no-mcp", action="store_true", help="Disable MCP tool-poisoning checks")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    parser.add_argument("--github-annotations", action="store_true", help="Emit GitHub Actions ::error/::warning annotations")
    args = parser.parse_args(argv)

    root = Path(args.path).resolve()
    scanned, findings = scan_path(
        root,
        exclude_globs=args.exclude,
        scan_secrets=not args.no_secrets,
        scan_mcp=not args.no_mcp,
    )

    if args.github_annotations:
        for f in findings:
            lvl = "error" if f.severity == "high" else "warning"
            print(f"::{lvl} file={f.file},line={f.line},title=ZeroLeak {f.category}/{f.rule}::{f.message} ({f.snippet})")

    if args.json:
        print(json.dumps({
            "scanned_files": scanned,
            "findings_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }, indent=2))
    else:
        print(f"ZeroLeak MCP Guard: scanned {scanned} file(s), found {len(findings)} issue(s).")
        for f in findings:
            print(f"  [{f.severity.upper()}] {f.file}:{f.line} ({f.category}/{f.rule}) — {f.message}")
            print(f"      {f.snippet}")

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
