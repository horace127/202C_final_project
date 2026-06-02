"""
tools/generate_report.py

Compiles all real tool outputs into a final defense report.
Writes .json and .md to logs/.
"""

from __future__ import annotations
import json
from datetime import datetime
from pathlib import Path


def generate_report(
    target: str,
    attack_type: str,
    checksec_before: dict,
    checksec_after: dict,
    attack_before: dict,
    attack_after: dict,
    mitigations: dict,
    disassembly: dict | None = None,
) -> dict:

    ts    = datetime.now().isoformat()
    blocked_before = attack_before.get("all_blocked", False)
    blocked_after  = attack_after.get("all_blocked", False)
    exploited_before = attack_before.get("any_exploited", False)

    score_before = checksec_before.get("score", "0/5")
    score_after  = checksec_after.get("score", "0/5")

    findings = mitigations.get("source_findings", [])
    code_changes = mitigations.get("code_changes", [])
    flags_applied = mitigations.get("hardening_flags", [])

    report = {
        "tool":       "generate_report",
        "generated":  ts,
        "target":     target,
        "attack_type": attack_type,

        "executive_summary": (
            f"Agent analyzed '{target}' for {attack_type} vulnerabilities. "
            f"Pre-mitigation: protection score {score_before}, "
            f"attack {'succeeded' if exploited_before else 'triggered crash'}. "
            f"Post-mitigation: protection score {score_after}, "
            f"attack {'BLOCKED' if blocked_after else 'not fully blocked'}."
        ),

        "source_analysis": {
            "dangerous_patterns_found": len(findings),
            "findings": findings,
        },

        "binary_analysis": {
            "before": checksec_before.get("protections", {}),
            "after":  checksec_after.get("protections", {}),
            "score_before": score_before,
            "score_after":  score_after,
        },

        "attack_results": {
            "before_mitigations": {
                "blocked":    blocked_before,
                "exploited":  exploited_before,
                "asan_caught": attack_before.get("asan_caught", False),
                "details":    [
                    {"payload": r["payload"], "blocked": r["blocked"],
                     "asan": r["asan_detected"], "exploited": r["exploited"]}
                    for r in attack_before.get("results", [])
                ],
            },
            "after_mitigations": {
                "blocked":    blocked_after,
                "exploited":  attack_after.get("any_exploited", False),
                "asan_caught": attack_after.get("asan_caught", False),
                "details":    [
                    {"payload": r["payload"], "blocked": r["blocked"],
                     "asan": r["asan_detected"], "exploited": r["exploited"]}
                    for r in attack_after.get("results", [])
                ],
            },
        },

        "mitigations_applied": {
            "compiler_flags": flags_applied,
            "sanitizer_flags": mitigations.get("sanitizer_flags", []),
            "code_changes":   code_changes,
            "runtime":        mitigations.get("runtime_defenses", []),
        },

        "agent_reflection": _reflection(
            attack_type, blocked_after, findings, flags_applied
        ),

        "recommendations": _recommendations(attack_type, blocked_after, mitigations),
    }

    # Write files
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    safe = f"{attack_type}_{target.replace(' ','_')}"[:50]
    json_path = log_dir / f"report_{safe}.json"
    md_path   = log_dir / f"report_{safe}.md"

    json_path.write_text(json.dumps(report, indent=2))

    md = [
        f"# Memory Defense Report",
        f"**Target:** {target}  |  **Attack:** {attack_type}  |  **Generated:** {ts}",
        "",
        "## Executive Summary",
        report["executive_summary"],
        "",
        "## Source Code Findings",
        f"{len(findings)} dangerous pattern(s) found:",
        *[f"- Line {f['line']}: `{f['code']}` — {f['issue']} → **{f['fix']}**"
          for f in findings],
        "",
        "## Binary Protection Score",
        f"| Metric | Before | After |",
        f"|--------|--------|-------|",
        *[f"| {k} | {checksec_before.get('protections',{}).get(k,'?')} "
          f"| {checksec_after.get('protections',{}).get(k,'?')} |"
          for k in ["nx","canary","pie","relro","fortify"]],
        f"| **Score** | **{score_before}** | **{score_after}** |",
        "",
        "## Attack Results",
        f"- Before mitigations: {'BLOCKED' if blocked_before else 'NOT BLOCKED'}",
        f"- After mitigations:  {'BLOCKED' if blocked_after else 'NOT BLOCKED'}",
        "",
        "## Mitigations Applied",
        "### Compiler Flags",
        *[f"- `{f}`" for f in flags_applied],
        "### Code Changes",
        *[f"- {c}" for c in code_changes],
        "### Runtime Defenses",
        *[f"- {r}" for r in mitigations.get("runtime_defenses", [])],
        "",
        "## Agent Reflection",
        report["agent_reflection"],
        "",
        "## Recommendations",
        *[f"{i+1}. {r}" for i, r in enumerate(report["recommendations"])],
    ]
    md_path.write_text("\n".join(md))

    report["files_written"] = [str(json_path), str(md_path)]
    report["summary"] = (
        f"Report saved to {json_path}. "
        f"Score: {score_before} → {score_after}. "
        f"Attack blocked after mitigations: {blocked_after}."
    )
    return report


def _reflection(attack_type, blocked, findings, flags):
    base = (
        f"The agent located {len(findings)} vulnerable pattern(s) in real source code "
        f"and applied {len(flags)} compiler hardening flags. "
    )
    if blocked:
        base += (
            "Post-mitigation testing confirmed the attack payload is caught by the "
            "sanitizer or protection mechanism before the vulnerable code can be exploited. "
        )
    else:
        base += (
            "Some payloads were not fully blocked — source-level code changes "
            "(replacing unsafe functions) are still required alongside compiler flags. "
        )
    base += (
        "Limitation: this agent operates on source + compiler flags only. "
        "Runtime heap metadata attacks and ROP chain construction would require "
        "dynamic binary instrumentation (Valgrind, DynamoRIO) for complete coverage."
    )
    return base


def _recommendations(attack_type, blocked, mitigations):
    recs = [
        "Add -fsanitize=address to all CI/CD debug builds to catch regressions",
        "Integrate -Wformat-security -Werror into the build system as mandatory flags",
        "Run cppcheck or clang-tidy as a pre-commit hook to catch new unsafe calls",
        "Document all unsafe function replacements in CONTRIBUTING.md",
    ]
    if not blocked:
        recs.insert(0, "PRIORITY: Apply source-level fixes — compiler flags alone are insufficient")
    code_changes = mitigations.get("code_changes", [])
    if code_changes:
        recs.insert(0, f"Apply source fix: {code_changes[0]}")
    return recs
