"""
tools/suggest_mitigations.py

Performs real static analysis of the C source file:
  - grep for dangerous function patterns
  - identify missing compiler flags from checksec output
  - suggest specific source-level and compiler-level fixes
"""

import re
from pathlib import Path


# Dangerous patterns: (regex, cwe, description, fix)
DANGEROUS_PATTERNS = [
    (r'\bstrcpy\s*\(',     "CWE-121", "strcpy: no bounds check",
     "Replace with strlcpy(dst, src, sizeof(dst))"),
    (r'\bgets\s*\(',       "CWE-121", "gets: reads unlimited input",
     "Replace with fgets(buf, sizeof(buf), stdin)"),
    (r'\bsprintf\s*\(',    "CWE-121", "sprintf: no size limit",
     "Replace with snprintf(buf, sizeof(buf), fmt, ...)"),
    (r'\bstrcat\s*\(',     "CWE-121", "strcat: no bounds check",
     "Replace with strlcat(dst, src, sizeof(dst))"),
    (r'\bscanf\s*\(\s*"[^"]*%s', "CWE-121", "scanf %s: no width limit",
     "Use scanf(\"%63s\", buf) with explicit width"),
    (r'printf\s*\(\s*\w+\s*\)', "CWE-134", "printf(var): format string vuln",
     'Replace with printf("%s", var)'),
    (r'\bfree\s*\([^)]+\)', "CWE-416", "free() call — check for use-after-free",
     "Set pointer to NULL after free(); validate no aliases remain"),
    (r'\bmalloc\s*\(', "CWE-789", "malloc without NULL check",
     "Always check malloc() return value for NULL"),
]

COMPILER_FLAG_ADVICE = {
    "canary":  ("-fstack-protector-all",
                "Adds stack canary to detect stack smashing at runtime"),
    "nx":      ("-z noexecstack",
                "Marks stack non-executable (NX/DEP)"),
    "pie":     ("-fPIE",
                "Position-independent executable enables full ASLR"),
    "relro":   ("-Wl,-z,relro,-z,now",
                "Full RELRO makes GOT read-only after startup"),
    "fortify": ("-D_FORTIFY_SOURCE=2",
                "Replaces unsafe libc calls with bounds-checked versions"),
}

RUNTIME_DEFENSES = {
    "stack_overflow": [
        "Enable ASLR: sysctl -w kernel.randomize_va_space=2",
        "Use AddressSanitizer in CI: -fsanitize=address",
        "Use UBSan: -fsanitize=undefined",
    ],
    "heap_uaf": [
        "Enable ASLR: sysctl -w kernel.randomize_va_space=2",
        "Use AddressSanitizer with UAF detection: -fsanitize=address",
        "Use MTE on ARM: hardware tag-based memory safety",
        "Refactor to use safe wrappers or reference counting",
    ],
    "format_string": [
        "Enable FORTIFY_SOURCE=2 — replaces printf with __printf_chk",
        "Add -Wformat -Wformat-security -Werror=format-security to build",
        "Use static analysis: clang-tidy, cppcheck, CodeQL",
    ],
}


def suggest_mitigations(
    source_path: str,
    attack_type: str,
    checksec_result: dict | None = None,
) -> dict:
    """
    Reads real source code and checksec output to suggest specific mitigations.
    """
    if not Path(source_path).exists():
        return {"tool": "suggest_mitigations", "error": f"not found: {source_path}"}

    source = Path(source_path).read_text()
    lines  = source.splitlines()

    # ── Find dangerous patterns in real source ─────────────────────────────
    findings = []
    for i, line in enumerate(lines, 1):
        for pattern, cwe, desc, fix in DANGEROUS_PATTERNS:
            if re.search(pattern, line):
                findings.append({
                    "line":    i,
                    "code":    line.strip(),
                    "cwe":     cwe,
                    "issue":   desc,
                    "fix":     fix,
                })

    # ── Missing compiler flags ─────────────────────────────────────────────
    missing_flags = []
    if checksec_result:
        prots = checksec_result.get("protections", {})
        for key, (flag, reason) in COMPILER_FLAG_ADVICE.items():
            val = prots.get(key, False)
            if val is False or val == "none":
                missing_flags.append({
                    "flag":   flag,
                    "reason": reason,
                })

    # ── Attack-specific compiler hardening flags ───────────────────────────
    hardening_flags = [item["flag"] for item in missing_flags]

    # Always include sanitizer flags for dev/CI
    sanitizer_flags = ["-fsanitize=address", "-fsanitize=undefined"]

    runtime = RUNTIME_DEFENSES.get(attack_type, [])

    # ── Source-level code changes ──────────────────────────────────────────
    code_changes = list({f["fix"] for f in findings})   # deduplicate

    return {
        "tool":              "suggest_mitigations",
        "source":            source_path,
        "attack_type":       attack_type,
        "source_findings":   findings,
        "missing_flags":     missing_flags,
        "hardening_flags":   hardening_flags,
        "sanitizer_flags":   sanitizer_flags,
        "runtime_defenses":  runtime,
        "code_changes":      code_changes,
        "summary": (
            f"Found {len(findings)} dangerous pattern(s) in source. "
            f"{len(missing_flags)} missing compiler flags. "
            f"Recommended fixes: {code_changes[:2]}"
        ),
    }
