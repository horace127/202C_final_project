"""
tools/disassemble.py

Runs real objdump disassembly on a binary and extracts
the functions most relevant to the attack surface.
"""

import subprocess
import re
from pathlib import Path


def disassemble(binary_path: str, functions: list[str] | None = None) -> dict:
    """
    Disassembles key functions from the binary using objdump.
    Returns real assembly output.
    """
    if not Path(binary_path).exists():
        return {"tool": "disassemble", "error": f"binary not found: {binary_path}"}

    # Full disassembly
    result = subprocess.run(
        ["objdump", "-d", "-M", "intel", "--no-show-raw-insn", binary_path],
        capture_output=True, text=True, timeout=15,
    )

    full_asm = result.stdout

    # Extract specific functions
    extracted = {}
    # Split on function labels like "0000000000401106 <vuln>:"
    chunks = re.split(r'\n(?=[0-9a-f]+ <[^>]+>:)', full_asm)

    for chunk in chunks:
        m = re.match(r'([0-9a-f]+) <([^>]+)>:', chunk)
        if not m:
            continue
        addr, fname = m.group(1), m.group(2)

        # Keep if requested or if it's security-relevant
        relevant = (
            functions is None or
            fname in (functions or []) or
            any(kw in fname for kw in
                ["vuln", "main", "process", "handler", "log", "copy",
                 "secret", "admin", "backdoor"])
        )
        if relevant:
            lines = chunk.strip().splitlines()[:40]  # cap at 40 lines
            extracted[fname] = {
                "address": addr,
                "asm":     "\n".join(lines),
                "lines":   len(lines),
            }

    # Look for dangerous call sites
    dangerous_calls = []
    for line in full_asm.splitlines():
        for dangerous in ["strcpy", "gets", "sprintf", "strcat", "scanf", "printf@"]:
            if dangerous in line and "call" in line:
                dangerous_calls.append(line.strip())

    return {
        "tool":            "disassemble",
        "binary":          binary_path,
        "functions_found": list(extracted.keys()),
        "extracted":       extracted,
        "dangerous_calls": dangerous_calls[:20],
        "summary": (
            f"Disassembled {Path(binary_path).name}: "
            f"{len(extracted)} relevant functions, "
            f"{len(dangerous_calls)} dangerous call sites: "
            f"{[c.split()[-1] for c in dangerous_calls[:5]]}"
        ),
    }
