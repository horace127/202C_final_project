"""
tools/checksec.py

Checks a compiled binary for security mitigations by reading
real ELF headers via readelf and file.

Reports: NX, stack canary, PIE, RELRO, FORTIFY.
This is what `checksec` does under the hood.
"""

import subprocess
import re
from pathlib import Path


def _run(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    return r.stdout + r.stderr


def checksec(binary_path: str) -> dict:
    """
    Reads real ELF metadata to determine which security features are enabled.
    """
    if not Path(binary_path).exists():
        return {"tool": "checksec", "error": f"binary not found: {binary_path}"}

    # ── NX (non-executable stack) ──────────────────────────────────────────
    stack_out = _run(["readelf", "-l", binary_path])
    nx = True
    for line in stack_out.splitlines():
        if "GNU_STACK" in line:
            # flags field: RWE means executable (no NX), RW means NX enabled
            if "RWE" in line or line.strip().endswith("RWE"):
                nx = False
            else:
                nx = True

    # ── Stack canary ───────────────────────────────────────────────────────
    sym_out = _run(["readelf", "-s", binary_path])
    canary = "__stack_chk_fail" in sym_out

    # ── PIE ────────────────────────────────────────────────────────────────
    file_out = _run(["readelf", "-h", binary_path])
    pie = False
    for line in file_out.splitlines():
        if "Type:" in line:
            pie = "DYN" in line   # PIE binaries are ET_DYN
            break

    # ── RELRO ──────────────────────────────────────────────────────────────
    relro = "none"
    prog_out = _run(["readelf", "-l", binary_path])
    if "GNU_RELRO" in prog_out:
        dyn_out = _run(["readelf", "-d", binary_path])
        if "BIND_NOW" in dyn_out:
            relro = "full"
        else:
            relro = "partial"

    # ── FORTIFY ────────────────────────────────────────────────────────────
    fortify = "_chk" in sym_out   # FORTIFY adds __printf_chk, __strcpy_chk, etc.

    # ── ASan ───────────────────────────────────────────────────────────────
    asan = "__asan" in sym_out or "libasan" in _run(["ldd", binary_path])

    protections = {
        "nx":          nx,
        "canary":      canary,
        "pie":         pie,
        "relro":       relro,
        "fortify":     fortify,
        "asan":        asan,
    }

    missing = [k for k, v in protections.items()
               if (k != "relro" and v is False) or (k == "relro" and v == "none")]

    score = sum([
        nx, canary, pie,
        relro in ("partial", "full"),
        fortify,
    ])

    return {
        "tool":        "checksec",
        "binary":      binary_path,
        "protections": protections,
        "missing":     missing,
        "score":       f"{score}/5",
        "summary": (
            f"NX={'on' if nx else 'OFF'} "
            f"Canary={'on' if canary else 'OFF'} "
            f"PIE={'on' if pie else 'OFF'} "
            f"RELRO={relro} "
            f"FORTIFY={'on' if fortify else 'OFF'} "
            f"— score {score}/5, missing: {missing}"
        ),
    }
