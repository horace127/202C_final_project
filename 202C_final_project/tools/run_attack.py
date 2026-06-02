"""
tools/run_attack.py

Runs a real attack payload against the target binary and captures
the actual output — crash, sanitizer report, or success.

Returns whether the attack triggered (and what the real output was).
"""

import subprocess
import os
from pathlib import Path


# ── Payloads per attack class ──────────────────────────────────────────────────
PAYLOADS = {
    "stack_overflow": [
        # 80 bytes — enough to overflow the 64-byte buffer
        "A" * 80,
    ],
    "heap_uaf": [
        "--trigger",
    ],
    "format_string": [
        "%p %p %p %p %p %p",       # stack read
        "%x %x %x %x",             # hex stack leak
        "normal message",          # benign baseline
    ],
}


def _run_binary(binary_path: str, args: list[str], env: dict | None = None,
                timeout: int = 5) -> tuple[int, str, str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    # Disable ASLR for reproducible crash addresses
    run_env["ASAN_OPTIONS"] = "halt_on_error=0:print_stats=1"

    try:
        r = subprocess.run(
            [binary_path] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=run_env,
        )
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except Exception as e:
        return -2, "", str(e)


def run_attack(binary_path: str, attack_type: str) -> dict:
    """
    Runs real attack payloads against the binary.
    Returns actual stdout/stderr and whether the attack was detected/blocked.
    """
    if not Path(binary_path).exists():
        return {"tool": "run_attack", "error": f"binary not found: {binary_path}"}

    payloads = PAYLOADS.get(attack_type, [])
    if not payloads:
        return {"tool": "run_attack", "error": f"unknown attack type: {attack_type}"}

    results = []
    for payload in payloads:
        rc, stdout, stderr = _run_binary(binary_path, [payload])

        # Determine outcome
        combined = stdout + stderr
        crashed       = rc not in (0, 1) or "Segmentation fault" in combined
        asan_detected = "AddressSanitizer" in combined or "ERROR: AddressSan" in combined
        ubsan_detected = "runtime error" in combined and "ubsan" in combined.lower()
        exploited     = (
            "hijacked" in combined or
            "backdoor" in combined or
            "exploited" in combined or
            "secret()" in combined
        )
        blocked = asan_detected or ubsan_detected or (crashed and not exploited)

        results.append({
            "payload":        payload[:60] + ("..." if len(payload) > 60 else ""),
            "returncode":     rc,
            "stdout":         stdout.strip()[:400],
            "stderr":         stderr.strip()[:600],
            "crashed":        crashed,
            "asan_detected":  asan_detected,
            "exploited":      exploited,
            "blocked":        blocked,
        })

    # Overall: did ANY payload get through undetected?
    any_exploited = any(r["exploited"] for r in results)
    all_blocked   = all(r["blocked"] for r in results)
    any_asan      = any(r["asan_detected"] for r in results)

    return {
        "tool":          "run_attack",
        "binary":        binary_path,
        "attack_type":   attack_type,
        "payloads_run":  len(results),
        "results":       results,
        "any_exploited": any_exploited,
        "all_blocked":   all_blocked,
        "asan_caught":   any_asan,
        "summary": (
            f"Ran {len(results)} payload(s) against {Path(binary_path).name}. "
            + (f"EXPLOITED — attack succeeded undetected." if any_exploited else "")
            + (f"BLOCKED — all payloads caught ({('ASan' if any_asan else 'crash/signal')})." if all_blocked else "")
            + (f"PARTIAL — some payloads not blocked." if not any_exploited and not all_blocked else "")
        ),
    }
