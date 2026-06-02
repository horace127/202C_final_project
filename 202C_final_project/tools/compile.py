"""
tools/compile.py

Compiles a C source file with given flags.
Returns real compiler output, warnings, and binary path.
"""

import subprocess
import os
import shlex
from pathlib import Path


def compile_target(
    source_path: str,
    output_path: str,
    flags: list[str] | None = None,
    extra_defines: list[str] | None = None,
) -> dict:
    """
    Compile a C source file. Returns real gcc output.

    Args:
        source_path:   path to .c file
        output_path:   where to write the binary
        flags:         list of gcc flags (e.g. ['-fstack-protector-all', '-pie'])
        extra_defines: list of -D defines
    """
    flags = flags or []
    extra_defines = extra_defines or []

    # Split any flags that contain spaces (e.g. "-z noexecstack")
    split_flags = []
    for f in flags:
        split_flags.extend(f.split())
    flags = split_flags

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    cmd = (
        ["gcc", "-g", "-O0"]
        + flags
        + [f"-D{d}" for d in extra_defines]
        + [source_path, "-o", output_path]
    )

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=30,
    )

    success = result.returncode == 0 and Path(output_path).exists()

    return {
        "tool":         "compile",
        "source":       source_path,
        "output":       output_path if success else None,
        "flags_used":   flags,
        "command":      " ".join(cmd),
        "success":      success,
        "returncode":   result.returncode,
        "stdout":       result.stdout.strip(),
        "stderr":       result.stderr.strip(),
        "warnings":     [l for l in result.stderr.splitlines() if "warning" in l.lower()],
        "errors":       [l for l in result.stderr.splitlines() if "error" in l.lower()],
        "summary": (
            f"Compiled {Path(source_path).name} → {output_path} "
            f"with {len(flags)} flags. "
            + ("OK" if success else f"FAILED: {result.stderr[:100]}")
        ),
    }
