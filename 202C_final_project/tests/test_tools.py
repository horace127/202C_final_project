"""
tests/test_tools.py

Integration tests for all tools — no API key needed.
Compiles real binaries, runs real attacks, checks real output.
"""

import sys
import os
import tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tools.compile           import compile_target
from tools.checksec          import checksec
from tools.disassemble       import disassemble
from tools.run_attack        import run_attack
from tools.suggest_mitigations import suggest_mitigations
from tools.generate_report   import generate_report

TARGETS = {
    "stack_overflow": "targets/stack_overflow.c",
    "heap_uaf":       "targets/heap_uaf.c",
    "format_string":  "targets/format_string.c",
}

PASS = 0
FAIL = 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        print(f"  ✓ {name}")
        PASS += 1
    else:
        print(f"  ✗ {name}  {detail}")
        FAIL += 1


def test_compile_vulnerable():
    print("\n[test] compile vulnerable binaries")
    for atk, src in TARGETS.items():
        r = compile_target(src, f"/tmp/test_{atk}_vuln",
                           flags=["-fno-stack-protector", "-no-pie"])
        check(f"compile {atk}", r["success"], r.get("stderr","")[:80])


def test_checksec_detects_missing():
    print("\n[test] checksec detects missing protections")
    r = compile_target("targets/stack_overflow.c", "/tmp/test_cs_vuln",
                       flags=["-fno-stack-protector", "-no-pie"])
    cs = checksec("/tmp/test_cs_vuln")
    check("canary is OFF on unprotected binary", cs["protections"]["canary"] == False)
    check("pie is OFF on unprotected binary",    cs["protections"]["pie"]    == False)
    check("score < 5 on unprotected binary",     int(cs["score"].split("/")[0]) < 5)


def test_checksec_sees_protections():
    print("\n[test] checksec sees protections on hardened binary")
    r = compile_target("targets/stack_overflow.c", "/tmp/test_cs_hard",
                       flags=["-fstack-protector-all", "-fPIE", "-pie",
                               "-D_FORTIFY_SOURCE=2", "-fsanitize=address"])
    cs = checksec("/tmp/test_cs_hard")
    check("canary ON after -fstack-protector-all", cs["protections"]["canary"] == True)
    check("pie ON after -fPIE",                    cs["protections"]["pie"]    == True)
    check("score >= 4 on hardened binary",         int(cs["score"].split("/")[0]) >= 4)


def test_disassemble_finds_dangerous_calls():
    print("\n[test] disassemble finds dangerous call sites")
    compile_target("targets/stack_overflow.c", "/tmp/test_dis",
                   flags=["-fno-stack-protector", "-no-pie"])
    r = disassemble("/tmp/test_dis")
    check("functions extracted",          len(r["functions_found"]) > 0)
    check("dangerous calls found",        len(r["dangerous_calls"]) > 0)
    check("strcpy in dangerous calls",
          any("strcpy" in c for c in r["dangerous_calls"]))


def test_attack_before_asan():
    print("\n[test] attack before mitigations (no ASan)")
    compile_target("targets/stack_overflow.c", "/tmp/test_atk_before",
                   flags=["-fno-stack-protector", "-no-pie"])
    r = run_attack("/tmp/test_atk_before", "stack_overflow")
    check("attack ran",           r["payloads_run"] > 0)
    check("not exploited (segfault still blocks)", not r["any_exploited"])


def test_attack_caught_by_asan():
    print("\n[test] attack caught by ASan after recompile")
    compile_target("targets/stack_overflow.c", "/tmp/test_atk_asan",
                   flags=["-fno-stack-protector", "-no-pie", "-fsanitize=address"])
    r = run_attack("/tmp/test_atk_asan", "stack_overflow")
    check("ASan catches overflow",  r["asan_caught"])
    check("all payloads blocked",   r["all_blocked"])


def test_uaf_exploited_before_asan():
    print("\n[test] UAF actually exploitable before ASan")
    compile_target("targets/heap_uaf.c", "/tmp/test_uaf_vuln",
                   flags=["-fno-stack-protector", "-no-pie"])
    r = run_attack("/tmp/test_uaf_vuln", "heap_uaf")
    check("UAF exploit succeeds pre-mitigation", r["any_exploited"])


def test_uaf_caught_by_asan():
    print("\n[test] UAF caught by ASan")
    compile_target("targets/heap_uaf.c", "/tmp/test_uaf_asan",
                   flags=["-fno-stack-protector", "-no-pie", "-fsanitize=address"])
    r = run_attack("/tmp/test_uaf_asan", "heap_uaf")
    check("ASan or signal blocks UAF", r["all_blocked"] or r["asan_caught"])


def test_format_string_leaks():
    print("\n[test] format string leaks stack data")
    compile_target("targets/format_string.c", "/tmp/test_fmt",
                   flags=["-fno-stack-protector", "-no-pie"])
    r = run_attack("/tmp/test_fmt", "format_string")
    # %p payloads should print addresses (0x...) — not blocked
    fmt_result = r["results"][0]
    check("format string executes",  fmt_result["returncode"] == 0)
    check("stack data leaked",       "0x" in fmt_result["stdout"] or "nil" in fmt_result["stdout"])


def test_suggest_mitigations_stack():
    print("\n[test] suggest_mitigations for stack overflow")
    compile_target("targets/stack_overflow.c", "/tmp/test_sm",
                   flags=["-fno-stack-protector", "-no-pie"])
    cs = checksec("/tmp/test_sm")
    m = suggest_mitigations("targets/stack_overflow.c", "stack_overflow", cs)
    check("finds strcpy vulnerability",  any("strcpy" in f["issue"] for f in m["source_findings"]))
    check("suggests canary flag",        any("stack-protector" in f for f in m["hardening_flags"]))
    check("suggests code change",        len(m["code_changes"]) > 0)
    check("suggests asan flag",          any("sanitize" in f for f in m["sanitizer_flags"]))


def test_full_pipeline():
    print("\n[test] full pipeline: compile → checksec → attack → mitigate → verify")
    src = "targets/stack_overflow.c"
    atk = "stack_overflow"

    # Vulnerable build
    compile_target(src, "/tmp/fp_vuln", flags=["-fno-stack-protector", "-no-pie"])
    csb = checksec("/tmp/fp_vuln")
    ab  = run_attack("/tmp/fp_vuln", atk)
    m   = suggest_mitigations(src, atk, csb)

    # Hardened build
    compile_target(src, "/tmp/fp_hard", flags=m["hardening_flags"] + m["sanitizer_flags"])
    csa = checksec("/tmp/fp_hard")
    aa  = run_attack("/tmp/fp_hard", atk)

    score_b = int(csb["score"].split("/")[0])
    score_a = int(csa["score"].split("/")[0])

    check("score improves after hardening",  score_a > score_b)
    check("attack blocked after hardening",  aa["all_blocked"])
    check("asan catches it",                 aa["asan_caught"])

    with tempfile.TemporaryDirectory() as tmp:
        import os
        orig = os.getcwd()
        os.chdir(tmp)
        try:
            rep = generate_report("stack_overflow.c", atk, csb, csa, ab, aa, m)
            check("report generated",       "summary" in rep)
            check("files written",          len(rep.get("files_written", [])) == 2)
            check("score in summary",       "5/5" in rep["summary"])
        finally:
            os.chdir(orig)


if __name__ == "__main__":
    import traceback
    tests = [
        test_compile_vulnerable,
        test_checksec_detects_missing,
        test_checksec_sees_protections,
        test_disassemble_finds_dangerous_calls,
        test_attack_before_asan,
        test_attack_caught_by_asan,
        test_uaf_exploited_before_asan,
        test_uaf_caught_by_asan,
        test_format_string_leaks,
        test_suggest_mitigations_stack,
        test_full_pipeline,
    ]
    for t in tests:
        try:
            t()
        except Exception as e:
            print(f"  EXCEPTION in {t.__name__}: {e}")
            traceback.print_exc()
            FAIL += 1

    print(f"\n{'─'*40}")
    print(f"Results: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)
