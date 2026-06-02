# Memory Defense Agent
**UCLA ECE202C — Spring 26 — Agentic AI for Security**

An agentic AI system that defends against real memory-based attacks.
The agent compiles real vulnerable C programs, runs real attack payloads,
reads real tool output (ASan reports, objdump disassembly, ELF headers),
reasons about what it found, applies real compiler mitigations, and verifies
the attack is blocked.

---

## What Makes This Real

| Step | What actually runs |
|------|--------------------|
| Compile | `gcc` with real flags — produces a real ELF binary |
| checksec | `readelf` on real ELF headers — NX, canary, PIE, RELRO, FORTIFY |
| disassemble | `objdump -d` — real x86-64 assembly, real dangerous call sites |
| run_attack | Executes the binary with a real payload — real ASan crash report |
| suggest_mitigations | Reads real source code — finds real dangerous patterns |
| generate_report | Compares real before/after scores and ASan output |

The agent (Claude) sees real tool output at every step and reasons about
specific addresses, function names, and ASan error messages — not simulated strings.

---

## Architecture

```
mem-defense/
├── agent/
│   └── agent.py                # Agentic loop: Anthropic API + tool dispatch + logging
├── tools/
│   ├── compile.py              # gcc wrapper — real compiler output
│   ├── checksec.py             # readelf/ldd — real ELF protection flags
│   ├── disassemble.py          # objdump — real disassembly
│   ├── run_attack.py           # executes real payloads, captures ASan output
│   ├── suggest_mitigations.py  # static analysis of real source code
│   └── generate_report.py      # final report → logs/*.json + *.md
├── targets/
│   ├── stack_overflow.c        # CWE-121: strcpy into fixed buffer
│   ├── heap_uaf.c              # CWE-416: free() then function pointer call
│   └── format_string.c         # CWE-134: printf(user_input)
├── tests/
│   └── test_tools.py           # 30 tests — no API key needed
├── logs/                       # transcripts + reports written here
└── requirements.txt
```

### Agentic Loop

```
user: "defend against stack_overflow in targets/stack_overflow.c"
  │
  ├─ [Claude] plans workflow
  ├─ compile(source, no flags)           → real gcc output
  ├─ [Claude] reads warnings, notes unsafe functions
  ├─ checksec(vulnerable binary)         → NX=on Canary=OFF PIE=OFF score=2/5
  ├─ [Claude] identifies missing canary, PIE, FORTIFY
  ├─ disassemble(vulnerable binary)      → real objdump, strcpy@plt at 0x401106
  ├─ [Claude] confirms strcpy call site in vulnerable_copy()
  ├─ run_attack(vulnerable, stack_overflow) → crash/segfault pre-mitigation
  ├─ [Claude] confirms attack triggers
  ├─ suggest_mitigations(source, checksec) → specific flags + code changes
  ├─ [Claude] selects flags to apply
  ├─ compile(source, hardening flags)    → hardened binary
  ├─ checksec(hardened binary)           → score=5/5
  ├─ run_attack(hardened, stack_overflow) → ASan: stack-buffer-overflow BLOCKED
  ├─ [Claude] confirms ASan caught it, notes residual risk
  └─ generate_report(all results)        → logs/report_*.json + *.md
```

Claude reasons about the **actual output** of each tool before deciding the next step.

---

## Setup

```bash
git clone <your-repo>
cd mem-defense

# system deps (Ubuntu/Debian)
sudo apt install gcc binutils libasan

pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...
```

---

## Usage

```bash
# Stack buffer overflow (CWE-121)
python -m agent.agent targets/stack_overflow.c stack_overflow

# Heap use-after-free (CWE-416)
python -m agent.agent targets/heap_uaf.c heap_uaf

# Format string (CWE-134)
python -m agent.agent targets/format_string.c format_string
```

### Output

- **Terminal** — live step-by-step log of agent reasoning + real tool output
- `logs/run_<attack>_<ts>.jsonl` — full interaction transcript
- `logs/report_<attack>.json` — structured final report
- `logs/report_<attack>.md` — human-readable report with before/after scores

---

## Tests (no API key needed)

```bash
python tests/test_tools.py
# Results: 30 passed, 0 failed
```

Tests cover: all 3 attack classes × all 6 tools + full pipeline.
Verifies real attack succeeds pre-mitigation and real ASan catches it post-mitigation.

---

## Attack Classes

| Target | Vulnerability | CWE | Key Defense |
|--------|--------------|-----|-------------|
| stack_overflow.c | `strcpy` into 64-byte buffer | CWE-121 | `-fstack-protector-all`, `-fsanitize=address`, replace with `strlcpy` |
| heap_uaf.c | `free()` then function pointer call | CWE-416 | `-fsanitize=address`, NULL after free, avoid raw pointer aliasing |
| format_string.c | `printf(user_input)` | CWE-134 | `-Wformat-security`, `-D_FORTIFY_SOURCE=2`, `printf("%s", input)` |

---

## Project Requirements (ECE202C)

- [x] **Agentic workflow** — Claude calls tools, reads real output, adapts decisions
- [x] **Multi-step reasoning** — plan → execute → refine; 8+ tool calls per run
- [x] **Real tool use** — gcc, readelf, objdump, actual binary execution
- [x] **Real attack confirmation** — UAF exploit actually fires; ASan catches real overflow
- [x] **Interaction logs** — full `.jsonl` transcript of every API round-trip
- [x] **Artifact + reflection** — structured report with before/after scores and agent reflection
- [x] **Software only** — all targets are deliberately vulnerable educational programs
- [x] **You are the director** — swap the target file and attack type to explore new defenses
