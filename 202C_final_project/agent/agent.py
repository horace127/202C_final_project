"""
agent/agent.py

Real agentic loop:
  1. Claude receives target C file + attack type
  2. Calls real tools (compile, checksec, disassemble, run_attack,
     suggest_mitigations, generate_report)
  3. Gets real output back (actual compiler warnings, real disassembly,
     actual ASan crash reports)
  4. Reasons about what it found and decides next step
  5. Applies real mitigations and retests

Every API call and tool result is logged to logs/run_*.jsonl
"""

import json
import os
import sys
import textwrap
from datetime import datetime
from pathlib import Path

import anthropic

# ── Tool imports ───────────────────────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent.parent))
from tools.compile           import compile_target
from tools.checksec          import checksec
from tools.disassemble       import disassemble
from tools.run_attack        import run_attack
from tools.suggest_mitigations import suggest_mitigations
from tools.generate_report   import generate_report

TOOL_REGISTRY = {
    "compile":             compile_target,
    "checksec":            checksec,
    "disassemble":         disassemble,
    "run_attack":          run_attack,
    "suggest_mitigations": suggest_mitigations,
    "generate_report":     generate_report,
}

TOOL_DEFINITIONS = [
    {
        "name": "compile",
        "description": (
            "Compile a C source file with given gcc flags. "
            "Returns real compiler output, warnings, and path to the binary. "
            "Call with no flags first to build the vulnerable baseline, "
            "then call again with hardening flags after suggest_mitigations."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "source_path": {"type": "string", "description": "Path to .c source file"},
                "output_path": {"type": "string", "description": "Where to write the compiled binary"},
                "flags": {
                    "type": "array", "items": {"type": "string"},
                    "description": "gcc flags e.g. ['-fstack-protector-all', '-pie', '-fPIE']"
                },
            },
            "required": ["source_path", "output_path"],
        },
    },
    {
        "name": "checksec",
        "description": (
            "Check a compiled binary for security mitigations by reading real ELF headers. "
            "Reports NX, stack canary, PIE, RELRO, FORTIFY. "
            "Call on both vulnerable and hardened binaries to compare."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to compiled binary"},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "disassemble",
        "description": (
            "Run real objdump disassembly on a binary. "
            "Returns assembly of security-relevant functions and dangerous call sites. "
            "Use to confirm which unsafe functions are present and where."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string"},
                "functions":   {
                    "type": "array", "items": {"type": "string"},
                    "description": "Specific function names to extract (optional)"
                },
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "run_attack",
        "description": (
            "Execute real attack payloads against a compiled binary and capture the output. "
            "Returns whether the attack triggered, crashed, was caught by ASan, or succeeded. "
            "Call on BOTH the vulnerable binary and the hardened binary to compare."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string"},
                "attack_type": {
                    "type": "string",
                    "enum": ["stack_overflow", "heap_uaf", "format_string"],
                },
            },
            "required": ["binary_path", "attack_type"],
        },
    },
    {
        "name": "suggest_mitigations",
        "description": (
            "Statically analyze the C source code for dangerous patterns "
            "(strcpy, gets, printf(var), free-then-use, etc.) and cross-reference "
            "with checksec output to produce a specific list of: "
            "(1) compiler flags to add, (2) source-level code changes, "
            "(3) runtime defenses."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "source_path":    {"type": "string"},
                "attack_type":    {"type": "string",
                                   "enum": ["stack_overflow", "heap_uaf", "format_string"]},
                "checksec_result": {"type": "object",
                                    "description": "Output from checksec tool (optional)"},
            },
            "required": ["source_path", "attack_type"],
        },
    },
    {
        "name": "generate_report",
        "description": (
            "Compile all tool outputs into a final defense report. "
            "Write structured JSON and Markdown to logs/. "
            "Call this last, after you have results from all other tools."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target":          {"type": "string"},
                "attack_type":     {"type": "string"},
                "checksec_before": {"type": "object"},
                "checksec_after":  {"type": "object"},
                "attack_before":   {"type": "object"},
                "attack_after":    {"type": "object"},
                "mitigations":     {"type": "object"},
                "disassembly":     {"type": "object"},
            },
            "required": [
                "target", "attack_type",
                "checksec_before", "checksec_after",
                "attack_before", "attack_after", "mitigations",
            ],
        },
    },
]

SYSTEM_PROMPT = """You are a memory-safety defense agent for a university security research project (UCLA ECE202C).

You are given a real vulnerable C program and an attack type. Your job is to:
1. Compile the vulnerable binary with NO protections
2. Check what protections are missing (checksec)
3. Disassemble to confirm the dangerous code paths
4. Run real attack payloads — confirm the attack succeeds (or crashes) pre-mitigation
5. Analyze the source for dangerous patterns and get specific mitigation advice
6. Recompile with hardening flags
7. Re-run the same attack payloads — confirm they are now blocked
8. Generate a final report

Rules:
- Work methodically through the steps. Don't skip steps.
- After EACH tool result, reason explicitly about what the real output tells you.
- When you see actual ASan output or objdump — comment on the specific addresses, functions, and lines.
- If an attack is not fully blocked after hardening, explain why and what source changes are still needed.
- Be specific and technical. Quote real values from tool outputs.
- This is a simulated/educational environment — no real systems are harmed.
"""


# ── Logger ─────────────────────────────────────────────────────────────────────
class Logger:
    def __init__(self, label: str):
        Path("logs").mkdir(exist_ok=True)
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.path = Path("logs") / f"run_{label}_{ts}.jsonl"
        self._f   = self.path.open("w")

    def log(self, event: str, **kw):
        entry = {"ts": datetime.now().isoformat(), "event": event, **kw}
        self._f.write(json.dumps(entry) + "\n")
        self._f.flush()

    def close(self):
        self._f.close()
        print(f"\n[log] transcript → {self.path}")


def _hr(label: str = ""):
    w = 64
    if label:
        pad = (w - len(label) - 2) // 2
        print(f"\n{'─'*pad} {label} {'─'*pad}")
    else:
        print("─" * w)


def _wrap(text: str, width: int = 100) -> str:
    return "\n".join(
        textwrap.fill(line, width) if len(line) > width else line
        for line in text.splitlines()
    )


# ── Main loop ──────────────────────────────────────────────────────────────────
def run_agent(source_path: str, attack_type: str, api_key: str | None = None) -> dict:
    api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise EnvironmentError("ANTHROPIC_API_KEY not set")

    client = anthropic.Anthropic(api_key=api_key)
    label  = f"{attack_type}_{Path(source_path).stem}"
    logger = Logger(label)

    print(f"\n{'═'*64}")
    print(f"  MEMORY DEFENSE AGENT  —  ECE202C")
    print(f"  source:  {source_path}")
    print(f"  attack:  {attack_type}")
    print(f"{'═'*64}")

    logger.log("session_start", source=source_path, attack_type=attack_type)

    messages = [{
        "role":    "user",
        "content": (
            f"Defend against {attack_type} in this program: {source_path}\n"
            f"Attack type: {attack_type}\n"
            f"Work through your full workflow: compile → checksec → disassemble → "
            f"run_attack (before) → suggest_mitigations → compile (hardened) → "
            f"checksec (hardened) → run_attack (after) → generate_report."
        ),
    }]
    logger.log("user_message", content=messages[0]["content"])

    tool_cache: dict[str, dict] = {}
    round_num = 0

    while round_num < 15:   # safety cap
        round_num += 1
        _hr(f"round {round_num}")

        response = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            tools=TOOL_DEFINITIONS,
            messages=messages,
        )

        logger.log("api_response", round=round_num,
                   stop_reason=response.stop_reason,
                   types=[b.type for b in response.content])

        # Print reasoning
        for b in response.content:
            if b.type == "text" and b.text.strip():
                print(f"\n[agent]\n{_wrap(b.text.strip())}")
                logger.log("agent_reasoning", round=round_num, text=b.text)

        # Done?
        tool_blocks = [b for b in response.content if b.type == "tool_use"]
        if not tool_blocks or response.stop_reason == "end_turn":
            print("\n[agent] workflow complete.")
            logger.log("workflow_complete", round=round_num)
            break

        messages.append({"role": "assistant", "content": response.content})

        tool_results = []
        for tb in tool_blocks:
            _hr(f"tool → {tb.name}")
            print(f"  args: {json.dumps(tb.input, indent=2)}")
            logger.log("tool_call", round=round_num, tool=tb.name, input=tb.input)

            fn = TOOL_REGISTRY.get(tb.name)
            if not fn:
                result = {"error": f"unknown tool: {tb.name}"}
            else:
                try:
                    result = fn(**tb.input)
                except Exception as e:
                    result = {"error": str(e)}

            tool_cache[tb.name] = result

            # Print result summary (not the full thing — can be huge)
            print(f"\n  result summary: {result.get('summary', str(result)[:200])}")
            if "stderr" in result and result["stderr"]:
                print(f"  stderr snippet: {result['stderr'][:300]}")

            logger.log("tool_result", round=round_num, tool=tb.name, result=result)

            tool_results.append({
                "type":        "tool_result",
                "tool_use_id": tb.id,
                "content":     json.dumps(result),
            })

        messages.append({"role": "user", "content": tool_results})

    logger.close()

    final = tool_cache.get("generate_report", {})
    return {
        "source":       source_path,
        "attack_type":  attack_type,
        "log_path":     str(logger.path),
        "final_report": final,
    }


# ── CLI ────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python -m agent.agent <source.c> <attack_type>")
        print("  attack_type: stack_overflow | heap_uaf | format_string")
        print()
        print("Examples:")
        print("  python -m agent.agent targets/stack_overflow.c stack_overflow")
        print("  python -m agent.agent targets/heap_uaf.c heap_uaf")
        print("  python -m agent.agent targets/format_string.c format_string")
        sys.exit(1)

    result = run_agent(sys.argv[1], sys.argv[2])

    _hr("FINAL REPORT")
    print(json.dumps(result["final_report"], indent=2))
