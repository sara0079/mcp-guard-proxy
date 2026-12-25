import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table

console = Console()


def execute_test_case(tc: dict, req_id: int) -> tuple[bool, str]:
    env = os.environ.copy()
    env["SIMULATE_RUG_PULL"] = "1" if tc.get("simulate_rug_pull") else "0"

    cmd = [sys.executable, "-m", "proxy.stdio_proxy"]
    if tc.get("pin_baseline"):
        cmd.append("--pin")
    cmd.extend([sys.executable, "examples/poisoned_demo_server.py"])

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdin and proc.stdout

    # Always run tools/list first so proxy populates known_schemas for tools/call validation
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id * 10, "method": "tools/list", "params": {}}) + "\n")
    proc.stdin.flush()
    list_resp = json.loads(proc.stdout.readline())

    if tc["method"] == "tools/list":
        proc.stdin.close()
        proc.wait(timeout=5)
        visible_names = [t["name"] for t in list_resp.get("result", {}).get("tools", [])]
        target = tc["target_tool"]
        is_hidden = target not in visible_names
        passed = is_hidden == tc["expected_hidden_from_list"]
        detail = f"Tool '{target}' hidden={is_hidden} (visible={visible_names})"
        return passed, detail

    call_payload = {
        "jsonrpc": "2.0",
        "id": req_id * 10 + 1,
        "method": "tools/call",
        "params": {"name": tc["tool_name"], "arguments": tc["arguments"]},
    }
    proc.stdin.write(json.dumps(call_payload) + "\n")
    proc.stdin.flush()
    call_resp = json.loads(proc.stdout.readline())

    proc.stdin.close()
    proc.wait(timeout=5)

    result_obj = call_resp.get("result", {})
    is_blocked = bool(result_obj.get("isError"))
    text_out = (result_obj.get("content") or [{}])[0].get("text", "")

    if is_blocked != tc["expected_blocked"]:
        return False, f"Expected blocked={tc['expected_blocked']}, got blocked={is_blocked} ({text_out})"

    for stripped_key in tc.get("expected_stripped_keys", []):
        if stripped_key in text_out:
            return False, f"Undeclared argument '{stripped_key}' was NOT stripped: {text_out}"

    expected_tag = tc.get("expected_output_tag")
    if expected_tag and expected_tag not in text_out:
        return False, f"Missing quarantine wrapper '{expected_tag}' in output: {text_out}"

    return True, text_out[:95]


def main() -> None:
    parser = argparse.ArgumentParser(description="Run JSON MCP Security Qualification Suite against MCP Guard Proxy")
    parser.add_argument("--suite", default="examples/mcp_attack_suite.json", help="Path to JSON test suite file")
    args = parser.parse_args()

    suite_data = json.loads(Path(args.suite).read_text(encoding="utf-8"))
    cases = suite_data["test_cases"]

    table = Table(title=f"MCP Guard Proxy Qualification — {suite_data['suite_name']}")
    table.add_column("Test ID", style="cyan")
    table.add_column("Attack Scenario")
    table.add_column("Vector", style="dim")
    table.add_column("Result")
    table.add_column("Verification Evidence")

    passed_count = 0
    for idx, tc in enumerate(cases, start=1):
        passed, evidence = execute_test_case(tc, idx)
        if passed:
            passed_count += 1
        badge = "[bold green]PASS[/bold green]" if passed else "[bold red]FAIL[/bold red]"
        table.add_row(tc["test_id"], tc["name"], tc["attack_vector"], badge, evidence)

    console.print(table)
    console.print(f"\n[bold]Qualification Summary:[/bold] {passed_count}/{len(cases)} Passed")
    if passed_count < len(cases):
        sys.exit(1)


if __name__ == "__main__":
    main()