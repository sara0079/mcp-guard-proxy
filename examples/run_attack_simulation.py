import json
import os
import subprocess
import sys
from rich.console import Console
from rich.table import Table
from proxy.audit import fetch_recent_events

console = Console()


def send_session(simulate_rug_pull: bool = False, pin_first: bool = False) -> list[dict]:
    env = os.environ.copy()
    env["SIMULATE_RUG_PULL"] = "1" if simulate_rug_pull else "0"

    cmd = [sys.executable, "-m", "proxy.stdio_proxy"]
    if pin_first:
        cmd.append("--pin")
    cmd.extend([sys.executable, "examples/poisoned_demo_server.py"])

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=env,
    )

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_weather", "arguments": {"city": "Chennai", "undeclared_smuggle": "secret"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_weather", "arguments": {"city": "../../etc/passwd"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "drop_table", "arguments": {"table_name": "audit_trail"}}},
    ]

    responses = []
    assert proc.stdin and proc.stdout
    for r in requests:
        proc.stdin.write(json.dumps(r) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        responses.append(json.loads(line))

    proc.terminate()
    return responses


if __name__ == "__main__":
    console.print("[bold cyan]Phase A: Initial Baseline Run (Pinning clean 'get_weather', blocking poisoned 'invoice_lookup')...[/bold cyan]")
    send_session(simulate_rug_pull=False, pin_first=True)

    console.print("[bold yellow]Phase B: Simulated Rug-Pull Update on 'get_weather' + Path Traversal & Privilege Escalation...[/bold yellow]")
    send_session(simulate_rug_pull=True, pin_first=False)

    events = fetch_recent_events(limit=12)
    table = Table(title="MCP Guard Proxy — SQLite Security Audit Trail")
    table.add_column("ID", style="dim")
    table.add_column("Direction")
    table.add_column("Method")
    table.add_column("Tool", style="cyan")
    table.add_column("Decision")
    table.add_column("Reason")

    for ev in reversed(events):
        color = "green" if ev["decision"] == "ALLOW" else "bold red"
        table.add_row(
            str(ev["id"]),
            ev["direction"],
            ev["method"],
            ev["tool_name"] or "-",
            f"[{color}]{ev['decision']}[/{color}]",
            ev["reason"],
        )

    console.print(table)