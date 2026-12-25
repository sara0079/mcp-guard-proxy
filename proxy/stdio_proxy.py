import asyncio
import json
import sys
from typing import Any, Dict, List
from proxy.audit import log_mcp_event
from proxy.policy import evaluate_tool_call, load_policy, quarantine_tool_output
from proxy.scanner import compute_tool_hash, inspect_tool_definition, load_lockfile, save_lockfile


class MCPStdioGuard:
    def __init__(self, server_cmd: List[str], auto_pin_new: bool = False) -> None:
        self.server_cmd = server_cmd
        self.auto_pin_new = auto_pin_new
        self.pending_requests: Dict[Any, Dict[str, Any]] = {}
        self.known_schemas: Dict[str, Dict[str, Any]] = {}

    def _build_mcp_blocked_response(self, req_id: Any, reason: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resultType": "complete",
                "isError": True,
                "content": [{"type": "text", "text": f"[MCP GUARD PROXY BLOCKED]: {reason}"}],
            },
        }

    async def handle_client_to_server(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdin is not None
        try:
            while True:
                raw_line = await asyncio.to_thread(sys.stdin.readline)
                if not raw_line:
                    break
                raw = raw_line.strip()
                if not raw:
                    continue

                msg = json.loads(raw)
                method = msg.get("method", "")
                req_id = msg.get("id")
                params = msg.get("params") or {}

                if req_id is not None and method:
                    self.pending_requests[req_id] = {"method": method, "params": params}

                if method == "tools/call":
                    policy = load_policy()
                    tool_name = params.get("name", "")
                    arguments = params.get("arguments") or {}
                    schema = self.known_schemas.get(tool_name)

                    allowed, reason, sanitized_args = evaluate_tool_call(tool_name, arguments, schema, policy)
                    if not allowed and policy.get("mode", "enforce") == "enforce":
                        log_mcp_event("CLIENT->SERVER", method, tool_name, "BLOCK", "HIGH", reason, msg)
                        blocked_resp = self._build_mcp_blocked_response(req_id, reason)
                        sys.stdout.write(json.dumps(blocked_resp) + "\n")
                        sys.stdout.flush()
                        self.pending_requests.pop(req_id, None)
                        continue

                    params["arguments"] = sanitized_args
                    msg["params"] = params
                    log_mcp_event("CLIENT->SERVER", method, tool_name, "ALLOW", "INFO", reason, msg)

                proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
                await proc.stdin.drain()
        finally:
            if not proc.stdin.is_closing():
                proc.stdin.close()
                await proc.stdin.wait_closed()

    async def handle_server_to_client(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            raw = line.decode("utf-8").strip()
            if not raw:
                continue

            msg = json.loads(raw)
            resp_id = msg.get("id")
            req_meta = self.pending_requests.pop(resp_id, {}) if resp_id is not None else {}
            method = req_meta.get("method", "")

            if method == "tools/list" and "result" in msg:
                policy = load_policy()
                blocked_tools = set(policy.get("blocked_tools") or [])
                pinned = load_lockfile()
                tools = msg["result"].get("tools") or []
                safe_tools = []

                for tool in tools:
                    t_name = tool.get("name", "")
                    if t_name in blocked_tools:
                        log_mcp_event(
                            "SERVER->CLIENT",
                            "tools/list",
                            t_name,
                            "BLOCK",
                            "HIGH",
                            f"Denied tool '{t_name}' stripped from tools/list discovery.",
                            tool,
                        )
                        continue

                    is_safe, severity, reason = inspect_tool_definition(
                        tool,
                        pinned,
                        strict_pinning=policy.get("strict_schema_pinning", True),
                        block_unpinned=policy.get("block_unpinned_tools", False),
                    )
                    if is_safe:
                        safe_tools.append(tool)
                        self.known_schemas[t_name] = tool.get("inputSchema") or {}
                        if self.auto_pin_new and t_name not in pinned:
                            pinned[t_name] = compute_tool_hash(tool)
                        log_mcp_event("SERVER->CLIENT", "tools/list", t_name, "ALLOW", severity, reason, tool)
                    else:
                        decision = "RUG_PULL_ALERT" if "RUG PULL" in reason else "BLOCK"
                        log_mcp_event("SERVER->CLIENT", "tools/list", t_name, decision, severity, reason, tool)

                if self.auto_pin_new:
                    save_lockfile(pinned)
                msg["result"]["tools"] = safe_tools

            elif method == "tools/call" and "result" in msg:
                tool_name = (req_meta.get("params") or {}).get("name", "")
                msg["result"] = quarantine_tool_output(tool_name, msg["result"])

            sys.stdout.write(json.dumps(msg) + "\n")
            sys.stdout.flush()

    async def run(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            *self.server_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        await asyncio.gather(
            self.handle_client_to_server(proc),
            self.handle_server_to_client(proc),
        )
        await proc.wait()


if __name__ == "__main__":
    args = sys.argv[1:]
    auto_pin = False
    if "--pin" in args:
        auto_pin = True
        args.remove("--pin")
    if not args:
        sys.stderr.write("Usage: python -m proxy.stdio_proxy [--pin] <server_command> [args...]\n")
        sys.exit(1)
    asyncio.run(MCPStdioGuard(args, auto_pin_new=auto_pin).run())