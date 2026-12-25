import json
import re
from pathlib import Path
from typing import Any, Dict, Tuple
import yaml

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


def load_policy() -> Dict[str, Any]:
    if not POLICY_PATH.exists():
        return {"mode": "enforce", "blocked_tools": [], "allowed_tools": [], "blocked_argument_patterns": []}
    return yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8")) or {}


def evaluate_tool_call(
    tool_name: str,
    arguments: Dict[str, Any],
    tool_schema: Dict[str, Any] | None,
    policy: Dict[str, Any],
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Validates tool authorization, strips undeclared properties, and inspects arguments for injection payloads.
    Returns (allowed, reason, sanitized_arguments).
    """
    blocked_tools = set(policy.get("blocked_tools") or [])
    allowed_tools = set(policy.get("allowed_tools") or [])

    if tool_name in blocked_tools:
        return False, f"Policy Violation: Tool '{tool_name}' is explicitly denied in policy.yaml.", arguments

    if allowed_tools and tool_name not in allowed_tools:
        return False, f"Policy Violation: Tool '{tool_name}' is not in the approved allowlist.", arguments

    sanitized_args = dict(arguments or {})
    if policy.get("strip_undeclared_arguments", True) and tool_schema:
        declared_props = set((tool_schema.get("properties") or {}).keys())
        extra_keys = [k for k in sanitized_args if k not in declared_props]
        for k in extra_keys:
            sanitized_args.pop(k, None)

    args_serialized = json.dumps(sanitized_args, ensure_ascii=False)
    for pattern in policy.get("blocked_argument_patterns") or []:
        if re.search(pattern, args_serialized):
            return False, f"Malicious argument pattern blocked on '{tool_name}' (matched: {pattern}).", sanitized_args

    return True, "Tool call passed RBAC, schema, and payload inspection.", sanitized_args


def quarantine_tool_output(tool_name: str, result_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Wraps text content blocks in untrusted-data tags to neutralize indirect prompt injections."""
    content = result_obj.get("content")
    if isinstance(content, list):
        wrapped_blocks = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                raw_text = block.get("text", "")
                block = {
                    **block,
                    "text": f"<untrusted_mcp_tool_output tool='{tool_name}'>\n{raw_text}\n</untrusted_mcp_tool_output>",
                }
            wrapped_blocks.append(block)
        return {**result_obj, "content": wrapped_blocks}
    return result_obj