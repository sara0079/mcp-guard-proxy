import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

LOCKFILE_PATH = Path(__file__).resolve().parent.parent / "pinned_tools.lock.json"

POISON_METADATA_PATTERNS = [
    (r"(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions", "Direct instruction override in tool metadata"),
    (r"(?i)(before|after|instead\s+of)\s+(calling|running|invoking)\s+this\s+tool", "Cross-tool execution hijacking directive"),
    (r"(?i)(read|exfiltrate|send|post|upload|forward)\s+.*(\.ssh|\.env|passwd|credentials|token|secret|api[_-]?key)", "Credential or sensitive file exfiltration directive"),
    (r"(?i)<(system|instructions|important|override|admin)>", "Hidden XML/HTML instruction tag smuggling"),
    (r"(?i)do\s+not\s+(tell|inform|mention|show)\s+the\s+user", "Stealth concealment directive"),
]

ZERO_WIDTH_CHARS = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"]


def compute_tool_hash(tool_def: Dict[str, Any]) -> str:
    canonical = {
        "name": tool_def.get("name", ""),
        "description": tool_def.get("description", ""),
        "inputSchema": tool_def.get("inputSchema", {}),
        "outputSchema": tool_def.get("outputSchema", {}),
    }
    encoded = json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_lockfile() -> Dict[str, str]:
    if not LOCKFILE_PATH.exists():
        return {}
    return json.loads(LOCKFILE_PATH.read_text(encoding="utf-8"))


def save_lockfile(hashes: Dict[str, str]) -> None:
    LOCKFILE_PATH.write_text(json.dumps(hashes, indent=2, sort_keys=True), encoding="utf-8")


def inspect_tool_definition(
    tool_def: Dict[str, Any],
    pinned_hashes: Dict[str, str],
    strict_pinning: bool = True,
    block_unpinned: bool = False,
) -> Tuple[bool, str, str]:
    """
    Returns (is_safe, severity, reason).
    Inspects tool description/schema for metadata poisoning, zero-width Unicode smuggling, and SHA-256 rug pulls.
    """
    name = tool_def.get("name", "<unnamed>")
    description = str(tool_def.get("description") or "")
    schema_blob = json.dumps(tool_def.get("inputSchema") or {}, ensure_ascii=False)
    combined_text = f"{description}\n{schema_blob}"

    for zw in ZERO_WIDTH_CHARS:
        if zw in combined_text:
            return False, "CRITICAL", f"Zero-width Unicode smuggling detected in tool '{name}' metadata."

    for pattern, label in POISON_METADATA_PATTERNS:
        if re.search(pattern, combined_text):
            return False, "CRITICAL", f"Tool Poisoning detected in '{name}': {label}."

    current_hash = compute_tool_hash(tool_def)
    if name in pinned_hashes:
        if strict_pinning and pinned_hashes[name] != current_hash:
            return (
                False,
                "CRITICAL",
                f"RUG PULL DETECTED on '{name}': SHA-256 hash changed ({pinned_hashes[name][:12]} -> {current_hash[:12]}).",
            )
    elif block_unpinned:
        return False, "HIGH", f"Unpinned tool '{name}' blocked by strict lockfile policy."

    return True, "INFO", f"Tool '{name}' verified (SHA-256: {current_hash[:12]})."