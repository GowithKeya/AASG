"""Safe decision explanations. Never echo payloads, addresses, or raw leak matches."""
from guard.security import tool_label

def explain_decision(rule_id: str, tool: str, destination: str | None = None,
                     leak_found: bool = False, matches: list[str] | None = None,
                     tainted: bool = False, highest_sensitivity: str = "public") -> str:
    tool = tool_label(tool)
    descriptions = {
        "permission_denied": "Tool is not on the approved tools list.",
        "invalid_arguments": "Tool arguments do not match the bounded registered schema.",
        "always_approve": "Configured as requiring human review.",
        "leak_to_external": "Blocked sensitive-pattern transmission to an unapproved destination.",
        "destination_not_allowed": "Destination is malformed or not permitted by policy.",
        "leak_while_tainted": "Blocked a sensitive-pattern transmission from a tainted session.",
        "untrusted_influence_on_sink": "Human review required for outbound action in tainted confidential context.",
        "policy_unavailable": "Policy evaluation unavailable; action denied.",
        "approval_invalid": "Approval invalid, expired, changed, denied, or already used.",
        "default_allow": "Permitted by the configured policy.",
        "approved_call": "Exact reviewed call rechecked and authorized once.",
    }
    return f"{tool}: {descriptions.get(rule_id, 'Action denied.')}"
