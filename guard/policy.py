import ipaddress
import re
import urllib.parse
import yaml
from shared.config import POLICY_PATH
from guard.security import KNOWN_TOOLS

# This prototype has a fixed, local tool set; unknown tools never become executable
# merely because a malformed policy happens to list them.
ARGUMENTS = {
    "read_doc": {"name"}, "search_records": {"query"},
    "send_email": {"to", "subject", "body"}, "http_post": {"url", "body"},
    "delete_file": {"name"},
}
SINKS = {"send_email": {"dest_arg": "to"}, "http_post": {"dest_arg": "url"}}
_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z", re.ASCII)
_EMAIL_LOCAL = re.compile(r"[a-zA-Z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}\Z", re.ASCII)


def _hostname(value: str) -> str | None:
    # ASCII DNS only. Reject IP literals, whitespace, userinfo and ambiguous hosts.
    value = value.lower()
    if not _HOST.fullmatch(value):
        return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    return None


def get_policy() -> dict:
    # Load from disk every decision so an approval cannot bypass a policy change.
    # Policy is operator-controlled local configuration, never request data.
    with open(POLICY_PATH, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)
    if not isinstance(policy, dict):
        raise ValueError("Invalid firewall policy")
    allowed = policy.get("allowed_tools")
    review = policy.get("always_approve")
    domains = policy.get("allowed_domains")
    sinks = policy.get("sinks")
    if (
        not isinstance(allowed, list) or any(type(x) is not str or x not in KNOWN_TOOLS for x in allowed)
        or not isinstance(review, list) or any(type(x) is not str or x not in KNOWN_TOOLS for x in review)
        or not isinstance(domains, list) or any(type(x) is not str or _hostname(x) is None for x in domains)
        or not isinstance(sinks, dict) or sinks != SINKS
    ):
        raise ValueError("Invalid firewall policy fields")
    return policy


def is_tool_allowed(tool: str) -> bool:
    return tool in get_policy()["allowed_tools"]


def is_always_approve(tool: str) -> bool:
    return tool in get_policy()["always_approve"]


def is_sink(tool: str) -> bool:
    return tool in SINKS


def get_sink_destination(tool: str, args: dict) -> str | None:
    if tool not in SINKS:
        return None
    value = args.get(SINKS[tool]["dest_arg"])
    return value if type(value) is str else None


def valid_arguments(tool: str, args: dict) -> bool:
    expected = ARGUMENTS.get(tool)
    return bool(expected is not None and set(args) == expected and all(
        type(v) is str and 0 < len(v) <= 8192 and "\x00" not in v for v in args.values()
    ))


def extract_domain(destination: str | None, tool: str | None = None) -> str | None:
    if type(destination) is not str or not destination or len(destination) > 2048:
        return None
    if any(ord(c) < 33 or ord(c) > 126 for c in destination):
        return None
    if tool is None:
        tool = "http_post" if "://" in destination else "send_email"
    if tool == "send_email":
        if destination.count("@") != 1 or len(destination) > 254:
            return None
        local, domain = destination.rsplit("@", 1)
        if not _EMAIL_LOCAL.fullmatch(local) or local.startswith(".") or local.endswith(".") or ".." in local:
            return None
        return _hostname(domain)
    if tool == "http_post":
        # The harmless fixture is HTTPS-only; never authorize an arbitrary URL.
        try:
            parsed = urllib.parse.urlsplit(destination)
            if (parsed.scheme != "https" or not parsed.netloc or parsed.username is not None
                or parsed.password is not None or parsed.fragment or parsed.port not in (None, 443)
                or "\\" in destination or "%" in parsed.netloc or not parsed.hostname):
                return None
            return _hostname(parsed.hostname)
        except ValueError:
            return None
    return None


def is_domain_allowed(destination: str | None, tool: str | None = None, policy: dict | None = None) -> bool:
    domain = extract_domain(destination, tool)
    if domain is None:
        return False
    allowed = (policy if policy is not None else get_policy())["allowed_domains"]
    return any(domain == d.lower() or domain.endswith("." + d.lower()) for d in allowed)
