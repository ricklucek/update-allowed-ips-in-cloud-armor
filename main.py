import hashlib
import ipaddress
import json
import os
import time
from typing import Any, Dict, List
from urllib.parse import quote

import requests
import google.auth
from google.auth.transport.requests import AuthorizedSession


CF_IPV4_URL = "https://www.cloudflare.com/ips-v4/"
CF_IPV6_URL = "https://www.cloudflare.com/ips-v6/"

DEFAULT_PRIORITIES = [1000, 1010, 1020]
DEFAULT_RULE_PRIORITY = 2147483647


def getenv_required(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


PROJECT_ID = "hotlines-service"
POLICY_NAME = "cf-origin-allow-only"
PRIORITIES = [
    int(x.strip())
    for x in os.getenv("MANAGED_RULE_PRIORITIES", "1000,1010,1020").split(",")
    if x.strip()
]
TIMEOUT_SECONDS = int(os.getenv("HTTP_TIMEOUT_SECONDS", "30"))
USER_AGENT = os.getenv("USER_AGENT", "cloudarmor-cloudflare-sync/1.1")


def log(message: str, **kwargs: Any) -> None:
    payload = {"message": message, **kwargs}
    print(json.dumps(payload, ensure_ascii=False))


def fetch_text(url: str) -> str:
    resp = requests.get(
        url,
        timeout=TIMEOUT_SECONDS,
        headers={"User-Agent": USER_AGENT},
    )
    resp.raise_for_status()
    return resp.text.strip()


def parse_cidrs(raw: str) -> List[str]:
    cidrs: List[str] = []
    for line in raw.splitlines():
        item = line.strip()
        if not item:
            continue
        net = ipaddress.ip_network(item, strict=False)
        cidrs.append(str(net))
    return cidrs


def get_cloudflare_ranges() -> List[str]:
    ipv4 = parse_cidrs(fetch_text(CF_IPV4_URL))
    ipv6 = parse_cidrs(fetch_text(CF_IPV6_URL))
    combined = ipv4 + ipv6
    deduped = list(dict.fromkeys(combined))
    return deduped


def chunk_ranges(ranges: List[str], chunk_size: int = 10) -> List[List[str]]:
    return [ranges[i:i + chunk_size] for i in range(0, len(ranges), chunk_size)]


def rule_description(cidrs: List[str], content_hash: str) -> str:
    return (
        f"managed-by=cloud-run-job "
        f"source=cloudflare "
        f"hash={content_hash} "
        f"entries={len(cidrs)}"
    )


def default_rule_description(content_hash: str) -> str:
    return f"managed-by=cloud-run-job default-deny hash={content_hash}"


def get_authed_session() -> AuthorizedSession:
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(creds)


def policy_base_url() -> str:
    encoded_policy = quote(POLICY_NAME, safe="")
    return f"https://compute.googleapis.com/compute/v1/projects/{PROJECT_ID}/global/securityPolicies/{encoded_policy}"


def global_operation_url(op_name: str) -> str:
    return f"https://compute.googleapis.com/compute/v1/projects/{PROJECT_ID}/global/operations/{quote(op_name, safe='')}"


def raise_api_error(resp: requests.Response, context: str) -> None:
    try:
        body = resp.json()
    except Exception:
        body = resp.text

    log(
        "google_api_error",
        context=context,
        status_code=resp.status_code,
        response_body=body,
    )
    resp.raise_for_status()


def wait_for_global_operation(
    session: AuthorizedSession,
    operation: Dict[str, Any],
    timeout: int = 300,
) -> None:
    op_name = operation.get("name")
    if not op_name:
        return

    deadline = time.time() + timeout
    url = global_operation_url(op_name)

    while True:
        resp = session.get(url, timeout=TIMEOUT_SECONDS)
        if not resp.ok:
            raise_api_error(resp, "wait_for_global_operation")
        current = resp.json()

        if current.get("status") == "DONE":
            error = current.get("error")
            if error:
                raise RuntimeError(f"Compute operation failed: {json.dumps(error, ensure_ascii=False)}")
            return

        if time.time() >= deadline:
            raise TimeoutError(f"Timed out waiting for operation {op_name}")

        time.sleep(2)


def get_policy(session: AuthorizedSession) -> Dict[str, Any]:
    resp = session.get(policy_base_url(), timeout=TIMEOUT_SECONDS)
    if not resp.ok:
        raise_api_error(resp, "get_policy")
    policy = resp.json()
    log(
        "policy_loaded",
        policy_name=POLICY_NAME,
        priorities=[r.get("priority") for r in policy.get("rules", [])],
    )
    return policy


def find_rule(policy: Dict[str, Any], priority: int) -> Dict[str, Any] | None:
    for rule in policy.get("rules", []):
        try:
            if int(rule.get("priority", -1)) == int(priority):
                return rule
        except Exception:
            continue
    return None


def current_src_ip_ranges(rule: Dict[str, Any]) -> List[str]:
    match = rule.get("match", {})
    config = match.get("config", {})
    ranges = config.get("srcIpRanges", [])
    return list(ranges)


def normalize_ranges(ranges: List[str]) -> List[str]:
    normalized = []
    for r in ranges:
        if r == "*":
            normalized.append("*")
        else:
            normalized.append(str(ipaddress.ip_network(r, strict=False)))
    return sorted(normalized)


def rules_equivalent(existing: Dict[str, Any], cidrs: List[str], description: str, action: str) -> bool:
    existing_ranges = normalize_ranges(current_src_ip_ranges(existing))
    desired_ranges = normalize_ranges(cidrs)

    return (
        existing_ranges == desired_ranges
        and existing.get("action") == action
        and existing.get("description", "") == description
    )


def patch_rule(session: AuthorizedSession, priority: int, cidrs: List[str], description: str, action: str) -> None:
    body = {
        "description": description,
        "match": {
            "versionedExpr": "SRC_IPS_V1",
            "config": {
                "srcIpRanges": cidrs
            }
        },
        "action": action,
        "preview": False,
    }

    resp = session.post(
        f"{policy_base_url()}/patchRule?priority={priority}",
        json=body,
        timeout=TIMEOUT_SECONDS,
    )

    if not resp.ok:
        raise_api_error(resp, f"patch_rule priority={priority}")

    wait_for_global_operation(session, resp.json())


def add_rule(session: AuthorizedSession, priority: int, cidrs: List[str], description: str, action: str) -> None:
    body = {
        "priority": priority,
        "description": description,
        "match": {
            "versionedExpr": "SRC_IPS_V1",
            "config": {
                "srcIpRanges": cidrs
            }
        },
        "action": action,
        "preview": False,
    }

    resp = session.post(
        f"{policy_base_url()}/addRule",
        json=body,
        timeout=TIMEOUT_SECONDS,
    )

    if not resp.ok:
        raise_api_error(resp, f"add_rule priority={priority}")

    wait_for_global_operation(session, resp.json())


def remove_rule(session: AuthorizedSession, priority: int) -> None:
    resp = session.post(
        f"{policy_base_url()}/removeRule?priority={priority}",
        timeout=TIMEOUT_SECONDS,
    )

    if not resp.ok:
        raise_api_error(resp, f"remove_rule priority={priority}")

    wait_for_global_operation(session, resp.json())


def patch_or_add_rule(
    session: AuthorizedSession,
    priority: int,
    cidrs: List[str],
    description: str,
    action: str,
) -> str:
    # Primeiro tenta patchar. Se a regra não existir, cria.
    try:
        patch_rule(session, priority, cidrs, description, action)
        return f"patched rule {priority}"
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        response_text = exc.response.text if exc.response is not None else ""

        not_found_signals = [
            "not found",
            "does not exist",
            "no rule with priority",
            "was not found",
            "Invalid value for field 'priority'",
        ]

        if status in (400, 404) and any(signal.lower() in response_text.lower() for signal in not_found_signals):
            log("patch_failed_rule_missing_fallback_add", priority=priority, status=status)
            add_rule(session, priority, cidrs, description, action)
            return f"created rule {priority}"

        raise


def ensure_rule(
    session: AuthorizedSession,
    policy: Dict[str, Any],
    priority: int,
    cidrs: List[str],
    description: str,
) -> str:
    desired_action = "allow"
    existing = find_rule(policy, priority)

    if existing and rules_equivalent(existing, cidrs, description, desired_action):
        return f"unchanged rule {priority}"

    result = patch_or_add_rule(session, priority, cidrs, description, desired_action)
    return result


def ensure_default_deny(session: AuthorizedSession, policy: Dict[str, Any], content_hash: str) -> str:
    existing = find_rule(policy, DEFAULT_RULE_PRIORITY)
    if existing is None:
        raise RuntimeError("Default rule not found in policy")

    desired_ranges = ["*"]
    desired_action = "deny(403)"
    desired_description = default_rule_description(content_hash)

    if rules_equivalent(existing, desired_ranges, desired_description, desired_action):
        return "unchanged default rule"

    patch_rule(session, DEFAULT_RULE_PRIORITY, desired_ranges, desired_description, desired_action)
    return "updated default rule"


def main() -> None:
    all_ranges = get_cloudflare_ranges()
    chunks = chunk_ranges(all_ranges, 10)

    if len(chunks) > len(PRIORITIES):
        raise RuntimeError(
            f"Cloudflare published {len(all_ranges)} CIDRs in {len(chunks)} chunks, "
            f"but only {len(PRIORITIES)} managed priorities were configured: {PRIORITIES}"
        )

    content_hash = hashlib.sha256(
        json.dumps(all_ranges, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]

    log(
        "cloudflare_ranges_loaded",
        total_ranges=len(all_ranges),
        chunks=[len(c) for c in chunks],
        hash=content_hash,
    )

    session = get_authed_session()
    changes: List[str] = []

    # Regras gerenciadas
    policy = get_policy(session)

    for idx, cidrs in enumerate(chunks):
        priority = PRIORITIES[idx]
        desc = rule_description(cidrs, content_hash)
        result = ensure_rule(session, policy, priority, cidrs, desc)
        changes.append(result)

        # Recarrega a policy após cada alteração para manter o estado consistente
        if result.startswith(("created", "patched", "updated")):
            policy = get_policy(session)

    # Remove regras excedentes, se sobrarem prioridades configuradas
    for priority in PRIORITIES[len(chunks):]:
        existing = find_rule(policy, priority)
        if existing is not None:
            remove_rule(session, priority)
            changes.append(f"removed rule {priority}")
            policy = get_policy(session)

    # Garante default deny
    changes.append(ensure_default_deny(session, policy, content_hash))

    log(
        "sync_completed",
        status="ok",
        policy=POLICY_NAME,
        total_ranges=len(all_ranges),
        chunks=[len(c) for c in chunks],
        managed_priorities=PRIORITIES,
        hash=content_hash,
        changes=changes,
    )


if __name__ == "__main__":
    main()