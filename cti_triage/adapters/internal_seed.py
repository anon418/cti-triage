"""Local deterministic collector for internal exposure candidates from a company domain seed."""

from __future__ import annotations

import json

from cti_triage.adapters.base import CollectedInput, CollectionRequest, CollectionResult
from cti_triage.pipeline.protocols import BytesInput

_SUBDOMAIN_PREFIXES = (
    "vpn",
    "sso",
    "mail",
    "owa",
    "webmail",
    "vdi",
    "gateway",
    "admin",
    "portal",
    "login",
    "remote",
    "auth",
)

_EMAIL_ALIASES = (
    "admin",
    "security",
    "it",
    "hr",
    "finance",
    "payroll",
    "helpdesk",
    "support",
)


class InternalSeedCollector:
    def name(self) -> str:
        return "internal-seed"

    def is_available(self) -> bool:
        return True

    def collect(self, request: CollectionRequest) -> CollectionResult:
        if request.target_type != "domain":
            return CollectionResult()

        domain = request.target.strip().lower().rstrip(".")
        if not domain:
            return CollectionResult()

        items = []

        for alias in _EMAIL_ALIASES:
            confidence = 0.7 if alias in {"admin", "security", "it", "finance"} else 0.58
            items.append({
                "value": f"{alias}@{domain}",
                "type": "email",
                "source": "internal_seed",
                "tags": ["seed_candidate", "employee_email", alias],
                "confidence": confidence,
            })

        for prefix in _SUBDOMAIN_PREFIXES:
            fqdn = f"{prefix}.{domain}"
            domain_confidence = 0.72 if prefix in {"vpn", "sso", "mail", "admin", "gateway"} else 0.6
            url_confidence = min(0.85, domain_confidence + 0.08)
            items.append({
                "value": fqdn,
                "type": "domain",
                "source": "internal_seed",
                "tags": ["seed_candidate", "internal_access_surface", prefix],
                "confidence": domain_confidence,
            })
            items.append({
                "value": _candidate_url(prefix, domain),
                "type": "url",
                "source": "internal_seed",
                "tags": ["seed_candidate", "internal_access_surface", prefix],
                "confidence": url_confidence,
            })

        payload = json.dumps({"items": items}, ensure_ascii=False)
        return CollectionResult(items=[
            CollectedInput(
                source_name="internal-seed",
                ingest_input=BytesInput(
                    data=payload.encode("utf-8"),
                    name=f"internal-seed:{domain}",
                ),
                parser_hint="json",
                metadata={"target": domain, "target_type": request.target_type},
            )
        ])


def _candidate_url(prefix: str, domain: str) -> str:
    path = {
        "vpn": "/login",
        "sso": "/auth/login",
        "mail": "/owa",
        "owa": "/",
        "webmail": "/",
        "vdi": "/",
        "gateway": "/login",
        "admin": "/",
        "portal": "/login",
        "login": "/",
        "remote": "/",
        "auth": "/login",
    }.get(prefix, "/")
    return f"https://{prefix}.{domain}{path}"
