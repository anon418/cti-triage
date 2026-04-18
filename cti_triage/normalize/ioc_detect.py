"""IoC 타입 자동 감지 — 우선순위 체인 기반."""

from __future__ import annotations

import re

from cti_triage.types.ioc import IoCType

_RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_RE_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_RE_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_RE_IPV6 = re.compile(r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$")
_RE_URL = re.compile(r"^https?://\S+$", re.IGNORECASE)
_RE_EMAIL = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
_RE_IPV4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_RE_DOMAIN = re.compile(r"^([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}$")


def _is_valid_ipv4(value: str) -> bool:
    m = _RE_IPV4.match(value)
    if not m:
        return False
    return all(0 <= int(m.group(i)) <= 255 for i in range(1, 5))


def _is_valid_domain(value: str) -> bool:
    if not _RE_DOMAIN.match(value):
        return False
    # 모든 세그먼트가 숫자인 경우 제외 (IP처럼 보이는 것 방지)
    parts = value.split(".")
    if all(p.isdigit() for p in parts):
        return False
    return True


def detect_ioc_type(value: str) -> IoCType:
    """IoC 값으로부터 타입을 감지. 우선순위: CVE > Hash > IPv6 > URL > Email > IPv4 > Domain."""
    v = value.strip()
    if not v:
        return IoCType.UNKNOWN

    if _RE_CVE.match(v):
        return IoCType.CVE_ID
    if _RE_SHA256.match(v):
        return IoCType.HASH_SHA256
    if _RE_SHA1.match(v):
        return IoCType.HASH_SHA1
    if _RE_MD5.match(v):
        return IoCType.HASH_MD5
    if _RE_IPV6.match(v):
        return IoCType.IPV6
    if _RE_URL.match(v):
        return IoCType.URL
    if _RE_EMAIL.match(v):
        return IoCType.EMAIL
    if _is_valid_ipv4(v):
        return IoCType.IPV4
    if _is_valid_domain(v):
        return IoCType.DOMAIN
    return IoCType.UNKNOWN
