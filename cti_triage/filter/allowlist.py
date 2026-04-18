"""Allowlist 기반 노이즈 필터."""

from __future__ import annotations

from cti_triage.types.ioc import IoCType, NormalizedIoC


class AllowlistFilter:
    def __init__(self, use_builtin: bool = True, extra_entries: list[str] | None = None) -> None:
        self._exact: set[str] = set()
        self._cidr_blocks: list[tuple[int, int]] = []  # (network, mask)
        self._domain_suffixes: list[str] = []

        if use_builtin:
            for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]:
                self._cidr_blocks.append(_parse_cidr(cidr))

            self._domain_suffixes.extend([
                "google.com", "googleapis.com", "gstatic.com",
                "microsoft.com", "windows.net", "azure.com",
                "amazonaws.com", "cloudflare.com",
                "akamai.net", "akamaiedge.net",
                "facebook.com", "fbcdn.net",
                "apple.com", "icloud.com",
            ])

        for entry in (extra_entries or []):
            entry = entry.strip()
            if "/" in entry:
                self._cidr_blocks.append(_parse_cidr(entry))
            elif entry.startswith("."):
                self._domain_suffixes.append(entry[1:])
            else:
                self._exact.add(entry.lower())

    def name(self) -> str:
        return "allowlist"

    def check(self, ioc: NormalizedIoC) -> str | None:
        val = ioc.value
        match ioc.ioc_type:
            case IoCType.IPV4:
                if self._is_private_ip(val):
                    return "사설/예약 IP 대역"
                if val.lower() in self._exact:
                    return "allowlist 정확 매칭"
            case IoCType.DOMAIN | IoCType.SUBDOMAIN:
                if self._is_allowed_domain(val):
                    return "allowlist 도메인"
            case IoCType.URL:
                if self._is_allowed_url(val):
                    return "allowlist URL 호스트"
            case IoCType.EMAIL:
                parts = val.split("@")
                if len(parts) == 2 and self._is_allowed_domain(parts[1]):
                    return "allowlist 이메일 도메인"
                if val.lower() in self._exact:
                    return "allowlist 정확 매칭"
            case _:
                if val.lower() in self._exact:
                    return "allowlist 정확 매칭"
        return None

    def _is_private_ip(self, ip: str) -> bool:
        ip_int = _parse_ipv4(ip)
        if ip_int is None:
            return False
        return any((ip_int & mask) == network for network, mask in self._cidr_blocks)

    def _is_allowed_domain(self, domain: str) -> bool:
        d = domain.lower()
        if d in self._exact:
            return True
        return any(d == s or d.endswith(f".{s}") for s in self._domain_suffixes)

    def _is_allowed_url(self, url: str) -> bool:
        host = _extract_host(url)
        if host is None:
            return False
        if _parse_ipv4(host) is not None:
            return self._is_private_ip(host)
        return self._is_allowed_domain(host)


def _parse_cidr(cidr: str) -> tuple[int, int]:
    parts = cidr.split("/")
    ip = _parse_ipv4(parts[0]) or 0
    prefix_len = int(parts[1]) if len(parts) > 1 else 32
    mask = (0xFFFFFFFF << (32 - prefix_len)) & 0xFFFFFFFF if prefix_len > 0 else 0
    return (ip & mask, mask)


def _parse_ipv4(ip: str) -> int | None:
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    result = 0
    for p in parts:
        try:
            octet = int(p)
        except ValueError:
            return None
        if not 0 <= octet <= 255:
            return None
        result = (result << 8) | octet
    return result


def _extract_host(url: str) -> str | None:
    for prefix in ("https://", "http://"):
        if url.lower().startswith(prefix):
            rest = url[len(prefix):]
            host = rest.split("/")[0].split(":")[0]
            return host.lower()
    return None
