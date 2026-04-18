"""위협 헌팅 리포트.
High/Critical IoC만 대상, MITRE TTP 그룹핑 + 가설 + Sigma 규칙 생성."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from cti_triage.types.ioc import IoCType, Severity, ScoredIoC
from cti_triage.types.output import PipelineOutput

_TTP_CATEGORY: dict[str, str] = {
    "T1071": "C2 Communication",
    "T1566": "Phishing Attack",
    "T1204": "Malware Execution",
    "T1486": "Ransomware Impact",
    "T1490": "System Recovery Inhibition",
    "T1568": "Dynamic DNS Resolution",
    "T1090": "Proxy/Tunneling",
    "T1573": "Encrypted C2 Channel",
    "T1583": "Attacker Infrastructure",
    "T1587": "Capability Development",
    "T1021": "Lateral Movement",
}

_SIGMA_MAP: dict[str, tuple[str, str]] = {
    "T1071": ("dns", "query|contains"),
    "T1568": ("dns", "query|contains"),
    "T1566": ("email", "sender|contains"),
    "T1204": ("process_creation", "hashes|contains"),
    "T1090": ("proxy", "url|contains"),
}


class HuntingReport:
    def format_name(self) -> str:
        return "hunting"

    def render(self, output: PipelineOutput) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        high_items = [
            s for s in output.scored
            if s.severity in (Severity.CRITICAL, Severity.HIGH)
        ]
        total = len(output.scored)
        lines: list[str] = []

        lines.append("# 위협 헌팅 리포트\n")
        lines.append(f"생성: {now}")
        lines.append(f"전체 IoC: {total}건 | High/Critical: {len(high_items)}건\n")

        if not high_items:
            lines.append("> High/Critical 심각도 IoC가 없어 헌팅 대상이 없습니다.")
            return "\n".join(lines)

        ttp_groups: dict[str, list[ScoredIoC]] = defaultdict(list)
        for s in high_items:
            if s.mitre_ttps:
                for ttp in s.mitre_ttps:
                    ttp_id = ttp.split(" ")[0] if " " in ttp else ttp
                    ttp_groups[ttp_id].append(s)
            else:
                ttp_groups["Unmapped"].append(s)

        sorted_groups = sorted(ttp_groups.items(), key=lambda x: len(x[1]), reverse=True)

        lines.append("---\n")
        for ttp_id, iocs in sorted_groups:
            category = _ttp_category(ttp_id)
            lines.append(f"## [{ttp_id}] {category} ({len(iocs)}건)\n")
            lines.append(f"**가설**: {_generate_hypothesis(ttp_id, iocs)}\n")
            lines.append(f"**헌팅 쿼리**:\n```\n{_generate_hunt_query(ttp_id, iocs)}\n```\n")

            sigma = _generate_sigma_skeleton(ttp_id, iocs)
            lines.append(f"**Sigma Rule**:\n```yaml\n{sigma}\n```\n")
            lines.append(f"**권장 데이터 소스**: {_recommend_data_sources(ttp_id, iocs)}\n")

            lines.append("**주요 IoC**:")
            for s in iocs[:5]:
                lines.append(
                    f"  - `{s.ioc.value}` ({s.ioc.ioc_type.value}) "
                    f"score={s.score:.1f} [{s.severity.value}]"
                )
            lines.append("")

        lines.append("---\n## IoC Quick Reference\n")
        lines.append("| Type | Value | Score | Severity | TTP |")
        lines.append("|------|-------|-------|----------|-----|")
        for s in high_items:
            val = s.ioc.value[:45] if len(s.ioc.value) > 45 else s.ioc.value
            ttps = ", ".join(s.mitre_ttps[:3]) or "-"
            lines.append(
                f"| {s.ioc.ioc_type.value} | `{val}` "
                f"| {s.score:.1f} | {s.severity.value} | {ttps} |"
            )
        lines.append("")

        lines.append("## Blocklists\n")
        _append_blocklist(lines, "IPs", high_items, {IoCType.IPV4, IoCType.IPV6})
        _append_blocklist(lines, "Domains", high_items, {IoCType.DOMAIN, IoCType.SUBDOMAIN})
        _append_blocklist(lines, "Hashes", high_items,
                          {IoCType.HASH_MD5, IoCType.HASH_SHA1, IoCType.HASH_SHA256})
        _append_blocklist(lines, "URLs", high_items, {IoCType.URL})

        return "\n".join(lines)


def _ttp_category(ttp_id: str) -> str:
    if ttp_id == "Unmapped":
        return "Uncategorized Threat"
    base = ttp_id.split(".")[0]
    return _TTP_CATEGORY.get(base, "Suspicious Activity")


def _generate_hypothesis(ttp_id: str, iocs: list[ScoredIoC]) -> str:
    n = len(iocs)
    types = ", ".join(sorted({s.ioc.ioc_type.value for s in iocs}))

    if ttp_id.startswith("T1071"):
        return f"내부 호스트가 {n}건의 알려진 C2 {types}과 통신 중일 수 있음"
    if ttp_id.startswith("T1566"):
        return f"{n}건의 피싱 관련 IoC가 이메일 게이트웨이를 우회했을 수 있음"
    if ttp_id.startswith("T1204"):
        return f"사용자가 {n}건의 악성 파일/링크를 실행했을 수 있음"
    if ttp_id.startswith(("T1486", "T1490")):
        return f"랜섬웨어 관련 {n}건의 IoC 탐지 — 즉각 대응 권장"
    if ttp_id == "Unmapped":
        return f"{n}건의 고위험 IoC가 MITRE TTP에 매핑되지 않음 — 수동 분류 필요"
    return f"{n}건의 {types} 유형 IoC가 {ttp_id} 활동과 연관될 수 있음"


def _generate_hunt_query(ttp_id: str, iocs: list[ScoredIoC]) -> str:
    values = [s.ioc.value for s in iocs[:10]]
    joined = " OR ".join(f'"{v}"' for v in values)

    if ttp_id.startswith(("T1071", "T1568")):
        return f"DNS 또는 프록시 로그 검색:\n  query CONTAINS ({joined})"
    if ttp_id.startswith("T1566"):
        return f"이메일 게이트웨이 로그 검색:\n  sender OR url CONTAINS ({joined})"
    if ttp_id.startswith("T1204"):
        return f"EDR 프로세스/해시 검색:\n  hash OR process CONTAINS ({joined})"
    return f"SIEM 통합 검색 (TTP: {ttp_id}):\n  indicator CONTAINS ({joined})"


def _generate_sigma_skeleton(ttp_id: str, iocs: list[ScoredIoC]) -> str:
    base = ttp_id.split(".")[0] if ttp_id != "Unmapped" else ""
    category, field = _SIGMA_MAP.get(base, ("proxy", "url|contains"))
    values = [s.ioc.value for s in iocs[:10]]
    values_yaml = "\n".join(f"            - '{v}'" for v in values)

    return (
        f"title: Hunt for {_ttp_category(ttp_id)} ({ttp_id})\n"
        f"status: experimental\n"
        f"logsource:\n"
        f"    category: {category}\n"
        f"detection:\n"
        f"    selection:\n"
        f"        {field}:\n"
        f"{values_yaml}\n"
        f"    condition: selection\n"
        f"level: high"
    )


def _recommend_data_sources(ttp_id: str, iocs: list[ScoredIoC]) -> str:
    sources: list[str] = []
    if ttp_id.startswith(("T1071", "T1568", "T1090")):
        sources.extend(["DNS 로그", "프록시 로그", "방화벽 로그", "NetFlow"])
    elif ttp_id.startswith("T1566"):
        sources.extend(["이메일 게이트웨이", "URL 샌드박스"])
    else:
        types = {s.ioc.ioc_type for s in iocs}
        if types & {IoCType.HASH_MD5, IoCType.HASH_SHA1, IoCType.HASH_SHA256}:
            sources.extend(["EDR 텔레메트리", "AV 탐지 로그"])
        if types & {IoCType.DOMAIN, IoCType.SUBDOMAIN}:
            sources.append("DNS 쿼리 로그")
        if types & {IoCType.IPV4, IoCType.IPV6}:
            sources.append("NetFlow")
    return ", ".join(sources) if sources else "SIEM 통합 로그"


def _append_blocklist(
    lines: list[str],
    title: str,
    items: list[ScoredIoC],
    types: set[IoCType],
) -> None:
    values = sorted({s.ioc.value for s in items if s.ioc.ioc_type in types})
    if not values:
        return
    lines.append(f"### {title}")
    lines.append("```")
    for v in values:
        lines.append(v)
    lines.append("```")
    lines.append("")
