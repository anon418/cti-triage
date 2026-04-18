"""경영진 요약 보고서."""

from __future__ import annotations

from cti_triage.types.output import PipelineOutput

_SEV_EMOJI: dict[str, str] = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🟢",
}


class ExecutiveBrief:
    def __init__(self, max_items: int = 10) -> None:
        self._max = max_items

    def format_name(self) -> str:
        return "executive"

    def render(self, output: PipelineOutput) -> str:
        st = output.stats
        lines: list[str] = []

        lines.append("═" * 60)
        lines.append("■  CTI 위협 인텔리전스 경영진 브리프")
        lines.append("═" * 60)
        lines.append("")

        lines.append("## 요약")
        lines.append(f"- 수집된 IoC: {st.total_raw}건")
        lines.append(f"- 최종 위협 지표: {st.final_count}건")
        lines.append(f"- 노이즈 제거: {st.noise_filtered}건")
        lines.append(f"- 중복 제거: {st.duplicates_removed}건")
        lines.append(f"- 처리 시간: {st.processing_time_ms}ms")
        lines.append("")

        sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for s in output.scored:
            sev_counts[s.severity.value] = sev_counts.get(s.severity.value, 0) + 1

        lines.append("## 심각도 분포")
        for sev_name in ("critical", "high", "medium", "low"):
            emoji = _SEV_EMOJI[sev_name]
            lines.append(f"  {emoji} {sev_name.capitalize()}: {sev_counts[sev_name]}건")
        lines.append("")

        lines.append(f"## 주요 위협 (상위 {self._max}건)")
        lines.append("| # | Severity | Value | Type | Score |")
        lines.append("|---|----------|-------|------|-------|")
        for i, s in enumerate(output.scored[:self._max], 1):
            lines.append(
                f"| {i} | {s.severity.value} | `{s.ioc.value}` "
                f"| {s.ioc.ioc_type.value} | {s.score:.1f} |"
            )
        lines.append("")

        mapped = sum(1 for s in output.scored if s.mitre_ttps)
        if mapped > 0:
            lines.append(f"- MITRE ATT&CK 매핑: {mapped}건")
        if output.profiles:
            lines.append(f"- 위협 행위자 프로파일: {len(output.profiles)}건")

        return "\n".join(lines)
