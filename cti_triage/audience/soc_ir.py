"""SOC/IR 대응 플레이북."""

from __future__ import annotations

from cti_triage.types.ioc import Severity
from cti_triage.types.output import PipelineOutput


def _truncate(s: str, max_len: int) -> str:
    return s if len(s) <= max_len else s[:max_len - 3] + "..."


class SocIrPlaybook:
    def format_name(self) -> str:
        return "soc-ir"

    def render(self, output: PipelineOutput) -> str:
        st = output.stats
        lines: list[str] = []

        lines.append("# SOC/IR 대응 플레이북\n")

        lines.append("## 파이프라인 처리 결과")
        lines.append(f"- Raw 입력: {st.total_raw}")
        lines.append(f"- 정규화: {st.after_normalize}")
        lines.append(f"- 중복 제거: -{st.duplicates_removed}")
        lines.append(f"- 노이즈 필터: -{st.noise_filtered}")
        lines.append(f"- 최종: {st.final_count}")
        if st.fuzzy_merged > 0:
            lines.append(f"- 유사도 병합: {st.fuzzy_merged}")
        if st.history_matches > 0:
            lines.append(f"- 이력 매칭: {st.history_matches}")
        lines.append("")

        lines.append("## IoC 상세\n")
        lines.append("| # | Type | Value | Severity | Score | Sources |")
        lines.append("|---|------|-------|----------|-------|---------|")
        for i, s in enumerate(output.scored, 1):
            ioc = s.ioc
            val = _truncate(ioc.value, 38)
            src_types = sorted({src.source_type for src in ioc.sources})
            src_str = ", ".join(src_types[:3])
            if len(src_types) > 3:
                src_str += f" +{len(src_types) - 3} more"

            lines.append(
                f"| {i} | {ioc.ioc_type.value} | `{val}` "
                f"| {s.severity.value} | {s.score:.1f} | {src_str} |"
            )
            if s.mitre_ttps:
                ttps = ", ".join(s.mitre_ttps[:5])
                lines.append(f"|   | ├─ MITRE: {ttps} ||||")
            if ioc.tags:
                tags = ", ".join(ioc.tags)
                lines.append(f"|   | └─ Tags: {tags} ||||")
        lines.append("")

        lines.append("## 표준 대응 절차\n")
        lines.append("1. **탐지 규칙 배포**: 위 IoC를 SIEM/EDR 탐지 규칙에 추가")
        lines.append("2. **차단 규칙 배포**: 방화벽/프록시에 IP·도메인 차단 규칙 적용")
        lines.append("3. **엔드포인트 스캔**: 해시 기반 IoC로 엔드포인트 전수 검사")
        lines.append("4. **이메일 필터**: 피싱 관련 IoC를 이메일 게이트웨이에 등록")
        lines.append("5. **이력 점검**: 과거 침해 여부 확인 (이력 매칭 결과 참고)")
        lines.append("")

        if output.noise:
            lines.append("## 필터링된 노이즈\n")
            for n in output.noise[:10]:
                lines.append(f"- `{n.value}` ({n.ioc_type}): {n.reason}")
            if len(output.noise) > 10:
                lines.append(f"- ... +{len(output.noise) - 10}건 더")

        return "\n".join(lines)
