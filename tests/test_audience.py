"""audience/ 리포트 테스트."""

from cti_triage.audience.executive import ExecutiveBrief
from cti_triage.audience.soc_ir import SocIrPlaybook
from cti_triage.audience.hunting import HuntingReport
from cti_triage.types.ioc import Severity


def test_executive_brief_render(sample_output):
    brief = ExecutiveBrief(max_items=10)
    rendered = brief.render(sample_output)
    assert "경영진" in rendered or "CTI" in rendered
    assert "요약" in rendered


def test_executive_brief_format_name():
    assert ExecutiveBrief().format_name() == "executive"


def test_executive_severity_distribution(sample_output):
    rendered = ExecutiveBrief().render(sample_output)
    assert "심각도" in rendered


def test_soc_ir_playbook_render(sample_output):
    rendered = SocIrPlaybook().render(sample_output)
    assert "SOC/IR" in rendered
    assert "대응" in rendered


def test_soc_ir_format_name():
    assert SocIrPlaybook().format_name() == "soc-ir"


def test_soc_ir_has_procedures(sample_output):
    rendered = SocIrPlaybook().render(sample_output)
    assert "탐지 규칙" in rendered or "차단" in rendered


def test_hunting_report_render(sample_output):
    rendered = HuntingReport().render(sample_output)
    assert "헌팅" in rendered


def test_hunting_format_name():
    assert HuntingReport().format_name() == "hunting"


def test_hunting_sigma_skeleton(sample_output):
    """Sigma YAML이 포함되는지 확인."""
    # sample_scored_ioc has severity HIGH and mitre_ttps=["T1071"]
    rendered = HuntingReport().render(sample_output)
    assert "sigma" in rendered.lower() or "Sigma" in rendered or "logsource" in rendered


def test_hunting_no_high_items():
    """High/Critical이 없으면 헌팅 대상 없음 메시지."""
    from cti_triage.types.ioc import NormalizedIoC, IoCType, ScoredIoC
    from cti_triage.types.output import PipelineOutput, PipelineStats

    ioc = NormalizedIoC(ioc_type=IoCType.IPV4, value="1.1.1.1", raw_value="1.1.1.1")
    scored = ScoredIoC(ioc=ioc, score=20.0, severity=Severity.LOW)
    output = PipelineOutput(
        scored=[scored],
        stats=PipelineStats(total_raw=1, final_count=1),
    )
    rendered = HuntingReport().render(output)
    assert "헌팅 대상이 없습니다" in rendered
