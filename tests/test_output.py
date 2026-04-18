"""output/ 렌더러 테스트."""

import json

from cti_triage.output.json_out import JsonRenderer
from cti_triage.output.markdown import MarkdownRenderer
from cti_triage.output.stix import StixRenderer
from cti_triage.output.template import TemplateRenderer
from cti_triage.output.webhook import WebhookRenderer


def test_json_renderer_structure(sample_output):
    rendered = JsonRenderer().render(sample_output)
    data = json.loads(rendered)
    assert "version" in data
    assert "generated_at" in data
    assert "stats" in data
    assert "results" in data
    assert isinstance(data["results"], list)
    assert len(data["results"]) == 1


def test_json_renderer_result_fields(sample_output):
    rendered = JsonRenderer().render(sample_output)
    data = json.loads(rendered)
    r = data["results"][0]
    assert "value" in r
    assert "score" in r
    assert "severity" in r
    assert "type" in r


def test_markdown_severity_emoji(sample_output):
    rendered = MarkdownRenderer().render(sample_output)
    assert "# CTI Triage Report" in rendered or "CTI" in rendered
    # Should contain severity indicators
    assert "high" in rendered.lower() or "🟠" in rendered


def test_markdown_has_table(sample_output):
    rendered = MarkdownRenderer().render(sample_output)
    assert "|" in rendered
    assert "Score" in rendered or "score" in rendered


def test_stix_bundle_structure(sample_output):
    rendered = StixRenderer().render(sample_output)
    data = json.loads(rendered)
    assert data["type"] == "bundle"
    assert "objects" in data
    assert "id" in data


def test_stix_has_indicator(sample_output):
    rendered = StixRenderer().render(sample_output)
    data = json.loads(rendered)
    indicators = [o for o in data["objects"] if o["type"] == "indicator"]
    assert len(indicators) >= 1


def test_webhook_slack_blocks(sample_output):
    rendered = WebhookRenderer().render(sample_output)
    data = json.loads(rendered)
    assert "blocks" in data or "text" in data


def test_json_renderer_empty():
    from cti_triage.types.output import PipelineOutput
    output = PipelineOutput()
    rendered = JsonRenderer().render(output)
    data = json.loads(rendered)
    assert data["results"] == []


def test_stix_pattern_mapping(sample_output):
    """IoCType별 STIX 패턴 정확성."""
    rendered = StixRenderer().render(sample_output)
    data = json.loads(rendered)
    indicators = [o for o in data["objects"] if o["type"] == "indicator"]
    if indicators:
        pattern = indicators[0].get("pattern", "")
        assert "ipv4-addr" in pattern or "value" in pattern


def test_template_renderer_executive(sample_output):
    rendered = TemplateRenderer("executive").render(sample_output)
    assert "Executive Brief" in rendered
    assert "Top Threats" in rendered


def test_template_renderer_analyst(sample_output):
    rendered = TemplateRenderer("analyst").render(sample_output)
    assert "Analyst Report" in rendered
    assert "Pipeline Stats" in rendered


def test_template_renderer_custom_tera_dir(sample_output, tmp_path):
    template = tmp_path / "executive.md.tera"
    template.write_text("HIGH={{ high_count }}", encoding="utf-8")
    rendered = TemplateRenderer("executive", custom_dir=str(tmp_path)).render(sample_output)
    assert rendered.strip() == "HIGH=1"
