"""Adapter integration tests."""

from __future__ import annotations

import json
from pathlib import Path

from cti_triage.adapters.base import CollectionRequest, CollectionResult
from cti_triage.adapters.filesystem import DirectoryFeedCollector
from cti_triage.adapters.internal_seed import InternalSeedCollector
from cti_triage.adapters.manual import ManualSeedCollector
from cti_triage.adapters.misp import MispCollector
from cti_triage.adapters.opencti import OpenCtiCollector
from cti_triage.adapters.passive_import import PassiveImportCollector
from cti_triage.adapters.registry import AdapterRegistry
from cti_triage.adapters.sn0int import Sn0intCollector
from cti_triage.pipeline.protocols import StdinInput


def test_manual_seed_collector():
    collector = ManualSeedCollector()
    result = collector.collect(CollectionRequest(target="evil.com"))
    assert len(result.items) == 1
    assert isinstance(result.items[0].ingest_input, StdinInput)
    assert result.items[0].parser_hint == "stdin"


def test_directory_feed_collector_filters_by_name(tmp_path: Path):
    (tmp_path / "evil_domain_feed.json").write_text(
        '[{"value":"evil.com","type":"domain","source":"test"}]',
        encoding="utf-8",
    )
    (tmp_path / "benign_feed.json").write_text(
        '[{"value":"good.com","type":"domain","source":"test"}]',
        encoding="utf-8",
    )

    collector = DirectoryFeedCollector(tmp_path)
    result = collector.collect(CollectionRequest(target="evil"))
    assert len(result.items) == 1
    assert result.items[0].parser_hint == "json"


def test_adapter_registry_combines_results(tmp_path: Path):
    (tmp_path / "sample.csv").write_text(
        "value,type,source\n1.2.3.4,ip,misp\n",
        encoding="utf-8",
    )
    registry = AdapterRegistry([
        ManualSeedCollector(),
        DirectoryFeedCollector(tmp_path),
    ])
    result = registry.collect(
        CollectionRequest(target=""),
        enabled={"manual", "directory"},
    )
    assert len(result.items) == 2


def test_internal_seed_collector_generates_candidate_payload():
    collector = InternalSeedCollector()
    result = collector.collect(CollectionRequest(target="dbins.co.kr", target_type="domain"))
    assert len(result.items) == 1
    assert result.items[0].parser_hint == "json"


def test_passive_import_collector_reads_matching_local_assets(tmp_path: Path):
    (tmp_path / "passive_assets.txt").write_text(
        "vpn.dbins.co.kr\n"
        "https://mail.dbins.co.kr/owa\n"
        "other.example.com\n",
        encoding="utf-8",
    )
    collector = PassiveImportCollector(tmp_path)
    result = collector.collect(CollectionRequest(target="dbins.co.kr", target_type="domain"))
    assert len(result.items) == 1
    assert result.items[0].parser_hint == "json"


def test_passive_import_collector_reads_amass_subfinder_and_ct_formats(tmp_path: Path):
    (tmp_path / "passive_dbins_amass.txt").write_text(
        "vpn.dbins.co.kr\n"
        "mail.dbins.co.kr\n",
        encoding="utf-8",
    )
    (tmp_path / "passive_dbins_subfinder.jsonl").write_text(
        '{"host":"sso.dbins.co.kr","input":"dbins.co.kr","source":"crtsh"}\n'
        '{"host":"portal.dbins.co.kr","input":"dbins.co.kr","source":"commoncrawl"}\n',
        encoding="utf-8",
    )
    (tmp_path / "passive_dbins_ct.json").write_text(
        '{"observed":[{"common_name":"owa.dbins.co.kr","name_value":["owa.dbins.co.kr","webmail.dbins.co.kr"]}]}',
        encoding="utf-8",
    )

    collector = PassiveImportCollector(tmp_path)
    result = collector.collect(CollectionRequest(target="dbins.co.kr", target_type="domain"))

    assert len(result.items) == 1
    payload = result.items[0].ingest_input.data.decode("utf-8")
    assert "vpn.dbins.co.kr" in payload
    assert "sso.dbins.co.kr" in payload
    assert "owa.dbins.co.kr" in payload
    assert "certificate_transparency" in payload
    data = json.loads(payload)
    amass_item = next(item for item in data["items"] if item["value"] == "vpn.dbins.co.kr")
    ct_item = next(item for item in data["items"] if item["value"] == "owa.dbins.co.kr")
    assert amass_item["passive_source_family"] == "amass"
    assert "passive_dbins_amass.txt" in amass_item["passive_source_files"]
    assert ct_item["passive_source_family"] == "certificate_transparency"


def test_passive_import_collector_scans_generic_jsonl_and_imports_real_subfinder_records(tmp_path: Path):
    (tmp_path / "results.jsonl").write_bytes(
        (
            '\ufeff{"host":"mail.example.com","input":"example.com","source":"hackertarget"}\n'
            '{"host":"vpn.example.com","input":"example.com","source":"crtsh"}\n'
            '{"host":"evil-example.com.attacker.net","input":"example.com","source":"hackertarget"}\n'
        ).encode("utf-16"),
    )

    collector = PassiveImportCollector(tmp_path)
    result = collector.collect(CollectionRequest(target="example.com", target_type="domain"))

    assert len(result.items) == 1
    payload = json.loads(result.items[0].ingest_input.data.decode("utf-8"))
    values = {item["value"] for item in payload["items"]}
    assert "mail.example.com" in values
    assert "vpn.example.com" in values
    assert "evil-example.com.attacker.net" not in values
    subfinder_item = next(item for item in payload["items"] if item["value"] == "mail.example.com")
    assert subfinder_item["discovery_tier"] == "passive_observed"
    assert subfinder_item["passive_source_family"] == "subfinder"
    assert subfinder_item["passive_source_name"] == "subfinder:hackertarget"


def test_passive_import_collector_reads_spiderfoot_csv_export(tmp_path: Path):
    (tmp_path / "spiderfoot_dbins_export.csv").write_text(
        "Type,Data,Source\n"
        "INTERNET_NAME,vpn.dbins.co.kr,SpiderFoot\n"
        "URL,https://admin.dbins.co.kr/,SpiderFoot\n"
        "EMAILADDR,security@dbins.co.kr,SpiderFoot\n"
        "INTERNET_NAME,evil-dbins.co.kr.attacker.com,SpiderFoot\n",
        encoding="utf-8",
    )

    collector = PassiveImportCollector(tmp_path)
    result = collector.collect(CollectionRequest(target="dbins.co.kr", target_type="domain"))

    assert len(result.items) == 1
    payload = result.items[0].ingest_input.data.decode("utf-8")
    data = json.loads(payload)
    values = {item["value"] for item in data["items"]}
    assert "vpn.dbins.co.kr" in values
    assert "https://admin.dbins.co.kr/" in values
    assert "security@dbins.co.kr" in values
    assert "evil-dbins.co.kr.attacker.com" not in values
    spiderfoot_item = next(item for item in data["items"] if item["value"] == "vpn.dbins.co.kr")
    assert spiderfoot_item["passive_source_family"] == "spiderfoot"


def test_sn0int_collector_unavailable():
    class FakeRunner:
        def is_available(self) -> bool:
            return False

    collector = Sn0intCollector(runner=FakeRunner())  # type: ignore[arg-type]
    result = collector.collect(CollectionRequest(target="evil.com"))
    assert result.items == []
    assert result.errors


def test_sn0int_collector_collects_json_payload():
    class FakeItem:
        raw_value = "evil.com"
        suggested_type = type("T", (), {"name": "DOMAIN"})()
        source = type("S", (), {"source_type": "sn0int"})()
        tags = ["osint"]

    class FakePartial:
        items = [FakeItem()]
        errors = []

    class FakeRunner:
        def is_available(self) -> bool:
            return True

        def select_all_types(self) -> CollectionResult:  # type: ignore[override]
            return FakePartial()

    collector = Sn0intCollector(runner=FakeRunner())  # type: ignore[arg-type]
    result = collector.collect(CollectionRequest(target="evil.com"))
    assert len(result.items) == 1
    assert result.items[0].parser_hint == "json"


def test_misp_collector_disabled_by_default():
    collector = MispCollector()
    result = collector.collect(CollectionRequest(target="evil.com"))
    assert result.items == []
    assert result.errors
    assert "disabled" in result.errors[0].message.lower()


def test_opencti_collector_disabled_by_default():
    collector = OpenCtiCollector()
    result = collector.collect(CollectionRequest(target="evil.com"))
    assert result.items == []
    assert result.errors
    assert "disabled" in result.errors[0].message.lower()
