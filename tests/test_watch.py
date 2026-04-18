"""디렉토리 감시 테스트."""

from __future__ import annotations

from pathlib import Path

from cti_triage.types.config import AppConfig
from cti_triage.watch import DirectoryWatcher


def test_watch_matches_patterns():
    from cti_triage.watch import _matches_patterns

    assert _matches_patterns("data.csv", ["*.csv"])
    assert not _matches_patterns("data.csv", ["*.json"])
    assert _matches_patterns("DATA.CSV", ["*.csv"])
    assert _matches_patterns("indicators.txt", ["indicators.txt"])
    assert _matches_patterns("anything.bin", [])


def test_watcher_scan_nonexistent_dir(tmp_path):
    cfg = AppConfig()
    cfg.watch.watch_dir = str(tmp_path / "missing")
    watcher = DirectoryWatcher(cfg)
    assert watcher.scan_new_files() == []


def test_watcher_detects_new_file(tmp_path):
    cfg = AppConfig()
    cfg.watch.watch_dir = str(tmp_path)
    cfg.watch.patterns = ["*.csv"]
    watcher = DirectoryWatcher(cfg)

    assert watcher.scan_new_files() == []
    (tmp_path / "test.csv").write_text("value,type\n1.2.3.4,ip\n", encoding="utf-8")
    files = watcher.scan_new_files()
    assert len(files) == 1
    assert watcher.scan_new_files() == []


def test_watcher_ignores_non_matching_extension(tmp_path):
    cfg = AppConfig()
    cfg.watch.watch_dir = str(tmp_path)
    cfg.watch.patterns = ["*.csv"]
    watcher = DirectoryWatcher(cfg)
    (tmp_path / "test.xml").write_text("<data/>", encoding="utf-8")
    assert watcher.scan_new_files() == []


def test_watcher_process_files(tmp_path):
    cfg = AppConfig()
    cfg.watch.watch_dir = str(tmp_path)
    cfg.watch.patterns = ["*.csv"]
    watcher = DirectoryWatcher(cfg)
    feed = tmp_path / "test.csv"
    feed.write_text("value,type\n1.2.3.4,ip\nevil.com,domain\n", encoding="utf-8")
    results = watcher.process_files([feed])
    assert len(results) == 1
    assert results[0].success is True
    assert results[0].output_json is not None


def test_watcher_poll_once_auto_process_disabled(tmp_path):
    cfg = AppConfig()
    cfg.watch.watch_dir = str(tmp_path)
    cfg.watch.patterns = ["*.csv"]
    cfg.watch.auto_process = False
    watcher = DirectoryWatcher(cfg)
    feed = tmp_path / "test.csv"
    feed.write_text("value,type\n1.2.3.4,ip\n", encoding="utf-8")
    results = watcher.poll_once()
    assert len(results) == 1
    assert results[0].success is True
    assert results[0].result_count == 0
