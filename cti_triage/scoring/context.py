"""MITRE ATT&CK 매핑."""

from __future__ import annotations

from dataclasses import dataclass

from cti_triage.types.ioc import IoCType, NormalizedIoC, ScoredIoC


@dataclass
class MitreTtp:
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float


# 타입 → 기법 매핑
_TYPE_MAP: dict[IoCType, list[tuple[str, str, str]]] = {
    IoCType.IPV4: [
        ("T1008", "Fallback Channels", "Command and Control"),
        ("T1071", "Application Layer Protocol", "Command and Control"),
    ],
    IoCType.IPV6: [
        ("T1008", "Fallback Channels", "Command and Control"),
        ("T1071", "Application Layer Protocol", "Command and Control"),
    ],
    IoCType.DOMAIN: [
        ("T1071", "Application Layer Protocol", "Command and Control"),
        ("T1001", "Data Obfuscation", "Command and Control"),
        ("T1008", "Fallback Channels", "Command and Control"),
    ],
    IoCType.EMAIL: [
        ("T1598", "Phishing for Information", "Reconnaissance"),
        ("T1566", "Phishing", "Initial Access"),
    ],
    IoCType.URL: [
        ("T1598", "Phishing for Information", "Reconnaissance"),
        ("T1005", "Data from Local System", "Collection"),
    ],
    IoCType.HASH_MD5: [
        ("T1555", "Credentials from Password Stores", "Credential Access"),
        ("T1110", "Brute Force", "Credential Access"),
    ],
    IoCType.HASH_SHA1: [
        ("T1555", "Credentials from Password Stores", "Credential Access"),
        ("T1110", "Brute Force", "Credential Access"),
    ],
    IoCType.HASH_SHA256: [
        ("T1555", "Credentials from Password Stores", "Credential Access"),
        ("T1110", "Brute Force", "Credential Access"),
    ],
    IoCType.CVE_ID: [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    ],
}

# 태그 → 기법 매핑
_TAG_MAP: dict[str, list[tuple[str, str, str]]] = {
    "c2": [
        ("T1071", "Application Layer Protocol", "Command and Control"),
        ("T1001", "Data Obfuscation", "Command and Control"),
        ("T1008", "Fallback Channels", "Command and Control"),
    ],
    "ransomware": [
        ("T1486", "Data Encrypted for Impact", "Impact"),
        ("T1531", "Account Access Removal", "Impact"),
    ],
    "phishing": [
        ("T1598", "Phishing for Information", "Reconnaissance"),
        ("T1566", "Phishing", "Initial Access"),
        ("T1192", "Spearphishing Link", "Initial Access"),
    ],
    "apt": [
        ("T1087", "Account Discovery", "Discovery"),
        ("T1010", "Application Window Discovery", "Discovery"),
    ],
    "dropper": [
        ("T1105", "Ingress Tool Transfer", "Command and Control"),
    ],
    "malware": [
        ("T1059", "Command and Scripting Interpreter", "Execution"),
    ],
}


class MitreMapper:
    def __init__(self) -> None:
        self._type_map = _TYPE_MAP
        self._tag_map = _TAG_MAP

    def map_ioc(self, ioc: NormalizedIoC) -> list[MitreTtp]:
        seen: set[str] = set()
        results: list[MitreTtp] = []

        # 타입 기반
        for tid, name, tactic in self._type_map.get(ioc.ioc_type, []):
            if tid not in seen:
                seen.add(tid)
                results.append(MitreTtp(
                    technique_id=tid,
                    technique_name=name,
                    tactic=tactic,
                    confidence=0.5,
                ))

        # 태그 기반
        for tag in ioc.tags:
            for tid, name, tactic in self._tag_map.get(tag.lower(), []):
                if tid not in seen:
                    seen.add(tid)
                    results.append(MitreTtp(
                        technique_id=tid,
                        technique_name=name,
                        tactic=tactic,
                        confidence=0.6,
                    ))

        return results

    def map_batch(self, scored: list[ScoredIoC]) -> int:
        count = 0
        for item in scored:
            ttps = self.map_ioc(item.ioc)
            if ttps:
                item.mitre_ttps = [f"{t.technique_id}: {t.technique_name}" for t in ttps]
                count += 1
        return count
