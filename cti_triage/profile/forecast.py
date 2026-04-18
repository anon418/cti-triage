"""전략 분석 — So What? Now What? What's Next?"""

from __future__ import annotations

from dataclasses import dataclass, field
from cti_triage.types._compat import StrEnum

from cti_triage.types.ioc import Severity, ScoredIoC


class ImpactLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ActionPriority(StrEnum):
    IMMEDIATE = "immediate"
    SHORT_TERM = "short_term"
    MEDIUM_TERM = "medium_term"


@dataclass
class Finding:
    statement: str
    impact: ImpactLevel
    score: float


@dataclass
class Action:
    statement: str
    priority: ActionPriority
    detail: str


@dataclass
class Prediction:
    statement: str
    confidence: float
    detail: str


@dataclass
class StrategicAssessment:
    so_what: list[Finding] = field(default_factory=list)
    now_what: list[Action] = field(default_factory=list)
    whats_next: list[Prediction] = field(default_factory=list)


class StrategicAnalyzer:
    def analyze(self, scored: list[ScoredIoC]) -> StrategicAssessment:
        return StrategicAssessment(
            so_what=self._so_what(scored),
            now_what=self._now_what(scored),
            whats_next=self._whats_next(scored),
        )

    def _so_what(self, scored: list[ScoredIoC]) -> list[Finding]:
        findings: list[Finding] = []

        critical = sum(1 for i in scored if i.severity == Severity.CRITICAL)
        high = sum(1 for i in scored if i.severity == Severity.HIGH)
        medium = sum(1 for i in scored if i.severity == Severity.MEDIUM)
        multi_source = sum(1 for i in scored if len(i.ioc.sources) > 1)

        impact_score = min(100.0, critical * 25 + high * 15 + medium * 5 + multi_source * 5)
        if impact_score >= 80:
            impact = ImpactLevel.CRITICAL
        elif impact_score >= 60:
            impact = ImpactLevel.HIGH
        elif impact_score >= 40:
            impact = ImpactLevel.MEDIUM
        else:
            impact = ImpactLevel.LOW

        if critical > 0:
            findings.append(Finding(
                statement=f"Critical 수준 위협 {critical}건 감지",
                impact=ImpactLevel.CRITICAL,
                score=impact_score,
            ))

        if multi_source > 0:
            findings.append(Finding(
                statement=f"다중 소스 확인 IoC {multi_source}건 — 신뢰도 높음",
                impact=impact,
                score=impact_score,
            ))

        if not findings:
            findings.append(Finding(
                statement=f"총 {len(scored)}건 분석 완료, 중대 위협 없음",
                impact=ImpactLevel.LOW,
                score=impact_score,
            ))

        return findings

    def _now_what(self, scored: list[ScoredIoC]) -> list[Action]:
        actions: list[Action] = []
        tags = set()
        for i in scored:
            for t in i.ioc.tags:
                tags.add(t.lower())

        has_critical = any(i.severity == Severity.CRITICAL for i in scored)

        if has_critical:
            actions.append(Action(
                statement="Critical IoC 즉시 차단",
                priority=ActionPriority.IMMEDIATE,
                detail="방화벽/EDR/프록시에서 해당 인디케이터 차단",
            ))

        if "c2" in tags:
            actions.append(Action(
                statement="C2 통신 경로 탐지 헌팅",
                priority=ActionPriority.IMMEDIATE,
                detail="네트워크 로그에서 관련 IP/도메인 통신 이력 조사",
            ))

        if "ransomware" in tags:
            actions.append(Action(
                statement="백업 무결성 확인",
                priority=ActionPriority.IMMEDIATE,
                detail="오프라인 백업 상태 점검, 감염 범위 파악",
            ))

        if not actions:
            actions.append(Action(
                statement="모니터링 강화",
                priority=ActionPriority.SHORT_TERM,
                detail="관련 인디케이터에 대한 SIEM 알림 규칙 추가",
            ))

        return actions

    def _whats_next(self, scored: list[ScoredIoC]) -> list[Prediction]:
        preds: list[Prediction] = []
        tags = set()
        for i in scored:
            for t in i.ioc.tags:
                tags.add(t.lower())

        if "c2" in tags:
            preds.append(Prediction(
                statement="지속성 메커니즘 설치 가능성",
                confidence=0.7,
                detail="C2 패턴이 관측되면 이미 내부에 지속성 도구가 설치되었을 가능성이 높음",
            ))

        if "phishing" in tags:
            preds.append(Prediction(
                statement="추가 피싱 캠페인 예상",
                confidence=0.6,
                detail="이메일 게이트웨이 규칙 강화 및 사용자 인식 교육 권장",
            ))

        if "ransomware" in tags:
            preds.append(Prediction(
                statement="데이터 유출 후 암호화 시도 가능",
                confidence=0.65,
                detail="최근 랜섬웨어는 암호화 전 데이터를 유출하는 이중 갈취 전략 사용",
            ))

        return preds
