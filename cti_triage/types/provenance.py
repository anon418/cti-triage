"""감사 추적(Provenance) 타입."""

from __future__ import annotations

from datetime import datetime, timezone
from cti_triage.types._compat import StrEnum
from uuid import UUID

from pydantic import BaseModel, Field


class ProvenanceAction(StrEnum):
    INGESTED = "ingested"
    NORMALIZED = "normalized"
    DEDUPLICATED = "deduplicated"
    FILTERED = "filtered"
    SCORED = "scored"
    MITRE_MAPPED = "mitre_mapped"
    PROFILE_LINKED = "profile_linked"
    MANUAL_OVERRIDE = "manual_override"


class ProvenanceEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    action: ProvenanceAction
    actor: str
    detail: str
    previous_value: str | None = None
    new_value: str | None = None


class ProvenanceChain(BaseModel):
    ioc_id: UUID
    events: list[ProvenanceEvent] = Field(default_factory=list)

    def add_event(self, action: ProvenanceAction, actor: str, detail: str) -> None:
        self.events.append(ProvenanceEvent(action=action, actor=actor, detail=detail))
