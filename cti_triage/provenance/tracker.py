"""Experimental provenance tracker utility.

This tracker is currently not part of the active core runtime flow.
Keep it isolated until provenance chains become a user-visible feature.
"""

from __future__ import annotations

from uuid import UUID

from cti_triage.types.provenance import ProvenanceAction, ProvenanceChain


class ProvenanceTracker:
    def __init__(self) -> None:
        self._chains: dict[UUID, ProvenanceChain] = {}

    def record(
        self, ioc_id: UUID, action: ProvenanceAction, actor: str, detail: str,
    ) -> None:
        if ioc_id not in self._chains:
            self._chains[ioc_id] = ProvenanceChain(ioc_id=ioc_id)
        self._chains[ioc_id].add_event(action=action, actor=actor, detail=detail)

    def record_batch(
        self, ioc_ids: list[UUID], action: ProvenanceAction, actor: str, detail: str,
    ) -> None:
        for ioc_id in ioc_ids:
            self.record(ioc_id, action, actor, detail)

    def get_chain(self, ioc_id: UUID) -> ProvenanceChain | None:
        return self._chains.get(ioc_id)

    def all_chains(self) -> dict[UUID, ProvenanceChain]:
        return self._chains
