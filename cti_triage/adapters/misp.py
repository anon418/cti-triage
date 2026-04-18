"""Experimental future-facing MISP adapter boundary.

This module exists as an opt-in integration boundary and is not part of the core product path.
"""

from __future__ import annotations

from cti_triage.adapters.base import CollectionError, CollectionRequest, CollectionResult


class MispCollector:
    def __init__(self, enabled: bool = False) -> None:
        self._enabled = enabled

    def name(self) -> str:
        return "misp"

    def is_available(self) -> bool:
        return self._enabled

    def collect(self, request: CollectionRequest) -> CollectionResult:
        if not self._enabled:
            return CollectionResult(errors=[
                CollectionError(
                    adapter=self.name(),
                    message=(
                        "MISP adapter is disabled by default. "
                        "Enable it only after API, credential, and legal review are defined."
                    ),
                )
            ])
        return CollectionResult(errors=[
            CollectionError(
                adapter=self.name(),
                message=f"MISP API collection is not implemented yet for {request.target}",
            )
        ])
