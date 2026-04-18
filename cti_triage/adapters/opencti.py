"""Experimental future-facing OpenCTI adapter boundary.

This module exists as an opt-in integration boundary and is not part of the core product path.
"""

from __future__ import annotations

from cti_triage.adapters.base import CollectionError, CollectionRequest, CollectionResult


class OpenCtiCollector:
    def __init__(self, enabled: bool = False) -> None:
        self._enabled = enabled

    def name(self) -> str:
        return "opencti"

    def is_available(self) -> bool:
        return self._enabled

    def collect(self, request: CollectionRequest) -> CollectionResult:
        if not self._enabled:
            return CollectionResult(errors=[
                CollectionError(
                    adapter=self.name(),
                    message=(
                        "OpenCTI adapter is disabled by default. "
                        "Enable it only after API, token, and policy review are defined."
                    ),
                )
            ])
        return CollectionResult(errors=[
            CollectionError(
                adapter=self.name(),
                message=f"OpenCTI API collection is not implemented yet for {request.target}",
            )
        ])
