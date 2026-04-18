"""Diamond Model 분석."""

from __future__ import annotations

from cti_triage.types.ioc import IoCType, ScoredIoC
from cti_triage.types.profile import DiamondModel


class DiamondBuilder:
    def build_diamond_summary(self, scored: list[ScoredIoC]) -> DiamondModel:
        capability: set[str] = set()
        infrastructure: list[str] = []
        victim: set[str] = set()

        for item in scored:
            for ttp in item.mitre_ttps:
                capability.add(ttp)

            if item.ioc.ioc_type in (IoCType.IPV4, IoCType.IPV6, IoCType.DOMAIN, IoCType.URL):
                infrastructure.append(item.ioc.value)

            for tag in item.ioc.tags:
                if tag.startswith("target:"):
                    victim.add(tag.removeprefix("target:"))

        return DiamondModel(
            adversary="Unknown",
            capability=sorted(capability),
            infrastructure=infrastructure[:50],
            victim=sorted(victim),
        )
