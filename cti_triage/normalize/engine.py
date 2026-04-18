"""NormalizerEngine — RawIoC → NormalizedIoC 변환."""

from __future__ import annotations

from uuid import uuid4

from cti_triage.normalize.defang import refang
from cti_triage.normalize.ioc_detect import detect_ioc_type
from cti_triage.types.error import ItemError, PartialResult, UnrecognizedIoCError
from cti_triage.types.ioc import IoCType, NormalizedIoC, RawIoC


class NormalizerEngine:
    """RawIoC 배치를 정규화."""

    def normalize_batch(self, raws: list[RawIoC]) -> PartialResult[NormalizedIoC]:
        result: PartialResult[NormalizedIoC] = PartialResult()
        for raw in raws:
            try:
                normalized = self.normalize_one(raw)
                result.items.append(normalized)
            except UnrecognizedIoCError as e:
                result.errors.append(ItemError(input_hint=raw.raw_value, error=e))
        return result

    def normalize_one(self, raw: RawIoC) -> NormalizedIoC:
        # 1. Refang
        refanged = refang(raw.raw_value.strip())

        # 2. 타입 감지 (suggested_type 우선, 없으면 자동 감지)
        ioc_type = raw.suggested_type or detect_ioc_type(refanged)
        if ioc_type == IoCType.UNKNOWN:
            # 한 번 더 시도: 대소문자 변환 후
            ioc_type = detect_ioc_type(refanged.lower())

        if ioc_type == IoCType.UNKNOWN:
            raise UnrecognizedIoCError(raw.raw_value)

        # 3. 타입별 정규화
        value = self._normalize_value(refanged, ioc_type)

        return NormalizedIoC(
            id=uuid4(),
            ioc_type=ioc_type,
            value=value,
            raw_value=raw.raw_value,
            sources=[raw.source],
            tags=list(raw.tags),
            confidence=self._normalize_confidence(raw.source_confidence),
            extra=dict(raw.extra),
        )

    def _normalize_value(self, value: str, ioc_type: IoCType) -> str:
        match ioc_type:
            case IoCType.IPV4:
                return self._normalize_ipv4(value)
            case IoCType.IPV6:
                return value.lower()
            case IoCType.DOMAIN | IoCType.SUBDOMAIN:
                return value.lower().rstrip(".")
            case IoCType.URL:
                return self._normalize_url(value)
            case IoCType.EMAIL:
                return value.lower()
            case IoCType.HASH_MD5 | IoCType.HASH_SHA1 | IoCType.HASH_SHA256:
                return value.lower()
            case IoCType.CVE_ID:
                return value.upper()
            case _:
                return value

    @staticmethod
    def _normalize_ipv4(ip: str) -> str:
        """선행 0 제거: 010.001.002.003 → 10.1.2.3"""
        try:
            parts = ip.split(".")
            return ".".join(str(int(p)) for p in parts)
        except (ValueError, IndexError):
            return ip

    @staticmethod
    def _normalize_url(url: str) -> str:
        """scheme + host를 소문자로, path는 보존."""
        if "://" not in url:
            return url
        scheme_end = url.index("://") + 3
        scheme = url[:scheme_end].lower()
        rest = url[scheme_end:]

        slash_idx = rest.find("/")
        if slash_idx == -1:
            return scheme + rest.lower()
        host = rest[:slash_idx].lower()
        path = rest[slash_idx:]  # path는 원본 유지
        return scheme + host + path

    @staticmethod
    def _normalize_confidence(value: float | None) -> float | None:
        if value is None:
            return None
        if value > 1.0:
            value = value / 100.0
        return max(0.0, min(1.0, value))
