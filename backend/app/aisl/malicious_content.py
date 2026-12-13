"""Component 8 composition layer; findings feed AISL outcomes, never AASF permissions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.aisl.file_security import FileScanResult, FileSecurityScanner
from app.aisl.payload_security import PayloadScanResult, PayloadSecurityScanner
from app.aisl.quarantine import QuarantineRecord, QuarantineService
from app.aisl.types import AISLOutcome
from app.aisl.url_security import SecurityVerdict, URLScanResult, URLSecurityScanner


@dataclass(frozen=True, slots=True)
class Component8Result:
    verdict: SecurityVerdict
    outcome: AISLOutcome
    reason_code: str
    findings: tuple[str, ...]
    evidence: tuple[str, ...] = ()
    scan: Any = None
    quarantine: QuarantineRecord | None = None


def _map_verdict(verdict: SecurityVerdict) -> AISLOutcome:
    if verdict is SecurityVerdict.MALICIOUS:
        return AISLOutcome.BLOCK
    if verdict in {SecurityVerdict.SUSPICIOUS, SecurityVerdict.UNKNOWN}:
        return AISLOutcome.QUARANTINE
    # CLEAN means no indicator was found; it is not a guarantee or permission.
    return AISLOutcome.ALLOW_WITH_RESTRICTIONS


class MaliciousContentSecurity:
    def __init__(
        self,
        *,
        url_scanner: URLSecurityScanner | None = None,
        file_scanner: FileSecurityScanner | None = None,
        payload_scanner: PayloadSecurityScanner | None = None,
        quarantine: QuarantineService | None = None,
    ) -> None:
        self.url_scanner = url_scanner or URLSecurityScanner()
        self.file_scanner = file_scanner or FileSecurityScanner()
        self.payload_scanner = payload_scanner or PayloadSecurityScanner()
        self.quarantine_service = quarantine

    async def inspect_url(self, url: str) -> Component8Result:
        result: URLScanResult = await self.url_scanner.inspect(url)
        return Component8Result(
            result.verdict,
            _map_verdict(result.verdict),
            result.reason_code,
            tuple(f.code for f in result.findings),
            tuple(result.redirect_chain),
            result,
        )

    async def inspect_file(
        self,
        *,
        filename: str,
        content: bytes,
        owner_user_id: str | None = None,
        tenant_id: str | None = None,
        quarantine_suspicious: bool = True,
    ) -> Component8Result:
        result: FileScanResult = await self.file_scanner.inspect(filename, content)
        record = None
        if (
            result.verdict
            in {SecurityVerdict.MALICIOUS, SecurityVerdict.SUSPICIOUS, SecurityVerdict.UNKNOWN}
            and quarantine_suspicious
        ):
            if self.quarantine_service is None or not owner_user_id or not tenant_id:
                from app.aisl.quarantine import QuarantineError

                raise QuarantineError(
                    "quarantine storage and trusted owner/tenant context are required; deny upload"
                )
            record = await self.quarantine_service.quarantine(
                owner_user_id=owner_user_id,
                tenant_id=tenant_id,
                filename=filename,
                content=content,
                detected_media_type=result.media_type,
                scan_results={
                    "verdict": result.verdict.value,
                    "antivirus": result.antivirus.reason_code,
                    "reason_code": result.reason_code,
                },
                evidence=result.findings,
                reason=result.reason_code,
            )
        return Component8Result(
            result.verdict,
            _map_verdict(result.verdict),
            result.reason_code,
            result.findings,
            (result.content_sha256,),
            result,
            record,
        )

    def inspect_payload(self, content: str | bytes) -> Component8Result:
        result: PayloadScanResult = self.payload_scanner.inspect(content)
        return Component8Result(
            result.verdict,
            _map_verdict(result.verdict),
            result.reason_code,
            tuple(f.evidence_code for f in result.findings),
            (),
            result,
        )
