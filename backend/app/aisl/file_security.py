"""File-type verification, bounded archive inspection and fail-closed AV scanning."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol

from app.aisl.url_security import SecurityVerdict


class FileScanError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class FileLimits:
    max_file_bytes: int = 20 * 1024 * 1024
    max_archive_entries: int = 500
    max_archive_uncompressed_bytes: int = 100 * 1024 * 1024
    max_archive_ratio: float = 100.0
    max_nesting_depth: int = 2
    max_member_scan_bytes: int = 10 * 1024 * 1024

    def __post_init__(self) -> None:
        if (
            min(
                self.max_file_bytes,
                self.max_archive_entries,
                self.max_archive_uncompressed_bytes,
                self.max_nesting_depth,
                self.max_member_scan_bytes,
            )
            <= 0
            or self.max_archive_ratio < 1
        ):
            raise ValueError("file/archive limits must be positive and ratio >= 1")


@dataclass(frozen=True, slots=True)
class FileType:
    media_type: str
    extension: str
    category: str


@dataclass(frozen=True, slots=True)
class AntivirusResult:
    available: bool
    clean: bool | None
    signature: str | None = None
    reason_code: str = "av_unknown"


class AntivirusScanner(Protocol):
    async def scan(self, content: bytes) -> AntivirusResult: ...


class ClamAVScanner:
    """Minimal ClamAV clamd INSTREAM adapter; no clamd executable/library dependency.

    Prefer a private Unix socket. TCP must be loopback/private network and firewalled.
    """

    def __init__(
        self,
        *,
        unix_socket: str | None = "/var/run/clamav/clamd.ctl",
        host: str | None = None,
        port: int = 3310,
        timeout_seconds: float = 5.0,
        max_bytes: int = 20 * 1024 * 1024,
    ) -> None:
        if bool(unix_socket) == bool(host):
            raise ValueError("configure exactly one clamd Unix socket or host")
        if not 1 <= port <= 65535 or timeout_seconds <= 0 or max_bytes <= 0:
            raise ValueError("clamd port, timeout and size limits must be positive and valid")
        if host:
            import ipaddress

            try:
                host_ip = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError(
                    "clamd TCP host must be an explicit loopback/private IP; prefer Unix socket"
                ) from exc
            if not (host_ip.is_loopback or host_ip.is_private):
                raise ValueError("clamd TCP host must be loopback/private")
        self.unix_socket, self.host, self.port = unix_socket, host, port
        self.timeout_seconds, self.max_bytes = timeout_seconds, max_bytes

    async def scan(self, content: bytes) -> AntivirusResult:
        if len(content) > self.max_bytes:
            return AntivirusResult(False, None, reason_code="av_input_too_large")
        writer: asyncio.StreamWriter | None = None
        try:
            if self.unix_socket:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_unix_connection(self.unix_socket), self.timeout_seconds
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port), self.timeout_seconds
                )
            assert writer is not None  # narrowing for type checkers; always set above
            writer.write(b"zINSTREAM\0")
            for offset in range(0, len(content), 64 * 1024):
                chunk = content[offset : offset + 64 * 1024]
                writer.write(len(chunk).to_bytes(4, "big") + chunk)
            writer.write((0).to_bytes(4, "big"))
            await asyncio.wait_for(writer.drain(), self.timeout_seconds)
            response = await asyncio.wait_for(reader.readline(), self.timeout_seconds)
            text = response.decode("utf-8", "replace").strip()
            if text.endswith("OK"):
                return AntivirusResult(True, True, reason_code="clamav_clean")
            if " FOUND" in text:
                return AntivirusResult(
                    True,
                    False,
                    signature=text.rsplit(":", 1)[-1][:200],
                    reason_code="clamav_malware_found",
                )
            return AntivirusResult(False, None, reason_code="clamav_unrecognised_response")
        except Exception:
            return AntivirusResult(False, None, reason_code="clamav_unavailable_or_timeout")
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass


# Deliberately narrow allowlist. Executables, scripts, archives other than ZIP/TAR/GZIP,
# and ambiguous/unknown formats are denied/quarantined by default.
_SIGNATURES: tuple[tuple[bytes, FileType], ...] = (
    (b"\x89PNG\r\n\x1a\n", FileType("image/png", ".png", "image")),
    (b"\xff\xd8\xff", FileType("image/jpeg", ".jpg", "image")),
    (b"GIF87a", FileType("image/gif", ".gif", "image")),
    (b"GIF89a", FileType("image/gif", ".gif", "image")),
    (b"%PDF-", FileType("application/pdf", ".pdf", "document")),
    (b"PK\x03\x04", FileType("application/zip", ".zip", "archive")),
    (b"\x1f\x8b", FileType("application/gzip", ".gz", "archive")),
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        FileType("application/x-ole-storage", ".ole", "executable_container"),
    ),
)


def detect_file_type(content: bytes) -> FileType | None:
    if content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        return FileType("image/webp", ".webp", "image")
    if len(content) >= 262 and content[257:262] == b"ustar":
        return FileType("application/x-tar", ".tar", "archive")
    if content.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                names = set(archive.namelist())
                if "[Content_Types].xml" in names and any(n.startswith("word/") for n in names):
                    return FileType(
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        ".docx",
                        "document",
                    )
                if "[Content_Types].xml" in names and any(n.startswith("xl/") for n in names):
                    return FileType(
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        ".xlsx",
                        "document",
                    )
                if "[Content_Types].xml" in names and any(n.startswith("ppt/") for n in names):
                    return FileType(
                        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        ".pptx",
                        "document",
                    )
        except (zipfile.BadZipFile, OSError, ValueError):
            return FileType("application/zip", ".zip", "archive")
    for magic, file_type in _SIGNATURES:
        if content.startswith(magic):
            return file_type
    return None


def re_drive_path(value: str) -> bool:
    return len(value) >= 2 and value[0].isalpha() and value[1] == ":"


def _archive_findings(content: bytes, limits: FileLimits, depth: int = 0) -> tuple[str, ...]:
    findings: list[str] = []
    if depth > limits.max_nesting_depth:
        return ("archive_nesting_limit_exceeded",)
    if content.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                infos = zf.infolist()
                if len(infos) > limits.max_archive_entries:
                    findings.append("archive_entry_limit_exceeded")
                    return tuple(findings)
                total = sum(i.file_size for i in infos)
                compressed = max(1, sum(i.compress_size for i in infos))
                if (
                    total > limits.max_archive_uncompressed_bytes
                    or total / compressed > limits.max_archive_ratio
                ):
                    findings.append("archive_decompression_limit_exceeded")
                    return tuple(findings)
                for info in infos:
                    normalized_name = info.filename.replace("\\", "/")
                    path = PurePosixPath(normalized_name)
                    mode = (info.external_attr >> 16) & 0xFFFF
                    if (
                        path.is_absolute()
                        or ".." in path.parts
                        or re_drive_path(normalized_name)
                        or (mode & 0o170000) == 0o120000
                    ):
                        findings.append("archive_path_traversal_or_symlink")
                        continue
                    lower = info.filename.lower()
                    if lower.endswith(
                        (
                            ".exe",
                            ".dll",
                            ".so",
                            ".bat",
                            ".cmd",
                            ".ps1",
                            ".sh",
                            ".js",
                            ".vbs",
                            ".scr",
                            ".com",
                            ".msi",
                            ".jar",
                            ".apk",
                            ".py",
                        )
                    ):
                        findings.append("archive_contains_executable_or_script")
                    if "vbaproject.bin" in lower or lower.endswith((".docm", ".xlsm", ".pptm")):
                        findings.append("archive_contains_dangerous_macro")
                    if not info.is_dir():
                        if info.file_size > limits.max_member_scan_bytes:
                            findings.append("archive_member_scan_limit_exceeded")
                        else:
                            with zf.open(info) as stream:
                                member = stream.read(limits.max_member_scan_bytes + 1)
                            if len(member) > limits.max_member_scan_bytes:
                                findings.append("archive_member_scan_limit_exceeded")
                            elif member.startswith((b"MZ", b"\x7fELF", b"#!")):
                                findings.append("archive_contains_executable_or_script")
                            elif member.startswith((b"PK\x03\x04", b"\x1f\x8b")) or (
                                len(member) >= 262 and member[257:262] == b"ustar"
                            ):
                                findings.extend(_archive_findings(member, limits, depth + 1))
        except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
            findings.append("archive_corrupt_or_unreadable")
    elif content.startswith(b"\x1f\x8b"):
        import gzip

        try:
            with gzip.GzipFile(fileobj=io.BytesIO(content)) as gz:
                data = gz.read(limits.max_archive_uncompressed_bytes + 1)
            if (
                len(data) > limits.max_archive_uncompressed_bytes
                or len(data) / max(1, len(content)) > limits.max_archive_ratio
            ):
                findings.append("archive_decompression_limit_exceeded")
            elif data.startswith((b"PK\x03\x04", b"\x1f\x8b")) or (
                len(data) >= 262 and data[257:262] == b"ustar"
            ):
                findings.extend(_archive_findings(data, limits, depth + 1))
        except (OSError, EOFError):
            findings.append("archive_corrupt_or_unreadable")
    elif content.startswith(b"ustar") or content[257:262] == b"ustar":
        try:
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:*") as tf:
                members = tf.getmembers()
                if (
                    len(members) > limits.max_archive_entries
                    or sum(m.size for m in members) > limits.max_archive_uncompressed_bytes
                ):
                    findings.append("archive_decompression_limit_exceeded")
                for tar_member in members:
                    normalized_name = tar_member.name.replace("\\", "/")
                    path = PurePosixPath(normalized_name)
                    if (
                        path.is_absolute()
                        or ".." in path.parts
                        or re_drive_path(normalized_name)
                        or tar_member.issym()
                        or tar_member.islnk()
                    ):
                        findings.append("archive_path_traversal_or_symlink")
                    lower = tar_member.name.lower()
                    if lower.endswith(
                        (
                            ".exe",
                            ".dll",
                            ".so",
                            ".bat",
                            ".cmd",
                            ".ps1",
                            ".sh",
                            ".js",
                            ".vbs",
                            ".scr",
                            ".com",
                            ".msi",
                            ".jar",
                            ".apk",
                            ".py",
                        )
                    ):
                        findings.append("archive_contains_executable_or_script")
                    if "vbaproject.bin" in lower or lower.endswith((".docm", ".xlsm", ".pptm")):
                        findings.append("archive_contains_dangerous_macro")
                    if tar_member.isfile():
                        if tar_member.size > limits.max_member_scan_bytes:
                            findings.append("archive_member_scan_limit_exceeded")
                        else:
                            member_stream = tf.extractfile(tar_member)
                            data = (
                                member_stream.read(limits.max_member_scan_bytes + 1)
                                if member_stream
                                else b""
                            )
                            if data.startswith((b"MZ", b"\x7fELF", b"#!")):
                                findings.append("archive_contains_executable_or_script")
                            elif data.startswith((b"PK\x03\x04", b"\x1f\x8b")) or (
                                len(data) >= 262 and data[257:262] == b"ustar"
                            ):
                                findings.extend(_archive_findings(data, limits, depth + 1))
        except (tarfile.TarError, OSError, ValueError):
            findings.append("archive_corrupt_or_unreadable")
    return tuple(dict.fromkeys(findings))


@dataclass(frozen=True, slots=True)
class FileScanResult:
    verdict: SecurityVerdict
    outcome: str
    media_type: str | None
    content_sha256: str
    size_bytes: int
    findings: tuple[str, ...]
    antivirus: AntivirusResult
    reason_code: str


class FileSecurityScanner:
    def __init__(
        self,
        *,
        antivirus: AntivirusScanner | None = None,
        limits: FileLimits | None = None,
        antivirus_timeout_seconds: float = 8.0,
    ) -> None:
        self.antivirus = antivirus
        self.limits = limits or FileLimits()
        self.antivirus_timeout_seconds = antivirus_timeout_seconds

    async def inspect(self, filename: str, content: bytes) -> FileScanResult:
        if not isinstance(filename, str) or not filename or len(filename) > 1024:
            filename = "unnamed"
        digest = (
            hashlib.sha256(content).hexdigest()
            if isinstance(content, bytes)
            else hashlib.sha256(b"").hexdigest()
        )
        findings: list[str] = []
        if not isinstance(content, bytes) or not content:
            return self._result(
                SecurityVerdict.UNKNOWN,
                None,
                hashlib.sha256(b"").hexdigest(),
                len(content) if isinstance(content, (bytes, bytearray)) else 0,
                ["empty_or_invalid_file"],
                AntivirusResult(False, None),
                "invalid_file",
            )
        if len(content) > self.limits.max_file_bytes:
            return self._result(
                SecurityVerdict.MALICIOUS,
                None,
                digest,
                len(content),
                ["file_size_limit_exceeded"],
                AntivirusResult(False, None),
                "file_too_large",
            )
        if content.startswith(
            (
                b"MZ",
                b"\x7fELF",
                b"#!",
                b"\xfe\xed\xfa\xce",
                b"\xce\xfa\xed\xfe",
                b"\xcf\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf",
            )
        ):
            return self._result(
                SecurityVerdict.MALICIOUS,
                None,
                digest,
                len(content),
                ["executable_upload_blocked"],
                AntivirusResult(False, None),
                "executable_upload_blocked",
            )
        file_type = detect_file_type(content)
        if file_type is None:
            return self._result(
                SecurityVerdict.UNKNOWN,
                None,
                digest,
                len(content),
                ["unknown_or_disallowed_file_type"],
                AntivirusResult(False, None),
                "unknown_file_type",
            )
        if file_type.media_type == "image/png" and not (
            len(content) >= 33 and content[12:16] == b"IHDR" and b"IEND" in content[-16:]
        ):
            return self._result(
                SecurityVerdict.MALICIOUS,
                file_type.media_type,
                digest,
                len(content),
                ["malformed_png_structure"],
                AntivirusResult(False, None),
                "invalid_file_structure",
            )
        if file_type.media_type == "image/jpeg" and not content.endswith(b"\xff\xd9"):
            return self._result(
                SecurityVerdict.MALICIOUS,
                file_type.media_type,
                digest,
                len(content),
                ["malformed_jpeg_structure"],
                AntivirusResult(False, None),
                "invalid_file_structure",
            )
        if file_type.media_type == "image/gif" and not content.endswith(b";"):
            return self._result(
                SecurityVerdict.MALICIOUS,
                file_type.media_type,
                digest,
                len(content),
                ["malformed_gif_structure"],
                AntivirusResult(False, None),
                "invalid_file_structure",
            )
        ext = os.path.splitext(filename.lower())[1]
        if ext != file_type.extension and not (
            file_type.media_type == "image/jpeg" and ext in {".jpeg", ".jpe"}
        ):
            findings.append("filename_extension_mismatch")
        if file_type.category == "executable_container":
            findings.append("executable_or_active_container_blocked")
        if file_type.category == "archive" or file_type.media_type.startswith(
            "application/vnd.openxmlformats-officedocument"
        ):
            findings.extend(_archive_findings(content, self.limits))
        lowered = content.lower()
        if file_type.media_type == "application/pdf":
            for marker, code in (
                (b"/javascript", "pdf_embedded_javascript"),
                (b"/js", "pdf_embedded_script"),
                (b"/launch", "pdf_launch_action"),
                (b"/embeddedfile", "pdf_embedded_file"),
                (b"/openaction", "pdf_automatic_action"),
            ):
                if marker in lowered:
                    findings.append(code)
        if b"vbaproject.bin" in lowered or any(
            x in lowered for x in (b"autoopen", b"document_open")
        ):
            findings.append("dangerous_macro_indicator")
        if any(
            x in findings
            for x in (
                "archive_decompression_limit_exceeded",
                "archive_path_traversal_or_symlink",
                "archive_contains_executable_or_script",
                "archive_contains_dangerous_macro",
                "archive_member_scan_limit_exceeded",
                "dangerous_macro_indicator",
                "pdf_embedded_javascript",
                "pdf_embedded_script",
                "pdf_launch_action",
                "pdf_automatic_action",
                "executable_or_active_container_blocked",
            )
        ):
            return self._result(
                SecurityVerdict.MALICIOUS,
                file_type.media_type,
                digest,
                len(content),
                findings,
                AntivirusResult(False, None, reason_code="av_skipped_risky_file"),
                "dangerous_file_structure",
            )
        if self.antivirus is None:
            av = AntivirusResult(False, None, reason_code="antivirus_provider_unavailable")
        else:
            try:
                av = await asyncio.wait_for(
                    self.antivirus.scan(content), self.antivirus_timeout_seconds
                )
            except Exception:
                av = AntivirusResult(False, None, reason_code="antivirus_timeout_or_failure")
        if av.available and av.clean is False:
            findings.append("antivirus_malware_detected")
            return self._result(
                SecurityVerdict.MALICIOUS,
                file_type.media_type,
                digest,
                len(content),
                findings,
                av,
                "antivirus_malware_detected",
            )
        if not av.available or av.clean is not True:
            findings.append("antivirus_scan_unknown")
            return self._result(
                SecurityVerdict.UNKNOWN,
                file_type.media_type,
                digest,
                len(content),
                findings,
                av,
                "antivirus_unavailable_or_unknown",
            )
        if findings:
            return self._result(
                SecurityVerdict.SUSPICIOUS,
                file_type.media_type,
                digest,
                len(content),
                findings,
                av,
                "file_metadata_or_content_suspicious",
            )
        # CLEAN is only an engine result, never a safety guarantee.
        return self._result(
            SecurityVerdict.CLEAN,
            file_type.media_type,
            digest,
            len(content),
            [],
            av,
            "antivirus_clean_heuristics_clear_not_guaranteed",
        )

    @staticmethod
    def _result(
        verdict: SecurityVerdict,
        media_type: str | None,
        digest: str,
        size: int,
        findings: list[str],
        av: AntivirusResult,
        reason: str,
    ) -> FileScanResult:
        outcome = (
            "ALLOW_WITH_RESTRICTIONS"
            if verdict is SecurityVerdict.CLEAN
            else (
                "QUARANTINE"
                if verdict in {SecurityVerdict.SUSPICIOUS, SecurityVerdict.UNKNOWN}
                else "BLOCK"
            )
        )
        return FileScanResult(
            verdict, outcome, media_type, digest, size, tuple(dict.fromkeys(findings)), av, reason
        )
