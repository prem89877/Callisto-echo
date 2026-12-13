import io
import zipfile

import pytest

from app.aisl.file_security import (
    AntivirusResult,
    FileLimits,
    FileSecurityScanner,
    detect_file_type,
)
from app.aisl.url_security import SecurityVerdict


class AV:
    def __init__(self, result=None, error=False):
        self.result = result or AntivirusResult(True, True, reason_code="test_clean")
        self.error = error

    async def scan(self, content):
        if self.error:
            raise TimeoutError()
        return self.result


def png():
    return (
        b"\x89PNG\r\n\x1a\n"
        + (13).to_bytes(4, "big")
        + b"IHDR"
        + b"\x00" * 13
        + b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )


def zip_bytes(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return output.getvalue()


@pytest.mark.asyncio
async def test_spoofed_extension_magic_mismatch_and_unknown_format():
    result = await FileSecurityScanner(antivirus=AV()).inspect("renamed.exe", png())
    assert result.verdict is SecurityVerdict.SUSPICIOUS
    assert "filename_extension_mismatch" in result.findings
    assert detect_file_type(png()).media_type == "image/png"
    result = await FileSecurityScanner(antivirus=AV()).inspect("unknown.bin", b"random bytes")
    assert result.verdict is SecurityVerdict.UNKNOWN
    assert result.outcome == "QUARANTINE"


@pytest.mark.asyncio
async def test_executable_and_active_ole_uploads_are_blocked():
    for name, data in (
        ("run.exe", b"MZ" + b"\x00" * 100),
        ("payload", b"\x7fELF" + b"\x00" * 100),
        ("legacy.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100),
    ):
        result = await FileSecurityScanner(antivirus=AV()).inspect(name, data)
        assert result.verdict is SecurityVerdict.MALICIOUS
        assert result.outcome == "BLOCK"


@pytest.mark.asyncio
async def test_antivirus_unavailable_timeout_and_clean_are_not_guarantees():
    result = await FileSecurityScanner().inspect("image.png", png())
    assert result.verdict is SecurityVerdict.UNKNOWN
    assert result.outcome == "QUARANTINE"
    result = await FileSecurityScanner(antivirus=AV(error=True)).inspect("image.png", png())
    assert result.verdict is SecurityVerdict.UNKNOWN
    result = await FileSecurityScanner(antivirus=AV()).inspect("image.png", png())
    assert result.verdict is SecurityVerdict.CLEAN
    assert "not_guaranteed" in result.reason_code
    assert result.outcome == "ALLOW_WITH_RESTRICTIONS"


@pytest.mark.asyncio
async def test_archive_bomb_scripts_macros_and_path_traversal():
    bomb = zip_bytes({"large.txt": b"A" * 200_000})
    result = await FileSecurityScanner(
        antivirus=AV(), limits=FileLimits(max_archive_ratio=10)
    ).inspect("x.zip", bomb)
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "archive_decompression_limit_exceeded" in result.findings

    script = zip_bytes({"payload.js": b"alert(1)"})
    result = await FileSecurityScanner(antivirus=AV()).inspect("x.zip", script)
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "archive_contains_executable_or_script" in result.findings

    traversal = zip_bytes({"../escape.txt": b"bad"})
    result = await FileSecurityScanner(antivirus=AV()).inspect("x.zip", traversal)
    assert result.verdict is SecurityVerdict.MALICIOUS

    macro = zip_bytes({"word/document.xml": b"ok", "word/vbaProject.bin": b"macro"})
    result = await FileSecurityScanner(antivirus=AV()).inspect("x.docx", macro)
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "archive_contains_dangerous_macro" in result.findings


@pytest.mark.asyncio
async def test_pdf_embedded_javascript_not_cleared_by_clean_antivirus():
    pdf = b"%PDF-1.7\n/JavaScript /OpenAction /Launch\n%%EOF"
    result = await FileSecurityScanner(antivirus=AV()).inspect("report.pdf", pdf)
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "pdf_embedded_javascript" in result.findings


@pytest.mark.asyncio
async def test_clamav_instream_adapter_protocol_and_timeout():
    import asyncio

    from app.aisl.file_security import ClamAVScanner

    async def handler(reader, writer):
        try:
            command = await reader.readexactly(10)
            assert command == b"zINSTREAM\0"
            while True:
                size = int.from_bytes(await reader.readexactly(4), "big")
                if size == 0:
                    break
                await reader.readexactly(size)
            writer.write(b"stream: OK\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await ClamAVScanner(unix_socket=None, host="127.0.0.1", port=port).scan(b"test")
        assert result.available is True and result.clean is True
    finally:
        server.close()
        await server.wait_closed()

    async def silent(reader, writer):
        await asyncio.sleep(0.2)
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await ClamAVScanner(
            unix_socket=None, host="127.0.0.1", port=port, timeout_seconds=0.02
        ).scan(b"test")
        assert result.available is False and result.clean is None
    finally:
        server.close()
        await server.wait_closed()


def test_clamav_tcp_adapter_rejects_public_hosts():
    from app.aisl.file_security import ClamAVScanner

    with pytest.raises(ValueError):
        ClamAVScanner(unix_socket=None, host="8.8.8.8")


@pytest.mark.asyncio
async def test_antivirus_positive_malware_verdict_blocks_even_if_type_is_allowed():
    result = await FileSecurityScanner(
        antivirus=AV(
            AntivirusResult(
                True, False, signature="Eicar-Test-Signature", reason_code="clamav_found"
            )
        )
    ).inspect("image.png", png())
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert result.outcome == "BLOCK"


@pytest.mark.asyncio
async def test_tar_archive_executable_and_traversal_members_are_detected():
    import tarfile

    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        import tarfile as tf

        for name, data in (("../escape.txt", b"bad"), ("payload.sh", b"#!/bin/sh\necho bad")):
            info = tf.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    result = await FileSecurityScanner(antivirus=AV()).inspect("payload.tar", output.getvalue())
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "archive_path_traversal_or_symlink" in result.findings
    assert "archive_contains_executable_or_script" in result.findings
