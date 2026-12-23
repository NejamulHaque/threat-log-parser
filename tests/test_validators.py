"""Tests for advanced upload security validation."""

import io

import pytest

from src.security.validators import (
    UploadValidationError,
    UploadValidator,
    ValidatedUpload,
)

SAMPLE_LOG = (
    b'192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /home HTTP/1.1" 200 100\n'
)


def validate(filename, content):
    return UploadValidator.validate(
        filename,
        io.BytesIO(content),
    )


def assert_rejected(filename, content, code):

    with pytest.raises(UploadValidationError) as error:
        validate(filename, content)

    assert error.value.code == code


# ============================================================
# VALID FILES
# ============================================================


@pytest.mark.parametrize(
    "filename",
    [
        "access.log",
        "access.txt",
        "access.json",
        "access.jsonl",
        "ACCESS.LOG",
    ],
)
def test_allowed_extensions(filename):

    result = validate(filename, SAMPLE_LOG)

    assert isinstance(result, ValidatedUpload)

    assert result.size_bytes == len(SAMPLE_LOG)


def test_valid_log_file():

    result = validate("access.log", SAMPLE_LOG)

    assert result.filename == "access.log"

    assert result.extension == ".log"

    assert result.line_count == 1

    assert result.encoding == "utf-8"


def test_valid_json_log():

    content = b'{"ip":"192.0.2.10","method":"GET","path":"/home","status":200}\n'

    result = validate("access.jsonl", content)

    assert result.line_count == 1


def test_unicode_text():

    content = "Valid log message: नमस्ते".encode()

    result = validate("unicode.log", content)

    assert result.size_bytes == len(content)


def test_utf8_bom():

    result = validate(
        "access.log",
        b"\xef\xbb\xbf" + SAMPLE_LOG,
    )

    assert result.line_count == 1


def test_windows_line_endings():

    result = validate(
        "access.log",
        b"line one\r\nline two\r\n",
    )

    assert result.line_count == 2


def test_stream_position_restored():

    stream = io.BytesIO(SAMPLE_LOG)

    UploadValidator.validate("access.log", stream)

    assert stream.tell() == 0

    assert stream.read() == SAMPLE_LOG


# ============================================================
# FILENAME SECURITY
# ============================================================


@pytest.mark.parametrize(
    "filename",
    [
        "payload.exe",
        "payload.php",
        "payload.sh",
        "payload.zip",
        "payload.html",
        "payload.py",
        "access",
    ],
)
def test_invalid_extension(filename):

    assert_rejected(
        filename,
        SAMPLE_LOG,
        "INVALID_EXTENSION",
    )


@pytest.mark.parametrize(
    "filename",
    [
        "../access.log",
        "../../access.log",
        "/tmp/access.log",
        "folder/access.log",
        "folder\\access.log",
        ".hidden.log",
        "access\x00.log",
        "access\n.log",
    ],
)
def test_unsafe_filename(filename):

    assert_rejected(
        filename,
        SAMPLE_LOG,
        "UNSAFE_FILENAME",
    )


def test_empty_filename():

    assert_rejected(
        "",
        SAMPLE_LOG,
        "INVALID_FILENAME",
    )


def test_long_filename():

    assert_rejected(
        "a" * 129 + ".log",
        SAMPLE_LOG,
        "FILENAME_TOO_LONG",
    )


def test_filename_normalization():

    result = validate(
        "server access.log",
        SAMPLE_LOG,
    )

    assert result.filename == "server_access.log"


# ============================================================
# SIZE VALIDATION
# ============================================================


def test_empty_file():

    assert_rejected(
        "empty.log",
        b"",
        "EMPTY_FILE",
    )


def test_whitespace_only_file():

    assert_rejected(
        "empty.log",
        b" \n\t\r\n",
        "EMPTY_FILE",
    )


def test_oversized_file():

    content = b"a" * (UploadValidator.MAX_FILE_SIZE + 1)

    assert_rejected(
        "large.log",
        content,
        "FILE_TOO_LARGE",
    )


def test_exact_size_limit():

    UploadValidator.validate_size(UploadValidator.MAX_FILE_SIZE)


# ============================================================
# CONTENT VALIDATION
# ============================================================


@pytest.mark.parametrize(
    "signature",
    [
        b"MZ",
        b"\x7fELF",
        b"PK\x03\x04",
        b"\x1f\x8b",
        b"%PDF-",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"\xcf\xfa\xed\xfe",
    ],
)
def test_blocked_file_signature(signature):

    assert_rejected(
        "disguised.log",
        signature + b"synthetic content",
        "BLOCKED_FILE_SIGNATURE",
    )


def test_null_bytes():

    assert_rejected(
        "binary.log",
        b"sample\x00content",
        "BINARY_CONTENT",
    )


def test_invalid_utf8():

    assert_rejected(
        "invalid.log",
        b"sample\xff\xfe",
        "INVALID_ENCODING",
    )


@pytest.mark.parametrize(
    "character",
    [b"\x01", b"\x07", b"\x1b", b"\x7f"],
)
def test_invalid_control_characters(character):

    assert_rejected(
        "invalid.log",
        b"sample" + character,
        "INVALID_CONTROL_CHARACTER",
    )


# ============================================================
# RESOURCE PROTECTION
# ============================================================


def test_excessive_line_length():

    content = b"a" * (UploadValidator.MAX_LINE_LENGTH + 1)

    assert_rejected(
        "long.log",
        content,
        "LINE_TOO_LONG",
    )


def test_exact_line_length():

    content = b"a" * UploadValidator.MAX_LINE_LENGTH

    result = validate("access.log", content)

    assert result.line_count == 1


def test_excessive_line_count():

    content = b"x\n" * (UploadValidator.MAX_LOG_LINES + 1)

    assert_rejected(
        "large.log",
        content,
        "TOO_MANY_LINES",
    )


def test_multiple_log_lines():

    result = validate(
        "access.log",
        SAMPLE_LOG * 10,
    )

    assert result.line_count == 10


# ============================================================
# SECURITY LOG CONTENT PRESERVATION
# ============================================================


def test_suspicious_log_content_is_preserved():

    content = (
        b"192.0.2.10 - - "
        b"[01/Jan/2026:10:00:00 +0000] "
        b'"GET /?q=<script>alert(1)</script> '
        b'HTTP/1.1" 403 100\n'
    )

    result = validate("attack.log", content)

    assert result.line_count == 1


def test_sql_injection_log_is_preserved():

    content = (
        b"192.0.2.10 - - "
        b"[01/Jan/2026:10:00:00 +0000] "
        b'"GET /?id=1%20OR%201=1 '
        b'HTTP/1.1" 403 100\n'
    )

    result = validate("attack.log", content)

    assert result.line_count == 1


def test_rejected_stream_position_restored():

    stream = io.BytesIO(b"invalid\x00content")

    with pytest.raises(UploadValidationError):
        UploadValidator.validate(
            "access.log",
            stream,
        )

    assert stream.tell() == 0
