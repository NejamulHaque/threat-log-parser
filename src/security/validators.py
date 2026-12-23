"""
ThreatLog SOC Platform
Advanced File Upload Validation

Author: Nejamul Haque
Portfolio: https://nejamulhaque.vercel.app
Version: 2.0.0
Stage: 7.5.1
"""

from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, ClassVar

from werkzeug.utils import secure_filename


class UploadValidationError(ValueError):
    """Raised when an uploaded file violates security policy."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ValidatedUpload:
    """Validated upload metadata."""

    filename: str
    extension: str
    size_bytes: int
    line_count: int
    encoding: str = "utf-8"


class UploadValidator:
    """Validate uploaded security log files."""

    MAX_FILE_SIZE = 5 * 1024 * 1024
    MAX_FILENAME_LENGTH = 128
    MAX_LINE_LENGTH = 65536
    MAX_LOG_LINES = 100000

    ALLOWED_EXTENSIONS = frozenset({".log", ".txt", ".json", ".jsonl"})

    BLOCKED_SIGNATURES: ClassVar[dict[bytes, str]] = {
        b"MZ": "Windows executable",
        b"\x7fELF": "ELF executable",
        b"PK\x03\x04": "ZIP archive",
        b"PK\x05\x06": "ZIP archive",
        b"PK\x07\x08": "ZIP archive",
        b"\x1f\x8b": "GZIP archive",
        b"Rar!\x1a\x07": "RAR archive",
        b"7z\xbc\xaf\x27\x1c": "7-Zip archive",
        b"%PDF-": "PDF document",
        b"\x89PNG\r\n\x1a\n": "PNG image",
        b"\xff\xd8\xff": "JPEG image",
        b"GIF87a": "GIF image",
        b"GIF89a": "GIF image",
        b"\xfe\xed\xfa\xce": "Mach-O executable",
        b"\xfe\xed\xfa\xcf": "Mach-O executable",
        b"\xce\xfa\xed\xfe": "Mach-O executable",
        b"\xcf\xfa\xed\xfe": "Mach-O executable",
    }

    @classmethod
    def validate_filename(cls, filename: str) -> str:
        """Validate and normalize an uploaded filename."""

        if not isinstance(filename, str) or not filename.strip():
            raise UploadValidationError(
                "A valid filename is required.",
                "INVALID_FILENAME",
            )

        if len(filename) > cls.MAX_FILENAME_LENGTH:
            raise UploadValidationError(
                "Filename exceeds the allowed length.",
                "FILENAME_TOO_LONG",
            )

        if (
            "/" in filename
            or "\\" in filename
            or filename.startswith(".")
            or any(not char.isprintable() for char in filename)
        ):
            raise UploadValidationError(
                "Unsafe filename detected.",
                "UNSAFE_FILENAME",
            )

        safe_name = secure_filename(filename)

        if not safe_name:
            raise UploadValidationError(
                "Filename could not be normalized.",
                "INVALID_FILENAME",
            )

        extension = Path(safe_name).suffix.lower()

        if extension not in cls.ALLOWED_EXTENSIONS:
            raise UploadValidationError(
                "Unsupported file extension.",
                "INVALID_EXTENSION",
            )

        return safe_name

    @classmethod
    def validate_size(cls, size: int) -> None:
        """Enforce upload size restrictions."""

        if size <= 0:
            raise UploadValidationError(
                "Empty files are not allowed.",
                "EMPTY_FILE",
            )

        if size > cls.MAX_FILE_SIZE:
            raise UploadValidationError(
                "File exceeds the maximum allowed size.",
                "FILE_TOO_LARGE",
            )

    @classmethod
    def validate_signature(cls, content: bytes) -> None:
        """Reject recognized non-log file signatures."""

        for signature in cls.BLOCKED_SIGNATURES:
            if content.startswith(signature):
                raise UploadValidationError(
                    "Unsupported binary or archive content.",
                    "BLOCKED_FILE_SIGNATURE",
                )

    @staticmethod
    def validate_encoding(content: bytes) -> str:
        """Require valid UTF-8 text."""

        if b"\x00" in content:
            raise UploadValidationError(
                "Null bytes are not allowed.",
                "BINARY_CONTENT",
            )

        try:
            return content.decode("utf-8-sig")

        except UnicodeDecodeError as error:
            raise UploadValidationError(
                "File must contain valid UTF-8 text.",
                "INVALID_ENCODING",
            ) from error

    @staticmethod
    def validate_control_characters(text: str) -> None:
        """Reject unexpected ASCII control characters."""

        allowed = {"\n", "\r", "\t"}

        for character in text:
            codepoint = ord(character)

            if (codepoint < 32 or 127 <= codepoint <= 159) and character not in allowed:
                raise UploadValidationError(
                    "Unexpected control characters detected.",
                    "INVALID_CONTROL_CHARACTER",
                )

    @classmethod
    def validate_lines(cls, content: bytes) -> int:
        """Enforce line length and total line count."""

        lines = content.split(b"\n")

        if lines and lines[-1] == b"":
            lines.pop()

        if len(lines) > cls.MAX_LOG_LINES:
            raise UploadValidationError(
                "File contains too many log lines.",
                "TOO_MANY_LINES",
            )

        for line in lines:
            if len(line) > cls.MAX_LINE_LENGTH:
                raise UploadValidationError(
                    "A log line exceeds the allowed length.",
                    "LINE_TOO_LONG",
                )

        return len(lines)

    @classmethod
    def validate(
        cls,
        filename: str,
        stream: BinaryIO,
    ) -> ValidatedUpload:
        """Validate an upload and restore its stream position."""

        safe_name = cls.validate_filename(filename)

        try:
            stream.seek(0)

            content = stream.read(cls.MAX_FILE_SIZE + 1)

        except (OSError, ValueError) as error:
            raise UploadValidationError(
                "Unable to read uploaded file.",
                "FILE_READ_ERROR",
            ) from error

        finally:
            try:
                stream.seek(0)

            except (OSError, ValueError) as error:
                raise UploadValidationError(
                    "Unable to reset uploaded file.",
                    "FILE_READ_ERROR",
                ) from error

        if not isinstance(content, bytes):
            raise UploadValidationError(
                "Invalid upload stream.",
                "INVALID_STREAM",
            )

        cls.validate_size(len(content))

        cls.validate_signature(content)

        text = cls.validate_encoding(content)

        cls.validate_control_characters(text)

        if not text.strip():
            raise UploadValidationError(
                "File contains no log content.",
                "EMPTY_FILE",
            )

        line_count = cls.validate_lines(content)

        return ValidatedUpload(
            filename=safe_name,
            extension=Path(safe_name).suffix.lower(),
            size_bytes=len(content),
            line_count=line_count,
        )
