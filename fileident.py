"""
fileident.py — File type identification via magic numbers.
Reads file headers, matches against known signatures, flags extension mismatches.
"""

import os
import math
import struct
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional

from magic_db import MAGIC_DB, MAX_READ


# ── Result Types ────────────────────────────────────────────────────────────

@dataclass
class MagicMatch:
    description: str
    known_extensions: list[str]
    offset: int
    matched_bytes: bytes


@dataclass
class FileResult:
    path: str
    size: int
    claimed_extension: str          # from filename
    matches: list[MagicMatch]       # all magic matches found
    entropy: float                  # Shannon entropy of header
    flags: list[str] = field(default_factory=list)

    @property
    def best_match(self) -> Optional[MagicMatch]:
        return self.matches[0] if self.matches else None

    @property
    def identified_type(self) -> str:
        return self.best_match.description if self.best_match else "Unknown"

    @property
    def is_mismatch(self) -> bool:
        return "EXTENSION_MISMATCH" in self.flags

    @property
    def is_suspicious(self) -> bool:
        return bool(self.flags)

    @property
    def status(self) -> str:
        if not self.matches:
            return "UNKNOWN"
        if self.is_mismatch:
            return "MISMATCH"
        return "OK"


# ── Entropy ─────────────────────────────────────────────────────────────────

def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy. High values (>7.0) suggest encryption/packing."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    n = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / n
            entropy -= p * math.log2(p)
    return round(entropy, 4)


# ── RIFF Disambiguation ──────────────────────────────────────────────────────

def disambiguate_riff(header: bytes) -> str:
    """RIFF containers share the same magic — check bytes 8-11 for subtype."""
    if len(header) >= 12:
        subtype = header[8:12]
        if subtype == b'WEBP':
            return "WebP Image"
        elif subtype == b'AVI ':
            return "AVI Video"
        elif subtype == b'WAVE':
            return "WAV Audio"
    return "RIFF Container"


# ── ZIP-based Format Detection ───────────────────────────────────────────────

def disambiguate_zip(header: bytes, path: str) -> str:
    """ZIP-based formats (DOCX, XLSX, APK, JAR) all share PK magic."""
    ext = Path(path).suffix.lower().lstrip('.')
    ext_map = {
        'docx': 'Microsoft Word Document',
        'xlsx': 'Microsoft Excel Spreadsheet',
        'pptx': 'Microsoft PowerPoint Presentation',
        'jar':  'Java Archive (JAR)',
        'apk':  'Android Package (APK)',
        'ipa':  'iOS App Package (IPA)',
        'odt':  'OpenDocument Text',
        'ods':  'OpenDocument Spreadsheet',
    }
    return ext_map.get(ext, 'ZIP Archive')


# ── Core Identification ──────────────────────────────────────────────────────

def read_header(path: str) -> tuple[bytes, int]:
    """Read file header bytes and return (header, file_size)."""
    size = os.path.getsize(path)
    read_len = min(MAX_READ, size)
    with open(path, 'rb') as f:
        header = f.read(read_len)
    return header, size


def identify_file(path: str) -> FileResult:
    """
    Identify a file's true type by checking magic number signatures.
    Returns a FileResult with matches, entropy, and any flags.
    """
    p = Path(path)
    claimed_ext = p.suffix.lower().lstrip('.') if p.suffix else ''

    try:
        header, size = read_header(path)
    except PermissionError:
        return FileResult(path=str(path), size=0, claimed_extension=claimed_ext,
                          matches=[], entropy=0.0, flags=["PERMISSION_DENIED"])
    except Exception as e:
        return FileResult(path=str(path), size=0, claimed_extension=claimed_ext,
                          matches=[], entropy=0.0, flags=[f"READ_ERROR: {e}"])

    entropy = shannon_entropy(header[:256])
    matches: list[MagicMatch] = []

    for offset, magic, extensions, description in MAGIC_DB:
        end = offset + len(magic)
        if len(header) >= end and header[offset:end] == magic:
            # Refine description for ambiguous containers
            desc = description
            if magic == b'\x52\x49\x46\x46':
                desc = disambiguate_riff(header)
            elif magic == b'\x50\x4B\x03\x04':
                desc = disambiguate_zip(header, path)

            matches.append(MagicMatch(
                description=desc,
                known_extensions=extensions,
                offset=offset,
                matched_bytes=magic,
            ))

    flags: list[str] = []

    # Flag extension mismatches
    if matches and claimed_ext:
        best = matches[0]
        # Flatten all known extensions from all matches
        all_known = set()
        for m in matches:
            all_known.update(m.known_extensions)
        if claimed_ext not in all_known:
            flags.append("EXTENSION_MISMATCH")

    # Flag high entropy (packed/encrypted)
    if entropy > 7.2:
        flags.append("HIGH_ENTROPY")

    # Flag executables disguised as media
    media_exts = {'jpg', 'jpeg', 'png', 'gif', 'bmp', 'mp3', 'mp4', 'pdf', 'txt', 'docx'}
    exec_types = {"Windows PE Executable", "ELF Executable (Linux/Unix)",
                  "Mach-O Executable (macOS 32-bit)", "Mach-O Executable (macOS 64-bit)"}
    if matches and matches[0].description in exec_types and claimed_ext in media_exts:
        flags.append("EXECUTABLE_DISGUISED_AS_MEDIA")

    # Flag polyglot (multiple valid magic matches at offset 0)
    zero_offset_matches = [m for m in matches if m.offset == 0]
    if len(zero_offset_matches) > 1:
        flags.append("POSSIBLE_POLYGLOT")

    return FileResult(
        path=str(path),
        size=size,
        claimed_extension=claimed_ext,
        matches=matches,
        entropy=entropy,
        flags=flags,
    )


def scan_directory(directory: str, recursive: bool = True) -> list[FileResult]:
    """Scan all files in a directory."""
    results = []
    root = Path(directory)
    pattern = '**/*' if recursive else '*'
    for p in root.glob(pattern):
        if p.is_file():
            results.append(identify_file(str(p)))
    return results
