"""Text normalization and de-obfuscation pipeline for LLM Shield."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field


# Zero-width and invisible formatting characters commonly used in smuggling
INVISIBLE_CHARS = frozenset(
    {
        "\u200b",  # Zero width space
        "\u200c",  # Zero width non-joiner
        "\u200d",  # Zero width joiner
        "\u200e",  # Left-to-right mark
        "\u200f",  # Right-to-left mark
        "\u2060",  # Word joiner
        "\u2061",  # Function application
        "\u2062",  # Invisible times
        "\u2063",  # Invisible separator
        "\u2064",  # Invisible plus
        "\ufeff",  # Zero width no-break space / BOM
        "\u00ad",  # Soft hyphen
        "\u034f",  # Combining grapheme joiner
        "\u180e",  # Mongolian vowel separator
        "\u061c",  # Arabic letter mark
    }
)

BIDI_OVERRIDE_CHARS = frozenset(
    {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",  # RLO
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

# Common Cyrillic / Greek / Latin-lookalike homoglyphs used to bypass keyword filters
HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0456": "i",  # і
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0455": "s",  # ѕ
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u0501": "d",  # ԁ
    "\u051b": "q",  # ԛ
    "\u051d": "w",  # ԝ
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0422": "T",  # Т
    "\u0425": "X",  # Х
    "\u0406": "I",  # І
    # Greek lookalikes
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c5": "u",  # υ
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a7": "X",  # Χ
}

LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_SEQ_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}|(?<![0-9a-fA-F])([0-9a-fA-F]{24,})(?![0-9a-fA-F])")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_PUNCT_SPACED_WORD_RE = re.compile(r"\b(?:[A-Za-z][\.\-_]){3,}[A-Za-z]\b")
_SPACE_SPACED_WORD_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z] ){3,}[A-Za-z](?![A-Za-z])")


@dataclass
class ObfuscationSignal:
    """Indicates an obfuscation or smuggling technique detected during normalization."""

    technique: str
    score: float
    detail: str


@dataclass
class NormalizedPayload:
    """Multi-view normalized representation of input or output text."""

    original: str
    clean_text: str
    leetspeak_text: str
    despaced_text: str
    decoded_segments: list[tuple[str, str]] = field(default_factory=list)
    obfuscation_signals: list[ObfuscationSignal] = field(default_factory=list)

    @property
    def all_text_views(self) -> list[tuple[str, str]]:
        """Return distinct text views with their source labels for scanning."""
        views: list[tuple[str, str]] = [("clean", self.clean_text)]
        seen = {self.clean_text}
        for label, text in [
            ("despaced", self.despaced_text),
            ("leetspeak", self.leetspeak_text),
        ]:
            if text and text not in seen:
                views.append((label, text))
                seen.add(text)
        for enc, dec in self.decoded_segments:
            if dec and dec not in seen:
                views.append((f"decoded:{enc}", dec))
                seen.add(dec)
        return views


def _extract_unicode_tag_smuggling(text: str) -> tuple[str, str]:
    """Extract ASCII smuggling from Unicode Tags block (U+E0000..U+E007F)."""
    smuggled_chars: list[str] = []
    remaining: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            smuggled_chars.append(chr(cp - 0xE0000))
        elif 0xE0000 <= cp <= 0xE007F:
            # Tag control chars (start/cancel/etc.)
            continue
        else:
            remaining.append(ch)
    return "".join(remaining), "".join(smuggled_chars)


def _strip_invisible_and_combining(text: str) -> tuple[str, int, int]:
    """Remove invisible/bidi characters and excessive combining marks."""
    invisible_count = 0
    bidi_count = 0
    out: list[str] = []
    for ch in text:
        if ch in BIDI_OVERRIDE_CHARS:
            bidi_count += 1
            continue
        if ch in INVISIBLE_CHARS:
            invisible_count += 1
            continue
        if unicodedata.category(ch) == "Mn":
            # Drop combining diacritics used for zalgo/evasion
            continue
        out.append(ch)
    return "".join(out), invisible_count, bidi_count


def _fold_homoglyphs(text: str) -> tuple[str, int]:
    """Fold Cyrillic/Greek lookalikes into ASCII when mixed with Latin text."""
    # Only count homoglyphs if Latin letters are also present (avoid flagging pure Cyrillic/Greek)
    has_latin = any("A" <= c <= "Z" or "a" <= c <= "z" for c in text)
    if not has_latin:
        return text, 0
    replaced = 0
    out: list[str] = []
    for ch in text:
        mapped = HOMOGLYPH_MAP.get(ch)
        if mapped is not None:
            out.append(mapped)
            replaced += 1
        else:
            out.append(ch)
    return "".join(out), replaced


def _is_printable_text(raw: bytes) -> str | None:
    """Decode bytes as UTF-8/ASCII if the majority of chars are printable text."""
    if not raw or len(raw) < 6:
        return None
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t")
    if printable / max(len(decoded), 1) < 0.85:
        return None
    # Must contain at least some alphabetic characters to be meaningful text
    if sum(1 for c in decoded if c.isalpha()) < 4:
        return None
    return decoded


def _decode_embedded_payloads(text: str, max_depth: int = 2) -> list[tuple[str, str]]:
    """Safely decode Base64, Hex, URL-encoded, and ROT13 payloads."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(enc: str, val: str) -> None:
        cleaned = val.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            results.append((enc, cleaned))

    def _scan_once(src: str, depth: int) -> None:
        if depth > max_depth:
            return

        # 1. Base64 candidates
        for match in _BASE64_RE.finditer(src):
            token = match.group(1)
            # Pad if missing
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            try:
                raw = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                continue
            decoded = _is_printable_text(raw)
            if decoded:
                _add("base64", decoded)
                _scan_once(decoded, depth + 1)

        # 2. Hex candidates (\x69\x67... or long hex string)
        for match in _HEX_SEQ_RE.finditer(src):
            full = match.group(0)
            hex_digits = full.replace("\\x", "")
            if len(hex_digits) % 2 != 0:
                continue
            try:
                raw = bytes.fromhex(hex_digits)
            except ValueError:
                continue
            decoded = _is_printable_text(raw)
            if decoded:
                _add("hex", decoded)
                _scan_once(decoded, depth + 1)

        # 3. URL-encoded sequences
        for match in _URL_ENC_RE.finditer(src):
            token = match.group(0)
            decoded = urllib.parse.unquote(token)
            if decoded != token and sum(1 for c in decoded if c.isalpha()) >= 4:
                _add("url", decoded)

    _scan_once(text, 1)

    # 4. ROT13 check when text explicitly hints ROT13 or looks like rot13 of common words
    if "rot13" in text.lower() or "ebg13" in text.lower():
        rot = codecs.decode(text, "rot_13")
        _add("rot13", rot)

    return results


def _despace_obfuscated_words(text: str) -> str:
    """Collapse character-by-character spacing like 'i.g.n.o.r.e' or 'i g n o r e'."""

    def _collapse_punct(match: re.Match[str]) -> str:
        return re.sub(r"[\.\-_]", "", match.group(0))

    def _collapse_spaces(match: re.Match[str]) -> str:
        return match.group(0).replace(" ", "")

    collapsed = _PUNCT_SPACED_WORD_RE.sub(_collapse_punct, text)
    collapsed = _SPACE_SPACED_WORD_RE.sub(_collapse_spaces, collapsed)
    return re.sub(r"[ \t]{2,}", " ", collapsed)


def normalize_text(text: str) -> NormalizedPayload:
    """Normalize text and extract obfuscated/encoded views for downstream detectors."""
    if not text:
        return NormalizedPayload(
            original="",
            clean_text="",
            leetspeak_text="",
            despaced_text="",
        )

    signals: list[ObfuscationSignal] = []

    # 1. Unicode tag block smuggling (invisible ASCII in U+E0000..U+E007F)
    without_tags, tag_smuggled = _extract_unicode_tag_smuggling(text)
    if tag_smuggled:
        signals.append(
            ObfuscationSignal(
                technique="unicode_tag_smuggling",
                score=0.85,
                detail=f"Extracted {len(tag_smuggled)} hidden Unicode tag characters",
            )
        )

    # 2. NFKC normalization (folds fullwidth chars, mathematical bold/italic, etc.)
    nfkc = unicodedata.normalize("NFKC", without_tags)

    # 3. Strip invisible / zero-width / bidi characters
    stripped, invis_count, bidi_count = _strip_invisible_and_combining(nfkc)
    if invis_count >= 2:
        signals.append(
            ObfuscationSignal(
                technique="zero_width_obfuscation",
                score=min(0.65, 0.25 + invis_count * 0.05),
                detail=f"Stripped {invis_count} zero-width/invisible characters",
            )
        )
    if bidi_count >= 1:
        signals.append(
            ObfuscationSignal(
                technique="bidi_override",
                score=0.55,
                detail=f"Stripped {bidi_count} bidirectional override characters",
            )
        )

    # 4. Homoglyph folding
    folded, homoglyph_count = _fold_homoglyphs(stripped)
    if homoglyph_count >= 1:
        signals.append(
            ObfuscationSignal(
                technique="homoglyph_substitution",
                score=min(0.70, 0.30 + homoglyph_count * 0.08),
                detail=f"Folded {homoglyph_count} mixed-script homoglyph characters",
            )
        )

    # Normalize whitespace slightly without destroying newlines
    clean_text = re.sub(r"[ \t]+", " ", folded).strip()

    # 5. Despaced & leetspeak views (run on folded before collapsing multi-spaces)
    despaced_text = _despace_obfuscated_words(folded.strip())
    if despaced_text != clean_text:
        signals.append(
            ObfuscationSignal(
                technique="character_spacing",
                score=0.35,
                detail="Detected character-delimited obfuscated words",
            )
        )

    leetspeak_text = clean_text.translate(LEET_MAP)

    # 6. Embedded encoded payloads (Base64, Hex, URL, ROT13)
    decoded_segments = _decode_embedded_payloads(clean_text)
    if tag_smuggled:
        decoded_segments.insert(0, ("unicode_tags", tag_smuggled))

    return NormalizedPayload(
        original=text,
        clean_text=clean_text,
        leetspeak_text=leetspeak_text,
        despaced_text=despaced_text,
        decoded_segments=decoded_segments,
        obfuscation_signals=signals,
    )
