"""
corpus.py — data acquisition and parsing.

Voynich text: the "interlinear" word-level transcription compiled by
Claire Bowern's group (chirila/Voynich-public), which carries folio,
section, Currier-language and line metadata for every word.  The file
interleaves up to 18 transcribers per line; we pin to Takahashi ("H"),
the most complete single transcription, so lines are not duplicated.

Reference corpora cover the plausible 15th-century European candidates:
Romance, Germanic, Slavic, Hellenic, Uralic families plus Basque.  Each
source is labelled with its period; where a genuinely medieval text is
downloadable we use it (Kempis ~1420s, Froissart ~1370s, Kralická 1613,
Leizarraga 1571), otherwise the earliest robust text available.

All corpora are reduced to the solver's 26-letter alphabet.  Greek and
Cyrillic are transliterated with ONE-letter-per-letter tables — a
multi-letter romanization (theta -> "th") would smuggle fake digraph
statistics into the language model and corrupt the substitution
hypothesis being tested.
"""

from __future__ import annotations

import contextlib
import contextvars
import csv
import hashlib
import importlib.metadata
import importlib.resources
import io
import itertools
import json
import os
import pathlib
import re
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass

from .paths import default_data_dir
from .corpus_provenance import (
    CorpusSnapshot, CorpusStore, PrivateCorpusStore, RetainedVersion, MAX_RAW_BYTES,
    MAX_DERIVED_BYTES, MAX_VERSION_BYTES, canonical, digest, record,
    read_regular, member_name, manifest_records, parse_canonical,
)

DATA_DIR = default_data_dir()

VOYNICH_URL = (
    "https://raw.githubusercontent.com/chirila/Voynich-public/master/"
    "Corpora/Voynich_texts/interlinear_full_words.txt"
)
VOYNICH_FILE = "interlinear_full_words.txt"

_CLTK = "https://raw.githubusercontent.com/cltk/lat_text_latin_library/master"
_BIBLES = "https://raw.githubusercontent.com/christos-c/bible-corpus/master/bibles"
_MORPHGNT = "https://raw.githubusercontent.com/morphgnt/sblgnt/master"
_PG = "https://www.gutenberg.org/cache/epub"


@dataclass(frozen=True)
class Reference:
    key: str
    label: str          # human-readable source + period
    family: str         # language family for grouping in the UI
    urls: tuple[str, ...]
    fmt: str = "gutenberg"   # gutenberg | text | bible_xml | morphgnt
    script: str = "latin"    # latin | greek | cyrillic


_REFERENCES = [
    # ---- Italic / Romance ------------------------------------------------
    Reference(
        "latin", "Latin — De Imitatione Christi (~1420s) + De Bello Gallico",
        "Italic",
        (f"{_CLTK}/kempis/kempis1.txt", f"{_CLTK}/kempis/kempis2.txt",
         f"{_CLTK}/kempis/kempis3.txt", f"{_CLTK}/kempis/kempis4.txt",
         f"{_CLTK}/caesar/gall1.txt"),
        fmt="text",
    ),
    Reference(
        "italian", "Italian — Dante, Divina Commedia (c. 1320)", "Romance",
        (f"{_PG}/1012/pg1012.txt",),
    ),
    Reference(
        "french", "Middle French — Froissart, Chroniques (c. 1370–1400)",
        "Romance", (f"{_PG}/50356/pg50356.txt",),
    ),
    Reference(
        "spanish", "Spanish — Cervantes, Don Quijote (1605)", "Romance",
        (f"{_PG}/2000/pg2000.txt",),
    ),
    Reference(
        "portuguese", "Portuguese — Camões, Os Lusíadas (1572)", "Romance",
        (f"{_PG}/3333/pg3333.txt",),
    ),
    Reference(
        "catalan", "Catalan — La orfaneta de Menargues (19th c. literary)",
        "Romance", (f"{_PG}/75136/pg75136.txt",),
    ),
    # ---- Germanic ---------------------------------------------------------
    Reference(
        "english", "English — King James Bible (1611)", "Germanic",
        (f"{_PG}/10/pg10.txt",),
    ),
    Reference(
        "german", "German — Luther Bible tradition (16th c. base)", "Germanic",
        (f"{_BIBLES}/German.xml",), fmt="bible_xml",
    ),
    Reference(
        "dutch", "Dutch — Bible (modern translation)", "Germanic",
        (f"{_BIBLES}/Dutch.xml",), fmt="bible_xml",
    ),
    # ---- Slavic -----------------------------------------------------------
    Reference(
        "czech", "Czech — Bible kralická (1613)", "Slavic",
        (f"{_BIBLES}/Czech.xml",), fmt="bible_xml",
    ),
    Reference(
        "polish", "Polish — Mickiewicz, Pan Tadeusz (1834)", "Slavic",
        (f"{_PG}/31536/pg31536.txt",),
    ),
    Reference(
        "russian", "Russian — Synodal Bible (1876)", "Slavic",
        (f"{_BIBLES}/Russian.xml",), fmt="bible_xml", script="cyrillic",
    ),
    # ---- Hellenic ---------------------------------------------------------
    Reference(
        "greek", "Greek — Koine New Testament (Byzantine standard)", "Hellenic",
        tuple(
            f"{_MORPHGNT}/{book}-morphgnt.txt"
            for book in ("61-Mt", "62-Mk", "63-Lk", "64-Jn", "65-Ac",
                         "66-Ro", "67-1Co", "79-Heb", "87-Re")
        ),
        fmt="morphgnt", script="greek",
    ),
    # ---- Uralic -----------------------------------------------------------
    Reference(
        "hungarian", "Hungarian — Jókai, Az arany ember (1872)", "Uralic",
        (f"{_PG}/56591/pg56591.txt", f"{_PG}/56592/pg56592.txt"),
    ),
    Reference(
        "finnish", "Finnish — Kalevala (1849, archaic oral tradition)", "Uralic",
        (f"{_PG}/7000/pg7000.txt",),
    ),
    # ---- Celtic (the Italo-Celtic / Byblos-theory test bed) ---------------
    Reference(
        "welsh", "Welsh — O.M. Edwards & contemporaries (19th c. literary)",
        "Celtic",
        (f"{_PG}/3680/pg3680.txt", f"{_PG}/57981/pg57981.txt",
         f"{_PG}/67424/pg67424.txt"),
    ),
    Reference(
        "irish", "Irish — Ua Laoghaire, Niamh (Munster Irish, 1907)", "Celtic",
        (f"{_PG}/50913/pg50913.txt",),
    ),
    # ---- Germanic periphery -------------------------------------------------
    Reference(
        "icelandic", "Icelandic — 19th c. translations (closest to Old Norse)",
        "Germanic",
        (f"{_PG}/17025/pg17025.txt", f"{_PG}/16846/pg16846.txt"),
    ),
    # ---- Albanian -----------------------------------------------------------
    Reference(
        "albanian", "Albanian — Bible (Adriatic / Venetian Albania)",
        "Albanian", (f"{_BIBLES}/Albanian.xml",), fmt="bible_xml",
    ),
    # ---- Turkic / Iranian (Silk Road, Ottoman sphere) ----------------------
    Reference(
        "turkish", "Turkish — Bible (Ottoman-era contact language)",
        "Turkic", (f"{_BIBLES}/Turkish.xml",), fmt="bible_xml",
    ),
    Reference(
        "persian", "Persian — Bible (Silk Road lingua franca)",
        "Iranian", (f"{_BIBLES}/Farsi.xml",), fmt="bible_xml", script="arabic",
    ),
    # ---- Semitic (Mediterranean and Red Sea trade) -------------------------
    Reference(
        "arabic", "Arabic — Bible (Mediterranean trade lingua franca)",
        "Semitic", (f"{_BIBLES}/Arabic.xml",), fmt="bible_xml", script="arabic",
    ),
    Reference(
        "hebrew", "Hebrew — Bible (Hauer & Kondrak's top candidate)",
        "Semitic", (f"{_BIBLES}/Hebrew.xml",), fmt="bible_xml", script="hebrew",
    ),
    Reference(
        "amharic", "Amharic — Bible (Ethiopia; embassy to Rome 1441)",
        "Semitic", (f"{_BIBLES}/Amharic.xml",), fmt="bible_xml",
        script="ethiopic",
    ),
    # ---- African (Indian Ocean trade coast) --------------------------------
    Reference(
        "somali", "Somali — Bible (Mogadishu / Indian Ocean trade)",
        "Cushitic", (f"{_BIBLES}/Somali.xml",), fmt="bible_xml",
    ),
    # ---- Asian (Silk Road / Indian Ocean) ----------------------------------
    Reference(
        "hindi", "Hindi — Bible (Indo-Aryan; Indian Ocean trade)",
        "Indo-Aryan", (f"{_BIBLES}/Hindi.xml",), fmt="bible_xml",
        script="devanagari",
    ),
    Reference(
        "chinese", "Chinese — Bible as toneless pinyin syllables (Stolfi's comparison)",
        "Sinitic", (f"{_BIBLES}/Chinese.xml",), fmt="bible_xml",
        script="chinese",
    ),
    # ---- Isolate ----------------------------------------------------------
    Reference(
        "basque", "Basque — Leizarraga New Testament (1571)", "Isolate",
        (f"{_BIBLES}/Basque-NT.xml",), fmt="bible_xml",
    ),
]

REFERENCE_SOURCES: dict[str, Reference] = {r.key: r for r in _REFERENCES}

FAMILY_ORDER = [
    "Italic", "Romance", "Celtic", "Germanic", "Slavic", "Hellenic",
    "Albanian", "Uralic", "Turkic", "Iranian", "Indo-Aryan", "Semitic",
    "Cushitic", "Sinitic", "Isolate",
]


def reference_catalog() -> list[dict]:
    """References grouped by family, in display order, for the GUI."""
    groups = []
    for family in FAMILY_ORDER:
        items = [
            {"key": r.key, "label": r.label}
            for r in _REFERENCES
            if r.family == family
        ]
        if items:
            groups.append({"family": family, "items": items})
    return groups


SECTIONS = {
    "H": "Herbal",
    "S": "Stars (recipes)",
    "B": "Biological",
    "P": "Pharmaceutical",
    "C": "Cosmological",
    "T": "Text-only",
    "Z": "Zodiac",
    "A": "Astronomical",
}


class _AcquisitionBudget:
    def __init__(self):
        self.remaining = MAX_VERSION_BYTES
        self.requests = 0
        self.revisions: dict[tuple[str, str, str], str] = {}


def _catalog_bytes() -> bytes:
    raw = importlib.resources.files("voynich").joinpath("corpus-manifest.json").read_bytes()
    if len(raw) > 256 * 1024:
        raise ValueError("corpus source catalog exceeds its byte bound")
    catalog = json.loads(raw.decode("utf-8"))
    if catalog.get("schema") != "ki.voynich.corpus-catalog.v1" or catalog.get("version") != 1:
        raise ValueError("unsupported corpus source catalog")
    expected = {"voynich": [VOYNICH_URL],
                **{key: list(ref.urls) for key, ref in REFERENCE_SOURCES.items()}}
    actual = {}
    for entry in catalog.get("datasets", ()):
        key = entry.get("key")
        if key in actual:
            raise ValueError("duplicate corpus source catalog key")
        actual[key] = entry.get("urls")
    if actual != expected:
        raise ValueError("corpus source catalog differs from the installed normalization source")
    return raw


def _catalog_urls() -> set[str]:
    _catalog_bytes()
    return {VOYNICH_URL, *(url for ref in REFERENCE_SOURCES.values() for url in ref.urls)}


def _public_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.username is not None
            or parsed.password is not None or parsed.port is not None
            or parsed.query or parsed.fragment):
        return False
    if url in _catalog_urls():
        return True
    for original in _catalog_urls():
        source = urllib.parse.urlsplit(original)
        if source.hostname != "raw.githubusercontent.com":
            continue
        parts = source.path.strip("/").split("/")
        if len(parts) < 4:
            continue
        owner, repository, branch = parts[:3]
        if (parsed.hostname == "api.github.com" and parsed.path
                == f"/repos/{owner}/{repository}/git/ref/heads/{branch}"):
            return True
        candidate = parsed.path.strip("/").split("/")
        if (parsed.hostname == "raw.githubusercontent.com" and len(candidate) == len(parts)
                and candidate[:2] == parts[:2] and candidate[3:] == parts[3:]
                and re.fullmatch(r"[0-9a-f]{40}", candidate[2])):
            return True
    return False


def _public_response(url: str, budget: _AcquisitionBudget, *, limit: int,
                     timeout: int = 120) -> tuple[bytes, dict]:
    """Use the enrolled compiled hybrid provider before sending any HTTP bytes."""
    from .public_transport import get_public_response

    if not _public_url(url):
        raise ValueError("corpus download URL is not in the public source catalog")
    if type(timeout) is not int or not 1 <= timeout <= 120:
        raise ValueError("corpus download timeout is outside the supported bound")
    if type(limit) is not int or not 0 <= limit <= MAX_RAW_BYTES or budget.remaining < 0:
        raise ValueError("corpus acquisition byte limit is invalid")
    budget.requests += 1
    if budget.requests > 64:
        raise ValueError("corpus acquisition request count exceeds its bound")
    allowed = min(limit, budget.remaining)
    try:
        raw, metadata = get_public_response(url, timeout=timeout, limit=allowed)
    except BaseException:
        # A rejected transfer may have consumed the complete permitted response.
        # Retain that charge so callers cannot retry around the acquisition bound.
        budget.remaining -= allowed
        raise
    budget.remaining -= len(raw)
    return raw, metadata


def _fetch(url: str, timeout: int = 120) -> bytes:
    return _public_response(url, _AcquisitionBudget(), limit=MAX_RAW_BYTES,
                            timeout=timeout)[0]


def _acquire_public_source(url: str, budget: _AcquisitionBudget) -> tuple[bytes, dict]:
    if url not in _catalog_urls():
        raise ValueError("corpus source is not an enrolled public catalog entry")
    parsed = urllib.parse.urlsplit(url)
    resolved, revision, kind = url, None, "content-sha512"
    if parsed.hostname == "raw.githubusercontent.com":
        owner, repository, branch, *path = parsed.path.strip("/").split("/")
        revision_key = (owner, repository, branch)
        revision = budget.revisions.get(revision_key)
        if revision is None:
            metadata_url = f"https://api.github.com/repos/{owner}/{repository}/git/ref/heads/{branch}"
            raw, _ = _public_response(metadata_url, budget, limit=64 * 1024)
            metadata = json.loads(raw.decode("utf-8"))
            target = metadata.get("object", {})
            revision = target.get("sha")
            if (metadata.get("ref") != f"refs/heads/{branch}" or target.get("type") != "commit"
                    or not isinstance(revision, str)
                    or not re.fullmatch(r"[0-9a-f]{40}", revision)):
                raise ValueError("public corpus revision response is invalid")
            budget.revisions[revision_key] = revision
        resolved = f"https://raw.githubusercontent.com/{owner}/{repository}/{revision}/{'/'.join(path)}"
        kind = "git-commit"
    raw, response = _public_response(resolved, budget, limit=MAX_RAW_BYTES)
    return raw, {"requested_url": url, "resolved_url": resolved,
                 "upstream_revision": revision, "revision_kind": kind,
                 "response": response}


# ---- transliteration -------------------------------------------------------

# One Latin letter per Greek letter (24 letters onto 26 slots).  Eta -> h,
# theta -> q, chi -> c, psi -> y, omega -> w; the rest are conventional.
GREEK_TO_LATIN = {
    "α": "a", "β": "b", "γ": "g", "δ": "d", "ε": "e", "ζ": "z", "η": "h",
    "θ": "q", "ι": "i", "κ": "k", "λ": "l", "μ": "m", "ν": "n", "ξ": "x",
    "ο": "o", "π": "p", "ρ": "r", "σ": "s", "ς": "s", "τ": "t", "υ": "u",
    "φ": "f", "χ": "c", "ψ": "y", "ω": "w",
}

# One Latin letter per Cyrillic letter where possible.  Rare/soft letters
# are merged (yu -> u, ya -> a, shcha -> sha) and hard/soft signs dropped;
# pre-reform letters (yat, fita, izhitsa, i-decimal) fold to their modern
# equivalents.  zh -> j, ts -> c, ch -> q, sh/shch -> w, kh -> h.
CYRILLIC_TO_LATIN = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "j", "з": "z", "и": "i", "й": "i", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "h", "ц": "c", "ч": "q", "ш": "w", "щ": "w", "ъ": "",
    "ы": "y", "ь": "", "э": "e", "ю": "u", "я": "a",
    # pre-1918 orthography and Church Slavonic extras
    "ѣ": "e", "і": "i", "ѳ": "f", "ѵ": "i", "ѕ": "z", "є": "e",
    "ѫ": "u", "ѭ": "u", "ѧ": "a", "ѩ": "a",
}

# One Latin letter per Arabic letter where possible; emphatic consonants
# merge with their plain counterparts (s./s, t./t, d./d, z./dh/z) and the
# Persian additions (pe/che/zhe/gaf) are included.  kh -> x, sh -> w,
# ghayn -> g, 'ayn -> e, qaf -> q.  Harakat are combining marks and are
# stripped automatically.
ARABIC_TO_LATIN = {
    "ا": "a", "أ": "a", "إ": "a", "آ": "a", "ء": "", "ؤ": "u", "ئ": "i",
    "ب": "b", "ت": "t", "ث": "c", "ج": "j", "ح": "h", "خ": "x",
    "د": "d", "ذ": "z", "ر": "r", "ز": "z", "س": "s", "ش": "w",
    "ص": "s", "ض": "d", "ط": "t", "ظ": "z", "ع": "e", "غ": "g",
    "ف": "f", "ق": "q", "ك": "k", "ل": "l", "م": "m", "ن": "n",
    "ه": "h", "ة": "t", "و": "u", "ي": "i", "ى": "a", "ـ": "",
    # Persian
    "پ": "p", "چ": "c", "ژ": "j", "گ": "g", "ک": "k", "ی": "i",
}

# One Latin letter per Hebrew letter (final forms folded); niqqud are
# combining marks and are stripped automatically.  het -> x, tsadi -> c,
# shin -> w, ayin -> e, vav -> u, yod -> i.
HEBREW_TO_LATIN = {
    "א": "a", "ב": "b", "ג": "g", "ד": "d", "ה": "h", "ו": "u",
    "ז": "z", "ח": "x", "ט": "t", "י": "i", "כ": "k", "ך": "k",
    "ל": "l", "מ": "m", "ם": "m", "נ": "n", "ן": "n", "ס": "s",
    "ע": "e", "פ": "p", "ף": "p", "צ": "c", "ץ": "c", "ק": "q",
    "ר": "r", "ש": "w", "ת": "t", "־": " ",
}

# Latin-script letters that NFKD does not decompose to ASCII.
_LATIN_FOLDS = {
    "ß": "ss", "æ": "ae", "œ": "oe", "ł": "l", "ø": "o", "đ": "d",
    "þ": "t", "ð": "d", "ŋ": "n", "ı": "i",
}

# Devanagari dependent vowel signs (which REPLACE the consonant's
# inherent 'a') and other signs, by the last word of the Unicode name.
_DEVANAGARI_VOWEL_SIGNS = {
    "AA": "a", "I": "i", "II": "i", "U": "u", "UU": "u", "E": "e",
    "AI": "ai", "O": "o", "AU": "au", "R": "r", "RR": "r", "L": "l",
}


def _name_syllable(ch: str, prefix: str) -> str | None:
    """Romanization embedded in a Unicode character name, e.g.
    'ETHIOPIC SYLLABLE QA' -> 'qa'.  Only the last word of the name is
    the syllable — earlier words are phonetic qualifiers ('ETHIOPIC
    SYLLABLE GLOTTAL A' is just 'a')."""
    name = unicodedata.name(ch, "")
    if name.startswith(prefix):
        tail = name[len(prefix):].strip().lower().split()[-1]
        return re.sub(r"[^a-z]", "", tail)
    return None


def _transliterate_ethiopic(text: str) -> str:
    """Ethiopic fidel -> Latin CV syllables via Unicode names (the names
    carry the standard romanization)."""
    out = []
    cache: dict[str, str] = {}
    for ch in text:
        mapped = cache.get(ch)
        if mapped is None:
            syl = _name_syllable(ch, "ETHIOPIC SYLLABLE")
            if syl is not None:
                mapped = syl
            elif ch.isspace() or unicodedata.category(ch).startswith("P"):
                mapped = " "
            else:
                mapped = " "
            cache[ch] = mapped
        out.append(mapped)
    return "".join(out)


def _transliterate_devanagari(text: str) -> str:
    """Devanagari -> Latin via Unicode names, handling the abugida's
    inherent vowel: consonants carry 'a', dependent vowel signs replace
    it, virama deletes it."""
    out: list[str] = []

    def drop_inherent_a() -> None:
        if out and out[-1].endswith("a") and len(out[-1]) > 1:
            out[-1] = out[-1][:-1]

    for ch in text:
        name = unicodedata.name(ch, "")
        if name.startswith("DEVANAGARI LETTER "):
            tail = name[len("DEVANAGARI LETTER "):].strip().lower()
            tail = re.sub(r"[^a-z]", "", tail)
            # Consonant names have no vowel ending in the name itself
            # (KA includes the inherent a already); independent vowels
            # (A, AA, I, ...) come through as-is.
            out.append(tail)
        elif name.startswith("DEVANAGARI VOWEL SIGN "):
            sign = name[len("DEVANAGARI VOWEL SIGN "):].strip()
            drop_inherent_a()
            out.append(_DEVANAGARI_VOWEL_SIGNS.get(
                sign, re.sub(r"[^a-z]", "", sign.lower())))
        elif name == "DEVANAGARI SIGN VIRAMA":
            drop_inherent_a()
        elif name == "DEVANAGARI SIGN ANUSVARA":
            out.append("n")
        elif name == "DEVANAGARI SIGN VISARGA":
            out.append("h")
        elif "a" <= ch.lower() <= "z":
            out.append(ch.lower())
        else:
            out.append(" ")
    return "".join(out)


def _transliterate_chinese(text: str) -> str:
    """Chinese characters -> toneless pinyin syllables, one syllable per
    'word' (Stolfi's comparison of Voynichese word grammar to Mandarin
    syllable structure operates at exactly this level)."""
    try:
        from pypinyin import lazy_pinyin
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "the Chinese reference needs the 'pypinyin' package "
            "(pip install pypinyin)"
        ) from exc
    return " ".join(lazy_pinyin(text))


def transliterate(text: str, script: str) -> str:
    """Map non-Latin text to the solver's Latin alphabet, one letter per
    letter where the source script allows it.  Unmapped characters
    become spaces."""
    if script == "latin":
        return text
    if script == "chinese":
        return _transliterate_chinese(text)
    if script == "ethiopic":
        return _transliterate_ethiopic(text)
    if script == "devanagari":
        return _transliterate_devanagari(text)
    table = {
        "greek": GREEK_TO_LATIN,
        "cyrillic": CYRILLIC_TO_LATIN,
        "arabic": ARABIC_TO_LATIN,
        "hebrew": HEBREW_TO_LATIN,
    }[script]
    # NFD strips Greek tonos/polytonic accents and Cyrillic stress marks
    # into combining characters, which the loop below skips.
    decomposed = unicodedata.normalize("NFD", text.lower())
    out = []
    for ch in decomposed:
        if unicodedata.combining(ch):
            continue
        mapped = table.get(ch)
        if mapped is not None:
            out.append(mapped)
        elif ch.isspace():
            out.append(" ")
        elif "a" <= ch <= "z":
            out.append(ch)  # already-Latin passages (titles, numbers context)
        else:
            out.append(" ")
    return "".join(out)


# ---- cleaning ---------------------------------------------------------------

def _strip_gutenberg(raw: str) -> str:
    start = re.search(r"\*\*\* START OF.*?\*\*\*", raw)
    if start:
        raw = raw[start.end():]
    end = re.search(r"\*\*\* END OF.*?\*\*\*", raw)
    if end:
        raw = raw[: end.start()]
    return raw


def _extract_bible_xml(raw: str) -> str:
    """Verse text from a bible-corpus XML file."""
    return " ".join(re.findall(r"<seg[^>]*>([^<]+)</seg>", raw))


def _extract_morphgnt(raw: str) -> str:
    """Word forms (column 5: punctuation-stripped) from MorphGNT files."""
    words = []
    for line in raw.splitlines():
        cols = line.split()
        if len(cols) >= 7:
            words.append(cols[4])
    return " ".join(words)


def clean_reference_text(raw: str, script: str = "latin") -> str:
    """Strip Gutenberg boilerplate, transliterate if needed, fold accents
    to ASCII, keep a-z and word boundaries."""
    raw = _strip_gutenberg(raw)
    raw = transliterate(raw, script)
    for src, dst in _LATIN_FOLDS.items():
        raw = raw.replace(src, dst).replace(src.upper(), dst.upper())
    raw = unicodedata.normalize("NFKD", raw)
    raw = raw.encode("ascii", "ignore").decode("ascii").lower()
    raw = re.sub(r"[^a-z]+", " ", raw)
    return re.sub(r"\s+", " ", raw).strip()


def _clean_source(raw: str, ref: Reference) -> str:
    if ref.fmt == "bible_xml":
        raw = _extract_bible_xml(raw)
    elif ref.fmt == "morphgnt":
        raw = _extract_morphgnt(raw)
    elif ref.fmt == "gutenberg":
        raw = _strip_gutenberg(raw)
    return clean_reference_text(raw, ref.script)


# ---- immutable acquisition and selection ----------------------------------

_SNAPSHOT: contextvars.ContextVar[CorpusSnapshot | None] = contextvars.ContextVar(
    "voynich_corpus_snapshot", default=None)


def _store() -> CorpusStore:
    return CorpusStore(DATA_DIR)


def _private_store() -> PrivateCorpusStore:
    return PrivateCorpusStore(DATA_DIR)


def _selected(key: str, *, metadata_only: bool = False) -> RetainedVersion | None:
    private = _private_store().selected(key, metadata_only=metadata_only)
    return private if private is not None else _store().selected(key, metadata_only=metadata_only)


def _frozen_selection(key: str) -> dict | None:
    private = _private_store()._selection(key)
    if private is not None:
        return {"private": True, "selection": private}
    public = _store()._selection(key)
    return None if public is None else {"private": False, "selection": public}


def _known_key(key: str) -> None:
    if key != "voynich" and key not in REFERENCE_SOURCES:
        raise ValueError(f"unknown corpus dataset: {key}")


def _normalization(key: str, operation: str) -> tuple[dict, dict[str, bytes]]:
    _known_key(key)
    resources = importlib.resources.files("voynich")
    source = resources.joinpath("corpus.py").read_bytes()
    helper = resources.joinpath("corpus_provenance.py").read_bytes()
    if len(source) > 512 * 1024 or len(helper) > 512 * 1024:
        raise ValueError("normalization source exceeds its byte bound")
    # Retain the exact applied transliteration tables, cleaning and parser source.
    first = source.index(b"\n# ---- transliteration") + 1
    last = source.index(b"\n# ---- immutable acquisition", first) + 1
    parser = source.index(b"\n# ---- Voynich parsing") + 1
    transformation_source = source[first:last] + b"\n" + source[parser:]
    members = {"normalization/corpus.py": transformation_source,
               "normalization/corpus_provenance.py": helper,
               "normalization/corpus-manifest.json": _catalog_bytes()}
    config = ({"format": "interlinear-tsv", "script": "eva", "transcriber": "H",
               "language": "all", "section": None, "encoding": "utf-8",
               "decode_errors": "strict", "word_filter": "^[a-z]+$"}
              if key == "voynich" else
              {"format": REFERENCE_SOURCES[key].fmt, "script": REFERENCE_SOURCES[key].script,
               "encoding": "utf-8", "decode_errors": "replace",
               "join": "single-space", "alphabet": "a-z"})
    config["source_normalization"] = ("unobserved-retained-derived"
                                    if operation == "retain-derived" else "recorded")
    dependencies = []
    if key != "voynich" and REFERENCE_SOURCES[key].script == "chinese" and operation == "normalize":
        distribution = importlib.metadata.distribution("pypinyin")
        retained = []
        total = 0
        for item in sorted(distribution.files or (), key=str):
            name = str(item).replace("\\", "/")
            if not name.startswith("pypinyin/") or name.endswith((".pyc", ".pyo")):
                continue
            if "/__pycache__/" in name or name.endswith("/"):
                continue
            member_name(name)
            path = pathlib.Path(distribution.locate_file(item))
            if path.is_dir():
                continue
            raw = read_regular(path, MAX_RAW_BYTES)
            total += len(raw)
            if len(retained) >= 512 or total > 64 * 1024 * 1024:
                raise ValueError("pypinyin normalization source exceeds its byte bound")
            member = "normalization/dependencies/" + name
            members[member] = raw
            retained.append(record(member, raw))
        if not retained:
            raise RuntimeError("pypinyin normalization source identity is unavailable")
        dependencies.append({"name": "pypinyin", "version": distribution.version, "files": retained})
    identity = {"schema": "ki.voynich.normalization.v1", "version": 1,
                "operation": operation, "config": config,
                "runtime": {"python_implementation": sys.implementation.name,
                            "python_version": list(sys.version_info[:3]),
                            "unicode_version": unicodedata.unidata_version},
                "sources": [record(name, members[name]) for name in
                            ("normalization/corpus.py", "normalization/corpus_provenance.py",
                             "normalization/corpus-manifest.json")],
                "dependencies": dependencies}
    return identity, members


def _lines_bytes(lines: list["VoynichLine"]) -> bytes:
    return canonical({"schema": "ki.voynich.parsed-lines.v1", "version": 1, "lines": [
        {"folio": line.folio, "line_number": line.line_number, "section": line.section,
         "language": line.language, "words": list(line.words)} for line in lines]})


def _create_version(key: str, sources: list[tuple[bytes, dict]], *,
                    source_mode: str, already_normalized: bool = False) -> RetainedVersion:
    _known_key(key)
    if not 1 <= len(sources) <= 32 or sum(len(raw) for raw, _ in sources) > MAX_VERSION_BYTES:
        raise ValueError("corpus source count or bytes exceed their bound")
    operation = "retain-raw" if key == "voynich" else (
        "retain-derived" if already_normalized else "normalize")
    normalization, members = _normalization(key, operation)
    acquisitions = []
    for index, (raw, metadata) in enumerate(sources):
        if len(raw) > MAX_RAW_BYTES:
            raise ValueError("corpus source exceeds the acquisition byte limit")
        name = f"raw/{index:04d}.source"
        members[name] = raw
        item = record(name, raw)
        acquisitions.append({
            "local_name": None, **metadata, "raw": item, "content_revision": "sha512:" + item["sha512"],
            # Original notices remain intact. No inferred license is asserted.
            "notice": {"scope": "complete-original-source",
                       "license_assertion": "unasserted-retained-original",
                       "sha256": item["sha256"], "sha512": item["sha512"]}})
    views = []
    if key == "voynich":
        if len(sources) != 1:
            raise ValueError("one complete interlinear source is required")
        derived = sources[0][0]
        view = _lines_bytes(_parse_lines_bytes(derived, language=None, section=None, transcriber="H"))
        members["derived/lines-H-all.json"] = view
        views.append(record("derived/lines-H-all.json", view))
    elif already_normalized:
        if len(sources) != 1:
            raise ValueError("one complete normalized reference is required")
        derived = sources[0][0]
        derived.decode("utf-8")  # Preserve bytes while rejecting an unusable text encoding.
    else:
        ref = REFERENCE_SOURCES[key]
        parts = [_clean_source(raw.decode("utf-8", errors="replace"), ref) for raw, _ in sources]
        cleaned = " ".join(parts)
        if source_mode == "public-acquisition" and len(cleaned) < 50_000:
            raise RuntimeError(
                f"reference '{key}' cleaned to only {len(cleaned)} chars "
                "— source layout may have changed")
        derived = cleaned.encode("utf-8")
    if len(derived) > MAX_DERIVED_BYTES:
        raise ValueError("derived corpus exceeds its byte bound")
    members["derived/corpus.txt"] = derived
    manifest = {"schema": "ki.voynich.corpus-version.v1", "version": 1,
                "dataset_key": key, "source_mode": source_mode,
                "description": ("Voynich interlinear transcription" if key == "voynich"
                                else REFERENCE_SOURCES[key].label),
                "sources": acquisitions, "normalization": normalization,
                "derived": record("derived/corpus.txt", derived), "views": views,
                "default_transcriber": "H" if key == "voynich" else None}
    store = _store() if source_mode == "public-acquisition" else _private_store()
    return store.publish(manifest, members)


def acquire_dataset(key: str, *, select: bool = False) -> dict:
    """Acquire one explicit immutable candidate; existing selections never change implicitly."""
    _known_key(key)
    budget = _AcquisitionBudget()
    urls = (VOYNICH_URL,) if key == "voynich" else REFERENCE_SOURCES[key].urls
    sources = []
    for url in urls:
        raw, metadata = _acquire_public_source(url, budget)
        _store().retain_acquisition(key, raw, metadata)
        sources.append((raw, metadata))
    retained = _create_version(key, sources, source_mode="public-acquisition")
    if select:
        retained = _store().select(key, retained.id)
    return retained.identity()


def _archive_private_version(retained: RetainedVersion, custody_plan: dict) -> dict:
    from .custody import stage_archive_members, archive_directory, discard_archive_stage
    members = {"corpus/" + name: raw for name, raw in retained.evidence_members().items()}
    source_root = stage_archive_members(custody_plan, members)
    result = archive_directory("seal", source_root, custody_plan)
    if result.get("state") == "SEALED":
        discard_archive_stage(custody_plan, retained.id)
    return result


def import_dataset_bytes(key: str, sources, *, select: bool = False,
                         already_normalized: bool = False,
                         custody_plan: dict | None = None) -> dict:
    """Encrypt private input immediately using owner-local custody; retain exact source bytes."""
    _known_key(key)
    values = list(itertools.islice(iter(sources), 33))
    if not 1 <= len(values) <= 32:
        raise ValueError("private corpus source count exceeds its bound")
    originals = []
    total = 0
    for name, raw in values:
        name = member_name(name)
        if "/" in name or not isinstance(raw, bytes) or len(raw) > MAX_RAW_BYTES:
            raise ValueError("private corpus upload is not a bounded named byte source")
        total += len(raw)
        if total > MAX_VERSION_BYTES:
            raise ValueError("private corpus upload exceeds its byte budget")
        originals.append((raw, {"local_name": name, "requested_url": None, "resolved_url": None,
                                "upstream_revision": None, "revision_kind": "local-sha512",
                                "response": {"etag": None, "last_modified": None}}))
    retained = _create_version(key, originals, source_mode="local-import",
                               already_normalized=already_normalized)
    result = retained.identity()
    if custody_plan is not None:
        result["archive"] = _archive_private_version(retained, custody_plan)
    if select:
        retained = _private_store().select(key, retained.id)
        result.update(retained.identity())
    return result


def import_dataset(key: str, source_paths, *, select: bool = False,
                   already_normalized: bool = False,
                   custody_plan: dict | None = None) -> dict:
    """Import local files into encrypted owner custody; original files are never changed."""
    paths = [pathlib.Path(source_paths)] if isinstance(source_paths, (str, pathlib.Path)) else [
        pathlib.Path(path) for path in itertools.islice(iter(source_paths), 33)]
    if not 1 <= len(paths) <= 32:
        raise ValueError("local corpus source count exceeds its bound")
    sources = []
    total = 0
    for path in paths:
        raw = read_regular(path, MAX_RAW_BYTES)
        total += len(raw)
        if total > MAX_VERSION_BYTES:
            raise ValueError("local corpus input exceeds its byte budget")
        sources.append((path.name, raw))
    return import_dataset_bytes(key, sources, select=select,
                                already_normalized=already_normalized, custody_plan=custody_plan)


def import_restored_private_corpus(repository: pathlib.Path, custody_plan: dict, *,
                                   select: bool = False) -> dict:
    """Admit a native restored private corpus into encrypted owner-local working custody."""
    from .custody import read_restored_archive_members
    incoming = read_restored_archive_members(pathlib.Path(repository), custody_plan)
    if "corpus/manifest.json" not in incoming:
        raise ValueError("restored archive does not contain a corpus version")
    if any(not name.startswith("corpus/") for name in incoming):
        raise ValueError("restored corpus archive includes unrelated members")
    raw = incoming["corpus/manifest.json"]
    manifest = parse_canonical(raw)
    key = manifest.get("dataset_key")
    _known_key(key)
    expected = {item["path"] for item in manifest_records(manifest)}
    members = {name[len("corpus/"):]: content for name, content in incoming.items()
               if name != "corpus/manifest.json"}
    if set(members) != expected:
        raise ValueError("restored corpus inventory differs from its original manifest")
    retained = _private_store().publish(manifest, members)
    _check_normalization(key, retained)
    if retained.manifest_bytes != raw:
        raise ValueError("restored corpus canonical identity changed")
    if select:
        retained = _private_store().select(key, retained.id)
    return retained.identity()


def list_dataset_versions(key: str) -> list[dict]:
    _known_key(key)
    return _store().versions(key) + _private_store().versions(key)


def select_dataset_version(key: str, version_id: str, *, authoritative: bool = False,
                           attestation_path: pathlib.Path | None = None) -> dict:
    _known_key(key)
    try:
        retained = _private_store().read_version(key, version_id)
        selected_store = _private_store()
    except FileNotFoundError:
        retained = _store().read_version(key, version_id)
        selected_store = _store()
    _check_normalization(key, retained)
    selected = selected_store.select(key, version_id, authoritative=authoritative,
                                     attestation_path=attestation_path)
    if not selected.private:
        _private_store().deactivate(key)
    return selected.identity()


def _legacy_path(key: str) -> pathlib.Path:
    return DATA_DIR / (VOYNICH_FILE if key == "voynich" else f"reference_{key}.txt")


def _check_normalization(key: str, retained: RetainedVersion, *, reconstruct: bool = True) -> None:
    normalization = retained.manifest["normalization"]
    current, _ = _normalization(key, normalization["operation"])
    if canonical(current) != canonical(normalization):
        raise ValueError("selected corpus normalization changed; create and select a new explicit version")
    sources = retained.manifest["sources"]
    for source in sources:
        if retained.manifest["source_mode"] == "public-acquisition":
            if source["requested_url"] not in _catalog_urls() or not _public_url(source["resolved_url"]):
                raise ValueError("retained public corpus source is outside its catalog")
            if source["revision_kind"] == "git-commit":
                parsed = urllib.parse.urlsplit(source["resolved_url"]).path.strip("/").split("/")
                original = urllib.parse.urlsplit(source["requested_url"]).path.strip("/").split("/")
                if (len(parsed) < 4 or parsed[:2] != original[:2] or parsed[3:] != original[3:]
                        or parsed[2] != source["upstream_revision"]
                        or not re.fullmatch(r"[0-9a-f]{40}", parsed[2])):
                    raise ValueError("corpus source revision does not match its immutable URL")
            elif (source["revision_kind"] != "content-sha512"
                  or source["resolved_url"] != source["requested_url"]
                  or source["upstream_revision"] is not None):
                raise ValueError("invalid content-addressed public corpus source")
        elif (source["requested_url"] is not None or source["resolved_url"] is not None
              or source["upstream_revision"] is not None or source["revision_kind"] != "local-sha512"):
            raise ValueError("local corpus incorrectly claims an upstream acquisition")
    if not reconstruct:
        return
    originals = [retained.members[source["raw"]["path"]] for source in sources]
    if key == "voynich":
        if len(originals) != 1 or normalization["operation"] != "retain-raw":
            raise ValueError("invalid retained interlinear source")
        expected = originals[0]
        view = _lines_bytes(_parse_lines_bytes(expected, language=None, section=None, transcriber="H"))
        if (retained.manifest["views"] != [record("derived/lines-H-all.json", view)]
                or retained.members.get("derived/lines-H-all.json") != view):
            raise ValueError("retained interlinear derivation does not match its source")
    elif normalization["operation"] == "retain-derived":
        if len(originals) != 1:
            raise ValueError("invalid retained normalized source")
        expected = originals[0]
    elif normalization["operation"] == "normalize":
        expected = " ".join(_clean_source(raw.decode("utf-8", errors="replace"),
                                         REFERENCE_SOURCES[key]) for raw in originals).encode("utf-8")
    else:
        raise ValueError("normalization operation does not match the selected dataset")
    if expected != retained.derived:
        raise ValueError("retained derived corpus does not match its original bytes and normalization")
    if key != "voynich" and retained.manifest["views"]:
        raise ValueError("unexpected reference derivation members")


def _ensure_selected(key: str, *, force: bool = False,
                     version: str | None = None) -> RetainedVersion:
    _known_key(key)
    store = _store()
    if version is not None:
        if force:
            raise ValueError("an explicit retained version cannot also request a refresh")
        try:
            retained = _private_store().read_version(key, version)
        except FileNotFoundError:
            retained = store.read_version(key, version)
        _check_normalization(key, retained)
        return retained
    selected = _selected(key)
    if selected is None:
        legacy = _legacy_path(key)
        try:
            raw = read_regular(legacy, MAX_RAW_BYTES)
        except FileNotFoundError:
            raw = None
        if raw is not None and not force:
            metadata = {"requested_url": None, "resolved_url": None, "upstream_revision": None,
                        "revision_kind": "local-sha512",
                        "response": {"etag": None, "last_modified": None}}
            retained = _create_version(key, [(raw, metadata)], source_mode="legacy-local-import",
                                       already_normalized=key != "voynich")
        else:
            identity = acquire_dataset(key)
            retained = store.read_version(key, identity["version_id"])
        target = _private_store() if retained.private else store
        selected = target.select(key, retained.id, only_if_unset=True)
    elif force:
        acquire_dataset(key)
    _check_normalization(key, selected)
    return selected


def voynich_path() -> pathlib.Path:
    selected = _store().selected("voynich")
    return selected.root / selected.manifest["derived"]["path"] if selected else _legacy_path("voynich")


def reference_path(language: str) -> pathlib.Path:
    if language not in REFERENCE_SOURCES:
        raise ValueError(f"unknown reference language: {language}")
    selected = _store().selected(language)
    return selected.root / selected.manifest["derived"]["path"] if selected else _legacy_path(language)


def data_status() -> dict:
    datasets = {}
    for key in ("voynich", *REFERENCE_SOURCES):
        try:
            selected = _selected(key, metadata_only=True)
            if selected is not None:
                _check_normalization(key, selected, reconstruct=False)
            datasets[key] = {"selected": selected.identity() if selected else None,
                             "versions": list_dataset_versions(key),
                             "legacy_local_available": selected is None and _legacy_path(key).is_file()}
        except Exception as exc:
            datasets[key] = {"selected": None, "versions": [], "error": str(exc),
                             "legacy_local_available": False}
    status = {"voynich": datasets["voynich"]["selected"] is not None,
              "references": {key: datasets[key]["selected"] is not None for key in REFERENCE_SOURCES},
              "datasets": datasets}
    status["ready"] = status["voynich"] and all(status["references"].values())
    return status


def ensure_voynich(force: bool = False, *, version: str | None = None) -> pathlib.Path:
    retained = _ensure_selected("voynich", force=force, version=version)
    if retained.private:
        if retained.manifest["source_mode"] == "legacy-local-import":
            legacy = _legacy_path("voynich")
            if read_regular(legacy, MAX_RAW_BYTES) == retained.derived:
                return legacy
        raise ValueError("private corpus bytes are available through load_lines inside a corpus snapshot")
    return retained.root / retained.manifest["derived"]["path"]


def ensure_reference(language: str, force: bool = False, *,
                     version: str | None = None) -> pathlib.Path:
    if language not in REFERENCE_SOURCES:
        raise ValueError(f"unknown reference language: {language}")
    retained = _ensure_selected(language, force=force, version=version)
    if retained.private:
        if retained.manifest["source_mode"] == "legacy-local-import":
            legacy = _legacy_path(language)
            if read_regular(legacy, MAX_RAW_BYTES) == retained.derived:
                return legacy
        raise ValueError("private corpus bytes are available through load_reference inside a corpus snapshot")
    return retained.root / retained.manifest["derived"]["path"]


def ensure_all(force: bool = False) -> dict:
    _ensure_selected("voynich", force=force)
    errors = {}
    for lang in REFERENCE_SOURCES:
        try:
            _ensure_selected(lang, force=force)
        except Exception as exc:  # Retain partial acquisition and report the exact failure.
            errors[lang] = str(exc)
    status = data_status()
    if errors:
        status["errors"] = errors
    return status


@contextlib.contextmanager
def corpus_snapshot(*, on_capture=None):
    existing = _SNAPSHOT.get()
    if existing is not None:
        if on_capture is not None:
            raise RuntimeError("nested corpus snapshots cannot replace the evidence recorder")
        yield existing
        return
    snapshot = CorpusSnapshot(on_capture=on_capture)
    # Selection records are frozen before any work starts; bytes are retained
    # lazily on first use and delivered to the recorder before computation.
    snapshot.selections = {key: _frozen_selection(key) for key in ("voynich", *REFERENCE_SOURCES)}
    token = _SNAPSHOT.set(snapshot)
    try:
        yield snapshot
    finally:
        _SNAPSHOT.reset(token)
        snapshot.close()


def _load_version(key: str, version: str | None = None) -> RetainedVersion:
    snapshot = _SNAPSHOT.get()

    def provider():
        selection = snapshot.selections.get(key) if snapshot is not None else None
        if version is not None:
            return _ensure_selected(key, version=version)
        if selection is not None:
            target = _private_store() if selection["private"] else _store()
            retained = target.read_selection(key, selection["selection"])
            _check_normalization(key, retained)
            return retained
        return _ensure_selected(key)

    if snapshot is None:
        return provider()
    return snapshot.retain(key if version is None else key + "@" + version, provider)


def load_reference(language: str, *, version: str | None = None) -> str:
    if language not in REFERENCE_SOURCES:
        raise ValueError(f"unknown reference language: {language}")
    retained = _load_version(language, version)
    retained.check_current()
    with io.TextIOWrapper(io.BytesIO(retained.derived), encoding="utf-8") as stream:
        return stream.read()


# ---- Voynich parsing ----------------------------------------------------

@dataclass
class VoynichLine:
    folio: str
    line_number: str
    section: str
    language: str  # Currier language: 'A', 'B' or 'NA'
    words: list[str]


_WORD_RE = re.compile(r"^[a-z]+$")


def _folio_sort_key(folio: str):
    m = re.match(r"f(\d+)([rv]?)(\d*)", folio)
    if m:
        return (int(m.group(1)), m.group(2), int(m.group(3) or 0))
    return (10**6, folio, 0)


def _parse_lines_bytes(
    raw: bytes,
    language: str | None = "A",
    section: str | None = None,
    transcriber: str = "H",
) -> list[VoynichLine]:
    """Parse the interlinear file into ordered lines of EVA words.

    language: Currier language filter ('A', 'B'), or None/'all' for both.
    section:  single-letter section code (see SECTIONS), or None for all.
    transcriber: which transcription to use; 'H' (Takahashi) is the most
                 complete.  Using one transcriber avoids the line
                 duplication inherent to the interlinear format.
    """
    if language in (None, "all", "ALL"):
        language = None

    grouped: dict[tuple, VoynichLine] = {}
    with io.StringIO(raw.decode("utf-8"), newline=None) as f:
        reader = csv.reader(f, delimiter="\t")
        header = next(reader)
        col = {name: i for i, name in enumerate(header)}
        i_word = col["word"]
        i_folio = col["folio"]
        i_section = col["section"]
        i_lang = col["language"]
        i_line = col["line_number"]
        i_trans = col["transcriber"]

        for row in reader:
            if len(row) <= i_trans:
                continue
            if row[i_trans] != transcriber:
                continue
            lang = row[i_lang]
            if language is not None and lang != language:
                continue
            sec = row[i_section]
            if section is not None and sec != section:
                continue
            word = row[i_word].strip().lower()
            if not _WORD_RE.match(word):
                continue
            key = (row[i_folio], row[i_line])
            line = grouped.get(key)
            if line is None:
                line = VoynichLine(
                    folio=row[i_folio],
                    line_number=row[i_line],
                    section=sec,
                    language=lang,
                    words=[],
                )
                grouped[key] = line
            line.words.append(word)

    def line_sort_key(item):
        (folio, line_no), _ = item
        try:
            ln = float(line_no)
        except ValueError:
            ln = 10**6
        return (_folio_sort_key(folio), ln)

    return [line for _, line in sorted(grouped.items(), key=line_sort_key)]


def load_lines(
    language: str | None = "A",
    section: str | None = None,
    transcriber: str = "H",
    path: pathlib.Path | None = None,
    *,
    dataset_version: str | None = None,
) -> list[VoynichLine]:
    """Parse the retained original bytes with the unchanged EVA/folio semantics."""
    snapshot = _SNAPSHOT.get()
    if path is not None and dataset_version is not None:
        raise ValueError("select either a local source path or an immutable dataset version")
    if path is not None:
        normalization, source_members = _normalization("voynich", "retain-raw")
        raw = (snapshot.external(pathlib.Path(path), normalization, source_members)
               if snapshot is not None else read_regular(pathlib.Path(path), MAX_RAW_BYTES))
        source_sha512 = hashlib.sha512(raw).hexdigest()
    else:
        retained = _load_version("voynich", dataset_version)
        retained.check_current()
        raw = retained.derived
        source_sha512 = retained.id
        normalization = retained.manifest["normalization"]
    lines = _parse_lines_bytes(raw, language=language, section=section, transcriber=transcriber)
    if snapshot is not None:
        config = {"language": language, "section": section, "transcriber": transcriber,
                  "normalization_sha512": hashlib.sha512(canonical(normalization)).hexdigest()}
        snapshot.derivation(source_sha512, config, _lines_bytes(lines))
    return lines
