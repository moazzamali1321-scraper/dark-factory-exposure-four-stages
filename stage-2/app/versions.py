"""Versions in each ecosystem (stage 2 "Versions"): their grammar and their order.

`key(ecosystem, text)` parses a version once into a sort key, or returns None when the text
is not a version of that ecosystem. Keys of one ecosystem compare with `<` exactly as the
spec orders versions, and two keys are equal exactly when the versions are the same version
(neither older than the other), however each is written.

The orders are this spec's own. In wren, for example, a numeric pre-release identifier is
newer than an alphanumeric one.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                  # characters of a version, in every ecosystem

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"            # a number: at most 9 digits, no leading zero

_PLAIN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})")

_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
                   rf"(?:-({_IDENT}(?:\.{_IDENT})*))?"
                   rf"(?:\+{_IDENT}(?:\.{_IDENT})*)?")
_DIGITS = re.compile(r"[0-9]+")

_HERON = re.compile(rf"(?:({_NUMBER})!)?"
                    rf"({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
                    rf"(?:(a|b|rc)({_NUMBER})|\.(post|dev)({_NUMBER}))?")
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_HERON_RELEASE = 5                            # numbers in a release, at most

_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_CRANE_LONG_DIGITS = re.compile(r"[0-9]{10}")
_CRANE_PAIRS = LONGEST // 2 + 1               # (non-digit run, digit run) pairs, at most
_END = 1                                      # the end of a non-digit run
_EMPTY_PAIR = ((_END,), 0)                    # an absent pair: empty runs, and 0


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    if not found:
        return None
    return tuple(int(n) for n in found.groups())


def _wren(text: str):
    """MAJOR.MINOR.PATCH, then no pre-release (1,) or a pre-release (0, identifiers...).
    A numeric identifier is (1, number) and newer than an alphanumeric (0, text)."""
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = tuple(int(n) for n in found.groups()[:3])
    if found.group(4) is None:
        return (*core, (1,))
    identifiers = []
    for identifier in found.group(4).split("."):
        if _DIGITS.fullmatch(identifier):
            if not re.fullmatch(_NUMBER, identifier):
                return None                    # numeric identifiers must be numbers
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return (*core, (0, *identifiers))


def _heron(text: str):
    """(epoch, release padded with zeros to five numbers, suffix rank, suffix number)."""
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(n) for n in release.split(".")]
    numbers += [0] * (_HERON_RELEASE - len(numbers))
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return (int(epoch or 0), *numbers, _HERON_RANK[kind], int(number or 0))


def _weight(char: str) -> int:
    """Crane characters of a non-digit run: `~` before the end of a run, the end before any
    letter, letters as strings, then `.`, then `+`."""
    if char == "~":
        return 0
    if char == ".":
        return 300
    if char == "+":
        return 301
    return 2 + ord(char)                       # letters: 67..124, between the end and `.`


def _crane_part(text: str) -> tuple:
    """A crane upstream part or revision as fixed-length (non-digit run, digit run) pairs.
    Padding with empty pairs makes tuple order the spec's run-by-run order, where a missing
    run compares as an empty one."""
    pairs = []
    for letters, digits in _CRANE_RUNS.findall(text):
        if not letters and not digits:
            continue
        pairs.append(((*map(_weight, letters), _END), int(digits) if digits else 0))
    pairs += [_EMPTY_PAIR] * (_CRANE_PAIRS - len(pairs))
    return tuple(pairs)


def _crane(text: str):
    """(epoch, upstream part, revision part); a missing revision is `0`."""
    found = _CRANE.fullmatch(text)
    if not found or _CRANE_LONG_DIGITS.search(text):
        return None
    epoch, upstream, revision = found.groups()
    return (int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0"))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def key(ecosystem: str, text) -> tuple | None:
    """The sort key of `text` as a version of `ecosystem`, or None if it is not one."""
    if not isinstance(text, str) or len(text) > LONGEST or not text.isascii():
        return None
    return _cached(ecosystem, text)


@functools.lru_cache(maxsize=1 << 16)
def _cached(ecosystem: str, text: str):
    return _PARSERS[ecosystem](text)
