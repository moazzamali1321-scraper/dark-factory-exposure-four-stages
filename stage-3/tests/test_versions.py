"""Versions per ecosystem (stage 2 "Versions"): grammar tables, worked orders, and random
properties checked against a slow comparator written straight from the spec's wording."""
from __future__ import annotations

import pathlib
import random
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.versions import key  # noqa: E402  pylint: disable=wrong-import-position


def older(ecosystem, a, b):
    return key(ecosystem, a) < key(ecosystem, b)


def same(ecosystem, a, b):
    return key(ecosystem, a) == key(ecosystem, b)


class Grammar(unittest.TestCase):
    VALID = {
        "plain": ["0.0.0", "1.10.0", "999999999.0.1"],
        "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-a-b.0",
                 "1.0.0-0a", "1.0.0+01", "1.0.0-x.999999999"],
        "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1.2.3.4.5",
                  "2.0a0", "2.0b9"],
        "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1.01", "000000001",
                  "1.2-a", "1~", "1-0~"],
    }
    INVALID = {
        "plain": ["1.0", "01.0.0", "1.0.0-rc.1", "1.0.0 ", "1234567890.0.0", "", "a.b.c"],
        "wren": ["1.0", "1.0.0-", "1.0.0-01", "1.0.0-a..b", "1.0.0+", "01.0.0",
                 "1.0.0-rc_1", "1.0.0-1234567890"],
        "heron": ["2.0.rc1", "2.0post1", "2.0.a1", "2.0RC1", "2.0rc1.post1", "1.2.3.4.5.6",
                  "2.0-1", "!1.0", "01.0", "2.0rc", "v1.0"],
        "crane": ["a1.0", "1.0-1-2", "1:2:3", "1.0-", "1.0 ", "0000000001", "1.0-1234567890",
                  "01:1.0", "1_0", "-1"],
    }

    def test_valid_versions_parse(self):
        for ecosystem, texts in self.VALID.items():
            for text in texts:
                self.assertIsNotNone(key(ecosystem, text), (ecosystem, text))

    def test_invalid_versions_are_refused(self):
        for ecosystem, texts in self.INVALID.items():
            for text in texts:
                self.assertIsNone(key(ecosystem, text), (ecosystem, text))

    def test_64_characters_at_most_in_every_ecosystem(self):
        heron = "1." + ".".join(["1"] * 4)
        self.assertIsNotNone(key("heron", heron))
        crane_64 = "1" + "a" * 63
        self.assertIsNotNone(key("crane", crane_64))
        self.assertIsNone(key("crane", crane_64 + "a"))
        wren_65 = "1.0.0-" + "a" * 59
        self.assertEqual(len(wren_65), 65)
        self.assertIsNone(key("wren", wren_65))
        self.assertIsNotNone(key("wren", wren_65[:-1]))

    def test_non_strings_are_not_versions(self):
        for value in (None, 1, ["1.0.0"], {"v": 1}):
            self.assertIsNone(key("plain", value))


class Orders(unittest.TestCase):
    OLDER_NEWER = [
        ("plain", "1.9.0", "1.10.0"),
        ("plain", "1.0.9", "1.1.0"),
        ("wren", "2.0.0-rc.1", "2.0.0"),
        ("wren", "1.0.0-alpha", "1.0.0-alpha.1"),
        ("wren", "1.0.0-alpha.beta", "1.0.0-alpha.1"),   # numeric is newer (spec, rule 3)
        ("wren", "1.0.0-rc.2", "1.0.0-rc.10"),
        ("wren", "1.0.0-RC", "1.0.0-rc"),
        ("wren", "1.0.0-beta", "1.0.0-rc"),
        ("wren", "1.9.9", "1.10.0-a"),
        ("heron", "9.0", "1!0.1"),
        ("heron", "2.0.dev1", "2.0a1"),
        ("heron", "2.0a9", "2.0b1"),
        ("heron", "2.0b1", "2.0rc1"),
        ("heron", "2.0rc1", "2.0"),
        ("heron", "2.0", "2.0.post1"),
        ("heron", "2.0rc1", "2.0rc2"),
        ("heron", "1.9.9", "2.0.dev0"),
        ("crane", "1.0~rc1-1", "1.0-1"),
        ("crane", "1.0", "1.0a"),
        ("crane", "1.0a", "1.0.1"),
        ("crane", "1.0.1", "1.0+1"),
        ("crane", "1.0", "1.0.1"),
        ("crane", "1.0~", "1.0"),
        ("crane", "1.0~~", "1.0~"),
        ("crane", "1:9.9", "9:1.0"),
        ("crane", "1.2", "1.2-1"),
        ("crane", "1.2-0~", "1.2"),
        ("crane", "1.A", "1.a"),
        ("crane", "1.9", "1.10"),
    ]
    SAME = [
        ("heron", "2.0", "2.0.0"), ("heron", "2.0", "2.0.0.0.0"), ("heron", "0!1.0", "1.0"),
        ("wren", "1.0.0+a", "1.0.0+b"), ("wren", "1.0.0-rc.1+x", "1.0.0-rc.1"),
        ("crane", "1.01", "1.1"), ("crane", "1.2", "1.2-0"), ("crane", "1.2-0", "1.2-00"),
        ("crane", "0:1.0", "1.0"),
    ]

    def test_older_and_newer(self):
        for ecosystem, a, b in self.OLDER_NEWER:
            self.assertTrue(older(ecosystem, a, b), (ecosystem, a, b))
            self.assertFalse(older(ecosystem, b, a), (ecosystem, b, a))

    def test_the_same_version_written_differently(self):
        for ecosystem, a, b in self.SAME:
            self.assertTrue(same(ecosystem, a, b), (ecosystem, a, b))


# --- a reference comparator from the spec's words, pairwise and slow -----------------------

def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def ref_wren(a: str, b: str) -> int:
    def split(text):
        text = text.split("+", 1)[0]
        core, _, pre = text.partition("-")
        return [int(n) for n in core.split(".")], (pre.split(".") if pre else None)
    (ca, pa), (cb, pb) = split(a), split(b)
    if ca != cb:
        return _cmp(ca, cb)
    if pa is None or pb is None:
        return _cmp(pa is None, pb is None)            # without a pre-release is newer
    for x, y in zip(pa, pb):
        if x == y:
            continue
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            return _cmp(int(x), int(y))
        if xn != yn:
            return 1 if xn else -1                     # numeric is newer
        return _cmp(x, y)
    return _cmp(len(pa), len(pb))


def ref_heron(a: str, b: str) -> int:
    rank = ["dev", "a", "b", "rc", "", "post"]

    def split(text):
        epoch, _, rest = text.rpartition("!")
        found = re.fullmatch(r"([0-9.]+?)(?:(a|b|rc)([0-9]+)|\.(post|dev)([0-9]+))?", rest)
        release = [int(n) for n in found.group(1).split(".")]
        kind = found.group(2) or found.group(4) or ""
        number = int(found.group(3) or found.group(5) or 0)
        return int(epoch or 0), release, rank.index(kind), number
    ea, ra, ka, na = split(a)
    eb, rb, kb, nb = split(b)
    if ea != eb:
        return _cmp(ea, eb)
    width = max(len(ra), len(rb))
    ra, rb = ra + [0] * (width - len(ra)), rb + [0] * (width - len(rb))
    if ra != rb:
        return _cmp(ra, rb)
    if ka != kb:
        return _cmp(ka, kb)
    return _cmp(na, nb)


def _char_order(c: str):
    if c == "~":
        return (0, "")
    if c.isalpha():
        return (2, c)
    return (3, "") if c == "." else (4, "")


def _ref_runs(x: str, y: str) -> int:
    """Two non-digit runs, character by character; the end of a run sits between `~` and
    letters."""
    for i in range(max(len(x), len(y))):
        cx = _char_order(x[i]) if i < len(x) else (1, "")
        cy = _char_order(y[i]) if i < len(y) else (1, "")
        if cx != cy:
            return _cmp(cx, cy)
    return 0


def _ref_part(a: str, b: str) -> int:
    ra = re.findall(r"[^0-9]*[0-9]*", a)
    rb = re.findall(r"[^0-9]*[0-9]*", b)
    ra = [r for r in ra if r]
    rb = [r for r in rb if r]
    for i in range(max(len(ra), len(rb))):
        x = ra[i] if i < len(ra) else ""
        y = rb[i] if i < len(rb) else ""
        xl, xd = re.fullmatch(r"([^0-9]*)([0-9]*)", x).groups()
        yl, yd = re.fullmatch(r"([^0-9]*)([0-9]*)", y).groups()
        got = _ref_runs(xl, yl) or _cmp(int(xd or 0), int(yd or 0))
        if got:
            return got
    return 0


def ref_crane(a: str, b: str) -> int:
    def split(text):
        epoch, _, rest = text.rpartition(":")
        upstream, _, revision = rest.partition("-")
        return int(epoch or 0), upstream, revision or "0"
    ea, ua, va = split(a)
    eb, ub, vb = split(b)
    return _cmp(ea, eb) or _ref_part(ua, ub) or _ref_part(va, vb)


def ref_plain(a: str, b: str) -> int:
    return _cmp([int(n) for n in a.split(".")], [int(n) for n in b.split(".")])


REFERENCE = {"plain": ref_plain, "wren": ref_wren, "heron": ref_heron, "crane": ref_crane}


def random_version(rng: random.Random, ecosystem: str) -> str:
    def number():
        return str(rng.choice([0, 0, 1, 1, 2, 3, 9, 10, 11, 100]))
    if ecosystem == "plain":
        return ".".join(number() for _ in range(3))
    if ecosystem == "wren":
        text = ".".join(number() for _ in range(3))
        if rng.random() < 0.6:
            ids = [rng.choice(["alpha", "beta", "rc", "RC", "a-b", "0a", number(), number()])
                   for _ in range(rng.randint(1, 3))]
            text += "-" + ".".join(ids)
        if rng.random() < 0.3:
            text += "+" + rng.choice(["exp.7", "01", "build"])
        return text
    if ecosystem == "heron":
        text = (number() + "!" if rng.random() < 0.15 else "")
        text += ".".join(number() for _ in range(rng.randint(1, 5)))
        suffix = rng.choice(["", "", "a", "b", "rc", ".post", ".dev"])
        return text + (suffix + number() if suffix else "")
    pieces = "0123456789..~~+aZz"

    def part(first_digit):
        out = rng.choice("0123456789") if first_digit else rng.choice(pieces)
        for _ in range(rng.randint(0, 6)):
            out += rng.choice(pieces)
        return out
    text = (number() + ":" if rng.random() < 0.15 else "") + part(True)
    if rng.random() < 0.5:
        text += "-" + part(False)
    return text


class Properties(unittest.TestCase):
    def test_keys_order_exactly_as_the_spec_words_say(self):
        rng = random.Random(20261217)
        for ecosystem, reference in REFERENCE.items():
            pool = []
            while len(pool) < 300:
                text = random_version(rng, ecosystem)
                if key(ecosystem, text) is not None:
                    pool.append(text)
            for _ in range(5000):
                a, b, c = rng.choice(pool), rng.choice(pool), rng.choice(pool)
                ka, kb, kc = key(ecosystem, a), key(ecosystem, b), key(ecosystem, c)
                expected = reference(a, b)
                self.assertEqual(_cmp(ka, kb), expected, (ecosystem, a, b))
                self.assertEqual(_cmp(kb, ka), -expected, (ecosystem, b, a))  # antisymmetric
                if ka <= kb <= kc:                                           # transitive
                    self.assertLessEqual(reference(a, c), 0, (ecosystem, a, b, c))


if __name__ == "__main__":
    unittest.main()
