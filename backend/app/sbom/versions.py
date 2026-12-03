"""Version comparison, CPE 2.3 names and package URLs for components.

Firmware versions are not semantic versions: OpenSSL has letter releases
(1.0.2k), Dropbear uses years (2020.81), OpenSSH has portable suffixes
(7.4p1), BusyBox and the kernel are plain dotted numbers, and packages from
OpenWrt add a release (1.36.1-6). `compare` splits a version into number and
word tokens and compares them in order:

- numbers compare as numbers (1.10 > 1.9);
- a trailing letter or word after a number is a later release (1.0.2k > 1.0.2),
  except pre-release words (alpha, beta, pre, rc, dev, snapshot), which come
  before the release (2.0rc1 < 2.0);
- a missing token counts as zero (1.2 == 1.2.0).

It is deliberately tolerant: it never raises, and anything it cannot read
compares as text.
"""

from __future__ import annotations

import re
from typing import Any

_TOKEN = re.compile(r"\d+|[a-z]+")
_PRERELEASE = {"alpha", "a", "beta", "b", "pre", "rc", "dev", "snapshot", "test", "preview"}
_ORDER_PRE = {"dev": -6, "snapshot": -6, "alpha": -5, "a": -5, "beta": -4, "b": -4, "test": -4, "preview": -3, "pre": -3, "rc": -2}


def _tokens(version: str) -> list[tuple[int, Any]]:
    """(rank, value) pairs. Rank orders kinds at the same position: pre-release < end/zero < number/letter release."""
    out: list[tuple[int, Any]] = []
    text = version.strip().lower()
    # Epochs ("1:2.3") are rare in firmware packages and are dropped by `upstream`; here a leading epoch is ignored.
    text = re.sub(r"^\d+:", "", text)
    for tok in _TOKEN.findall(text):
        if tok.isdigit():
            out.append((1, int(tok)))
        elif tok in _PRERELEASE:
            out.append((-1, _ORDER_PRE.get(tok, -1)))
        else:
            out.append((2, tok))
    return out


def compare(a: str, b: str) -> int:
    """-1, 0 or 1. See the module docstring for the rules."""
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else (0, 0)
        y = tb[i] if i < len(tb) else (0, 0)
        if x == y:
            continue
        # A missing token is (0, 0): below any number or letter release, above any pre-release.
        if x[0] != y[0]:
            # A number against a missing token: compare the number to 0.
            if {x[0], y[0]} == {0, 1}:
                xv = x[1] if x[0] == 1 else 0
                yv = y[1] if y[0] == 1 else 0
                if xv == yv:
                    continue
                return -1 if xv < yv else 1
            return -1 if x[0] < y[0] else 1
        if x[1] == y[1]:
            continue
        return -1 if x[1] < y[1] else 1
    return 0


def in_range(
    version: str,
    *,
    exact: str | None = None,
    start_incl: str | None = None,
    start_excl: str | None = None,
    end_incl: str | None = None,
    end_excl: str | None = None,
) -> bool:
    """Whether `version` falls in an NVD-style range. With no bounds and no exact version, every version matches."""
    if not version:
        return False
    if exact:
        return compare(version, exact) == 0
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True


def upstream(version: str) -> str:
    """The upstream part of a packaged version: no epoch, no distribution release ("1:1.36.1-6" -> "1.36.1")."""
    v = re.sub(r"^\d+:", "", version.strip())
    m = re.match(r"^(.*\d[^-]*)-(?:r)?\d+(?:[.~+][\w.~+]*)?$", v)
    if m:
        v = m.group(1)
    # OpenWrt kernel packages carry a hash after the release: 5.4.238-1-6a2d2f1c...
    m = re.match(r"^(\d+(?:\.\d+)+[a-z]?\d*)-\d+-[0-9a-f]{8,}$", version.strip())
    if m:
        v = m.group(1)
    return v


# --- CPE 2.3 -------------------------------------------------------------------------------

_CPE_SPECIAL = re.compile(r"([\\!\"#$%&'()+,/:;<=>@\[\]^`{|}~?*])")


def cpe_escape(value: str) -> str:
    """Formatted-string escaping for one CPE 2.3 attribute (NISTIR 7695 section 6.2)."""
    if not value:
        return "*"
    return _CPE_SPECIAL.sub(r"\\\1", value.strip().lower().replace(" ", "_"))


def cpe23(part: str, vendor: str, product: str, version: str | None) -> str:
    return f"cpe:2.3:{part}:{cpe_escape(vendor)}:{cpe_escape(product)}:{cpe_escape(version or '') if version else '*'}:*:*:*:*:*:*:*"


def parse_cpe23(name: str) -> dict[str, str] | None:
    """Splits a CPE 2.3 formatted string into its attributes, honouring backslash escapes. None when it is not one."""
    if not name.startswith("cpe:2.3:"):
        return None
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for ch in name[8:]:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
    fields.append("".join(current))
    if len(fields) < 5:
        return None
    keys = ("part", "vendor", "product", "version", "update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other")
    return {k: (fields[i] if i < len(fields) else "*") for i, k in enumerate(keys)}


# --- Package URLs ----------------------------------------------------------------------------

_PURL_SAFE = re.compile(r"[^A-Za-z0-9.\-_~]")


def _purl_quote(value: str) -> str:
    return _PURL_SAFE.sub(lambda m: "".join(f"%{b:02X}" for b in m.group(0).encode()), value)


def purl(name: str, version: str | None, *, kind: str = "generic", namespace: str | None = None, qualifiers: dict[str, str] | None = None) -> str:
    out = f"pkg:{kind}/"
    if namespace:
        out += f"{_purl_quote(namespace)}/"
    out += _purl_quote(name)
    if version:
        out += f"@{_purl_quote(version)}"
    if qualifiers:
        out += "?" + "&".join(f"{k}={_purl_quote(v)}" for k, v in sorted(qualifiers.items()) if v)
    return out
