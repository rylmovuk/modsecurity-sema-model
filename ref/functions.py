"""Transform, Match and macro expansion, following ModSecurity v2.9.15.

Sources: re_tfns.c (transformations; the ports are in tfns.py),
re_operators.c (operators), re_actions.c expand_macros. Transformations not
in TRANSFORMS and operators without an op_ method raise Unsupported.
"""

import base64
import hashlib
import re

from errors import OperatorError, Unsupported
import acmp
import libinjection
import pcre
import tfns

C_SPACE = b" \t\n\x0b\x0c\r"   # C isspace() in the "C" locale
NBSP = 0xA0


# ------------------------------------------------------------ transforms

def _compress_ws(v):
    out, inws = bytearray(), False
    for c in v:
        if c in C_SPACE or c == NBSP:
            inws = True
        else:
            if inws:
                out.append(0x20)
            inws = False
            out.append(c)
    if inws:
        out.append(0x20)
    return bytes(out)


def _url_decode(v):
    from model import urldecode_nonstrict
    return urldecode_nonstrict(v)


def _url_encode(v):
    """msc_util.c url_encode"""
    out = bytearray()
    for c in v:
        if c == 0x20:
            out.append(0x2B)
        elif c == 42 or 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122:
            out.append(c)
        else:
            out += b"%%%02x" % c
    return bytes(out)


def _hex_decode(v):
    """msc_util.c hex2bytes_inplace (pairs, not validated)"""
    return bytes(tfns._x2c(v[i], v[i + 1]) for i in range(0, len(v) - 1, 2))


def _sql_hex_decode(v):
    """msc_util.c sql_hex2bytes_inplace: 0xHH.. runs decoded (C string)."""
    v = tfns._cstr(v)
    out, i, n = bytearray(), 0, len(v)
    H = tfns.HEX
    while i < n:
        if v[i] == 0x30 and i + 1 < n and v[i + 1] in b"xX" and i + 3 < n and v[i + 2] in H and v[i + 3] in H:
            i += 2
            while i + 1 < n and v[i] in H and v[i + 1] in H:
                out.append(tfns._x2c(v[i], v[i + 1]))
                i += 2
            # the for-loop increment copies the next byte without looking at it
        if i < n:
            out.append(v[i])
        i += 1
    return tfns._cstr(bytes(out))   # strlen() of the result


def _parity(v, mode):
    out = bytearray()
    for x in v:
        odd = (0x6996 >> ((x ^ (x >> 4)) & 0xF)) & 1
        if mode == "zero":
            out.append(x & 0x7F)
        elif (mode == "even") == bool(odd):
            out.append(x | 0x80)
        else:
            out.append(x & 0x7F)
    return bytes(out)


# Keyed by lower-case name: v2 resolves t:NAME case-insensitively (apr_table).
TRANSFORMS = {k.lower(): f for k, f in {
    "lowercase": lambda v: bytes(c + 32 if 65 <= c <= 90 else c for c in v),
    "trimLeft": lambda v: v.lstrip(C_SPACE),
    "trimRight": lambda v: v.rstrip(C_SPACE),
    "trim": lambda v: v.strip(C_SPACE),
    "compressWhitespace": _compress_ws,
    "removeWhitespace": lambda v: bytes(c for c in v if c not in C_SPACE and c != NBSP),
    "removeNulls": lambda v: v.replace(b"\x00", b""),
    "replaceNulls": lambda v: v.replace(b"\x00", b" "),
    "length": lambda v: str(len(v)).encode(),
    "urlDecode": _url_decode,
    "urlEncode": _url_encode,
    "hexEncode": lambda v: v.hex().encode(),
    "hexDecode": _hex_decode,
    "sqlHexDecode": _sql_hex_decode,
    "md5": lambda v: hashlib.md5(v).digest(),
    "sha1": lambda v: hashlib.sha1(v).digest(),
    "base64Encode": lambda v: base64.b64encode(v),
    "base64Decode": tfns.base64_decode,
    "cmdLine": tfns.cmdline,
    "removeComments": tfns.remove_comments,
    "removeCommentsChar": tfns.remove_comments_char,
    "replaceComments": tfns.replace_comments,
    "jsDecode": tfns.js_decode,
    "cssDecode": tfns.css_decode,
    "escapeSeqDecode": tfns.escape_seq_decode,
    "htmlEntityDecode": tfns.html_entity_decode,
    "utf8toUnicode": tfns.utf8_to_unicode,
    "normalizePath": tfns.normalize_path,
    "normalisePath": tfns.normalize_path,
    "normalizePathWin": lambda v: tfns.normalize_path(v, True),
    "normalisePathWin": lambda v: tfns.normalize_path(v, True),
    "parityEven7bit": lambda v: _parity(v, "even"),
    "parityOdd7bit": lambda v: _parity(v, "odd"),
    "parityZero7bit": lambda v: _parity(v, "zero"),
}.items()}


def _always(old, new):
    return True


def _len_differs(old, new):
    return len(old) != len(new)


def _differs(old, new):
    return old != new


# The "changed" flag each v2 transformation returns (re_tfns.c), which
# multiMatch uses: the default is "the value differs", which is what v2's
# flag amounts to for the functions not listed.
CHANGED = {
    "cmdline": _always, "length": _always, "md5": _always, "sha1": _always,
    "sqlhexdecode": _always, "hexdecode": _always, "hexencode": _always,
    "trimleft": _len_differs, "trimright": _len_differs, "trim": _len_differs,
    "cssdecode": _len_differs, "jsdecode": _len_differs, "htmlentitydecode": _len_differs,
    "escapeseqdecode": _len_differs,
    "base64encode": lambda old, new: bool(new), "base64decode": lambda old, new: bool(new),
    "removenulls": lambda old, new: b"\x00" in old, "replacenulls": lambda old, new: b"\x00" in old,
    "compresswhitespace": lambda old, new: re.search(rb"[\t\n\x0b\x0c\r \xa0]{2}", old) is not None,
    "removewhitespace": lambda old, new: re.search(rb"[\t\n\x0b\x0c\r \xa0]", old) is not None,
}
# Functions whose flag is computed with the value: name -> f(v) = (value, changed)
WITH_FLAG = {
    "normalizepath": tfns.normalize_path_ex, "normalisepath": tfns.normalize_path_ex,
    "normalizepathwin": lambda v: tfns.normalize_path_ex(v, True),
    "normalisepathwin": lambda v: tfns.normalize_path_ex(v, True),
}


class Transforms:
    """Transform(v, F) for one policy: urlDecodeUni depends on SecUnicodeMapFile."""

    def __init__(self, config, policy=None):
        self.fns = dict(TRANSFORMS)
        umap = None
        spec = config.get("unicode_map_file")
        if spec:
            path, codepage = spec[0], int(spec[1]) if len(spec) > 1 else 0
            local = policy.local_path(path) if policy is not None else path
            if codepage > 0:
                umap = _unicode_map(local, codepage)
        self.fns["urldecodeuni"] = lambda v: tfns.url_decode_uni(v, umap)

    def __call__(self, value, names):
        tail = b""
        for n in names:
            value, _, tail = self.step(value, n, tail)
        return value

    def step(self, value, name, tail=b""):
        """One transformation: (new value, v2's changed flag, new tail).

        v2 transforms a copy of the value in place. `tail` models the bytes
        of that buffer after the value, up to the first NUL: functions that
        shorten the value without writing a terminator leave stale bytes
        there, and functions that read the input as a C string (cmdLine,
        base64Decode, sqlHexDecode; utf8toUnicode's look-ahead) read them."""
        k = name.lower()
        if k in CSTR_INPUT:
            value = tfns._cstr(value + tail)
        if k == "utf8tounicode":
            new, changed = tfns.utf8_to_unicode_ex(value, tail)
            return new, changed, b""
        if k in WITH_FLAG:
            new, changed = WITH_FLAG[k](value)
        else:
            fn = self.fns.get(k)
            if fn is None:
                raise Unsupported("transformation t:%s" % name)
            new = fn(value)
            changed = CHANGED.get(k, _differs)(value, new)
        if k in NO_TERMINATOR:
            tail = tfns._cstr((value + tail)[len(new):])
        elif k in SAME_BUFFER_END or (k in ("trimright", "trim") and new == value.lstrip(C_SPACE)):
            pass    # same end of the C string (trimRight writes NULs only where it trims)
        else:
            tail = b""
        return new, changed, tail

    def multi(self, value, names):
        """re.c msre_rule_process_normal with multiMatch: the values the
        operator is run on: before the first transformation, and after each
        one that reports a change (the last one only if it changed)."""
        if not names:
            return [value]
        out, changed, tail = [], False, b""
        for k, n in enumerate(names):
            if k == 0 or changed:
                out.append(value)
            value, changed, tail = self.step(value, n, tail)
        if changed:
            out.append(value)
        return out


# Transformations that read their input as a C string (past the value's length).
CSTR_INPUT = {"cmdline", "base64decode", "sqlhexdecode"}
# In-place transformations that shorten the value without a NUL terminator.
NO_TERMINATOR = {"removenulls", "compresswhitespace", "removewhitespace", "removecomments",
                 "replacecomments"}
# In-place transformations that keep the end of the buffer.
SAME_BUFFER_END = {"lowercase", "replacenulls", "parityeven7bit", "parityodd7bit", "parityzero7bit",
                   "trimleft"}


_UMAPS = {}


def _unicode_map(path, codepage):
    key = (path, codepage)
    if key not in _UMAPS:
        _UMAPS[key] = tfns.load_unicode_map(path, codepage)
    return _UMAPS[key]


# ---------------------------------------------------------------- macros

MACRO = re.compile(rb"%\{([^}]*)\}")


def expand_macros(text, ctx):
    """re_actions.c expand_macros: %{NAME} / %{NAME.key} -> first value of the
    variable; unknown variables and variables without a value expand to ""."""
    if b"%{" not in text:
        return text

    def repl(m):
        name, _, key = m.group(1).partition(b".")
        return ctx.resolve_macro(name.decode("latin-1"), key.decode("latin-1") if _ else None)
    return MACRO.sub(repl, text)


def log_escape_re(b):
    """msc_util.c _log_escape(..., escape_quotes=1, escape_colon=1, escape_re=1)"""
    out = bytearray()
    for ch in b:
        c = bytes([ch])
        if c in b':"+.][()?/':
            out += b"\\" + c
        elif c in b"\b\n\r\t\v":
            out += {b"\b": b"\\b", b"\n": b"\\n", b"\r": b"\\r", b"\t": b"\\t", b"\v": b"\\v"}[c]
        elif c == b"\\":
            out += b"\\\\"
        elif ch <= 0x1f or ch >= 0x7f:
            out += b"\\x%02x" % ch
        else:
            out += c
    return bytes(out)


# ------------------------------------------------------------- operators

def _atoi(b):
    m = re.match(rb"\s*([+-]?\d+)", b)
    return int(m.group(1)) if m else 0


class OpResult:
    __slots__ = ("matched", "captures", "side_effects", "capture_names")

    def __init__(self, matched, captures=None, side_effects=None, capture_names=None):
        self.matched = matched
        self.captures = captures          # [bytes] group 0.. when @rx matched
        self.capture_names = capture_names   # the groups' numbers, when they are not 0, 1, ... (trace)
        self.side_effects = side_effects or []   # [(tx name, value)] set by the operator itself


class Operators:
    """Operator implementations; `param` is the raw operator parameter."""

    def __init__(self, config, policy=None):
        self.policy = policy
        self.match_limit = config.get("pcre_match_limit", 1500)
        self.depth_limit = config.get("pcre_match_limit_recursion", 1500)
        self._cache = {}

    def regex(self, pattern):
        r = self._cache.get(pattern)
        if r is None:
            if len(self._cache) > 20000:    # macro-expanded patterns vary per transaction
                self._cache.clear()
            r = self._cache[pattern] = pcre.Regex(pattern, self.match_limit, self.depth_limit)
        return r

    def run(self, name, param, value, ctx):
        fn = getattr(self, "op_" + name.lower(), None)
        if fn is None:
            raise Unsupported("operator @%s" % name)
        return fn(param.encode("utf-8", "surrogateescape"), value, ctx)

    # -- string operators (macro-expanded parameter)
    def op_rx(self, p, v, ctx):
        if b"%{" in p:
            # re_operators.c: expanded pattern goes through log_escape_re;
            # a pattern that does not compile is a non-match, not an error.
            p = log_escape_re(expand_macros(p, ctx))
            try:
                rx = self.regex(p)
            except pcre.PcreError:
                return OpResult(False)
        else:
            rx = self.regex(p)
        try:
            g = rx.search(v)
        except pcre.LimitExceeded:
            return OpResult(False, side_effects=[("MSC_PCRE_LIMITS_EXCEEDED", b"1")])
        if g is None:
            return OpResult(False)
        return OpResult(True, [x if x is not None else b"" for x in g])

    def op_streq(self, p, v, ctx):
        return OpResult(expand_macros(p, ctx) == v)

    def op_contains(self, p, v, ctx):
        return OpResult(expand_macros(p, ctx) in v)

    def op_beginswith(self, p, v, ctx):
        return OpResult(v.startswith(expand_macros(p, ctx)))

    def op_endswith(self, p, v, ctx):
        return OpResult(v.endswith(expand_macros(p, ctx)))

    def op_within(self, p, v, ctx):
        return OpResult(v in expand_macros(p, ctx))

    # -- numeric operators: atoi of both sides
    def _num(self, p, v, ctx, cmp):
        return OpResult(cmp(_atoi(v), _atoi(expand_macros(p, ctx))))

    def op_eq(self, p, v, ctx):
        return self._num(p, v, ctx, lambda a, b: a == b)

    def op_ge(self, p, v, ctx):
        return self._num(p, v, ctx, lambda a, b: a >= b)

    def op_gt(self, p, v, ctx):
        return self._num(p, v, ctx, lambda a, b: a > b)

    def op_le(self, p, v, ctx):
        return self._num(p, v, ctx, lambda a, b: a <= b)

    def op_lt(self, p, v, ctx):
        return self._num(p, v, ctx, lambda a, b: a < b)

    # -- others
    def _acmp(self, key, phrases):
        m = self._cache.get(key)
        if m is None:
            m = self._cache[key] = acmp.ACMP(phrases())
        return m

    def op_pm(self, p, v, ctx):
        """re_operators.c msre_op_pm_execute (phrases compiled once, no macros)."""
        if not v:
            return OpResult(False)
        hit = self._acmp(("pm", p), lambda: acmp.pm_phrases(p)).search(v)
        return OpResult(False) if hit is None else OpResult(True, [hit])

    def op_pmfromfile(self, p, v, ctx):
        """msre_op_pmFromFile_param_init: whitespace-separated file names,
        relative to the directory of the rule's file."""
        if not v:
            return OpResult(False)
        base = ctx.rule.src.file if ctx.rule is not None else None

        def phrases():
            out = []
            for fn in acmp._split_ws(p):
                fn = fn.decode("utf-8", "surrogateescape")
                if fn.startswith(("http://", "https://")):
                    raise Unsupported("@pmFromFile from a URL")
                local = self.policy.local_path(fn, base) if self.policy is not None else fn
                with open(local, "rb") as f:
                    out += acmp.pm_file_phrases(f.read())
            return out
        hit = self._acmp(("pmf", p, base), phrases).search(v)
        return OpResult(False) if hit is None else OpResult(True, [hit])

    op_pmf = op_pmfromfile

    def op_unconditionalmatch(self, p, v, ctx):
        return OpResult(True)

    def op_nomatch(self, p, v, ctx):
        return OpResult(False)

    # -- validation operators
    def op_validatebyterange(self, p, v, ctx):
        """re_operators.c msre_op_validateByteRange: match if a byte is outside."""
        allowed = self._cache.get(("vbr", p))
        if allowed is None:
            allowed = set()
            for part in p.split(b","):
                if not part:
                    continue   # apr_strtok skips empty tokens
                if b"-" in part:
                    a, _, b = part.partition(b"-")
                    allowed.update(range(_atoi(a), _atoi(b) + 1))
                else:
                    allowed.add(_atoi(part))
            self._cache[("vbr", p)] = allowed
        return OpResult(any(c not in allowed for c in v))

    def op_validateurlencoding(self, p, v, ctx):
        """re_operators.c validate_url_encoding: match on an invalid %-escape."""
        i, n = 0, len(v)
        while i < n:
            if v[i] == 0x25:
                if i + 2 >= n:
                    return OpResult(True)          # not enough characters
                if v[i + 1] in tfns.HEX and v[i + 2] in tfns.HEX:
                    i += 3
                else:
                    return OpResult(True)          # non-hexadecimal digits
            else:
                i += 1
        return OpResult(False)

    def op_validateutf8encoding(self, p, v, ctx):
        """re_operators.c detect_utf8_character: match on the first invalid character."""
        i, n = 0, len(v)
        while i < n:
            rc = _utf8_char(v, i, n - i)
            if rc <= 0:
                return OpResult(True)
            i += rc
        return OpResult(False)

    # -- libinjection
    def op_detectsqli(self, p, v, ctx):
        """re_operators.c msre_op_detectSQLi_execute: TX:0 is the fingerprint
        (or the value, on a parser error)."""
        rc, fp = libinjection.sqli(v)
        if rc == libinjection.RESULT_FALSE:
            return OpResult(False)
        return OpResult(True, [fp if rc == libinjection.RESULT_TRUE else v])

    def op_detectxss(self, p, v, ctx):
        rc = libinjection.xss(v)
        return OpResult(rc != libinjection.RESULT_FALSE, [v] if rc != libinjection.RESULT_FALSE else None)

    # -- network
    def op_ipmatch(self, p, v, ctx):
        """re_operators.c msre_op_ipmatch_execute (msc_tree.c): an address
        that does not parse is an operator error."""
        import ipaddress
        nets = self._cache.get(("ip", p))
        if nets is None:
            nets = []
            for part in p.split(b","):
                if part:
                    try:
                        nets.append(ipaddress.ip_network(part.decode("latin-1"), strict=False))
                    except ValueError:
                        raise Unsupported("@ipMatch entry %r" % part)
            self._cache[("ip", p)] = nets
        s = v.split(b"\x00", 1)[0].decode("latin-1")
        try:
            addr = ipaddress.IPv4Address(s) if ":" not in s else ipaddress.IPv6Address(s)
        except ValueError:
            raise OperatorError("IPmatch: bad IP specification %r" % s)
        return OpResult(any(addr.version == n.version and addr in n for n in nets))


def _utf8_char(v, i, left):
    """re_operators.c detect_utf8_character: length of the character at i, or <= 0."""
    c = v[i]
    if c & 0x80 == 0:
        return 1
    if c & 0xE0 == 0xC0:
        if left < 2:
            return -1
        if v[i + 1] & 0xC0 != 0x80:
            return -2
        ulen, d = 2, ((c & 0x1F) << 6) | (v[i + 1] & 0x3F)
    elif c & 0xF0 == 0xE0:
        if left < 3:
            return -1
        if v[i + 1] & 0xC0 != 0x80 or v[i + 2] & 0xC0 != 0x80:
            return -2
        ulen, d = 3, ((c & 0x0F) << 12) | ((v[i + 1] & 0x3F) << 6) | (v[i + 2] & 0x3F)
    elif c & 0xF8 == 0xF0:
        if c >= 0xF5:
            return -3
        if left < 4:
            return -1
        if v[i + 1] & 0xC0 != 0x80 or v[i + 2] & 0xC0 != 0x80 or v[i + 3] & 0xC0 != 0x80:
            return -2
        ulen = 4
        d = ((c & 0x07) << 18) | ((v[i + 1] & 0x3F) << 12) | ((v[i + 2] & 0x3F) << 6) | (v[i + 3] & 0x3F)
    else:
        return -2
    if 0xD800 <= d <= 0xDFFF:
        return -3
    if (ulen == 4 and d < 0x10000) or (ulen == 3 and d < 0x800) or (ulen == 2 and d < 0x80):
        return -4
    return ulen
