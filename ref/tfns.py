"""Transformations of ModSecurity v2.9.15 (re_tfns.c, msc_util.c), byte for byte.

Each function maps bytes to bytes. Where v2 treats the value as a C string
(cmdLine, base64Decode, utf8toUnicode), the result stops at the first NUL,
as in v2. Ported literally, including the quirks; the comments name the C
function each one follows.
"""

import re

HEX = b"0123456789abcdefABCDEF"
ODIGIT = b"01234567"
C_SPACE = b" \t\n\x0b\x0c\r"   # isspace() in the "C" locale
LONG_MAX = (1 << 63) - 1


def _x2c(a, b):
    """msc_util.c x2c (no validation: callers check VALID_HEX)."""
    def d(c):
        return ((c & 0xDF) - 0x41 + 10) if c >= 0x41 else (c - 0x30)
    return (d(a) * 16 + d(b)) & 0xFF


def _xsingle2c(a):
    return (((a & 0xDF) - 0x41 + 10) if a >= 0x41 else (a - 0x30)) & 0xFF


def _cstr(v):
    return v.split(b"\x00", 1)[0]


def _strtol(digits, base):
    """strtol of a run of valid digits, saturating at LONG_MAX, as unsigned char."""
    return min(int(digits, base), LONG_MAX) & 0xFF


# --------------------------------------------------------------- cmdLine

def cmdline(v):
    """re_tfns.c msre_fn_cmdline_execute (stops at NUL)."""
    out, space = bytearray(), False
    for c in _cstr(v):
        if c in b"\"'\\^":
            continue
        if c in b" ,;\t\r\n":
            if not space:
                out.append(0x20)
                space = True
        elif c in b"/(":
            if space:
                out.pop()
            space = False
            out.append(c)
        else:
            out.append(c + 32 if 65 <= c <= 90 else c)
            space = False
    return bytes(out)


# -------------------------------------------------------------- comments

def remove_comments_char(v):
    """re_tfns.c msre_fn_removeCommentsChar_execute"""
    out, i, n = bytearray(), 0, len(v)
    while i < n:
        if v.startswith(b"/*", i) or v.startswith(b"*/", i):
            i += 2
        elif v.startswith(b"<!--", i):
            i += 4
        elif v.startswith(b"-->", i):
            i += 3
        elif v.startswith(b"--", i):
            i += 2
        elif v[i] == 0x23:   # '#'
            i += 1
        else:
            out.append(v[i])
            i += 1
    return bytes(out)


def remove_comments(v):
    """re_tfns.c msre_fn_removeComments_execute: "--" and "#" end the value."""
    out, i, n, incomment = bytearray(), 0, len(v), False
    while i < n:
        if not incomment:
            if v.startswith(b"/*", i):
                incomment, i = True, i + 2
            elif v.startswith(b"<!--", i):
                incomment, i = True, i + 4
            elif v.startswith(b"--", i) or v[i] == 0x23:
                # v2 writes a space at input[i] and stops, but returns j, the
                # length of what was copied before it
                break
            else:
                out.append(v[i])
                i += 1
        else:
            if v.startswith(b"*/", i):
                incomment, i = False, i + 2
            elif v.startswith(b"-->", i):
                incomment, i = False, i + 3
            else:
                i += 1
    if incomment:
        out.append(0x20)
    return bytes(out)


def replace_comments(v):
    """re_tfns.c msre_fn_replaceComments_execute"""
    out, i, n, incomment = bytearray(), 0, len(v), False
    while i < n:
        if not incomment:
            if v.startswith(b"/*", i):
                incomment, i = True, i + 2
            else:
                out.append(v[i])
                i += 1
        else:
            if v.startswith(b"*/", i):
                incomment, i = False, i + 2
                out.append(0x20)
            else:
                i += 1
    if incomment:
        out.append(0x20)
    return bytes(out)


# -------------------------------------------------------------- decoders

def js_decode(v):
    """msc_util.c js_decode_nonstrict_inplace"""
    out, i, n = bytearray(), 0, len(v)
    while i < n:
        if v[i] != 0x5C:   # '\\'
            out.append(v[i])
            i += 1
            continue
        if (i + 5 < n and v[i + 1] == 0x75 and all(c in HEX for c in v[i + 2:i + 6])):   # \uHHHH
            d = _x2c(v[i + 4], v[i + 5])
            if 0 < d < 0x5F and v[i + 2] in b"fF" and v[i + 3] in b"fF":
                d += 0x20   # full-width ASCII
            out.append(d)
            i += 6
        elif i + 3 < n and v[i + 1] == 0x78 and v[i + 2] in HEX and v[i + 3] in HEX:   # \xHH
            out.append(_x2c(v[i + 2], v[i + 3]))
            i += 4
        elif i + 1 < n and v[i + 1] in ODIGIT:   # \OOO
            j = 0
            while i + 1 + j < n and j < 3:
                j += 1
                if i + 1 + j >= n or v[i + 1 + j] not in ODIGIT:
                    break
            buf = v[i + 1:i + 1 + j]
            if j == 3 and buf[0] > 0x33:   # > '3': would not fit in a byte
                j, buf = 2, buf[:2]
            out.append(int(buf, 8) & 0xFF)
            i += 1 + j
        elif i + 1 < n:   # \C
            c = v[i + 1]
            out.append({0x61: 7, 0x62: 8, 0x66: 12, 0x6E: 10, 0x72: 13, 0x74: 9, 0x76: 11}.get(c, c))
            i += 2
        else:
            out += v[i:]
            i = n
    return bytes(out)


def css_decode(v):
    """msc_util.c css_decode_inplace"""
    out, i, n = bytearray(), 0, len(v)
    while i < n:
        if v[i] != 0x5C:
            out.append(v[i])
            i += 1
            continue
        if i + 1 >= n:
            i += 1        # backslash at the end: dropped
            continue
        i += 1
        j = 0
        while j < 6 and i + j < n and v[i + j] in HEX:
            j += 1
        if j > 0:
            fullcheck = False
            if j == 1:
                d = _xsingle2c(v[i])
            else:
                d = _x2c(v[i + j - 2], v[i + j - 1])
                if j == 4 or (j == 5 and v[i] == 0x30) or (j == 6 and v[i] == 0x30 and v[i + 1] == 0x30):
                    fullcheck = True
            if fullcheck and 0 < d < 0x5F and v[i + j - 3] in b"fF" and v[i + j - 4] in b"fF":
                d += 0x20
            out.append(d)
            if i + j < n and v[i + j] in C_SPACE:
                j += 1   # one whitespace after a hex escape is ignored
            i += j
        elif v[i] == 0x0A:
            i += 1       # escaped newline: ignored
        else:
            out.append(v[i])
            i += 1
    return bytes(out)


def escape_seq_decode(v):
    """msc_util.c ansi_c_sequences_decode_inplace"""
    simple = {0x61: 7, 0x62: 8, 0x66: 12, 0x6E: 10, 0x72: 13, 0x74: 9, 0x76: 11,
              0x5C: 0x5C, 0x3F: 0x3F, 0x27: 0x27, 0x22: 0x22}
    out, i, n = bytearray(), 0, len(v)
    while i < n:
        if not (v[i] == 0x5C and i + 1 < n):
            out.append(v[i])
            i += 1
            continue
        c = simple.get(v[i + 1], -1)
        if c != -1:
            i += 2
        else:
            if v[i + 1] in b"xX":
                if i + 3 < n and v[i + 2] in HEX and v[i + 3] in HEX:
                    c = _x2c(v[i + 2], v[i + 3])
                    i += 4
            elif v[i + 1] in ODIGIT:
                j = 0
                while i + 1 + j < n and j < 3:
                    j += 1
                    if i + 1 + j >= n or v[i + 1 + j] not in ODIGIT:
                        break
                c = int(v[i + 1:i + 1 + j], 8) & 0xFF
                i += 1 + j
        if c == -1:
            out.append(v[i + 1])   # unknown escape: the backslash is dropped
            i += 2
        else:
            out.append(c)
    return bytes(out)


# Named entities of msc_util.c (generated from the WHATWG list: single code
# points in U+0000..U+007F, NBSP and SOFT HYPHEN), compared case-insensitively.
HTML_ENTITIES = {
    b"amp": b"&", b"apos": b"'", b"ast": b"*", b"bsol": b"\\", b"colon": b":", b"comma": b",",
    b"commat": b"@", b"diacriticalgrave": b"`", b"dollar": b"$", b"equals": b"=", b"excl": b"!",
    b"grave": b"`", b"gt": b">", b"hat": b"^", b"lbrace": b"{", b"lbrack": b"[", b"lcub": b"{",
    b"lowbar": b"_", b"lpar": b"(", b"lsqb": b"[", b"lt": b"<", b"midast": b"*", b"nbsp": b"\xa0",
    b"newline": b"\n", b"nonbreakingspace": b"\xa0", b"num": b"#", b"percnt": b"%", b"period": b".",
    b"plus": b"+", b"quest": b"?", b"quot": b"\"", b"rbrace": b"}", b"rbrack": b"]", b"rcub": b"}",
    b"rpar": b")", b"rsqb": b"]", b"semi": b";", b"shy": b"\xad", b"sol": b"/", b"tab": b"\t",
    b"underbar": b"_", b"verbar": b"|", b"vert": b"|", b"verticalline": b"|",
}
_ALNUM = frozenset(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_DIGIT = frozenset(b"0123456789")


def html_entity_decode(v):
    """msc_util.c html_entities_decode_inplace"""
    out, i, n = bytearray(), 0, len(v)
    while i < n and len(out) < n:
        copy = 1
        if v[i] == 0x26 and i + 1 < n:   # '&'
            j = i + 1
            if v[j] == 0x23:             # '#'
                copy += 1
                if j + 1 < n:
                    j += 1
                    if v[j] in b"xX":
                        copy += 1
                        if j + 1 < n:
                            j += 1
                            k = j
                            while j < n and v[j] in HEX:
                                j += 1
                            if j > k:
                                out.append(_strtol(v[k:j], 16))
                                i = j + 1 if j < n and v[j] == 0x3B else j
                                continue
                    else:
                        k = j
                        while j < n and v[j] in _DIGIT:
                            j += 1
                        if j > k:
                            out.append(_strtol(v[k:j], 10))
                            i = j + 1 if j < n and v[j] == 0x3B else j
                            continue
            else:
                k = j
                while j < n and v[j] in _ALNUM:
                    j += 1
                if j > k:
                    dec = HTML_ENTITIES.get(v[k:j].lower())
                    if dec is None:
                        copy = j - k + 1
                    else:
                        out += dec
                        i = j + 1 if j < n and v[j] == 0x3B else j
                        continue
        z = 0
        while z < copy and len(out) < n:
            out.append(v[i])
            i += 1
            z += 1
    return bytes(out)


def url_decode_uni(v, unicode_map=None):
    """msc_util.c urldecode_uni_nonstrict_inplace_ex. unicode_map: the table
    loaded by SecUnicodeMapFile ({code point: byte}), or None."""
    out, i, n = bytearray(), 0, len(v)
    hmap = -1   # as in v2, not reset between escapes
    while i < n:
        c = v[i]
        if c != 0x25:   # '%'
            out.append(0x20 if c == 0x2B else c)
            i += 1
            continue
        if i + 1 < n and v[i + 1] in b"uU":
            if i + 5 < n and all(x in HEX for x in v[i + 2:i + 6]):
                if unicode_map is not None:
                    hmap = unicode_map.get(int(v[i + 2:i + 6], 16), -1)
                if hmap != -1:
                    out.append(hmap & 0xFF)
                else:
                    d = _x2c(v[i + 4], v[i + 5])
                    if 0 < d < 0x5F and v[i + 2] in b"fF" and v[i + 3] in b"fF":
                        d += 0x20
                    out.append(d)
                i += 6
            else:
                out += v[i:i + 2]
                i += 2
        elif i + 2 < n and v[i + 1] in HEX and v[i + 2] in HEX:
            out.append(_x2c(v[i + 1], v[i + 2]))
            i += 3
        else:
            out.append(c)
            i += 1
    return bytes(out)


def load_unicode_map(path, codepage):
    """msc_unicode.c unicode_map_create: {code point: byte} for `codepage`."""
    table = {0x3002: 0x2E, 0xFF61: 0x2E, 0xFF0E: 0x2E, 0x002E: 0x2E}
    with open(path, "rb") as f:
        tokens = [t for t in re.split(rb"[ \t\n\r]+", f.read()) if t]   # apr_strtok(" \t\n\r")
    found = processing = False
    for tok in tokens:
        if _atol(tok) == codepage:
            found = True
        if found and b":" in tok:
            processing = True
            code, _, m = tok.partition(b":")
            code, m = _scan_hex(code), _scan_hex(m)
            if code is not None and 0 <= code <= 65535:
                table[code] = m if m is not None else 0
        if processing and b":" not in tok:
            break
    return table


def _atol(b):
    m = re.match(rb"\s*([+-]?\d+)", b)
    return int(m.group(1)) if m else 0


def _scan_hex(b):
    m = re.match(rb"\s*(?:0[xX])?([0-9a-fA-F]+)", b)
    return int(m.group(1), 16) if m else None


def utf8_to_unicode(v):
    return utf8_to_unicode_ex(v)[0]


def utf8_to_unicode_ex(v, tail=b""):
    """msc_util.c utf8_unicode_inplace_ex (the result is a C string).

    As in v2, the "bytes left" checks compare with the whole input length,
    so a truncated sequence reads the NUL terminator (never a continuation
    byte); and "%u%04x" of a code point above U+FFFF is cut to 6 characters."""
    out, i, n, changed = bytearray(), 0, len(v), False
    b = v + tail + b"\x00\x00\x00"   # v2 looks ahead into the rest of its buffer
    while i < n:
        c = b[i]
        ulen, d = 0, 0
        if c & 0x80 == 0:
            if c == 0:
                ulen, d = 2, b[i + 1]
        elif c & 0xE0 == 0xC0:
            if n < 2:
                ulen = -1
            elif b[i + 1] & 0xC0 != 0x80:
                ulen = -2
            else:
                ulen, d = 2, ((c & 0x1F) << 6) | (b[i + 1] & 0x3F)
        elif c & 0xF0 == 0xE0:
            if n < 3:
                ulen = -1
            elif b[i + 1] & 0xC0 != 0x80 or b[i + 2] & 0xC0 != 0x80:
                ulen = -2
            else:
                ulen, d = 3, ((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F)
        elif c & 0xF8 == 0xF0:
            if c >= 0xF5:
                ulen = -3
            elif n < 4:
                ulen = -1
            elif b[i + 1] & 0xC0 != 0x80 or b[i + 2] & 0xC0 != 0x80 or b[i + 3] & 0xC0 != 0x80:
                ulen = -2
            else:
                ulen = 4
                d = (((c & 0x07) << 18) | ((b[i + 1] & 0x3F) << 12) | ((b[i + 2] & 0x3F) << 6)
                     | (b[i + 3] & 0x3F))
        if 0xD800 <= d <= 0xDFFF:
            ulen = -3
        if (ulen == 4 and d < 0x10000) or (ulen == 3 and d < 0x800) or (ulen == 2 and d < 0x80):
            ulen = -4   # overlong
        if ulen > 0:
            i += ulen
            out += (b"%%u%04x" % d)[:6]
            changed = True
        else:
            out.append(c)
            i += 1
    return _cstr(bytes(out)), changed


_B64 = {c: k for k, c in enumerate(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}


def base64_decode(v):
    """re_tfns.c msre_fn_base64Decode_execute = apr_base64_decode: decodes
    the leading run of base64 alphabet characters ('=' ends it)."""
    k = 0
    while k < len(v) and v[k] in _B64:
        k += 1
    s = [_B64[c] for c in v[:k]]
    out = bytearray()
    j = 0
    while k - j > 4:
        out += bytes([(s[j] << 2 | s[j + 1] >> 4) & 0xFF, (s[j + 1] << 4 | s[j + 2] >> 2) & 0xFF,
                      (s[j + 2] << 6 | s[j + 3]) & 0xFF])
        j += 4
    r = k - j
    if r > 1:
        out.append((s[j] << 2 | s[j + 1] >> 4) & 0xFF)
    if r > 2:
        out.append((s[j + 1] << 4 | s[j + 2] >> 2) & 0xFF)
    if r > 3:
        out.append((s[j + 2] << 6 | s[j + 3]) & 0xFF)
    return bytes(out)


# -------------------------------------------------------- normalizePath

def normalize_path(v, win=False):
    return normalize_path_ex(v, win)[0]


def normalize_path_ex(v, win=False):
    """msc_util.c normalize_path_inplace, with indices for the pointers.
    -> (value, changed flag as v2 sets it)"""
    n = len(v)
    changed = False
    if n <= 0:
        return v, False
    buf = bytearray(v)
    SL, BS, DOT = 0x2F, 0x5C, 0x2E
    end = n - 1
    src = dst = 0
    ldst = 1
    hitroot = False
    done = False
    relative = not (buf[0] == SL or (win and buf[0] == BS))
    trailing = buf[end] == SL or (win and buf[end] == BS)

    while not done and src <= end and dst <= end:
        if win:
            if buf[src] == BS:
                buf[src] = SL
                changed = True
            if src < end and buf[src + 1] == BS:
                buf[src + 1] = SL
                changed = True
        skip_norm = False
        if src == end:
            done = True
        elif buf[src + 1] != SL:
            skip_norm = True
        go_length = False
        if not skip_norm:
            if src != end and buf[src] == SL:
                changed = True   # empty segment: the copy below handles it
            elif buf[src] == DOT:
                if dst > 0 and buf[dst - 1] == DOT:
                    if relative and (hitroot or dst - 2 <= 0):
                        hitroot = True
                    else:
                        dst -= 3
                        while dst > 0 and buf[dst] != SL:
                            dst -= 1
                        if dst <= 0:
                            hitroot = True
                            dst = 0
                            if not relative and src == end:
                                dst += 1
                        if done:
                            go_length = True
                        else:
                            src += 1
                            changed = True   # v2 sets it after the done check
                elif dst == 0:
                    changed = True
                    if done:
                        go_length = True
                    else:
                        src += 1
                elif buf[dst - 1] == SL:
                    changed = True
                    if done:
                        go_length = True
                    else:
                        dst -= 1
                        src += 1
            elif dst > 0:
                hitroot = False
        if not go_length:
            # copy:
            if buf[src] == SL:
                old = src
                while src < end and (buf[src + 1] == SL or (win and buf[src + 1] == BS)):
                    src += 1
                if old != src:
                    changed = True
                if relative and dst == 0:
                    src += 1
                    go_length = True
            if not go_length:
                buf[dst] = buf[src]
                dst += 1
                src += 1
        ldst = dst
    if not trailing and dst > 0 and buf[dst - 1] == SL:
        ldst -= 1
        dst -= 1
    return bytes(buf[:ldst]), changed
