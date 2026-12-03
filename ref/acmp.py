"""@pm / @pmFromFile: ModSecurity v2's Aho-Corasick matcher (acmp.c), ported.

Not a plain "any phrase is a substring" test, because the phrase reported
(TX:0 with capture) depends on the implementation:
  - matching is case-insensitive for ASCII only (apr_tolower);
  - a node's text is the prefix of the first phrase that created it, in
    that phrase's case;
  - fail links look one level up only (the parent's fail node's child), not
    along the whole fail chain;
  - the scan stops at the first position where a phrase ends; for a phrase
    found through an output link, the text of the *current* node is
    reported, not the phrase.
"""


import re


def _lc(c):
    return c + 32 if 65 <= c <= 90 else c


class _Node:
    __slots__ = ("children", "is_last", "fail", "o_match", "text", "parent", "letter")

    def __init__(self, parent=None, letter=None, text=b""):
        self.children = {}
        self.is_last = False
        self.fail = self.o_match = None
        self.parent, self.letter, self.text = parent, letter, text


class ACMP:
    def __init__(self, phrases):
        self.root = _Node()
        for p in phrases:
            self.add(p)
        self.prepare()

    def add(self, pattern):
        node = self.root
        for i, c in enumerate(pattern):
            letter = _lc(c)
            child = node.children.get(letter)
            if child is None:
                child = node.children[letter] = _Node(node, letter, pattern[:i + 1])
            if i == len(pattern) - 1:
                child.is_last = True
            node = child

    def prepare(self):
        """acmp_connect_fail_branches + acmp_connect_other_matches"""
        root = self.root
        root.fail = root
        level = list(root.children.values())
        for ch in level:
            ch.fail = root
        while level:
            nxt = []
            for node in level:
                node.fail = root
                if node.parent is not root:
                    node.fail = node.parent.fail.children.get(node.letter) or root
                nxt += node.children.values()
            level = nxt
        stack = [root]
        while stack:
            node = stack.pop()
            for ch in node.children.values():
                om = ch.fail
                while om is not None and om is not root:
                    if om.is_last:
                        ch.o_match = om
                        break
                    om = om.fail
                stack.append(ch)

    def search(self, data):
        """acmp_process_quick: the reported text of the first match, or None."""
        root, node = self.root, self.root
        for c in data:
            letter = _lc(c)
            go_to = None
            while go_to is None:
                go_to = node.children.get(letter)
                if go_to is not None and go_to.is_last:
                    return go_to.text
                if node is root:
                    break
                if go_to is None:
                    node = node.fail
            if go_to is not None:
                node = go_to
            if node.o_match is not None:
                return node.text
        return None


C_SPACE = b" \t\n\x0b\x0c\r"   # apr_isspace


def parse_pm_content(param):
    """msc_util.c parse_pm_content: optional surrounding quotes, |hex| bytes,
    \\-escapes of : ; \\ ". None where v2 reports an error (the caller then
    uses the raw text)."""
    content = param.split(b"\x00", 1)[0]
    offset = 0
    while offset < len(content) and content[offset] in C_SPACE:
        offset += 1
    if offset < len(content) and content[offset:offset + 1] == b'"' and content.endswith(b'"'):
        parm = bytearray(content[offset + 1:len(content) - 1]) if len(content) - offset >= 2 else bytearray()
    else:
        parm = bytearray(content[offset:])
    if not parm:
        return None
    n = len(parm)
    x, binm, esc, converted, digits = 0, False, False, False, b""
    for i in range(n):
        c = parm[i]
        if c == 0x7C:   # '|'
            binm = not binm
        elif not esc and c == 0x5C:
            esc = True
        elif binm:
            if c in b"0123456789abcdefABCDEF":
                digits += bytes([c])
                if len(digits) == 2:
                    parm[x] = int(digits, 16)
                    x += 1
                    digits = b""
                    converted = True
        elif esc:
            if c in b':;\\"':
                parm[x] = c
                x += 1
            else:
                return None      # "Unsupported escape sequence."
            esc = False
            converted = True
        else:
            parm[x] = c
            x += 1
    return bytes(parm[:x] if converted else parm)


def pm_phrases(param):
    """re_operators.c msre_op_pm_param_init: whitespace-separated phrases."""
    text = parse_pm_content(param)
    if text is None:
        text = param
    return [p for p in _split_ws(text.split(b"\x00", 1)[0])]


def _split_ws(b):
    out, i, n = [], 0, len(b)
    while True:
        while i < n and b[i] in C_SPACE:
            i += 1
        if i >= n:
            return out
        j = i
        while j < n and b[j] not in C_SPACE:
            j += 1
        out.append(b[i:j])
        i = j


def pm_file_phrases(data):
    """re_operators.c msre_op_pmFromFile_param_init, for one file: one phrase
    per line, trimmed; empty lines and "#" comments skipped. As in v2, a
    phrase must be at least two bytes long after trimming."""
    out = []
    for line in re.findall(rb"[^\n]*\n|[^\n]+$", data):   # apr_file_gets: lines end at LF
        processed = parse_pm_content(line)
        buf = (processed if processed is not None else line).split(b"\x00", 1)[0]   # apr_pstrdup
        start, end = 0, len(buf)
        while start < len(buf) and buf[start] in C_SPACE:
            start += 1
        if end > start:
            end -= 1
        while end > start and buf[end] in C_SPACE:
            end -= 1
        if end > start:
            end += 1
        if start == end or buf[start:start + 1] == b"#":
            continue
        out.append(buf[start:end])
    return out
