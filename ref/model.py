"""Transaction model and Parse: the values ModSecurity v2 extracts.

The transaction t of the spec is built from a canonical transaction file
(corpus/README.md). Parse(o, t, s, i) is `Transaction.values(target, state,
phase, rule)`. It follows v2 (re_variables.c, msc_parsers.c,
re.c msre_rule_process_normal) for the variables listed in SIMPLE and
COLLECTIONS below; any other variable raises Unsupported.

Values are bytes, as in v2. Variable names (e.g. "ARGS:a") are str.
"""

import base64
import re
from dataclasses import dataclass, field

from errors import Unsupported
import pcre

# Phase from which each request/response part is available.
REQ_LINE, REQ_BODY, RESP_HEADERS, RESP_BODY = 1, 2, 3, 4


def _b(s):
    return s.encode("latin-1") if isinstance(s, str) else s


# ------------------------------------------------------------------ HTTP

@dataclass
class Request:
    request_line: bytes = b""
    method: bytes = b""
    target: bytes = b""
    protocol: bytes = b""
    headers: list = field(default_factory=list)   # [(name bytes, value bytes)]
    body: bytes = b""
    body_read_error: bool = False   # truncated body or malformed chunks


@dataclass
class Response:
    status: int = 200
    protocol: bytes = b"HTTP/1.1"
    headers: list = field(default_factory=list)
    body: bytes = b""


def parse_request(raw):
    """The request as httpd hands it to ModSecurity (r->the_request,
    r->headers_in): trailing whitespace of the request line trimmed,
    repeated header fields merged into one ("a, b", apr_table_compress),
    Content-Length removed when Transfer-Encoding is present."""
    head, sep, rest = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, rest = raw.partition(b"\n\n")
    lines = re.split(rb"\r?\n", head)
    req = Request(request_line=lines[0].rstrip(b" \t"))
    parts = lines[0].split()
    if len(parts) >= 1:
        req.method = parts[0]
    if len(parts) >= 2:
        req.target = parts[1]
    if len(parts) >= 3:
        req.protocol = parts[2]
    elif len(parts) == 2:
        req.protocol = b"HTTP/0.9"   # httpd reads no header fields for HTTP/0.9
        lines = lines[:1]
    fields = []
    for line in lines[1:]:
        if b":" in line:
            name, _, value = line.partition(b":")
            fields.append((name.strip(), value.strip()))
    merged, index = [], {}
    for name, value in fields:
        k = name.lower()
        if k in index:
            n, v = merged[index[k]]
            merged[index[k]] = (n, v + b", " + value)
        else:
            index[k] = len(merged)
            merged.append((name, value))
    req.headers = merged
    te = header(req.headers, b"transfer-encoding")
    if te is not None:
        req.headers = [(k, v) for k, v in req.headers if k.lower() != b"content-length"]
    if te is not None and b"chunked" in te.lower():
        req.body, ok = _dechunk_checked(rest)
        req.body_read_error = not ok
    else:
        cl = header(req.headers, b"content-length")
        n = int(cl) if cl is not None and cl.strip().isdigit() else 0
        req.body = rest[:n]
        req.body_read_error = len(rest) < n   # the client closed before sending it all
    return req


def _dechunk_checked(data):
    """httpd's chunked input: (body, well formed and complete)."""
    out, i = bytearray(), 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            return bytes(out), False
        m = re.fullmatch(rb"([0-9a-fA-F]+)(;[^\r\n]*)?", data[i:j])
        if m is None:
            return bytes(out), False
        size = int(m.group(1), 16)
        if size == 0:
            return bytes(out), True
        out += data[j + 2:j + 2 + size]
        if data[j + 2 + size:j + 4 + size] != b"\r\n":
            return bytes(out), False
        i = j + 4 + size


def header(headers, name):
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def _body(obj):
    if "body_b64" in obj:
        return base64.b64decode(obj["body_b64"])
    return obj.get("body", "").encode("utf-8")


def request_bytes(tx):
    """Raw request bytes of a canonical transaction (as harness-v2 sends it)."""
    req = tx["request"]
    if "raw_b64" in req:
        return base64.b64decode(req["raw_b64"])
    if "raw" in req:
        return req["raw"].encode("latin-1")
    headers = [list(h) for h in req.get("headers", [])]
    body = _body(req)
    if body and not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in headers):
        headers.append(["Content-Length", str(len(body))])
    head = "%s %s %s\r\n" % (req.get("method", "GET"), req.get("uri", "/"), req.get("version", "HTTP/1.1"))
    head += "".join("%s: %s\r\n" % (k, v) for k, v in headers) + "\r\n"
    return head.encode("latin-1") + body


def response_of(tx):
    r = tx.get("response") or {}
    headers = [(_b(k), _b(v)) for k, v in r.get("headers", [["Content-Type", "text/html"]])]
    body = _body(r)   # harness-v2 default response: text/html, empty body
    return Response(status=int(r.get("status", 200)), headers=headers, body=body)


# ------------------------------------------------------------ parsers

def urldecode_nonstrict(s, plus_to_space=True):
    """msc_util.c urldecode_nonstrict_inplace_ex_plus"""
    out, i, n = bytearray(), 0, len(s)
    hexd = b"0123456789abcdefABCDEF"
    while i < n:
        c = s[i]
        if c == 0x25:  # %
            if i + 2 < n and s[i + 1] in hexd and s[i + 2] in hexd:
                out.append(int(s[i + 1:i + 3], 16))
                i += 3
                continue
            out.append(c)
            i += 1
        elif plus_to_space and c == 0x2B:
            out.append(0x20)
            i += 1
        else:
            out.append(c)
            i += 1
    return bytes(out)


def parse_arguments(s, sep=b"&"):
    """msc_parsers.c parse_arguments: [(name, value)] decoded."""
    out = []
    if not s:
        return out
    sepc = sep[0]
    i, n, status, name = 0, len(s), 0, None
    while i < n:
        if status == 0:
            j = i
            while i < n and s[i] != 0x3D and s[i] != sepc:
                i += 1
            name = urldecode_nonstrict(s[j:i])
            if i < n and s[i] == sepc:
                out.append((name, b""))
                status = 0
            else:
                status = 1
        else:
            j = i
            while i < n and s[i] != sepc:
                i += 1
            out.append((name, urldecode_nonstrict(s[j:i])))
            status = 0
        i += 1
    if status == 1:
        out.append((name, b""))
    return out


def parse_cookies_v0(value, delim=b";"):
    """msc_parsers.c parse_cookies_v0 (apr_strtok skips empty tokens)."""
    out = []
    for tok in value.split(delim):
        if not tok:
            continue
        tok = tok.lstrip(b" \t\n\r\x0b\x0c")
        name, eq, val = tok.partition(b"=")
        if name:
            out.append((name, val if eq else b""))
    return out


def cookie_delimiter(value, config):
    """modsecurity.c modsecurity_tx_init: with no ";" in the value, a first ","
    followed by a space makes the comma the separator (repeated Cookie headers,
    merged by httpd, look like this); SecCookieV0Separator overrides both."""
    sep = config.get("cookie_v0_separator")
    if sep:
        return sep.encode("latin-1")
    c = value.split(b"\x00", 1)[0]
    if b";" not in c:
        i = c.find(b",")
        if i >= 0 and c[i + 1:i + 2] == b" ":
            return b","
    return b";"


def split_target(target, method=b"GET"):
    """apr_uri_parse-like split of the request target: (path or None, query
    or None). CONNECT's authority form (apr_uri_parse_hostinfo) and an
    absolute URI without a path have no path at all."""
    if method == b"CONNECT":
        return None, None
    t = target
    m = re.match(rb"^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*", t)
    if m:
        t = t[m.end():]
    t = t.split(b"#", 1)[0]
    path, q, query = t.partition(b"?")
    if not path:      # "http://host", or a target that starts with "?"
        path = None
    return path, (query if q else None)


_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_XDIGIT = frozenset(b"0123456789abcdefABCDEF")


def httpd_normalize_path(path):
    """httpd 2.4 server/util.c ap_normalize_path with the flags of
    ap_process_request_internal (NOT_ABOVE_ROOT, MERGE_SLASHES - the
    MergeSlashes default - and DECODE_UNRESERVED): -> (path, ok).
    httpd answers 400 when it fails."""
    if not path.startswith(b"/"):
        # "*" (OPTIONS *), or no path at all (CONNECT host:port, http://host):
        # httpd only normalizes r->parsed_uri.path when there is one
        return path, True
    p = bytearray(path) + b"\x00\x00\x00"
    end = len(path)
    ok = True
    l = w = 1
    out = bytearray(b"/")

    def at(i):
        return p[i] if i < end else 0

    while l < end:
        if at(l) == 0x25:   # '%'
            if at(l + 1) in _XDIGIT and at(l + 2) in _XDIGIT:
                c = int(bytes(p[l + 1:l + 3]), 16)
                if c in _UNRESERVED:
                    l += 2
                    p[l] = c
            else:
                ok = False
        if w == 0 or out[w - 1] == 0x2F:
            if at(l) == 0x2F:   # merge slashes
                while at(l) == 0x2F:
                    l += 1
                continue
            if at(l) == 0x2E:   # '.'
                if at(l + 1) in (0x2F, 0):          # /./
                    l += 1
                    if at(l):
                        l += 1
                    continue
                n = l + 1
                dotdot = at(n) == 0x2E
                if not dotdot and at(n) == 0x25:
                    n += 1
                    if at(n) == 0x32:
                        n += 1
                        dotdot = at(n) in (0x65, 0x45)
                if dotdot and at(n + 1) in (0x2F, 0):   # /../ (or /.%2e/)
                    if w > 1:
                        w -= 1
                        while w and out[w - 1] != 0x2F:
                            w -= 1
                        del out[w:]
                    else:
                        ok = False                    # above the root
                    l = n + 1
                    if at(l):
                        l += 1
                    continue
        out.append(p[l])
        w += 1
        l += 1
    return bytes(out), ok


def httpd_unescape_url(path, encoded_slashes="nodecode"):
    """httpd server/util.c unescape_url, as ap_process_request_internal calls
    it: -> (path, status); status 400 for a bad escape, 404 for an encoded
    NUL (or '/', with AllowEncodedSlashes Off). With NoDecode (the harness's
    setting) %2F stays encoded."""
    out, i, n = bytearray(), 0, len(path)
    badesc = badpath = False
    while i < n:
        c = path[i]
        if c != 0x25:
            out.append(c)
            i += 1
        elif i + 2 < n and path[i + 1] in _XDIGIT and path[i + 2] in _XDIGIT:
            d = int(path[i + 1:i + 3], 16)
            if d == 0 or (d == 0x2F and encoded_slashes == "off"):
                badpath = True
            elif d == 0x2F and encoded_slashes == "nodecode":
                out += path[i:i + 3]
                i += 3
                continue
            out.append(d)
            i += 3
        else:
            badesc = True
            out.append(0x25)
            i += 1
    return bytes(out), (400 if badesc else 404 if badpath else None)


def log_escape_nq(b):
    """msc_util.c log_escape_nq (used in generated variable names)."""
    out = []
    for ch in b:
        c = chr(ch)
        if c in "\b\n\r\t\v":
            out.append({"\b": "\\b", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v"}[c])
        elif c == "\\":
            out.append("\\\\")
        elif ch <= 0x1f or ch >= 0x7f:
            out.append("\\x%02x" % ch)
        else:
            out.append(c)
    return "".join(out)


# ------------------------------------------------------------- state

class State:
    """The spec's state s: TX collection plus engine bookkeeping that v2 keeps
    per transaction (MATCHED_VAR*, captured groups go into TX)."""

    def __init__(self):
        self.tx = {}            # lower-case key -> (name as set, value bytes)
        self.matched_var = None  # (name, value)
        self.matched_vars = []   # [(name, value)], cleared between chains
        # settings that change what Parse sees: ctl:requestBodyProcessor,
        # requestBodyAccess, forceRequestBodyVariable, responseBodyAccess,
        # ruleRemoveTarget* ([(kind, param, targets)]); None: the policy's
        self.reqbody_processor = None
        self.reqbody_access = None
        self.force_reqbody = None
        self.resbody_access = None
        self.removed_targets = []
        # the request body settings in force when v2 read the body (after
        # phase 1); set by Algorithm 1 when phase 2 starts
        self.body = None

    _FIELDS = ("matched_var", "reqbody_processor", "reqbody_access", "force_reqbody", "resbody_access",
               "removed_targets", "body")

    def copy(self):
        s = State()
        s.tx = dict(self.tx)
        s.matched_vars = list(self.matched_vars)
        for f in self._FIELDS:
            setattr(s, f, getattr(self, f))
        return s

    def tx_items(self):
        return [(n, v) for n, v in self.tx.values()]


# ---------------------------------------------------------- variables

SIMPLE = {"REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_FILENAME", "REQUEST_BASENAME", "QUERY_STRING",
          "REQUEST_LINE", "REQUEST_METHOD", "REQUEST_PROTOCOL", "REMOTE_ADDR", "REQUEST_BODY",
          "REQUEST_BODY_LENGTH", "RESPONSE_STATUS", "RESPONSE_PROTOCOL", "RESPONSE_BODY",
          "RESPONSE_CONTENT_TYPE", "MATCHED_VAR", "MATCHED_VAR_NAME", "ARGS_COMBINED_SIZE",
          "REQBODY_PROCESSOR", "REQBODY_ERROR", "REQBODY_PROCESSOR_ERROR", "REQBODY_ERROR_MSG",
          "REQBODY_PROCESSOR_ERROR_MSG", "UNIQUE_ID", "XML"}
COLLECTIONS = {"ARGS", "ARGS_NAMES", "ARGS_GET", "ARGS_GET_NAMES", "ARGS_POST", "ARGS_POST_NAMES",
               "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES",
               "RESPONSE_HEADERS", "RESPONSE_HEADERS_NAMES", "TX", "MATCHED_VARS", "MATCHED_VARS_NAMES",
               "RULE"}

def _flag(*names):
    return lambda f: all(f.get(n) for n in names)


# re_variables.c var_multipart_*_generate: "1" if msr->mpd has the flag(s)
MULTIPART_FLAGS = {
    "MULTIPART_BOUNDARY_QUOTED": _flag("boundary_quoted"),
    "MULTIPART_BOUNDARY_WHITESPACE": _flag("boundary_whitespace"),
    "MULTIPART_DATA_AFTER": _flag("data_after"),
    "MULTIPART_DATA_BEFORE": _flag("data_before"),
    "MULTIPART_HEADER_FOLDING": _flag("header_folding"),
    "MULTIPART_CRLF_LINE": _flag("crlf_line"),
    "MULTIPART_CRLF_LF_LINES": _flag("lf_line", "crlf_line"),
    "MULTIPART_LF_LINE": _flag("lf_line"),
    "MULTIPART_MISSING_SEMICOLON": _flag("missing_semicolon"),
    "MULTIPART_INVALID_PART": _flag("invalid_part"),
    "MULTIPART_INVALID_QUOTING": _flag("invalid_quoting"),
    "MULTIPART_INVALID_HEADER_FOLDING": _flag("invalid_header_folding"),
    "MULTIPART_FILE_LIMIT_EXCEEDED": _flag("file_limit_exceeded"),
    "MULTIPART_UNMATCHED_BOUNDARY": _flag("unmatched_boundary"),
    "MULTIPART_DUPLICATE_PART_HEADER": _flag("duplicate_part_header"),
    "MULTIPART_STRICT_ERROR": lambda f: any(f.get(n) for n in (
        "error", "boundary_quoted", "boundary_whitespace", "data_before", "data_after",
        "duplicate_part_header", "header_folding", "lf_line", "missing_semicolon",
        "invalid_quoting", "invalid_part", "invalid_header_folding", "file_limit_exceeded")),
}
# [(part name, value)] of each multipart collection (keys are part names: the
# selector of FILES:x etc. compares with the part name, as in v2)
MULTIPART_COLLECTIONS = {
    "FILES": lambda ps: [(p.name, p.filename_star if p.filename_star is not None else p.filename)
                         for p in ps if p.is_file],
    "FILES_NAMES": lambda ps: [(p.name, p.name) for p in ps if p.is_file],
    "FILES_SIZES": lambda ps: [(p.name, str(p.size).encode()) for p in ps if p.is_file],
    "MULTIPART_PART_HEADERS": lambda ps: [(p.name, h) for p in ps for h in p.header_lines],
    "MULTIPART_FILENAME": lambda ps: [(p.name, p.filename_star if p.filename_star is not None
                                       else (p.filename if p.filename is not None else b"")) for p in ps],
    "MULTIPART_FILENAME_CHARSET": lambda ps: [(p.name, p.filename_charset) for p in ps
                                              if p.filename_star and p.filename_charset is not None],
    "MULTIPART_FILENAME_LANGUAGE": lambda ps: [(p.name, p.filename_language) for p in ps
                                               if p.filename_star and p.filename_language is not None],
    "MULTIPART_NAME": lambda ps: [(p.name, p.name) for p in ps],
}
PERSISTENT = {"IP", "GLOBAL", "SESSION", "USER", "RESOURCE"}
PERSISTENT_MEMBERS = {"KEY", "TIMEOUT", "CREATE_TIME", "LAST_UPDATE_TIME", "UPDATE_COUNTER", "IS_NEW",
                      "UPDATE_RATE", "__KEY", "__NAME", "__EXPIRE_KEY"}
SIMPLE |= set(MULTIPART_FLAGS) | {"FILES_COMBINED_SIZE"}
COLLECTIONS |= set(MULTIPART_COLLECTIONS)
SUPPORTED_VARIABLES = SIMPLE | COLLECTIONS


class Transaction:
    def __init__(self, tx, config, remote_addr=b"172.17.0.1", env=None):
        self.id = tx.get("id")
        # Facts of the server environment, not of the request: UNIQUE_ID
        # (mod_unique_id; the harness reports it as the transaction id).
        self.env = dict(env or {})
        self.config = config
        self.raw = request_bytes(tx)
        self.req = parse_request(self.raw)
        self.resp = response_of(tx)
        self.remote_addr = remote_addr
        raw_path, self.query = split_target(self.req.target, self.req.method)
        # REQUEST_FILENAME etc. are r->parsed_uri.path. v2 is built with
        # REQUEST_EARLY (configure's default): phase 1 runs in httpd's
        # post_read_request hook and sees the path as sent; httpd then
        # normalizes and decodes it in place (ap_process_request_internal)
        # before the fixups hook, where phase 2 runs.
        self.path_raw = raw_path
        path, ok, status = raw_path, True, None
        if raw_path is not None and raw_path.startswith(b"/"):
            path, ok = httpd_normalize_path(raw_path)
            path, status = httpd_unescape_url(path)
        self.path_decoded = path
        self.httpd_rejects = None if ok and status is None else (status or 400)
        sep = config.get("argument_separator", "&").encode()
        # modsecurity.c: the query string as a C string; msc_parsers.c
        # add_argument: arguments over SecArgumentsLimit are dropped and set
        # REQBODY_ERROR (already in phase 1)
        q = self.query.split(b"\x00", 1)[0] if self.query is not None else None
        args = parse_arguments(q, sep) if q is not None else []
        self.arguments_limit = config.get("arguments_limit", 1000)
        self.args_get = args[:self.arguments_limit]
        self.args_get_error = len(args) > self.arguments_limit
        self.content_type = header(self.req.headers, b"content-type")
        self.cookies = []
        for k, v in self.req.headers:
            if k.lower() == b"cookie":
                self.cookies += parse_cookies_v0(v, cookie_delimiter(v, config))
        self._bodies = {}

    def path(self, phase):
        return self.path_raw if phase < REQ_BODY else self.path_decoded

    def server_last_phase(self):
        """The last phase v2 runs when httpd ends the transaction itself
        after phase 1 (it answers "OPTIONS *"), else None."""
        if self.req.method == b"OPTIONS" and self.req.target == b"*":
            return 1
        return None

    def unsupported_reason(self):
        """Request features this model does not reproduce (vs. v2)."""
        if self.httpd_rejects:
            return "httpd answers %d before ModSecurity runs (request target)" % self.httpd_rejects
        c = self.config
        if str(c.get("cookie_format", "0")) != "0" and self.cookies_present():
            return "SecCookieFormat %s" % c.get("cookie_format")
        return None

    # -- request body (ref/body.py)
    def reqbody_should_exist(self):
        """modsecurity.c modsecurity_tx_init: a Content-Length, or chunked."""
        cl = header(self.req.headers, b"content-length")
        if cl is not None:
            return True
        te = header(self.req.headers, b"transfer-encoding")
        return te is not None and b"chunked" in te.lower()

    def default_processor(self):
        """modsecurity_tx_init: the processor chosen from the Content-Type."""
        ct = (self.content_type or b"").lower()
        if ct.startswith(b"application/x-www-form-urlencoded"):
            return "URLENCODED"
        if ct.startswith(b"multipart/form-data"):
            return "MULTIPART"
        return None

    def reqbody_processor(self, state):
        """REQBODY_PROCESSOR: as set so far (ctl acts immediately)."""
        return state.reqbody_processor if state.reqbody_processor is not None else self.default_processor()

    def body_settings(self, state):
        """(processor, access, force, engine, limit action) from the state
        (ctl) and the configuration."""
        c = self.config
        access = state.reqbody_access if state.reqbody_access is not None else c.get("request_body_access") == "on"
        force = bool(state.force_reqbody)
        engine = c.get("rule_engine", "off")
        limit_action = c.get("request_body_limit_action", "reject")
        return (self.reqbody_processor(state), access, force, engine, limit_action)

    def body(self, state):
        """The request body as processed with the settings of state.body
        (the snapshot taken when phase 2 starts)."""
        import body as body_mod
        key = state.body if state.body is not None else self.body_settings(state)
        if key not in self._bodies:
            self._bodies[key] = body_mod.process(self, *key)
        return self._bodies[key]

    def body_rejected(self, phase=None, state=None):
        """Phase in which the engine itself fails the transaction because a
        body cannot be processed (rev4: ref/specialize.py body_reject_chains): 2 for a request
        body over SecRequestBodyLimit/NoFilesLimit with Reject (httpd answers
        413) or a processor that fails when the body is complete (500), 4 for
        an inspected response body over SecResponseBodyLimit with Reject
        (500). None otherwise. With a phase, only that phase is checked."""
        state = state or State()
        if phase in (None, 2) and self.body(state).rejected:
            return 2
        c = self.config
        if phase in (None, 4) and (self.response_body_inspected(state)
                                   and len(self.resp.body) > c.get("response_body_limit", 524288)
                                   and c.get("response_body_limit_action", "reject") == "reject"):
            return 4
        return None

    def cookies_present(self):
        return any(k.lower() == b"cookie" for k, _ in self.req.headers)

    # -- simple variables: value or None (None = no value at all)
    def simple(self, name, state, phase, rule):
        r = self.req
        if name == "REQUEST_URI":
            p = self.path(phase)
            if p is None:   # apr_pstrcat(NULL, "?", query) is ""
                return None if self.query is None else b""
            return p + (b"?" + self.query if self.query is not None else b"")
        if name == "REQUEST_URI_RAW":
            return r.target
        if name == "REQUEST_FILENAME":
            return self.path(phase)
        if name == "REQUEST_BASENAME":
            p = self.path(phase)
            return None if p is None else re.split(rb"[/\\]", p)[-1]
        if name == "QUERY_STRING":
            return self.query
        if name == "REQUEST_LINE":
            return r.request_line
        if name == "REQUEST_METHOD":
            return r.method
        if name == "REQUEST_PROTOCOL":
            return r.protocol
        if name == "REMOTE_ADDR":
            return self.remote_addr
        if name == "REQUEST_BODY":
            return self.body(state).buffer if phase >= REQ_BODY else None
        if name == "REQUEST_BODY_LENGTH":
            return str(self.body(state).length if phase >= REQ_BODY else 0).encode()
        if name == "ARGS_COMBINED_SIZE":
            return str(sum(len(k) + len(v) for k, v in self.args(phase, state))).encode()
        if name == "REQBODY_PROCESSOR":
            return (self.reqbody_processor(state) or "").encode("latin-1")
        if name in ("REQBODY_ERROR", "REQBODY_PROCESSOR_ERROR"):
            return str(self.body(state).error if phase >= REQ_BODY else int(self.args_get_error)).encode()
        if name in ("REQBODY_ERROR_MSG", "REQBODY_PROCESSOR_ERROR_MSG"):
            if phase >= REQ_BODY:
                return self.body(state).error_msg.encode("latin-1")
            return b"SecArgumentsLimit exceeded" if self.args_get_error else b""
        if name in MULTIPART_FLAGS:
            mpd = self.body(state).multipart if phase >= REQ_BODY else None
            return b"1" if mpd is not None and MULTIPART_FLAGS[name](mpd.flags) else b"0"
        if name == "FILES_COMBINED_SIZE":
            mpd = self.body(state).multipart if phase >= REQ_BODY else None
            return str(sum(p.size for p in mpd.parts if p.is_file) if mpd else 0).encode()
        if name == "UNIQUE_ID":
            uid = self.env.get("UNIQUE_ID")
            if uid is None:
                raise Unsupported("UNIQUE_ID without the server's value")
            return uid.encode("latin-1")
        if name == "RESPONSE_STATUS":
            # "%u" of msr->response_status, which is 0 until the response exists
            return str(self.resp.status if phase >= RESP_HEADERS else 0).encode()
        if name == "RESPONSE_PROTOCOL":
            return self.resp.protocol if phase >= RESP_HEADERS else None
        if name == "RESPONSE_CONTENT_TYPE":
            return header(self.resp.headers, b"content-type") if phase >= RESP_HEADERS else None
        if name == "RESPONSE_BODY":
            if phase < RESP_BODY:
                return None
            if not self.response_body_inspected(state):
                # not buffered (access off, or MIME type not listed): v2 still
                # has an empty msr->resbody_data, i.e. an empty value
                return b""
            # ProcessPartial: only the first SecResponseBodyLimit bytes are inspected
            return self.resp.body[:self.config.get("response_body_limit", 524288)]
        if name == "MATCHED_VAR":
            return state.matched_var[1] if state.matched_var else None
        if name == "MATCHED_VAR_NAME":
            return state.matched_var[0].encode("latin-1") if state.matched_var else None
        raise Unsupported("variable %s" % name)

    def response_body_inspected(self, state=None):
        access = state.resbody_access if state is not None and state.resbody_access is not None else \
            self.config.get("response_body_access") == "on"
        if not access:
            return False
        ct = header(self.resp.headers, b"content-type")
        # apache2_io.c: parameters cut at ";", lower-cased; no type -> "null"
        ct = ct.split(b";")[0].lower().decode("latin-1") if ct is not None else "null"
        return ct in (self.config.get("response_body_mime_types") or [])

    def args_post(self, phase, state):
        return self.body(state).args if phase >= REQ_BODY else []

    def args(self, phase, state):
        return self.args_get + self.args_post(phase, state)

    # -- collections: [(key, value)] with keys as v2 names them
    def collection(self, name, state, phase, rule):
        if name in ("ARGS", "ARGS_NAMES"):
            items = self.args(phase, state)
        elif name in ("ARGS_GET", "ARGS_GET_NAMES"):
            items = self.args_get
        elif name in ("ARGS_POST", "ARGS_POST_NAMES"):
            items = self.args_post(phase, state)
        elif name in ("REQUEST_HEADERS", "REQUEST_HEADERS_NAMES"):
            items = self.req.headers
        elif name in ("REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"):
            items = self.cookies
        elif name in ("RESPONSE_HEADERS", "RESPONSE_HEADERS_NAMES"):
            items = self.resp.headers if phase >= RESP_HEADERS else []
        elif name in MULTIPART_COLLECTIONS:
            mpd = self.body(state).multipart if phase >= REQ_BODY else None
            items = MULTIPART_COLLECTIONS[name](mpd.parts) if mpd is not None else []
        elif name == "TX":
            items = [(n.encode("latin-1"), v) for n, v in state.tx_items()]
        elif name in ("MATCHED_VARS", "MATCHED_VARS_NAMES"):
            # re_variables.c var_matched_vars(_names)_generate: entries named
            # MATCHED_VARS:* / MATCHED_VARS_NAMES:* are skipped; the value is
            # copied with apr_pstrndup but keeps its length, so past a NUL
            # byte v2 reads uninitialized memory
            items = []
            for n, v in state.matched_vars:
                if n.startswith(("MATCHED_VARS:", "MATCHED_VARS_NAMES:")):
                    continue
                if name == "MATCHED_VARS" and b"\x00" in v:
                    raise Unsupported("MATCHED_VARS value with a NUL byte (v2 reads uninitialized memory)")
                items.append((n.encode("latin-1"), v))
        elif name == "RULE":
            # re_variables.c var_rule_generate: a chain's metadata is its starter's
            a = (rule.chain_starter.actionset if rule.chain_starter is not None else rule.actionset) \
                if rule is not None else None
            items = []
            if a is not None:
                for k in ("id", "rev", "msg", "logdata", "severity", "ver", "maturity", "accuracy"):
                    v = getattr(a, "version" if k == "ver" else k, None)
                    if v is not None and v != -1:
                        items.append((k.encode(), str(v).encode("latin-1", "replace")))
        else:
            raise Unsupported("variable %s" % name)
        if name.endswith("_NAMES"):
            return [(k, k) for k, _ in items]
        return items

    def values(self, target, state, phase, rule):
        """Values of one target: [(name, value, full name)].

        `name` is v2's variable name (MATCHED_VAR_NAME, exclusions): generated
        "COLLECTION:key" for collection members, the name as written for simple
        variables and counts. `full` is how v2 reports the operator's target
        (execute_operator full_varname): "&NAME[:selector]" for counts."""
        name = target.name
        raw = target.raw_name or name
        sel = target.selector
        if name == "XML":
            return self.xml_values(target, state, phase, rule)
        if name in SIMPLE:
            v = self.simple(name, state, phase, rule)
            vals = [] if v is None else [(raw, v, raw)]
            if target.counting:
                return [(raw, str(len(vals)).encode(), "&" + raw)]
            return vals
        if name in PERSISTENT:
            # Persistent collections persist across transactions, which the
            # state does not. Modeled as never written: writes are Unsupported
            # (core.setvar), and a value left by an earlier transaction shows
            # up as a divergence. initcol's own members are not modeled.
            if sel is None or target.selector_is_regex or sel.upper() in PERSISTENT_MEMBERS:
                raise Unsupported("variable %s:%s" % (name, sel))
            if target.counting:
                return [(raw, b"0", "&%s:%s" % (raw, sel))]
            return []
        items = self.collection(name, state, phase, rule)
        if name == "RULE":
            # var_rule_generate: the parameter is compared literally, and the
            # value keeps the variable's plain name
            vals = [v for k, v in items if sel is not None and k.lower() == sel.encode("latin-1").lower()]
            if target.counting:
                return [(raw, str(len(vals)).encode(), "&%s:%s" % (raw, sel))]
            return [("RULE", v, "RULE:%s" % sel) for v in vals]
        if sel is not None:
            if target.selector_is_regex:
                rx = pcre.cached(b"(?i)" + sel[1:-1].encode("latin-1"))
                items = [(k, v) for k, v in items if rx.search(k) is not None]
            else:
                key = sel.encode("latin-1").lower()
                items = [(k, v) for k, v in items if k.lower() == key]
        out = []
        for k, v in items:
            if name in ("MATCHED_VARS", "MATCHED_VARS_NAMES"):
                # members are named after the matched variable, escaped again
                n = log_escape_nq(k)
            elif name == "FILES_NAMES":
                # var_files_names_generate escapes with the value's length
                n = "%s:%s" % (name, log_escape_nq(k))
            else:
                n = "%s:%s" % (name, log_escape_nq(k))
            out.append((n, v, n))
        if target.counting:
            return [(raw, str(len(out)).encode(), "&%s%s" % (raw, "" if sel is None else ":" + sel))]
        return out

    def xml_values(self, target, state, phase, rule):
        """re_variables.c var_xml_generate: one value per node of the XPath
        result; the variable's name stays "XML" (var->name), v2 reports
        "XML:xpath" as the target."""
        doc = self.body(state).xml if phase >= REQ_BODY else None
        sel = target.selector
        full = "XML" if sel is None else "XML:" + sel
        vals = []
        if doc is not None:
            if sel is None:
                vals = [b"[XML document tree]"]
            else:
                ns = []
                for a in (rule.actionset.actions if rule is not None else []):
                    if a.name.lower() == "xmlns":
                        prefix, _, href = a.param.partition("=")
                        ns.append((prefix.encode("utf-8", "surrogateescape"),
                                   href.encode("utf-8", "surrogateescape")))
                vals = doc.xpath(sel.encode("utf-8", "surrogateescape"), ns)
                if vals is None:
                    raise Unsupported("XML: XPath expression v2 cannot evaluate: %s" % sel)
        if target.counting:
            return [("XML", str(len(vals)).encode(), "&" + full)]
        return [("XML", v, full) for v in vals]

    def parse(self, rule, state, phase):
        """Parse(o, t, s, i) for a rule's target list o (re.c msre_rule_process_normal):
        targets in order; an exclusion removes the values of the same names
        that were added *before* it."""
        out = []
        for t in rule.targets:
            if t.removed:
                continue
            vals = self.values(t, state, phase, rule)
            if t.negated:
                drop = {n.lower() for n, _, _ in vals}
                out = [x for x in out if x[0].lower() not in drop]
            else:
                out += vals
        return out
