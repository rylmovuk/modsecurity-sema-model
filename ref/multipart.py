"""multipart/form-data request body processor (msc_multipart.c), ported.

The parser reads the body one byte at a time into a 4096-byte line buffer
(MULTIPART_BUF_SIZE) and processes the buffer at every LF or when it is
full; boundary detection, the part header parser, the CRLF "reserve" that
keeps the line ending before a boundary out of a part's value, and the
strict-validation flags (MULTIPART_*) follow v2 line by line. The buffer is
a C string where v2 treats it as one (strlen, strncmp).

Files are not stored. v2 "extracts" them (to temporary files) only with
SecUploadKeepFiles On/RelevantOnly or an @inspectFile rule; only then does
SecUploadFileLimit apply (MULTIPART_FILE_LIMIT_EXCEEDED), and the file
sizes are the same either way.
"""

BUF_SIZE = 4096
C_SPACE = b" \t\n\x0b\x0c\r"
MIME_CHARSET_SPECIAL = b"!#$%&+-^_`{}~"
ATTR_CHAR_SPECIAL = b"!#$&+-.^_`~"
_ALNUM = frozenset(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_XDIGIT = frozenset(b"0123456789abcdefABCDEF")
_TOKEN_SEPARATORS = frozenset(b'()<>@,;:\\"/[]?=')

FLAGS = ("error", "boundary_quoted", "boundary_whitespace", "data_before", "data_after",
         "header_folding", "crlf_line", "lf_line", "missing_semicolon", "invalid_quoting",
         "invalid_part", "invalid_header_folding", "file_limit_exceeded", "unmatched_boundary",
         "duplicate_part_header")


class ParseError(Exception):
    pass


def _cstr(b):
    i = b.find(b"\x00")
    return bytes(b) if i < 0 else bytes(b[:i])


def _isspace(c):
    return c in C_SPACE     # char is signed in v2: bytes >= 0x80 are not spaces


def is_token_char(c):
    """msc_util.c is_token_char"""
    return 32 < c < 127 and c not in _TOKEN_SEPARATORS


def remove_lf_crlf(b):
    """msc_util.c remove_lf_crlf_inplace (on a C string)"""
    if b.endswith(b"\n"):
        b = b[:-1]
        if b.endswith(b"\r"):
            b = b[:-1]
    return b


class Part:
    def __init__(self):
        self.type = "form"
        self.name = self.filename = self.filename_star = None
        self.filename_charset = self.filename_language = None
        self.headers = {}           # apr_table: lower-case name -> (name, value)
        self.last_header_name = None
        self.last_header_line = None
        self.header_lines = []
        self.value_parts = []
        self.length = 0
        self.value = b""
        self.size = 0               # tmp_file_size
        self.extracted = False

    @property
    def is_file(self):
        return self.type == "file"

    def header(self, name):
        h = self.headers.get(name.lower())
        return h[1] if h else None


class Multipart:
    """msr->mpd"""

    def __init__(self, content_type, boundary, extract=False, file_limit=100):
        self.extract, self.file_limit, self.nfiles = extract, file_limit, 0
        self.flags = {f: 0 for f in FLAGS}
        self.parts = []
        self.buf = bytearray()
        self.bufleft = BUF_SIZE
        self.buf_contains_line = 1
        self.mpp = None
        self.mpp_state = 0
        self.mpp_substate_part_data_read = 0
        self.boundary = boundary
        self.boundary_count = 0
        self.is_complete = 0
        self.seen_data = 0
        self.crlf_state = 0
        self.crlf_state_buf_end = 0
        self.reserve = (0, b"")
        self.no_files_length = 0

    # ------------------------------------------------------------ parts
    def validate_quotes(self, data, quote):
        if data is None or quote == 0x22:
            return
        if 0x27 in _cstr(data):
            self.flags["invalid_quoting"] = 1

    def parse_content_disposition(self, v):
        """multipart_parse_content_disposition -> rc (< 0: error)"""
        mpp = self.mpp
        v = _cstr(v)
        n = len(v)

        def at(i):
            return v[i] if i < n else 0

        if not v.startswith(b"form-data"):
            return -1
        p = 9
        while at(p) in (0x09, 0x20):
            p += 1
        if at(p) == 0:
            return 1
        if at(p) != 0x3B:
            return -2
        p += 1
        while at(p) != 0:
            while at(p) in (0x09, 0x20):
                p += 1
            if at(p) == 0:
                return -3
            start = p
            while at(p) not in (0, 0x3D, 0x09, 0x20):
                p += 1
            if at(p) == 0:
                return -4
            name = v[start:p]
            while at(p) in (0x09, 0x20):
                p += 1
            if at(p) == 0:
                return -5
            if at(p) != 0x3D:
                return -13
            p += 1
            while at(p) in (0x09, 0x20):
                p += 1
            if at(p) == 0:
                return -6
            quote = 0
            if name == b"filename*":
                soc = p
                while at(p) != 0 and (at(p) in _ALNUM or at(p) in MIME_CHARSET_SPECIAL):
                    p += 1
                if at(p) != 0x27 or p == soc:
                    return -16
                mpp.filename_charset = v[soc:p]
                p += 1
                sol = p
                while at(p) not in (0, 0x27):
                    p += 1
                if at(p) != 0x27:
                    self.flags["invalid_quoting"] = 1
                    return -17
                mpp.filename_language = v[sol:p]
                p += 1
                sof = p
                while at(p) not in (0, 0x3B):
                    if at(p) == 0x25:
                        if at(p + 1) == 0 or at(p + 2) == 0 or at(p + 1) not in _XDIGIT or at(p + 2) not in _XDIGIT:
                            return -18
                        p += 3
                    elif at(p) in _ALNUM or at(p) in ATTR_CHAR_SPECIAL:
                        p += 1
                    else:
                        return -19
                # apr_pmemdup without a terminator; the reference assumes
                # that apr_pstrdup below stops right after it
                value = v[sof:p]
            elif at(p) in (0x22, 0x27):
                quote = at(p)
                if quote == 0x27:
                    self.flags["invalid_quoting"] = 1
                p += 1
                if at(p) == 0:
                    return -7
                out = bytearray()
                while at(p) != 0:
                    if at(p) == 0x5C:
                        if at(p + 1) == 0:
                            return -8
                        if at(p + 1) in (quote, 0x5C):
                            p += 1
                    elif at(p) == quote:
                        break
                    out.append(at(p))
                    p += 1
                if at(p) == 0:
                    return -10
                p += 1
                value = bytes(out)
            else:
                start = p
                while at(p) != 0 and is_token_char(at(p)):
                    p += 1
                value = v[start:p]

            if name == b"name":
                self.validate_quotes(value, quote)
                if mpp.name is not None:
                    self.flags["duplicate_part_header"] = 1
                    return -14
                mpp.name = value
            elif name == b"filename":
                if mpp.filename:
                    self.flags["duplicate_part_header"] = 1
                    return -15
                self.validate_quotes(value, quote)
                mpp.filename = _cstr(value)
            elif name == b"filename*":
                if mpp.filename_star:
                    self.flags["duplicate_part_header"] = 1
                    return -15
                from model import urldecode_nonstrict
                raw = _cstr(value)
                decoded = urldecode_nonstrict(raw, plus_to_space=False)
                if _url_invalid_count(raw):
                    self.flags["invalid_part"] = 1
                mpp.filename_star = _cstr(decoded)
            else:
                return -11
            if at(p) != 0:
                while at(p) in (0x09, 0x20):
                    p += 1
                if at(p) == 0:
                    return 1
                if at(p) != 0x3B:
                    if at(p - 1) in (0x27, 0x22):
                        self.flags["invalid_quoting"] = 1
                    return -12
                p += 1
        return 1

    def process_part_header(self):
        """multipart_process_part_header"""
        b = bytes(self.buf)
        mpp = self.mpp
        if b"\x00" in b:
            raise ParseError("Multipart: Nul byte in part headers.")
        self.no_files_length += len(b)
        if len(b) > 1:
            if b[-2] == 0x0D:
                self.flags["crlf_line"] = 1
            else:
                self.flags["lf_line"] = 1
        else:
            self.flags["lf_line"] = 1
        if b in (b"\r\n", b"\n"):
            cd = mpp.header(b"Content-Disposition")
            if cd is None:
                raise ParseError("Multipart: Part missing Content-Disposition header.")
            rc = self.parse_content_disposition(cd)
            if rc < 0:
                raise ParseError("Multipart: Invalid Content-Disposition header (%d)." % rc)
            if mpp.name is None:
                raise ParseError("Multipart: Content-Disposition header missing name field.")
            if mpp.filename is not None:
                if b"filename=" not in _cstr(cd) and b"filename*=" not in _cstr(cd):
                    raise ParseError("Multipart: Invalid Content-Disposition header (filename).")
                mpp.type = "file"
            else:
                mpp.type = "form"
            self.mpp_state = 1
            self.mpp_substate_part_data_read = 0
            mpp.last_header_name = None
            if mpp.last_header_line is not None:
                mpp.header_lines.append(mpp.last_header_line)
            return
        if _isspace(b[0]):
            self.flags["header_folding"] = 1
            if b[0] not in (0x09, 0x20):
                self.flags["invalid_header_folding"] = 1
            if mpp.last_header_name is None:
                raise ParseError("Multipart: Invalid part header (folding error).")
            i = 0
            while i < len(b) and _isspace(b[i]):
                if b[i] not in (0x09, 0x20):
                    self.flags["invalid_header_folding"] = 1
                i += 1
            new_value = remove_lf_crlf(b[i:])
            old = mpp.header(mpp.last_header_name) or b""
            new_value = old + b" " + new_value
            mpp.headers[mpp.last_header_name.lower()] = (mpp.last_header_name, new_value)
            if len(new_value) > BUF_SIZE:
                raise ParseError("Multipart: Part header too long.")
            if mpp.last_header_line is not None:
                mpp.last_header_line = mpp.last_header_name + b": " + new_value
            return
        if mpp.last_header_line is not None:
            mpp.header_lines.append(mpp.last_header_line)
        mpp.last_header_line = remove_lf_crlf(b)
        colon = b.find(b":")
        if colon < 0:
            raise ParseError("Multipart: Invalid part header (colon missing).")
        name = b[:colon]
        if colon == 0:
            raise ParseError("Multipart: Invalid part header (header name missing).")
        if any(c < 33 or c > 126 for c in name):
            raise ParseError("Multipart: Invalid part header (contains invalid character).")
        i = colon + 1
        while i < len(b) and b[i] in (0x09, 0x20):
            i += 1
        value = remove_lf_crlf(b[i:])
        if name.lower() in mpp.headers:
            self.flags["duplicate_part_header"] = 1
            raise ParseError("Multipart: Duplicate part header.")
        mpp.headers[name.lower()] = (name, value)
        mpp.last_header_name = name

    def process_part_data(self):
        """multipart_process_part_data (files are not stored: sizes only)"""
        mpp = self.mpp
        self.mpp_substate_part_data_read = 1
        b = self.buf
        reserved = b""
        if len(b) >= 1 and b[-1] == 0x0A:
            reserved = bytes(b[-2:]) if len(b) >= 2 and b[-2] == 0x0D else b"\n"
            del b[len(b) - len(reserved):]
        n_res, res = self.reserve
        if mpp.type == "file":
            if self.extract:
                if self.nfiles >= self.file_limit:
                    self.flags["file_limit_exceeded"] = 1
                elif not mpp.extracted:
                    mpp.extracted = True     # temporary file created
                    self.nfiles += 1
            mpp.size += len(b) + n_res
            mpp.length += len(b) + n_res
        else:
            self.no_files_length += len(b) + n_res
            data = (res[:n_res] if n_res else b"") + bytes(b)
            mpp.value_parts.append(data)
            mpp.length += len(data)
        self.reserve = (len(reserved), reserved) if reserved else (0, b"")

    def process_boundary(self, last_part):
        """multipart_process_boundary"""
        mpp = self.mpp
        if mpp is not None:
            if mpp.type != "file":
                out, offset = bytearray(), 0
                for d in mpp.value_parts:
                    if offset + len(d) <= mpp.length:
                        out += d
                        offset += len(d)
                mpp.value = bytes(out)
            if mpp.name is not None:
                self.parts.append(mpp)
            else:
                self.flags["invalid_part"] = 1
            self.mpp = None
        if not last_part:
            self.mpp = Part()
            self.mpp_state = 0
            self.mpp_substate_part_data_read = 0
            self.reserve = (0, b"")

    # ------------------------------------------------------------ input
    def process_chunk(self, data):
        """multipart_process_chunk"""
        if not data:
            return
        self.seen_data = 1
        if self.is_complete:
            self.flags["data_before"] = 1
            return
        bnd = self.boundary
        blen = len(bnd)
        i, n = 0, len(data)
        while i < n:
            c = data[i]
            process_buffer = False
            if c == 0x0D and self.bufleft == 1:
                process_buffer = True
            else:
                i += 1
                self.buf.append(c)
                self.bufleft -= 1
            if c == 0x0A or self.bufleft == 0 or process_buffer:
                processed_as_boundary = False
                b = bytes(self.buf)
                cb = _cstr(b)

                def at(k):
                    return cb[k] if k < len(cb) else 0

                if self.buf_contains_line and len(cb) > 3 and cb[:2] == b"--":
                    if len(cb) >= blen + 2 and cb[2:2 + blen] == bnd:
                        if self.crlf_state_buf_end == 2:
                            self.flags["lf_line"] = 1
                        if self.mpp_substate_part_data_read == 0 and self.boundary_count > 0:
                            self.flags["invalid_part"] = 1
                        else:
                            be = 2 + blen
                            is_final = False
                            if at(be) == 0x2D and at(be + 1) == 0x2D:
                                is_final = True
                                be += 2
                                if self.is_complete:
                                    self.flags["error"] = 1
                                    raise ParseError("Multipart: Invalid boundary (final duplicate).")
                            if (at(be) == 0x0D and at(be + 1) == 0x0A and at(be + 2) == 0) or \
                                    (at(be) == 0x0A and at(be + 1) == 0):
                                self.flags["lf_line" if at(be) == 0x0A else "crlf_line"] = 1
                                self.process_boundary(is_final)
                                if is_final:
                                    self.is_complete = 1
                                processed_as_boundary = True
                                self.boundary_count += 1
                            else:
                                self.flags["error"] = 1
                                raise ParseError("Multipart: Invalid boundary.")
                    else:
                        if self.flags["boundary_quoted"] and len(cb) >= blen + 3 and cb[2] == 0x22 \
                                and cb[3:3 + blen] == bnd:
                            self.flags["error"] = 1
                            raise ParseError("Multipart: Invalid boundary (quotes).")
                        p = 2
                        while _isspace(at(p)):
                            p += 1
                        if p != 2 and cb[p:p + blen] == bnd:
                            self.flags["error"] = 1
                            raise ParseError("Multipart: Invalid boundary (whitespace).")
                        self.flags["unmatched_boundary"] = 1
                elif self.buf_contains_line:
                    for k in range(len(b)):
                        if b[k] == 0x2D and k + 1 < len(b) and b[k + 1] == 0x2D:
                            if _cstr(b[k + 2:k + 2 + blen]) == bnd:
                                self.flags["unmatched_boundary"] = 1
                                break
                if not processed_as_boundary:
                    if self.mpp is None:
                        self.flags["data_before"] = 1
                    elif self.mpp_state == 0:
                        if self.bufleft == 0 or process_buffer:
                            self.flags["error"] = 1
                            raise ParseError("Multipart: Part header line over %d bytes long" % BUF_SIZE)
                        try:
                            self.process_part_header()
                        except ParseError:
                            self.flags["error"] = 1
                            raise
                    else:
                        self.process_part_data()
                self.buf = bytearray()
                self.bufleft = BUF_SIZE
                self.buf_contains_line = 1 if c == 0x0A else 0
                if c == 0x0A:
                    self.crlf_state = 3 if self.crlf_state == 1 else 2
                self.crlf_state_buf_end = self.crlf_state
            if c == 0x0D:
                self.crlf_state = 1
            elif c != 0x0A:
                self.crlf_state = 0
            if self.is_complete and i < n:
                self.flags["data_after"] = 1
                return

    def complete(self):
        """multipart_complete"""
        if self.seen_data and not self.is_complete:
            if self.boundary_count > 0:
                b = bytes(self.buf)
                bnd = self.boundary
                if self.buf_contains_line and len(b) == 4 + len(bnd) and b[:2] == b"--" \
                        and _cstr(b[2:2 + len(bnd)]) == bnd and b[2 + len(bnd):4 + len(bnd)] == b"--":
                    if self.crlf_state_buf_end == 2 and self.flags["lf_line"] != 1:
                        self.flags["lf_line"] = 1
                    if self.mpp_substate_part_data_read == 0:
                        self.flags["invalid_part"] = 1
                    self.process_boundary(True)
                    self.is_complete = 1
                if not self.is_complete:
                    raise ParseError("Multipart: Final boundary missing.")
            else:
                raise ParseError("Multipart: No boundaries found in payload.")


def _url_invalid_count(b):
    """invalid_count of urldecode_nonstrict_inplace_ex_plus: '%' not
    followed by two hex digits."""
    count, i, n = 0, 0, len(b)
    while i < n:
        if b[i] == 0x25:
            if i + 2 < n and b[i + 1] in _XDIGIT and b[i + 2] in _XDIGIT:
                i += 3
                continue
            count += 1
        i += 1
    return count


def _count_boundary_params(s):
    """multipart_count_boundary_params"""
    s = _cstr(s).lower()
    count, k = 0, 0
    while True:
        k = s.find(b"boundary", k)
        if k < 0:
            return count
        k += 8
        if b"=" in s[k:]:
            count += 1


def _boundary_chars_valid(b):
    for k, c in enumerate(b):
        if not (c in _ALNUM or (c == 0x20 and k + 1 < len(b)) or c in b"'()+_,-./:=?"):
            return False
    return True


def init(content_type, extract=False, file_limit=100):
    """multipart_init: -> (Multipart, error message or None). The parser
    exists even when init fails (its flags are read by the variables)."""
    mpd = Multipart(content_type, b"", extract, file_limit)
    ct = _cstr(content_type) if content_type is not None else None

    def fail(msg):
        mpd.flags["error"] = 1
        return mpd, msg

    if ct is None:
        return fail("Multipart: Content-Type header not available.")
    if len(ct) > 1024:
        return fail("Multipart: Invalid boundary in C-T (length).")
    if ct[:19].lower() != b"multipart/form-data":
        return fail("Multipart: Invalid MIME type.")
    if _count_boundary_params(ct) > 1:
        return fail("Multipart: Multiple boundary parameters in C-T.")
    bpos = ct.find(b"boundary")
    if bpos < 0:
        if _count_boundary_params(ct) > 0:
            return fail("Multipart: Invalid boundary in C-T (case sensitivity).")
        return fail("Multipart: Boundary not found in C-T.")
    seen_semicolon = False
    for c in ct[19:bpos]:
        if not _isspace(c):
            if not seen_semicolon and c == 0x3B:
                seen_semicolon = True
            else:
                return fail("Multipart: Invalid boundary in C-T (malformed).")
    if not seen_semicolon:
        mpd.flags["missing_semicolon"] = 1
    eq = ct.find(b"=", bpos + 8)
    if eq < 0:
        return fail("Multipart: Invalid boundary in C-T (malformed).")
    for c in ct[bpos + 8:eq]:
        if _isspace(c):
            mpd.flags["boundary_whitespace"] = 1
        else:
            return fail("Multipart: Invalid boundary in C-T (parameter name).")
    b = ct[eq + 1:]
    if b[:1] and _isspace(b[0]):
        mpd.flags["boundary_whitespace"] = 1
    if len(b) >= 2 and b[0] == 0x22 and b[-1] == 0x22:
        mpd.boundary = b[1:-1]
        mpd.flags["boundary_quoted"] = 1
    else:
        if b[:1] == b'"' or (len(b) >= 2 and b[-1] == 0x22):
            return fail("Multipart: Invalid boundary in C-T (quote).")
        mpd.boundary = b
    if _count_boundary_params(mpd.boundary) != 0:
        return fail("Multipart: Invalid boundary in C-T (content).")
    if not _boundary_chars_valid(mpd.boundary):
        return fail("Multipart: Invalid boundary in C-T (characters).")
    if not mpd.boundary:
        return fail("Multipart: Invalid boundary in C-T (empty).")
    return mpd, None


def process(t, rb, body, force):
    """msc_reqbody.c with the MULTIPART processor, the body in one chunk."""
    from body import add_arguments
    # (@inspectFile also makes v2 extract files; the operator is not modeled)
    c = t.config
    mpd, err = init(t.content_type, c.get("upload_keep_files", "off") != "off", c.get("upload_file_limit", 100))
    rb.multipart = mpd
    if err:
        rb.error, rb.error_msg = 1, err
    else:
        try:
            mpd.process_chunk(body)
        except ParseError as e:
            rb.error, rb.error_msg = 1, "Multipart parsing error: %s" % e
    rb.no_files_length = mpd.no_files_length
    if rb.error:
        if force:
            rb.buffer = body[:c.get("request_body_limit", 134217728)]   # end_raw cuts at the limit
            rb.length = len(rb.buffer)
        return rb
    try:
        mpd.complete()
    except ParseError as e:
        # multipart_complete fails: the request fails (500)
        rb.error, rb.error_msg = 1, "Multipart parsing error: %s" % e
        rb.rejected = 500
        return rb
    add_arguments(t, rb, [(p.name, p.value) for p in mpd.parts if not p.is_file])
    return rb
