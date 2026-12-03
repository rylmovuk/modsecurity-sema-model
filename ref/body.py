"""Request body processing (msc_reqbody.c) for Parse.

v2 reads the request body after phase 1, with the configuration phase 1
left: the processor (msr->msc_reqbody_processor: URLENCODED or MULTIPART
from the Content-Type, or what ctl:requestBodyProcessor set), body access
(SecRequestBodyAccess, ctl:requestBodyAccess) and forced buffering
(ctl:forceRequestBodyVariable). `RequestBody` is the result: what the
body-derived variables of phases 2-4 see, and whether the engine rejects
the transaction because of the body (rev4: ref/specialize.py).

Processors report errors in two ways, as in v2: an error while the data is
stored (process) sets REQBODY_ERROR and processing goes on; an error when
the body is complete (complete) also fails the request (httpd answers 500,
phase 2 does not run).
"""

from errors import Unsupported


SINGLE_CHUNK = 8192   # apache2_io.c reads the body in brigades of up to HUGE_STRING_LEN


class RequestBody:
    """Outcome of reading and processing the request body.

    args: [(name, value)] added to ARGS / ARGS_POST (origin BODY)
    buffer: REQUEST_BODY (msr->msc_reqbody_buffer) or None
    length: REQUEST_BODY_LENGTH
    error, error_msg: REQBODY_ERROR, REQBODY_ERROR_MSG
    rejected: HTTP status when the engine fails the request (413, 500), else None
    xml: parsed XML document (ref/xmlbody.py) or None
    multipart: parsed multipart data (ref/multipart.py) or None
    """

    def __init__(self):
        self.args = []
        self.buffer = None
        self.length = 0
        self.error, self.error_msg = 0, ""
        self.rejected = None
        self.xml = None
        self.multipart = None
        self.urlencoded_error = 0
        self.no_files_length = 0


def add_arguments(t, rb, args):
    """msc_parsers.c add_argument: the arguments table (GET + body) holds at
    most SecArgumentsLimit entries; the first one dropped sets REQBODY_ERROR."""
    room = max(t.arguments_limit - len(t.args_get) - len(rb.args), 0)
    rb.args += args[:room]
    if len(args) > room and rb.error != 1:
        rb.error, rb.error_msg = 1, "SecArgumentsLimit exceeded"


def process(t, processor, access, force, engine, limit_action):
    """Read t's request body like apache2_io.c read_request_body and
    msc_reqbody.c. engine: "on" | "detectiononly"; limit_action: "reject" |
    "processpartial" (DetectionOnly, by directive or ctl, switches it to partial).

    The body is modeled as one chunk: v2 hands the processor the data in
    the brigade's chunks, which only matters once a limit is crossed."""
    from model import parse_arguments
    rb = RequestBody()
    if t.args_get_error:
        rb.error, rb.error_msg = 1, "SecArgumentsLimit exceeded"
    c = t.config
    body = t.req.body
    if not t.reqbody_should_exist() or not access:
        return rb
    if t.req.body_read_error:
        # apache2_io.c: reading the brigade fails, httpd answers 400
        rb.rejected = 400
        return rb
    reject = limit_action == "reject"
    limit = c.get("request_body_limit", 134217728)
    no_files_limit = c.get("request_body_no_files_limit", 1048576)
    # modsecurity_request_body_end_raw cuts REQUEST_BODY (and what is parsed
    # from it) at the limit; the processors have seen the whole chunk by then
    raw = body[:limit] if limit > 0 else body
    if len(body) > limit:
        if reject and engine == "on":
            rb.rejected = 413
            return rb
        if len(body) > SINGLE_CHUNK:
            # reading stops after the chunk that crosses the limit
            raise Unsupported("request body over SecRequestBodyLimit, in more than one chunk")
    rb.length = len(body)
    if processor is None or rb.error:
        # no processor, or an error before the body (SecArgumentsLimit on
        # the query string): the processor is not run; with forced
        # buffering REQUEST_BODY is the raw body (modsecurity_request_body_end_raw)
        if force:
            rb.buffer, rb.length = raw, len(raw)
        rb.no_files_length = len(body) if force else 0
    elif processor == "URLENCODED":
        rb.buffer, rb.length = raw, len(raw)
        sep = c.get("argument_separator", "&").encode()
        add_arguments(t, rb, parse_arguments(raw, sep))
        rb.no_files_length = len(body)
    elif processor == "JSON":
        import jsonbody
        rb = jsonbody.process(t, rb, body, force)
        rb.no_files_length = len(body)
    elif processor == "XML":
        import xmlbody
        rb = xmlbody.process(t, rb, body, force)
        rb.no_files_length = len(body)
    elif processor == "MULTIPART":
        import multipart
        rb = multipart.process(t, rb, body, force)   # counts header lines and form data
    else:
        rb.no_files_length = None
    if rb.no_files_length is not None and rb.no_files_length > no_files_limit:
        # msc_reqbody.c: modsecurity_request_body_end returns -5 whatever the
        # engine mode and limit action, and httpd answers 413
        rb.rejected = 413
        rb.error = 1
    if rb.no_files_length is not None:
        return rb
    # msc_reqbody.c modsecurity_request_body_start: unknown processor
    rb.rejected = 500
    return rb
