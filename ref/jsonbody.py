"""JSON request body processor (msc_json.c), on yajl like v2.

A ctypes binding to the system libyajl (2.1.0, the version in the harness
image), with the callbacks of msc_json.c ported: they name each scalar
"prefix.key" (top-level arrays start the prefix "array"; array elements
repeat the key of the array: {"a":[1]} gives ARGS a.a), stop the parser
past SecRequestBodyJsonDepthLimit or SecArgumentsLimit, and add the
arguments in document order.

As in msc_reqbody.c, an error while the data is parsed (yajl_parse) sets
REQBODY_ERROR and processing goes on; an error when the body is complete
(yajl_complete_parse: the document is incomplete) fails the request.
"""

import ctypes
import ctypes.util

from errors import Unsupported

_lib = ctypes.CDLL(ctypes.util.find_library("yajl") or "libyajl.so.2")
_vp, _sz, _int = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int
_CB0 = ctypes.CFUNCTYPE(_int, _vp)
_CBB = ctypes.CFUNCTYPE(_int, _vp, _int)
_CBI = ctypes.CFUNCTYPE(_int, _vp, ctypes.c_longlong)
_CBD = ctypes.CFUNCTYPE(_int, _vp, ctypes.c_double)
_CBS = ctypes.CFUNCTYPE(_int, _vp, ctypes.POINTER(ctypes.c_char), _sz)


class _Callbacks(ctypes.Structure):
    _fields_ = [("null", _CB0), ("boolean", _CBB), ("integer", _CBI), ("double", _CBD),
                ("number", _CBS), ("string", _CBS), ("start_map", _CB0), ("map_key", _CBS),
                ("end_map", _CB0), ("start_array", _CB0), ("end_array", _CB0)]


_lib.yajl_alloc.restype = _vp
_lib.yajl_alloc.argtypes = [ctypes.POINTER(_Callbacks), _vp, _vp]
_lib.yajl_config.argtypes = [_vp, _int, _int]
_lib.yajl_parse.argtypes = [_vp, ctypes.c_char_p, _sz]
_lib.yajl_complete_parse.argtypes = [_vp]
_lib.yajl_get_error.restype = _vp
_lib.yajl_get_error.argtypes = [_vp, _int, ctypes.c_char_p, _sz]
_lib.yajl_free_error.argtypes = [_vp, _vp]
_lib.yajl_free.argtypes = [_vp]
YAJL_ALLOW_PARTIAL_VALUES = 0x10
YAJL_STATUS_OK = 0


def _cstr(b):
    return b.split(b"\x00", 1)[0]


class _Parser:
    """msc_json.c's json_data and callbacks."""

    def __init__(self, room, depth_limit):
        self.prefix = None          # bytes or None
        self.current_key = None
        self.depth = 0
        self.depth_limit = depth_limit
        self.depth_exceeded = False
        self.args = []
        self.room = room            # SecArgumentsLimit minus the arguments already there
        self.limit_error = None
        cb = _Callbacks()
        cb.null = _CB0(lambda ctx: self.add(b""))
        cb.boolean = _CBB(lambda ctx, v: self.add(b"true" if v else b"false"))
        cb.number = _CBS(lambda ctx, p, n: self.add(ctypes.string_at(p, n)))
        cb.string = _CBS(lambda ctx, p, n: self.add(ctypes.string_at(p, n)))
        cb.start_map = _CB0(lambda ctx: self.start_map())
        cb.map_key = _CBS(lambda ctx, p, n: self.map_key(ctypes.string_at(p, n)))
        cb.end_map = _CB0(lambda ctx: self.end_map())
        cb.start_array = _CB0(lambda ctx: self.start_array())
        cb.end_array = _CB0(lambda ctx: self.end_array())
        self.cb = cb                # keep the callbacks alive

    def add(self, value):
        """json_add_argument"""
        if self.current_key is None:
            self.current_key = b""
        name = self.prefix + b"." + self.current_key if self.prefix is not None else self.current_key
        if len(self.args) >= self.room:
            self.limit_error = "More than %d JSON keys"
            return 0
        self.args.append((name, value))
        return 1

    def map_key(self, key):
        self.current_key = _cstr(key)      # apr_pstrndup
        return 1

    def _push(self):
        self.depth += 1
        if self.depth > self.depth_limit:
            self.depth_exceeded = True
            return 0
        return 1

    def start_array(self):
        if self.current_key is None and self.prefix is None:
            self.prefix = self.current_key = b"array"
        elif self.prefix is not None:
            self.prefix = self.prefix + b"." + self.current_key
        else:
            self.prefix = self.current_key
        return self._push()

    def end_array(self):
        if self.prefix is None:
            return 1
        sep = self.prefix.rfind(b".")
        self.prefix = self.prefix[:sep] if sep >= 0 else None
        self.depth -= 1
        return 1

    def start_map(self):
        if self.current_key is None:
            return 1            # top-level object
        if self.prefix is not None:
            self.prefix = self.prefix + b"." + self.current_key
        else:
            self.prefix = self.current_key
        return self._push()

    def end_map(self):
        if self.prefix is None:
            return 1
        sep = self.prefix.rfind(b".")
        if sep >= 0:
            self.prefix, self.current_key = self.prefix[:sep], self.prefix[sep + 1:]
        else:
            self.current_key, self.prefix = self.prefix, None
        self.depth -= 1
        return 1


def _error(h, text=None):
    p = _lib.yajl_get_error(h, 0, text, len(text) if text else 0)
    msg = ctypes.string_at(p).decode("latin-1").strip()
    _lib.yajl_free_error(h, p)
    return msg


def process(t, rb, body, force):
    """msc_json.c json_init / json_process_chunk / json_complete, the body
    in one chunk (yajl does not depend on the chunking)."""
    from body import add_arguments
    c = t.config
    room = t.arguments_limit - len(t.args_get)
    p = _Parser(room, c.get("request_body_json_depth_limit", 10000))
    h = _lib.yajl_alloc(ctypes.byref(p.cb), None, None)
    _lib.yajl_config(h, YAJL_ALLOW_PARTIAL_VALUES, 0)
    try:
        if body:
            if _lib.yajl_parse(h, body, len(body)) != YAJL_STATUS_OK:
                if p.depth_exceeded:
                    msg = "JSON depth limit exceeded"
                elif p.limit_error:
                    msg = p.limit_error % t.arguments_limit
                else:
                    msg = _error(h, body)
                add_arguments(t, rb, p.args)
                rb.error, rb.error_msg = 1, "JSON parsing error: " + msg
                if force:
                    # msc_reqbody.c: error, forced buffering: raw body, cut at the limit
                    rb.buffer = body[:t.config.get("request_body_limit", 134217728)]
                    rb.length = len(rb.buffer)
                return rb
        add_arguments(t, rb, p.args)
        p.args = []
        if _lib.yajl_complete_parse(h) != YAJL_STATUS_OK:
            add_arguments(t, rb, p.args)
            if body:   # json_complete fails: the request fails (500)
                msg = "JSON depth limit exceeded" if p.depth_exceeded else _error(h)
                rb.error, rb.error_msg = 1, "JSON parser error: " + msg
                rb.rejected = 500
            return rb
        add_arguments(t, rb, p.args)
    finally:
        _lib.yajl_free(h)
    return rb
