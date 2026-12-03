"""Minimal ctypes binding to libpcre2-8, used like ModSecurity v2 uses it.

v2 (re_operators.c, msc_pcre.c) compiles @rx patterns with
PCRE2_DOTALL | PCRE2_DOLLAR_ENDONLY and matches them with the interpreter
(the JIT only with configure's --enable-pcre-jit, which is not the default;
it counts SecPcreMatchLimit differently), with a match limit and a depth
limit (SecPcreMatchLimit / ...Recursion). Matching works on bytes. Using PCRE2 itself avoids attributing regex-engine
differences (Python's re vs PCRE) to the semantics under test.
"""

import ctypes
import ctypes.util
import threading

_lib = ctypes.CDLL(ctypes.util.find_library("pcre2-8") or "libpcre2-8.so.0")

PCRE2_DOTALL = 0x00000020
PCRE2_DOLLAR_ENDONLY = 0x00000010
PCRE2_ERROR_NOMATCH = -1
PCRE2_ERROR_MATCHLIMIT = -47
PCRE2_ERROR_DEPTHLIMIT = -53

_vp, _sz = ctypes.c_void_p, ctypes.c_size_t
_lib.pcre2_compile_8.restype = _vp
_lib.pcre2_compile_8.argtypes = [ctypes.c_char_p, _sz, ctypes.c_uint32, ctypes.POINTER(ctypes.c_int),
                                 ctypes.POINTER(_sz), _vp]
_lib.pcre2_match_data_create_from_pattern_8.restype = _vp
_lib.pcre2_match_data_create_from_pattern_8.argtypes = [_vp, _vp]
_lib.pcre2_match_context_create_8.restype = _vp
_lib.pcre2_match_context_create_8.argtypes = [_vp]
_lib.pcre2_set_match_limit_8.argtypes = [_vp, ctypes.c_uint32]
_lib.pcre2_set_depth_limit_8.argtypes = [_vp, ctypes.c_uint32]
_lib.pcre2_match_8.argtypes = [_vp, ctypes.c_char_p, _sz, _sz, ctypes.c_uint32, _vp, _vp]
_lib.pcre2_get_ovector_pointer_8.restype = ctypes.POINTER(_sz)
_lib.pcre2_get_ovector_pointer_8.argtypes = [_vp]
_lib.pcre2_get_ovector_count_8.restype = ctypes.c_uint32
_lib.pcre2_get_ovector_count_8.argtypes = [_vp]
_lib.pcre2_get_error_message_8.argtypes = [ctypes.c_int, ctypes.c_char_p, _sz]
for _free in (_lib.pcre2_code_free_8, _lib.pcre2_match_data_free_8, _lib.pcre2_match_context_free_8):
    _free.argtypes, _free.restype = [_vp], None

UNSET = ctypes.c_size_t(-1).value


class PcreError(Exception):
    pass


class LimitExceeded(Exception):
    """Match or depth limit hit (v2: MSC_PCRE_LIMITS_EXCEEDED)."""


def _message(code):
    buf = ctypes.create_string_buffer(256)
    _lib.pcre2_get_error_message_8(code, buf, 256)
    return buf.value.decode()


class Regex:
    def __init__(self, pattern, match_limit=1500, depth_limit=1500):
        if isinstance(pattern, str):
            pattern = pattern.encode("utf-8", "surrogateescape")
        err, off = ctypes.c_int(), _sz()
        self._re = _lib.pcre2_compile_8(pattern, len(pattern), PCRE2_DOTALL | PCRE2_DOLLAR_ENDONLY,
                                        ctypes.byref(err), ctypes.byref(off), None)
        if not self._re:
            raise PcreError("%s at offset %d" % (_message(err.value), off.value))
        self._md = _lib.pcre2_match_data_create_from_pattern_8(self._re, None)
        self._ctx = _lib.pcre2_match_context_create_8(None)
        _lib.pcre2_set_match_limit_8(self._ctx, match_limit)
        _lib.pcre2_set_depth_limit_8(self._ctx, depth_limit)

    def __del__(self):
        if _lib is None:      # interpreter shutdown
            return
        for free, attr in ((_lib.pcre2_match_context_free_8, "_ctx"), (_lib.pcre2_match_data_free_8, "_md"),
                           (_lib.pcre2_code_free_8, "_re")):
            ptr = getattr(self, attr, None)
            if ptr:
                free(ptr)

    def search(self, subject):
        """None, or the list of captured groups (bytes or None), group 0 first."""
        if isinstance(subject, str):
            subject = subject.encode("utf-8", "surrogateescape")
        rc = _lib.pcre2_match_8(self._re, subject, len(subject), 0, 0, self._md, self._ctx)
        if rc == PCRE2_ERROR_NOMATCH:
            return None
        if rc in (PCRE2_ERROR_MATCHLIMIT, PCRE2_ERROR_DEPTHLIMIT):
            raise LimitExceeded(_message(rc))
        if rc < 0:
            raise PcreError(_message(rc))
        ov = _lib.pcre2_get_ovector_pointer_8(self._md)
        n = _lib.pcre2_get_ovector_count_8(self._md)
        groups = []
        for i in range(min(rc if rc > 0 else n, n)):
            a, b = ov[2 * i], ov[2 * i + 1]
            groups.append(None if a == UNSET else subject[a:b])
        return groups


_LOCAL = threading.local()


def cached(pattern):
    """A compiled pattern for the regexes v2 compiles with default limits
    (ctl exclusions, variable selectors): the same few recur for every value.
    One cache per thread: a Regex must not be used concurrently, since the
    interpreter keeps its working frames in the match data."""
    cache = _LOCAL.__dict__.setdefault("cache", {})
    r = cache.get(pattern)
    if r is None:
        if len(cache) > 10000:
            cache.clear()
        r = cache[pattern] = Regex(pattern)
    return r
