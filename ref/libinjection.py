"""ctypes binding to libinjection, the library behind @detectSQLi / @detectXSS.

ModSecurity v2.9.15 links the libinjection sources of its submodule
apache2/others/libinjection; tools/build-libinjection.sh compiles the same
sources (pinned commit) into third_party/build/libinjection.so. As with
PCRE, the reference uses the library itself: Match(v, @detectSQLi) is by
definition what libinjection says about v.
"""

import ctypes
from pathlib import Path

from errors import Unsupported

SO = Path(__file__).resolve().parent.parent / "third_party" / "build" / "libinjection.so"
RESULT_FALSE, RESULT_TRUE, RESULT_ERROR = 0, 1, -1
_lib = None


def _load():
    global _lib
    if _lib is None:
        if not SO.exists():
            raise Unsupported("libinjection not built (tools/build-libinjection.sh)")
        _lib = ctypes.CDLL(str(SO))
        _lib.libinjection_sqli.restype = ctypes.c_int
        _lib.libinjection_sqli.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        _lib.libinjection_xss.restype = ctypes.c_int
        _lib.libinjection_xss.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    return _lib


def sqli(value):
    """-> (result, fingerprint bytes)"""
    fp = ctypes.create_string_buffer(8)
    rc = _load().libinjection_sqli(value, len(value), fp)
    return rc, fp.value


def xss(value):
    return _load().libinjection_xss(value, len(value))
