#!/usr/bin/env python3
"""Unit tests of the reference's auxiliary functions (Parse, Transform, Match).

    python3 -m unittest ref/test_functions.py

The functions are checked against ModSecurity v2 differentially (tools/
offline.py, ref/test_ref.py); these cases pin down the v2 quirks found that
way, so that a change to a port shows up without the corpora.
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "policy"))
import acmp  # noqa: E402
import functions  # noqa: E402
import model  # noqa: E402
import multipart  # noqa: E402
import tfns  # noqa: E402

T = functions.Transforms({})


class Transformations(unittest.TestCase):
    def test_simple_decoders(self):
        self.assertEqual(tfns.html_entity_decode(b"&lt;&#x41;&#65;&foo;&colon;&#;"), b"<AA&foo;:&#;")
        self.assertEqual(tfns.js_decode(b"\\x41\\u0042\\101\\n\\q\\"), b"ABA\nq\\")
        self.assertEqual(tfns.js_decode(b"\\uff21"), b"A")          # full width: low byte + 0x20
        self.assertEqual(tfns.css_decode(b"\\41 x\\\nz\\"), b"Axz")
        self.assertEqual(tfns.escape_seq_decode(b"\\x41\\101\\q\\n"), b"AAq\n")
        self.assertEqual(tfns.url_decode_uni(b"%41%u0042+%zz%u12"), b"AB %zz%u12")
        self.assertEqual(tfns.cmdline(b"C:\\\"Win\"^dows ,; /c"), b"c:windows/c")
        self.assertEqual(tfns.utf8_to_unicode(b"a\xc3\xa9"), b"a%u00e9")
        self.assertEqual(tfns.utf8_to_unicode(b"\xf0\x9f\x98\x80"), b"%u1f60")   # cut to 6 characters

    def test_url_decode_uni_map(self):
        umap = {0xff0e: 0x2e}
        self.assertEqual(tfns.url_decode_uni(b"%uff0e%uff0f", umap), b"./")   # unmapped: low byte + 0x20

    def test_normalize_path(self):
        self.assertEqual(tfns.normalize_path(b"/a/./b/../c//d"), b"/a/c/d")
        self.assertEqual(tfns.normalize_path(b"../../x"), b"../../x")
        self.assertEqual(tfns.normalize_path(b"\\a\\..\\b", win=True), b"/b")

    def test_base64_decode_reads_the_stale_tail(self):
        # removeWhitespace shortens the value in place without a NUL, and
        # base64Decode reads the buffer as a C string (v2: 8 bytes, not 7)
        out = T(b"time warner", ["removeWhitespace", "base64Decode"])
        self.assertEqual(out, b"\xb6)\x9e\xc1\xaa\xe7z\xba")
        self.assertEqual(T(b"timewarner", ["base64Decode"]), b"\xb6)\x9e\xc1\xaa\xe7z")

    def test_multimatch_values(self):
        # the operator sees the value before the first transformation and
        # after every one that reports a change
        self.assertEqual(T.multi(b"A+b", ["lowercase", "urlDecode", "trim"]), [b"A+b", b"a+b", b"a b"])
        self.assertEqual(T.multi(b"x", ["length"]), [b"x", b"1"])

    def test_names_are_case_insensitive(self):
        self.assertEqual(T(b"\xc3\xa9", ["Utf8toUnicode"]), b"%u00e9")


class PhraseMatch(unittest.TestCase):
    def test_acmp_reports_the_node_text(self):
        m = acmp.ACMP([b"abcd", b"bc"])
        self.assertEqual(m.search(b"xabcx"), b"abc")     # found through an output link
        self.assertEqual(acmp.ACMP([b"Foo"]).search(b"a FOO b"), b"Foo")

    def test_pm_content(self):
        self.assertEqual(acmp.pm_phrases(b"a |41 42| \\;x"), [b"a", b"AB", b";x"])
        self.assertEqual(acmp.pm_file_phrases(b"# c\n x \nab\n\n  cd  \n"), [b"ab", b"cd"])


class Regexes(unittest.TestCase):
    def test_cached_is_per_thread(self):
        import threading
        import pcre
        got = []
        t = threading.Thread(target=lambda: got.append(pcre.cached(b"a+")))
        t.start()
        t.join()
        self.assertIs(pcre.cached(b"a+"), pcre.cached(b"a+"))
        self.assertIsNot(pcre.cached(b"a+"), got[0])


class Parse(unittest.TestCase):
    def test_httpd_path(self):
        self.assertEqual(model.httpd_normalize_path(b"/a/%2e%2E/b//c"), (b"/b/c", True))
        self.assertEqual(model.httpd_normalize_path(b"/.."), (b"/", False))
        self.assertEqual(model.httpd_unescape_url(b"/%41%2F%00"), (b"/A%2F\x00", 404))

    def test_headers_merged(self):
        r = model.parse_request(b"GET / HTTP/1.1\r\nA: 1\r\na: 2\r\nContent-Length: 1\r\n"
                                b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        self.assertEqual(r.headers, [(b"A", b"1, 2"), (b"Transfer-Encoding", b"chunked")])

    def test_body_read_errors(self):
        self.assertTrue(model.parse_request(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc").body_read_error)
        chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        r = model.parse_request(chunked + b"3\r\nabc\r\n0\r\n\r\n")
        self.assertEqual((r.body, r.body_read_error), (b"abc", False))
        self.assertTrue(model.parse_request(chunked + b"3\nabc\n0\n").body_read_error)

    def test_no_path(self):
        self.assertEqual(model.split_target(b"?x=1"), (None, b"x=1"))
        self.assertEqual(model.split_target(b"http://h"), (None, None))
        self.assertEqual(model.split_target(b"h:80", b"CONNECT"), (None, None))

    def test_multipart(self):
        body = (b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n"
                b"--b\nContent-Disposition: form-data; name=f; filename=a.txt\r\n\r\nDATA\r\n--b--\r\nz")
        mpd, err = multipart.init(b"multipart/form-data; boundary=b")
        self.assertIsNone(err)
        mpd.process_chunk(body)
        mpd.complete()
        self.assertEqual([(p.name, p.type, p.value, p.size) for p in mpd.parts],
                         [(b"x", "form", b"1", 0), (b"f", "file", b"", 4)])
        flags = {k for k, v in mpd.flags.items() if v}
        self.assertEqual(flags, {"crlf_line", "lf_line", "data_after"})

    def test_multipart_init_flags(self):
        mpd, err = multipart.init(b"multipart/form-data boundary =\"q\"")
        self.assertIsNone(err)
        self.assertEqual({k for k, v in mpd.flags.items() if v},
                         {"missing_semicolon", "boundary_whitespace", "boundary_quoted"})
        self.assertIsNotNone(multipart.init(b"multipart/form-data; boundary=a; boundary=b")[1])

    def test_json_names(self):
        import jsonbody
        p = jsonbody._Parser(1000, 512)
        h = jsonbody._lib.yajl_alloc(jsonbody.ctypes.byref(p.cb), None, None)
        doc = b'{"a":[1,{"b":true}],"c":null}'
        self.assertEqual(jsonbody._lib.yajl_parse(h, doc, len(doc)), 0)
        self.assertEqual(jsonbody._lib.yajl_complete_parse(h), 0)
        jsonbody._lib.yajl_free(h)
        self.assertEqual(p.args, [(b"a.a", b"1"), (b"a.a.b", b"true"), (b"c", b"")])


if __name__ == "__main__":
    unittest.main()
