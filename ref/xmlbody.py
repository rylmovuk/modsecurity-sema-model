"""XML request body processor and the XML variable (msc_xml.c, re_variables.c).

Like ref/pcre.py, a ctypes binding to the system libxml2, making the calls
v2 makes: a push parser context created with the body
(xmlCreatePushParserCtxt), terminated with xmlParseChunk(.., 1); the
document is kept only if the context says it is well formed. XML:xpath
evaluates the expression (namespaces from the rule's xmlns actions) and
yields xmlNodeGetContent of every node of the result.

Not modeled: SecParseXmlIntoArgs On/OnlyArgs (the SAX pass that adds ARGS),
SecXmlExternalEntity On, and bodies that v2 would see in more than one
chunk when they are not well formed (where the error is found then decides
between REQBODY_ERROR and a failed request).
"""

import ctypes
import ctypes.util

from errors import Unsupported

_lib = ctypes.CDLL(ctypes.util.find_library("xml2") or "libxml2.so.2")
_vp, _cp = ctypes.c_void_p, ctypes.c_char_p
_lib.xmlCreatePushParserCtxt.restype = _vp
_lib.xmlCreatePushParserCtxt.argtypes = [_vp, _vp, _cp, ctypes.c_int, _cp]
_lib.xmlParseChunk.argtypes = [_vp, _cp, ctypes.c_int, ctypes.c_int]
_lib.xmlFreeParserCtxt.argtypes = [_vp]
_lib.xmlFreeDoc.argtypes = [_vp]
_lib.xmlXPathNewContext.restype = _vp
_lib.xmlXPathNewContext.argtypes = [_vp]
_lib.xmlXPathFreeContext.argtypes = [_vp]
_lib.xmlXPathRegisterNs.argtypes = [_vp, _cp, _cp]
_lib.xmlXPathEvalExpression.restype = _vp
_lib.xmlXPathEvalExpression.argtypes = [_cp, _vp]
_lib.xmlXPathFreeObject.argtypes = [_vp]
_lib.xmlNodeGetContent.restype = _vp
_lib.xmlNodeGetContent.argtypes = [_vp]
_xmlFree = ctypes.CFUNCTYPE(None, _vp).in_dll(_lib, "xmlFree")
# v2 leaves libxml2's error reporting alone (it goes to httpd's stderr);
# here it is silenced.
_ERRFUNC = ctypes.CFUNCTYPE(None, _vp, _vp)(lambda ctx, err: None)
_lib.xmlSetStructuredErrorFunc.argtypes = [_vp, _vp]
_lib.xmlSetStructuredErrorFunc(None, ctypes.cast(_ERRFUNC, _vp))


class _Ctxt(ctypes.Structure):
    """The first fields of xmlParserCtxt (stable since libxml2 2.0)."""
    _fields_ = [("sax", _vp), ("userData", _vp), ("myDoc", _vp), ("wellFormed", ctypes.c_int)]


class _XPathObject(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("nodesetval", _vp)]


class _NodeSet(ctypes.Structure):
    _fields_ = [("nodeNr", ctypes.c_int), ("nodeMax", ctypes.c_int), ("nodeTab", ctypes.POINTER(_vp))]


SINGLE_CHUNK = 8192   # apache2_io.c reads the body in brigades of up to HUGE_STRING_LEN


class Document:
    def __init__(self, doc):
        self.doc = doc
        self._cache = {}

    def __del__(self):
        if self.doc:
            _lib.xmlFreeDoc(self.doc)
            self.doc = None

    def xpath(self, expr, namespaces=()):
        """re_variables.c var_xml_generate: contents of the selected nodes, or
        None when v2 fails the variable (bad expression: rc -1)."""
        key = (expr, tuple(namespaces))
        if key in self._cache:
            return self._cache[key]
        ctx = _lib.xmlXPathNewContext(self.doc)
        out = []
        try:
            for prefix, href in namespaces:
                if _lib.xmlXPathRegisterNs(ctx, prefix, href) != 0:
                    raise Unsupported("xmlns registration failed")
            obj = _lib.xmlXPathEvalExpression(expr, ctx)
            if not obj:
                out = None
            else:
                ns = _XPathObject.from_address(obj).nodesetval
                if ns:
                    s = _NodeSet.from_address(ns)
                    for i in range(s.nodeNr):
                        c = _lib.xmlNodeGetContent(s.nodeTab[i])
                        if c:
                            out.append(ctypes.string_at(c))
                            _xmlFree(c)
                _lib.xmlXPathFreeObject(obj)
        finally:
            _lib.xmlXPathFreeContext(ctx)
        self._cache[key] = out
        return out


def process(t, rb, body, force):
    """msc_xml.c xml_init / xml_process_chunk / xml_complete (SecParseXmlIntoArgs Off)."""
    if t.config.get("parse_xml_into_args", "off") != "off":
        raise Unsupported("SecParseXmlIntoArgs %s" % t.config.get("parse_xml_into_args"))
    if t.config.get("xml_external_entity", "off") != "off":
        raise Unsupported("SecXmlExternalEntity On")
    if not body:
        return rb   # no data: no parsing context, nothing to complete
    ctxt = _lib.xmlCreatePushParserCtxt(None, None, body, len(body), b"body.xml")
    if not ctxt:
        rb.error, rb.error_msg = 1, "XML parser error: XML: Failed to create parsing context."
        return rb
    _lib.xmlParseChunk(ctxt, None, 0, 1)
    c = _Ctxt.from_address(ctxt)
    well_formed, doc = c.wellFormed, c.myDoc
    c.myDoc = None
    _lib.xmlFreeParserCtxt(ctxt)
    if well_formed != 1:
        if doc:
            _lib.xmlFreeDoc(doc)
        if len(body) > SINGLE_CHUNK:
            raise Unsupported("XML body not well formed, in more than one chunk")
        # xml_complete fails: the request fails (httpd answers 500)
        rb.error, rb.error_msg = 1, "XML parser error: XML: Failed to parse document."
        rb.rejected = 500
        return rb
    rb.xml = Document(doc)
    return rb
