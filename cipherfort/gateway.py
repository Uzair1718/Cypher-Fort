"""Minimal fixed-response WSGI adapter for owned staging only, not an internet server."""
import json, re
from cipherfort.kernel import valid_id
DENIED=b'{"ok":0,"value":"00000"}'
def response(value):
    if type(value) is int and 0<=value<=65535:
        return ('{"ok":1,"value":"%05d"}'%value).encode("ascii")
    return DENIED
class Gateway:
    def __init__(self,kernel): self.kernel=kernel
    def __call__(self,environ,start_response):
        result=None
        try:
            kind=environ.get("REQUEST_METHOD")
            path=environ.get("PATH_INFO","")
            header=environ.get("HTTP_AUTHORIZATION","")
            if (kind=="POST" and path=="/observe" and len(header)<=1032 and header.startswith("Bearer ") and
                    environ.get("CONTENT_TYPE")=="application/json"):
                ln=environ.get("CONTENT_LENGTH","")
                if isinstance(ln,str) and re.fullmatch(r"[0-9]{1,3}",ln) and 0<int(ln)<=512:
                    data=environ["wsgi.input"].read(int(ln))
                    if len(data)==int(ln):
                        req=json.loads(data)
                        if isinstance(req,dict) and set(req)=={"version","channel"} and valid_id(req["version"]) and valid_id(req["channel"]):
                            result=self.kernel.release(header[7:],req["version"],req["channel"])
        except (ValueError,TypeError,KeyError,RecursionError,UnicodeError,OSError):
            pass
        body=response(result)
        start_response("200 OK",[("Content-Type","application/json"),("Content-Length",str(len(body))),("Cache-Control","no-store"),("X-Content-Type-Options","nosniff")])
        return [body]
