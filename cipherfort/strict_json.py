"""JSON parser rejecting duplicate keys and non-standard constants."""
import json

def _pairs(pairs):
    d={}
    for key,value in pairs:
        if key in d:
            raise ValueError("duplicate JSON member")
        d[key]=value
    return d

def _bad_constant(_):
    raise ValueError("non-finite JSON number")

def loads(data):
    return json.loads(data,object_pairs_hook=_pairs,parse_constant=_bad_constant)
