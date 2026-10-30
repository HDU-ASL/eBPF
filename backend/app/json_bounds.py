"""Decode untrusted JSON without relying on the interpreter recursion limit."""
import json
import math


class JSONNestingError(ValueError):
    pass


def _nonfinite(value):
    raise ValueError("non_finite_json_number")


def _text(value):
    value.encode("utf-8")
    if "\0" in value:raise ValueError("json_nul_not_persistable")


def loads(value,max_depth=64):
    try:decoded=json.loads(value,parse_constant=_nonfinite)
    except RecursionError as exc:raise JSONNestingError("json_nesting_exceeded") from exc
    # Iterator frames use O(depth) space rather than copying every item into a
    # second work queue. The wire byte cap is enforced by each caller.
    stack=[iter([decoded])]
    while stack:
        try:item=next(stack[-1])
        except StopIteration:
            stack.pop();continue
        if isinstance(item,float) and not math.isfinite(item):
            raise ValueError("non_finite_json_number")
        if isinstance(item,str):_text(item)
        if isinstance(item,(dict,list)):
            if len(stack)>max_depth:raise JSONNestingError("json_nesting_exceeded")
            if isinstance(item,dict):
                for key in item:_text(key)
            stack.append(iter(item.values() if isinstance(item,dict) else item))
    return decoded
