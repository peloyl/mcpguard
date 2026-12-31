"""A tiny YAML subset parser (maps, lists, scalars) so MCPGuard stays stdlib-only.

Supports the documented policy format: nested mappings, lists of mappings/scalars,
quoted strings, booleans, null, ints and floats, and comments. Anchors, multiline
strings and flow style are intentionally out of scope — use JSON for those.
"""
from __future__ import annotations

import re


class YamlError(ValueError): pass

def _scalar(raw: str):
    s=raw.strip()
    if s in ("", "~", "null", "Null", "NULL"): return None
    if s in ("true","True","TRUE"): return True
    if s in ("false","False","FALSE"): return False
    if len(s)>=2 and s[0]==s[-1] and s[0] in "\"'":
        body=s[1:-1]
        return body.replace("\\\"",'"').replace("\\\\","\\") if s[0]=='"' else body.replace("''","'")
    if s.startswith("[") and s.endswith("]"):
        inner=s[1:-1].strip()
        return [] if not inner else [_scalar(p) for p in _split(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner=s[1:-1].strip(); out={}
        if inner:
            for part in _split(inner):
                k,_,v=part.partition(":"); out[str(_scalar(k))]=_scalar(v)
        return out
    try: return int(s)
    except ValueError: pass
    try: return float(s)
    except ValueError: return s

def _split(s: str):
    parts=[]; depth=0; quote=None; cur=""
    for ch in s:
        if quote:
            cur+=ch
            if ch==quote: quote=None
        elif ch in "\"'": quote=ch; cur+=ch
        elif ch in "[{": depth+=1; cur+=ch
        elif ch in "]}": depth-=1; cur+=ch
        elif ch=="," and depth==0: parts.append(cur); cur=""
        else: cur+=ch
    if cur.strip(): parts.append(cur)
    return parts

def _strip_comment(line: str) -> str:
    quote=None
    for i,ch in enumerate(line):
        if quote:
            if ch==quote: quote=None
        elif ch in "\"'": quote=ch
        elif ch=="#" and (i==0 or line[i-1] in " \t"): return line[:i].rstrip()
    return line.rstrip()

def parse(text: str):
    lines=[]
    for n,raw in enumerate(text.splitlines(),1):
        if "\t" in raw[:len(raw)-len(raw.lstrip())]: raise YamlError(f"line {n}: tabs are not supported for indentation")
        line=_strip_comment(raw)
        if not line.strip() or line.strip()=="---": continue
        indent=len(line)-len(line.lstrip(" "))
        lines.append((indent,line.strip(),n))
    if not lines: return None
    value,pos=_block(lines,0,lines[0][0])
    if pos!=len(lines): raise YamlError(f"line {lines[pos][2]}: unexpected indentation")
    return value

def _block(lines,i,indent):
    if lines[i][1].startswith("- ") or lines[i][1]=="-": return _list(lines,i,indent)
    if _is_map_line(lines[i][1]): return _map(lines,i,indent)
    return _scalar(lines[i][1]), i+1

def _is_map_line(s: str) -> bool:
    m=re.match(r'^[^:\[\]{},#]+:(\s|$)', s); return bool(m)

def _map(lines,i,indent):
    out={}
    while i<len(lines) and lines[i][0]==indent and _is_map_line(lines[i][1]) and not lines[i][1].startswith("- "):
        key,_,rest=lines[i][1].partition(":"); key=str(_scalar(key)); rest=rest.strip(); i+=1
        if rest: out[key]=_scalar(rest)
        elif i<len(lines) and lines[i][0]>indent: out[key],i=_block(lines,i,lines[i][0])
        elif i<len(lines) and lines[i][0]==indent and (lines[i][1].startswith("- ") or lines[i][1]=="-"):
            out[key],i=_list(lines,i,indent)
        else: out[key]=None
    return out,i

def _list(lines,i,indent):
    out=[]
    while i<len(lines) and lines[i][0]==indent and (lines[i][1].startswith("- ") or lines[i][1]=="-"):
        content=lines[i][1][1:].strip(); lineno=lines[i][2]; i+=1
        if not content:
            if i<len(lines) and lines[i][0]>indent: val,i=_block(lines,i,lines[i][0]); out.append(val)
            else: out.append(None)
        elif _is_map_line(content):
            # Inline first key of a mapping; following keys are indented deeper.
            sub=[(indent+2,content,lineno)]
            while i<len(lines) and lines[i][0]>indent:
                sub.append(lines[i]); i+=1
            val,_=_map(sub,0,indent+2); out.append(val)
        else: out.append(_scalar(content))
    return out,i
