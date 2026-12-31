from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS="GENESIS"

def _canonical(obj: Any) -> str:
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,default=str)

def _hash(prev: str, body: dict[str,Any]) -> str:
    return hashlib.sha256((prev+"\n"+_canonical(body)).encode("utf-8")).hexdigest()

@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    events: int
    broken_at: int | None = None
    detail: str = ""
    def to_dict(self): return {"ok":self.ok,"events":self.events,"broken_at":self.broken_at,"detail":self.detail}

class AuditLog:
    """Append-only JSONL log where each record hashes the previous record.

    Editing, deleting or reordering any earlier record breaks every later
    hash, which `verify()` detects. It does not stop an attacker who can
    rewrite the whole file and recompute the chain — anchor the head hash
    somewhere external for that threat model.
    """
    def __init__(self, path: str | Path):
        self.path=Path(path); self._lock=threading.Lock()
    def _tail(self) -> tuple[int,str]:
        if not self.path.exists(): return 0,GENESIS
        last=None; count=0
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip(): last=line; count+=1
        if last is None: return 0,GENESIS
        return count, str(json.loads(last)["hash"])
    def append(self, event: dict[str,Any], *, timestamp: str | None = None) -> dict[str,Any]:
        with self._lock:
            seq,prev=self._tail()
            body={"seq":seq+1,"ts":timestamp or datetime.now(timezone.utc).isoformat(),"prev_hash":prev,"event":event}
            record={**body,"hash":_hash(prev,body)}
            self.path.parent.mkdir(parents=True,exist_ok=True)
            with self.path.open("a",encoding="utf-8") as fh:
                fh.write(_canonical(record)+"\n")
            return record
    def verify(self) -> VerifyResult:
        if not self.path.exists(): return VerifyResult(True,0,detail="no audit file (empty chain)")
        prev=GENESIS; count=0
        with self.path.open(encoding="utf-8") as fh:
            for lineno,line in enumerate(fh,1):
                if not line.strip(): continue
                count+=1
                try: rec=json.loads(line)
                except json.JSONDecodeError: return VerifyResult(False,count,lineno,"invalid JSON")
                body={k:rec.get(k) for k in ("seq","ts","prev_hash","event")}
                if rec.get("seq")!=count: return VerifyResult(False,count,lineno,f"seq {rec.get('seq')} != {count} (deleted or reordered record?)")
                if rec.get("prev_hash")!=prev: return VerifyResult(False,count,lineno,"prev_hash does not match previous record")
                if rec.get("hash")!=_hash(prev,body): return VerifyResult(False,count,lineno,"hash mismatch (record was modified)")
                prev=str(rec["hash"])
        return VerifyResult(True,count,detail="chain intact")
    def head(self) -> str:
        return self._tail()[1]
