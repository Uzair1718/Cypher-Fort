"""Bounded, deterministic autonomous monitoring agents; no kernel authority or shell."""
from dataclasses import dataclass
@dataclass(frozen=True)
class Snapshot:
    seq:int
    allow:int
    deny:int
@dataclass(frozen=True)
class Advisory:
    kind:str
    severity:str
    message:str
class Sentinel:
    def __init__(self):
        self.previous=None
    def observe(self,s:Snapshot):
        if any(type(x) is not int or x<0 for x in (s.seq,s.allow,s.deny)) or s.allow+s.deny>s.seq:
            return Advisory("telemetry_invalid","high","Check trusted telemetry pipeline.")
        p=self.previous
        if p and (s.seq<p.seq or s.allow<p.allow or s.deny<p.deny):
            return Advisory("regression","high","Pause rollout and investigate history regression.")
        self.previous=s
        if p and s.deny-p.deny>=3:
            return Advisory("disclosure_pressure","medium","Review approved response contracts; do not reduce the floor.")
        return None
class Governance:
    _allowed=frozenset(("telemetry_invalid","regression","disclosure_pressure"))
    def publish(self,a):
        # Strict schema, no arbitrary tools, no actions from inbound text.
        if not isinstance(a,Advisory) or a.kind not in self._allowed: return None
        return a.kind  # only allowlisted event identifier; ignore untrusted text
class Swarm:
    def __init__(self):
        self.sentinel=Sentinel()
        self.governance=Governance()
    def tick(self,s:Snapshot):
        event=self.sentinel.observe(s)
        return self.governance.publish(event)
