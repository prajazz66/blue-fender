"""Single-event-loop ASGI defense. Optional bounded request buffering."""
from collections import OrderedDict, deque
from hashlib import blake2s
import json
import logging
import math
import secrets
import sqlite3
import time

import numpy as np
from attribution import identify
from policy import Gate


class Baseline:
    """Five-nearest-neighbor novelty detector with held-out calibration."""
    def __init__(self, rows):
        data = np.asarray(rows, dtype=float)
        if data.ndim != 2 or data.shape[1] != 5 or not 500 <= len(data) <= 10000:
            raise ValueError("Expected 500 to 10000 five-feature samples")
        if not np.isfinite(data).all() or data.min() < 0 or data.max() > 128:
            raise ValueError("Invalid feature range")
        train, calibration = np.split(np.log1p(data), [4 * len(data) // 5])
        self.scale = np.maximum(train.std(axis=0), 0.5)
        self.reference = train / self.scale
        self.limit = max(2., float(np.quantile([self.distance(x) for x in calibration], .99)))

    def distance(self, log_row):
        delta = self.reference - log_row / self.scale
        squared = np.einsum("ij,ij->i", delta, delta)
        return math.sqrt(np.partition(squared, 4)[4])

    def unusual(self, row):
        return self.distance(np.log1p(row)) > self.limit

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as source:
            return cls([json.loads(line)["features"] for line in source])


class State:
    def __init__(self):
        self.recent = deque(maxlen=128)
        self.failures = deque(maxlen=128)
        self.until = self.next_alert = self.next_sample = 0
        self.strikes = 0
        self.last_strike = -math.inf


def default_sink(event):
    logging.getLogger("bluefender").warning(json.dumps(event, separators=(",", ":")))


class BlueFender:
    def __init__(self, app, *, model=None, enforce=False, sink=default_sink,
                 collect=False, capacity=4096, clock=time.monotonic, memory=None, capture=False, burst_limit=12, policy=None, campaigns=None):
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.app, self.model, self.enforce = app, model, enforce
        self.sink, self.collect, self.clock = sink, collect, clock
        self.clients, self.routes = OrderedDict(), OrderedDict()
        self.campaigns = campaigns
        self.gate = Gate(policy,capacity) if policy else None
        self.reported = OrderedDict()
        self.capacity = capacity
        self.retry_after = 0
        self.memory, self.capture, self.burst_limit = memory, capture, burst_limit
        self.key = memory.key if memory else secrets.token_bytes(32)
        if memory:
            for actor,expiry,strikes,started in memory.db.execute("SELECT * FROM holds WHERE started>?",(clock()-3600,)):
                state = self.entry(self.clients, actor, State)
                state.until, state.strikes, state.last_strike = expiry, strikes, started

    def telemetry(self, operation, *args, **kwargs):
        if self.clock() < self.retry_after:
            return
        try:
            operation(*args, **kwargs)
        except (sqlite3.Error, OSError):
            self.retry_after = self.clock()+10
            logging.getLogger("bluefender").exception("Persistence degraded. Retrying in 10 seconds.")

    def step_up_required(self, scope):
        """Use after authentication on sensitive operations. Never trust an HTTP header for MFA."""
        if not self.enforce or not scope.get("client"):
            return False
        actor = self.source_id(scope["client"][0])
        state = self.clients.get(actor)
        if state and (state.next_alert > self.clock() or self.clock()-state.last_strike < 600):
            if self.memory:
                self.telemetry(self.memory.signal, actor, "step_up")
            return True
        return False

    def blocked(self, actor):
        state = self.clients.get(actor)
        return max(0,state.until-self.clock()) if self.enforce and state else 0

    def source_id(self, address):
        if self.campaigns:
            return blake2s(address.encode(),key=self.campaigns.key,digest_size=12).hexdigest()
        return self.digest(address)

    def digest(self, value):
        return blake2s(value.encode("utf-8", "replace"), key=self.key, digest_size=12).hexdigest()

    def emit(self, kind, **fields):
        if self.campaigns and kind=="incident" and fields["action"]!="recovered":
            try:
                self.campaigns.record(fields["actor"],int(self.clock()))
            except sqlite3.Error:
                logging.getLogger("bluefender").exception("Campaign index unavailable")
        try:
            self.sink(dict(event=kind, timestamp=time.time(), **fields))
        except Exception:
            logging.getLogger("bluefender").exception("Telemetry write failed")

    def entry(self, table, key, factory):
        if key in table:
            table.move_to_end(key)
        else:
            if len(table) >= self.capacity:
                table.popitem(last=False)
            table[key] = factory()
        return table[key]

    def observe(self, actor, path, method, status, *, identity=(None,None)):
        now = self.clock()
        s = self.entry(self.clients, actor, State)
        if self.memory:
            self.telemetry(self.memory.tick, 1,int(status in (401,403,404,405)))
            if self.capture:
                self.telemetry(self.memory.trace, actor,path,method if method in ("GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS") else "OTHER",status)
        if s.until > now:
            return
        denied = status in (401, 403)
        failed = denied or status in (404, 405)
        s.recent.append((now, path, method, failed, denied))
        while s.recent and s.recent[0][0] <= now - 60:
            s.recent.popleft()
        if failed:
            s.failures.append((now, path))
        while s.failures and s.failures[0][0] <= now - 3600:
            s.failures.popleft()
        n = len(s.recent)
        bad = sum(r[3] for r in s.recent)
        auth = sum(r[4] for r in s.recent)
        breadth = len({r[1] for r in s.recent if r[3]})
        features = [n, bad, auth, breadth, len({r[2] for r in s.recent})]
        if self.collect and now >= s.next_sample:
            self.emit("sample", features=features)
            s.next_sample = now + 10
        if not failed:
            return

        # Count independent sources on the same rejected path. Never ban peers by association.
        peers = self.entry(self.routes, path, OrderedDict)
        peers[actor] = now
        peers.move_to_end(actor)
        while len(peers) > 64 or next(iter(peers.values())) <= now - 600:
            peers.popitem(last=False)
        shared = len(peers) >= 5
        burst = bad >= self.burst_limit and breadth >= 8 and bad / n >= .7
        persistent = (len(s.failures) >= 25 and now - s.failures[0][0] >= 300
                      and len({r[1] for r in s.failures}) >= 20)
        strong = burst or (auth >= 20 and auth / n >= .8)
        if not strong and not persistent and now < s.next_alert:
            return
        score = None
        if self.model and bad >= 4:
            score = round(self.model.distance(np.log1p(features)) / self.model.limit, 4)
            if self.memory:
                self.telemetry(self.memory.tick, checks=1)
        unusual = score is not None and score > 1
        reasons = [name for name, yes in (
            ("many_rejected_paths", burst), ("access_denials", auth >= 10),
            ("sustained_rejections", persistent), ("multiple_sources", shared),
            ("outside_baseline", unusual)) if yes]
        if not reasons:
            return
        contain = strong or (persistent and unusual and bad >= 6 and bad / n >= .7)
        if not contain and now < s.next_alert:
            return
        duration = 0
        if contain:
            s.strikes = min(4, s.strikes + 1) if now - s.last_strike < 3600 else 1
            duration = 30 * 2 ** (s.strikes - 1)
            s.last_strike = now
            s.until = now + duration
            s.recent.clear()
        s.next_alert = now + 30
        action = ("cooldown" if self.enforce else "would_cooldown") if contain else "review"
        self.emit("incident", framework=identity[0], attribution=identity[1], actor=actor, route=path, reasons=reasons, features=features,
                  peers_10m=len(peers), failures_1h=len(s.failures), action=action,
                  seconds=duration, strikes=s.strikes, score=score, model_enabled=self.model is not None)

    def report(self, actor, path, reason, action, status, phase, identity, wait=0):
        # Aggregate repeated decisions in the incident feed. Count every block in metrics.
        key=(actor,reason,action)
        now=self.clock()
        if self.reported.get(key, -math.inf)>now-10:
            return
        self.entry(self.reported,key,lambda:now)
        self.reported[key]=now
        self.emit("incident",actor=actor,route=path,features=None,reasons=[reason],
                  action=action,seconds=0,status=status,phase=phase,retry=wait,
                  framework=identity[0],attribution=identity[1])

    async def reject(self,send,status,wait):
        if self.memory:
            self.telemetry(self.memory.tick,1,blocked=1)
        headers=[(b"cache-control",b"no-store"),(b"content-length",b"0")]
        if wait:
            headers.append((b"retry-after",str(math.ceil(wait)).encode()))
        await send({"type":"http.response.start","status":status,"headers":headers})
        await send({"type":"http.response.body","body":b""})

    async def __call__(self, scope, receive, send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        client=scope.get("client")
        actor=self.source_id(client[0]) if client else None
        if actor and (remaining:=self.blocked(actor))>0:
            return await self.reject(send,429,remaining)
        path=self.digest(scope["path"])
        method=scope["method"][:16]
        identity=identify(scope)
        audit_actor=actor or self.digest("missing-client")
        if self.gate:
            principal=scope.get("bluefender.subject")
            subject=self.digest("subject:"+principal) if isinstance(principal,str) and principal else None
            decision=self.gate.inspect(scope,actor,subject,self.clock())
            if not decision and self.gate.policy.body_bytes and self.enforce:
                if self.gate.buffers.locked():
                    decision=("buffer_busy",503,1)
                else:
                    async with self.gate.buffers:
                        decision,receive=await self.gate.buffer(receive)
                        if not decision:
                            if receive is None:
                                return
                            return await self.dispatch(scope,receive,send,actor,path,method,identity,audit_actor)
            if decision:
                reason,status,wait=decision
                action="challenge" if reason=="step_up" else "deny"
                self.report(audit_actor,path,reason,action if self.enforce else "would_deny",
                            status,"request",identity,wait)
                if self.enforce:
                    return await self.reject(send,status,wait)
        return await self.dispatch(scope,receive,send,actor,path,method,identity,audit_actor)

    async def dispatch(self,scope,receive,send,actor,path,method,identity,audit_actor):
        # Concurrent requests can trigger holds while the body is being read.
        if actor and (remaining:=self.blocked(actor))>0:
            return await self.reject(send,429,remaining)

        status=None
        complete=False
        state=self.clients.get(actor)
        expired=state.until if self.enforce and state and 0<state.until<=self.clock() else None

        async def monitor(message):
            nonlocal status,complete
            if message["type"]=="http.response.start":
                status=message["status"]
                if actor:
                    self.observe(actor,path,method,status,identity=identity)
                elif self.memory:
                    self.telemetry(self.memory.tick,1)
                if status>=500:
                    self.report(audit_actor,path,"server_error","review",status,"runtime",identity)
            await send(message)
            if message["type"]=="http.response.body" and not message.get("more_body"):
                complete=True
        try:
            await self.app(scope,receive,monitor)
        except Exception:
            self.report(audit_actor,path,"request_exception","review",status,"runtime",identity)
            raise
        if complete and status and 200<=status<300:
            if expired and state.until==expired:
                state.until=0
                self.report(actor,path,"access_restored","recovered",status,"recovery",identity)
            if scope.get("bluefender.sensitive") is True:
                self.report(audit_actor,path,"sensitive_success","review",status,"runtime",identity)
