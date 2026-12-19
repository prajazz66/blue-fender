"""Bounded pre-dispatch controls. Only trust identity fields set by server code."""
import asyncio
from collections import OrderedDict
from dataclasses import dataclass
import math
import os


@dataclass(frozen=True)
class Policy:
    per_minute: int = 240
    burst: int = 60
    query_bytes: int = 8192
    header_bytes: int = 32768
    body_bytes: int = 0  # Opt-in. Zero preserves streaming.
    body_seconds: int = 10
    body_slots: int = 8

    def __post_init__(self):
        if any(type(x) is not int or not 1 <= x <= 10_000_000 for x in
               (self.per_minute,self.burst,self.query_bytes,self.header_bytes,self.body_seconds,self.body_slots)):
            raise ValueError("Expected positive integer limits")
        if not 0 <= self.body_bytes <= 8*1024*1024:
            raise ValueError("Body limit must be between zero and 8 MiB")

    @classmethod
    def environment(cls):
        return cls(**{k:int(os.environ["BF_"+k.upper()]) for k in cls.__dataclass_fields__
                      if "BF_"+k.upper() in os.environ})


class Gate:
    def __init__(self, policy, capacity):
        self.policy = policy
        self.capacity = capacity
        self.buckets = OrderedDict()
        self.buffers = asyncio.Semaphore(policy.body_slots)

    def limit(self, key, now):
        p = self.policy
        tokens,last = self.buckets.pop(key,(p.burst,now))
        rate = p.per_minute/60
        tokens = min(p.burst, tokens + max(0,now-last)*rate)
        wait = math.ceil((1-tokens)/rate) if tokens<1 else 0
        self.buckets[key] = (tokens if wait else tokens-1, now)
        if len(self.buckets)>self.capacity:
            self.buckets.popitem(last=False)
        return wait

    def inspect(self, scope, actor, subject, now):
        p = self.policy
        if scope.get("bluefender.waf") == "deny":
            return "waf_denied",403,0
        for key in (actor,subject):
            if key and (wait:=self.limit(key,now)):
                return "request_rate",429,wait
        if len(scope.get("query_string",b""))>p.query_bytes:
            return "query_limit",414,0
        headers=scope.get("headers",())
        if sum(len(k)+len(v)+4 for k,v in headers)>p.header_bytes:
            return "header_limit",431,0
        if scope.get("bluefender.sensitive") is True:
            if not subject or scope.get("bluefender.recent_mfa") is not True:
                return "step_up",403,0
        if p.body_bytes:
            lengths=[v.strip() for k,v in headers if k.lower()==b"content-length"]
            if lengths:
                if len(lengths)!=1 or not lengths[0].isdigit() or len(lengths[0])>18:
                    return "invalid_length",400,0
                if int(lengths[0])>p.body_bytes:
                    return "body_limit",413,0
        return None

    async def buffer(self, receive):
        """Return a replacement ASGI receiver without exposing partial data to the app."""
        body=bytearray()
        try:
            async with asyncio.timeout(self.policy.body_seconds):
                while True:
                    event=await receive()
                    if event["type"]=="http.disconnect":
                        return None,None
                    chunk=event.get("body",b"")
                    if len(body)+len(chunk)>self.policy.body_bytes:
                        return ("body_limit",413,0),None
                    body.extend(chunk)
                    if not event.get("more_body"):
                        break
        except TimeoutError:
            return ("body_timeout",408,0),None
        first={"type":"http.request","body":bytes(body),"more_body":False}
        async def replay():
            nonlocal first
            if first is not None:
                message,first=first,None
                return message
            return await receive()
        return None,replay
