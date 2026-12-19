"""Synthetic, local-only response sequences. No outbound traffic."""
import random
import math
from bluefender import BlueFender
from policy import Policy
from demo import demo_model, site

class Simulation:
    def __init__(self, memory, now):
        self.memory = memory
        self.t = now-900
        self.rng = random.Random(now)
        memory.clock = lambda:self.t
        memory.set("model","Synthetic k-NN")
        memory.set("mode","Enforcing")
        self.drill = None
        self.guard = BlueFender(site,policy=Policy(),model=demo_model(),enforce=True,memory=memory,
                                clock=memory.clock,sink=memory.record,capture=True)

    def advance(self, now):
        while self.t < now:
            self.t += 1
            t = self.t
            if self.drill and self.drill['running']:
                self.memory.tick(self.rng.randint(20,40))
                continue
            wave = 22+10*math.sin(t/33)+8*math.cos(t/17)+37*max(0,math.sin(t/57))**8
            normal = int(wave+self.rng.uniform(4,21))
            # Aggregate background volume. Replay captures only the scenario stream.
            self.memory.tick(normal,self.rng.randrange(1,5))
            ident = self.guard.digest(str((t//12)%23))
            if t%12==0:
                kind = (t//12)%6
                if kind==4:
                    self.memory.signal(ident,"file_integrity")
                auth = kind in (1,5)
                for i in range(20 if auth else 8 if kind==2 else 12):
                    self.guard.observe(ident,self.guard.digest("login" if auth else str(i)),
                                       "POST" if auth else "GET",403 if auth else 404)
                if kind==2:
                    self.memory.signal(ident,"privilege_change")
            elif self.guard.blocked(ident):
                n = self.rng.randint(1,10)
                self.memory.tick(n,blocked=n)
            else:
                self.guard.observe(ident,self.guard.digest("home"),"GET",200)
            if t%12==0:
                for j in range(4):
                    self.memory.trace(ident,self.guard.digest("home"),"GET",200)
        self.memory.flush()

    def start_drill(self, framework="artex"):
        if self.drill and self.drill["running"]:
            return
        self.client = f"exercise-{self.t}"
        self.drill = dict(start=self.t, framework=framework, actor=self.guard.digest(self.client), running=True,
                          records=0, blocked=0, other=None, recovered=None, detected=False)

    async def check(self, client, **context):
        responses = []
        async def send(msg):
            if msg["type"]=="http.response.start":
                responses.append(msg["status"])
        await self.guard(dict(type="http",client=(client,0),path="/",method="GET",**context),None,send)
        return responses[0]

    async def step(self):
        d = self.drill
        if not d or not d["running"]:
            return
        if "gate" not in d:
            d["gate"]=await self.check(self.client,**{"bluefender.waf":"deny"})
            d["mfa"]=await self.check(self.client,**{"bluefender.sensitive":True})
        elapsed = self.t-d["start"]
        target = min(12,4*(1+elapsed//5))
        while d["records"]<target:
            d["records"]+=1
            self.guard.observe(d["actor"],self.guard.digest(f"sample-{d['records']}"),"GET",404,
                               identity=(d["framework"], "simulation"))
        d["detected"]=any("outside_baseline" in e["reasons"] for e in self.memory.history(d["actor"]))
        d["remaining"]=int(self.guard.blocked(d["actor"]))
        if d["remaining"]:
            d["status"]=await self.check(self.client)
            d["blocked"]+=int(d["status"]==429)
            if d["other"] is None:
                d["other"]=await self.check("control")
        elif d["records"]==12:
            d["recovered"]=await self.check(self.client)
            d["running"]=False
        self.memory.flush()
