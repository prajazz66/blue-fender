import tempfile
import unittest
from pathlib import Path
from campaigns import Campaigns
from policy import Policy
from bluefender import BlueFender
from simulation import Simulation
from memory import Memory
from signals import inspect
from analysis_local import explain


class Controls(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now=10000
        self.events=[]
        self.entered=[]
        self.directory=tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.guard=BlueFender(self.app,policy=Policy(body_bytes=6,burst=3,per_minute=60),
                              enforce=True,sink=self.events.append,clock=lambda:self.now)

    async def app(self,scope,receive,send):
        self.entered.append(scope)
        if scope.get("error"):
            raise RuntimeError("sensitive")
        if scope.get("read"):
            self.body=(await receive())["body"]
        await send(dict(type="http.response.start",status=scope.get("status",200)))
        await send(dict(type="http.response.body",body=b""))

    async def visit(self, chunks=(b"",), **extra):
        scope=dict(type="http",path="/",method="POST",client=("source",0))
        scope.update(extra)
        response=[]
        parts=list(chunks)
        async def receive():
            block=parts.pop(0)
            if block is None:
                return dict(type="http.disconnect")
            return dict(type="http.request",body=block,more_body=bool(parts))
        async def send(message):
            response.append(message)
        await self.guard(scope,receive,send)
        return response[0]["status"] if response else None

    async def test_stream_limit(self):
        self.assertEqual(await self.visit([b"abc",b"defg"]),413)
        self.assertFalse(self.entered)
        self.assertNotIn("defg",str(self.events))
        self.assertEqual(await self.visit([b"abc",b"def"],read=True),200)
        self.assertEqual(self.body,b"abcdef")

    async def test_headers_before_read(self):
        self.assertEqual(await self.visit([],query_string=b"x"*8193),414)
        self.assertEqual(await self.visit([],headers=[(b"content-length",b"7")]),413)
        self.assertEqual(await self.visit([],headers=[(b"x",b"a"*33000)]),431)
        self.assertFalse(self.entered)

    async def test_disconnect(self):
        self.assertIsNone(await self.visit([None]))
        self.assertFalse(self.entered)

    async def test_waf_trust(self):
        self.assertEqual(await self.visit([],**{"bluefender.waf":"deny"}),403)
        self.assertFalse(self.entered)
        self.assertEqual(await self.visit(headers=[(b"bluefender.waf",b"deny")]),200)

    async def test_mfa(self):
        context={"bluefender.sensitive":True,"bluefender.subject":"private-user"}
        self.assertEqual(await self.visit([],client=None,**context),403)
        self.assertFalse(self.entered)
        context["bluefender.recent_mfa"]=True
        self.assertEqual(await self.visit(**context),200)
        self.assertEqual(self.events[-1]["reasons"],["sensitive_success"])
        self.assertNotIn("private-user",str(self.events))

    async def test_rate_identity(self):
        for i in range(4):
            status=await self.visit(client=(str(i),0),**{"bluefender.subject":"user"})
        self.assertEqual(status,429)
        self.assertEqual(len(self.entered),3)
        self.now+=1
        self.assertEqual(await self.visit(**{"bluefender.subject":"user"}),200)

    async def test_observe_preserves_stream(self):
        self.guard.enforce=False
        self.assertEqual(await self.visit([b"payload"],read=True,**{"bluefender.waf":"deny"}),200)
        self.assertEqual(self.body,b"payload")
        self.assertEqual(self.events[-1]["action"],"would_deny")

    async def test_runtime(self):
        self.assertEqual(await self.visit(status=503),503)
        with self.assertRaises(RuntimeError):
            await self.visit(error=True)
        self.assertEqual([e["reasons"][0] for e in self.events],["server_error","request_exception"])
        self.assertNotIn("sensitive",str(self.events))

    async def test_shared_index(self):
        a=Campaigns(self.directory.name,"first")
        b=Campaigns(self.directory.name,"second")
        self.addCleanup(a.db.close)
        self.addCleanup(b.db.close)
        self.guard.campaigns=a
        await self.visit([],**{"bluefender.waf":"deny"})
        actor=self.events[-1]["actor"]
        self.guard.campaigns=b
        self.assertEqual(await self.visit(),200)
        await self.visit([],**{"bluefender.sensitive":True})
        self.assertEqual(a.related([actor],self.now)[actor],["first","second"])
        self.assertFalse(a.related([actor],self.now+86401))

    def test_integrity_restored(self):
        mem=Memory(self.directory.name)
        self.addCleanup(mem.db.close)
        path=Path(self.directory.name)/"example"
        path.write_text("original")
        inspect(mem,path,"asset",True)
        path.write_text("different")
        inspect(mem,path,"asset")
        path.write_text("original")
        self.assertFalse(inspect(mem,path,"asset"))
        self.assertEqual(mem.history("asset")[0]["action"],"recovered")

    async def test_drill(self):
        mem=Memory(self.directory.name)
        self.addCleanup(mem.db.close)
        sim=Simulation(mem,self.now)
        sim.start_drill()
        for delta in [1,5,10,30]:
            sim.advance(sim.t+delta)
            await sim.step()
        d=sim.drill
        self.assertEqual((d["gate"],d["mfa"],d["other"],d["recovered"]),(403,403,200,200))
        self.assertGreater(d["blocked"],0)
        history=mem.history(d["actor"])
        self.assertEqual(history[0]["reasons"],["access_restored"])
        for event in history:
            self.assertTrue(explain(event,history)["summary"])


    async def test_buffer_capacity(self):
        import asyncio
        self.guard.gate.buffers=asyncio.Semaphore(1)
        async with self.guard.gate.buffers:
            self.assertEqual(await self.visit([]),503)
            self.assertFalse(self.entered)
        self.assertEqual(await self.visit(),200)

    async def test_invalid_lengths(self):
        self.assertEqual(await self.visit([],headers=[(b"content-length",b"1"),(b"content-length",b"2")]),400)
        self.assertFalse(self.entered)

    async def test_timeout(self):
        import asyncio
        self.guard.gate.policy=Policy(body_bytes=100,body_seconds=1)
        sent=[]
        async def receive():
            await asyncio.sleep(2)
        async def send(message):
            sent.append(message)
        await self.guard(dict(type="http",client=("x",0),path="/",method="POST"),receive,send)
        self.assertEqual(sent[0]["status"],408)
        self.assertFalse(self.entered)

    async def test_unchanged_runtime_for_non_http(self):
        await self.guard(dict(type="websocket"),None,self.ignore)
        self.assertEqual(len(self.entered),1)

    async def ignore(self,message):
        pass
