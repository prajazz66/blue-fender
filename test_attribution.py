import unittest
from attribution import identify, PRODUCTS
from bluefender import BlueFender
from demo import site


class Attribution(unittest.IsolatedAsyncioTestCase):
    def test_reported_names(self):
        for name in PRODUCTS:
            info = identify({"headers":[(b"user-agent",name.upper().encode()+b"/1.0")]})
            self.assertEqual(info,(name,"self_reported"))

    def test_ambiguous(self):
        for agent in (b"Mozilla/5.0 Shannon",b"StrixSomething",b"other",b""):
            self.assertEqual(identify({"headers":[(b"user-agent",agent)]}),(None,None))

    def test_trusted_scope(self):
        self.assertEqual(identify({"bluefender.framework":"shannon","headers":[(b"user-agent",b"strix")]}),
                         ("shannon","integration"))
        self.assertEqual(identify({"headers":[(b"bluefender.framework",b"shannon")]}),(None,None))

    async def test_evidence_only(self):
        events=[]
        guard=BlueFender(site,enforce=True,sink=events.append)
        async def visit(path):
            result=[]
            async def send(msg):result.append(msg)
            await guard(dict(type="http",client=("test",1),path=path,method="GET",
                        headers=[(b"user-agent",b"HexStrike-AI/1.0")]),None,send)
            return result[0]["status"]
        self.assertEqual(await visit("/"),200)
        self.assertFalse(events)
        for i in range(12):
            await visit("/"+str(i))
        self.assertEqual(events[-1]["framework"],"hexstrike")
        self.assertEqual(events[-1]["attribution"],"self_reported")
        self.assertNotIn("1.0",str(events))
        self.assertEqual(await visit("/"),429)
