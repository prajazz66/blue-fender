import os
import tempfile
import unittest
import time
from unittest.mock import patch
from pathlib import Path
from memory import Memory
from bluefender import BlueFender
from analysis_local import replay, explain
from console import Console
from signals import inspect, source
from demo import site
from integration import protect


class Platform(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.now = int(time.time())
        self.mem = Memory(self.directory.name,lambda:self.now)
        self.addCleanup(self.mem.db.close)

    def guard(self):
        return BlueFender(site, memory=self.mem, clock=self.mem.clock, sink=self.mem.record,enforce=True)

    def test_recover(self):
        guard = self.guard()
        actor=guard.digest('client')
        for i in range(12):
            guard.observe(actor,str(i),'GET',404)
        self.mem.db.close()
        self.mem = Memory(self.directory.name,lambda:self.now)
        self.addCleanup(self.mem.db.close)
        second = self.guard()
        self.assertEqual(second.digest('client'),actor)
        self.assertEqual(second.blocked(actor),30)
        self.assertEqual(self.mem.snapshot(900)['active'],1)
        self.now+=31
        self.assertFalse(second.blocked(actor))
        self.assertTrue(second.step_up_required({'client':('client',123)}))
        self.assertEqual(self.mem.history(actor)[0]['action'],'challenge')

    def test_storage_failure(self):
        guard = self.guard()
        self.mem.db.close()
        with self.assertLogs('bluefender',level='ERROR'):
            guard.observe('client','route','GET',200)
        self.assertIn('client',guard.clients)

    def test_host(self):
        target = Path(self.directory.name)/'config'
        target.write_text('ok')
        inspect(self.mem,target,'asset',True)
        target.write_text('changed')
        self.assertTrue(inspect(self.mem,target,'asset'))
        inspect(self.mem,target,'asset')
        self.assertEqual(len(self.mem.history('asset')),1)
        self.assertIn('file_integrity',self.mem.history('asset')[0]['reasons'])

    def test_replay(self):
        rows=[(self.now,'client',str(i),'GET',404) for i in range(12)]
        rows.append((self.now+1,'client','ok','GET',200))
        result=replay(rows,None,16)
        self.assertEqual(result['current']['successes'],1)
        self.assertEqual(result['candidate']['successes'],0)
        self.assertEqual(self.mem.history('client'),[])

    def test_signals(self):
        actor=source(self.mem,'127.0.0.1')
        self.assertEqual(actor,self.guard().digest('127.0.0.1'))
        for kind in ('endpoint_alert','privilege_change'):
            self.mem.signal(actor,kind)
        history=self.mem.history(actor)
        self.assertEqual(len(explain(history[0],history)['correlated']),2)

    def test_expiration(self):
        self.mem.signal("client","endpoint_alert")
        self.now+=31*86400
        self.mem.flush()
        self.assertFalse(self.mem.history("client"))

    async def test_access(self):
        with patch.dict(os.environ,dict(BF_STATE=self.directory.name,BF_CONSOLE_TOKEN='x'*32),clear=True):
            console = Console()
            self.addCleanup(console.memory.db.close)
            async def request(token,host=b'localhost:8787'):
                messages=[]
                async def send(m): messages.append(m)
                await console(dict(type='http',headers=[(b'host',host),(b'authorization',token)],
                    method='GET',path='/api/live',query_string=b''),None,send)
                return messages[0]['status']
            self.assertEqual(await request(b''),401)
            self.assertEqual(await request(b'Bearer '+b'x'*32),200)
            self.assertEqual(await request(b'Bearer '+b'x'*32,b'elsewhere'),403)

    async def test_end_to_end(self):
        with patch.dict(os.environ,dict(BF_STATE=self.directory.name,BF_ENFORCE='1',BF_CAPTURE='1'),clear=True):
            guard=protect(site)
            self.addCleanup(guard.memory.db.close)
            import logging
            self.addCleanup(logging.shutdown)
            # The integrated app writes timestamps from its own wall clock.
            self.mem.clock=guard.memory.clock
            async def visit(path):
                messages=[]
                async def send(m): messages.append(m)
                await guard(dict(type='http',client=('127.0.0.1',123),path=path,method='GET'),None,send)
                return messages[0]['status']
            for i in range(12):
                await visit('/'+str(i))
            self.assertEqual(await visit('/'),429)
            guard.memory.flush()
            result=self.mem.snapshot(300)
            self.assertEqual(result['events'][0]['action'],'cooldown')
            self.assertEqual(sum(b[3] for b in result['series']),1)
            self.assertEqual(guard.memory.db.execute('SELECT count(*) FROM traces').fetchone()[0],12)
