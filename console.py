"""Loopback-only read-only SOC console. Run with --demo for isolated sample data."""
import argparse
import asyncio
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs

import uvicorn
from memory import Memory
from campaigns import Campaigns
import sqlite3
from analysis_local import explain, replay
from bluefender import Baseline
from simulation import Simulation
from attribution import PRODUCTS

ROOT = Path(__file__).parent / "web"

class Console:
    def __init__(self,demo=False,port=8787):
        self.port = port
        self.token = os.getenv('BF_CONSOLE_TOKEN','').encode()
        if not demo and len(self.token)<32:
            raise ValueError("Set a random BF_CONSOLE_TOKEN of at least 32 bytes.")
        self.tmp = tempfile.TemporaryDirectory() if demo else None
        self.memory = Memory(self.tmp.name if demo else os.getenv("BF_STATE",".bluefender"))
        self.index = None if demo else Campaigns.configured()
        self.sim = Simulation(self.memory,int(time.time())) if demo else None
        if self.sim:
            self.sim.advance(int(time.time()))
        baseline = os.getenv("BF_BASELINE")
        self.model = self.sim.guard.model if demo else Baseline.load(baseline) if baseline else None
        self.busy = asyncio.Lock()

    async def api(self,path,params):
        if path=="/api/live":
            span = int(params.get("span",["900"])[0])
            if span not in (300,900,3600):
                raise ValueError()
            data = self.memory.snapshot(span)
            if self.index:
                try:
                    apps=self.index.related([g['actor'] for g in data['groups']],data['now'])
                    for group in data['groups']:
                        group["apps"]=apps.get(group["actor"],[])
                except sqlite3.Error:
                    data["index_error"]=True
            for event in data['events'][:1]:
                event["analysis"]=explain(event,self.memory.history(event["actor"]))
            return dict(data,drill=self.sim.drill if self.sim else None,demo=bool(self.sim),llm=bool(os.getenv('BF_OLLAMA_MODEL')))
        if path=="/api/history":
            return self.memory.history(params['actor'][0])
        if self.busy.locked():
            return {"error":"Analysis in progress. Try again shortly."}
        async with self.busy:
            if path=="/api/analyze":
                row = self.memory.db.execute("SELECT * FROM incidents WHERE id=?",(int(params["id"][0]),)).fetchone()
                if not row:
                    raise ValueError()
                event = dict(json.loads(row['data']),t=row['t'])
                analysis = await asyncio.to_thread(explain,event,self.memory.history(row['actor']),True)
                analysis["related_sources"] = self.memory.related(event)
                return analysis
            if path=="/api/replay":
                limit = int(params["limit"][0])
                if not 8<=limit<=30:
                    raise ValueError()
                rows = list(self.memory.db.execute("""SELECT t,actor,route,method,status FROM traces
                    WHERE t>=? ORDER BY id DESC LIMIT 10000""",(int(time.time())-86400,)))
                return await asyncio.to_thread(replay,rows[::-1],self.model,limit)
        raise ValueError()

    async def simulate(self):
        while True:
            await asyncio.sleep(1)
            self.sim.advance(int(time.time()))

            await self.sim.step()

    async def __call__(self,scope,receive,send):
        if scope["type"]=="lifespan":
            await receive()
            task = asyncio.create_task(self.simulate()) if self.sim else None
            await send({"type":"lifespan.startup.complete"})
            await receive()
            if task:
                task.cancel()
            if self.index:
                self.index.db.close()
            self.memory.db.close()
            if self.tmp:
                self.tmp.cleanup()
            await send({"type":"lifespan.shutdown.complete"})
            return
        headers = dict(scope['headers'])
        path = scope['path']
        status,body,mime = 403,b'Forbidden','text/plain'
        if (headers.get(b'host') in (f'127.0.0.1:{self.port}'.encode(),f'localhost:{self.port}'.encode())
            and (scope['method']=='GET' or (self.sim and scope['method']=='POST' and path=='/api/drill'
                 and headers.get(b'x-blue-drill')==b'1')) and headers.get(b'sec-fetch-site') not in (b'cross-site',b'same-site')):
            if path in ('/logos/artex.png','/logos/hexstrike.png','/logos/strix.png','/logos/shannon.png'):
                body = (ROOT/path[1:]).read_bytes()
                status,mime = 200,'image/png'
            elif path in ('/','/app.js','/style.css'):
                mime = {'/':'text/html','/app.js':'text/javascript','/style.css':'text/css'}[path]
                body = (ROOT/('index.html' if path=='/' else path[1:])).read_bytes()
                status = 200
            elif self.sim and path=='/api/drill' and scope['method']=='POST':
                choice = headers.get(b"x-drill-framework",b"artex").decode("ascii","replace")
                if choice in (*PRODUCTS,"unknown"):
                    self.sim.start_drill(choice)
                    status,body,mime=200,b'{}','application/json'
                else:
                    status,body=400,b"Unknown drill"
            elif not self.sim and not secrets.compare_digest(headers.get(b'authorization',b''),b'Bearer '+self.token):
                status,body = 401,b'Login required'
            else:
                try:
                    params = parse_qs(scope['query_string'].decode(),max_num_fields=5)
                    body = json.dumps(await self.api(path,params)).encode()
                    status,mime = 200,'application/json'
                except (ValueError,KeyError,OverflowError):
                    status,body = 400,b'Invalid request'
        content_type = mime if mime=='image/png' else mime+'; charset=utf-8'
        await send(dict(type='http.response.start',status=status,headers=[
          (b'content-type',content_type.encode()),(b'cache-control',b'no-store'),
          (b'x-content-type-options',b'nosniff'),(b'referrer-policy',b'no-referrer'),
          (b'content-security-policy',b"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")]))
        await send(dict(type='http.response.body',body=body))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--demo",action="store_true")
    parser.add_argument("--port",type=int,default=8787)
    args=parser.parse_args()
    uvicorn.run(Console(args.demo,args.port),host="127.0.0.1",port=args.port,proxy_headers=False,
                access_log=False,ws="none")
