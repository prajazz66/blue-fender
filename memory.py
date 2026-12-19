"""Durable, single-host telemetry. The console never accepts response commands."""
import json
import sqlite3
import time
import secrets
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, t INTEGER, actor TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS timeline ON incidents(t);
CREATE INDEX IF NOT EXISTS campaign ON incidents(actor,t);
CREATE TABLE IF NOT EXISTS metrics(t INTEGER PRIMARY KEY,total INTEGER,rejected INTEGER,blocked INTEGER,checks INTEGER);
CREATE TABLE IF NOT EXISTS holds(actor TEXT PRIMARY KEY,expiry INTEGER, strikes INTEGER,started INTEGER);
CREATE TABLE IF NOT EXISTS traces(id INTEGER PRIMARY KEY,t INTEGER,actor TEXT,route TEXT,method TEXT,status INTEGER);
CREATE INDEX IF NOT EXISTS trace_time ON traces(t);
"""

class Memory:
    def __init__(self, directory, clock=time.time):
        self.clock = clock
        self.scheduled = None
        self.next_cleanup = 0
        self.next_flush = 0
        self.counts = [0]*4
        Path(directory).mkdir(exist_ok=True, parents=True)
        self.db = sqlite3.connect(Path(directory)/"events.sqlite3", timeout=0.15)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO settings VALUES('key',?)",(secrets.token_hex(32),))
        self.key = bytes.fromhex(self.setting('key'))

    def setting(self, name):
        row = self.db.execute("SELECT v FROM settings WHERE k=?", (name,)).fetchone()
        return row[0] if row else None

    def set(self, name, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",(name,value))

    def tick(self, total=0, rejected=0, blocked=0, checks=0):
        now = int(self.clock())
        self.counts = [a+b for a,b in zip(self.counts,(total,rejected,blocked,checks))]
        if now >= self.next_flush:
            self.flush()
        elif self.scheduled is None:
            import asyncio
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
            self.scheduled = loop.call_later(1, self.pending)

    def pending(self):
        self.scheduled = None
        if any(self.counts):
            try:
                self.flush()
            except sqlite3.Error:
                import logging
                logging.getLogger("bluefender").exception("Metric flush failed")

    def flush(self):
        now = int(self.clock())
        with self.db:
            self.db.execute("""INSERT INTO metrics VALUES(?,?,?,?,?) ON CONFLICT(t) DO UPDATE SET
                total=total+excluded.total,rejected=rejected+excluded.rejected,
                blocked=blocked+excluded.blocked,checks=checks+excluded.checks""",(now,*self.counts))
            if now >= self.next_cleanup:
                for table, age in [('metrics',86400),('incidents',30*86400),('traces',86400)]:
                    self.db.execute(f"DELETE FROM {table} WHERE t<?",(now-age,))
                self.db.execute("DELETE FROM holds WHERE started<?",(now-3600,))
                self.next_cleanup = now+300
        self.counts = [0]*4
        self.next_flush = now+1

    def trace(self, actor, route, method, status):
        with self.db:
            self.db.execute("INSERT INTO traces(t,actor,route,method,status) VALUES(?,?,?,?,?)",
                            (int(self.clock()),actor,route,method,status))

    def record(self, event):
        now = int(self.clock())
        with self.db:
            self.db.execute("INSERT INTO incidents(t,actor,data) VALUES(?,?,?)",
                            (now,event['actor'],json.dumps(event)))
            if event['action']=='cooldown':
                self.db.execute("INSERT OR REPLACE INTO holds VALUES(?,?,?,?)",
                                (event['actor'],now+event['seconds'],event['strikes'],now))

    def signal(self, actor, kind):
        if kind not in ('file_integrity','file_restored','privilege_change','endpoint_alert','step_up'):
            raise ValueError('Unknown trusted signal')
        self.record(dict(actor=actor,action='challenge' if kind=='step_up' else 'recovered' if kind=='file_restored' else 'review',
                         reasons=[kind],seconds=0,features=None,route=None))

    def snapshot(self, seconds):
        now = int(self.clock())
        start = now-seconds+1
        step = seconds//60
        buckets = [[start+i*step,0,0,0,0,0] for i in range(60)]
        for r in self.db.execute("SELECT * FROM metrics WHERE t BETWEEN ? AND ?",(start,now)):
            b = buckets[(r['t']-start)//step]
            for i in range(1,5):
                b[i] += r[i]
        for t,count in self.db.execute("SELECT t,count(*) FROM incidents WHERE t BETWEEN ? AND ? GROUP BY t",(start,now)):
            buckets[(t-start)//step][5] += count
        rows = self.db.execute("SELECT * FROM incidents WHERE t BETWEEN ? AND ? ORDER BY id DESC LIMIT 150",(start,now))
        events = [dict(json.loads(r['data']),id=r['id'],t=r['t']) for r in rows]
        groups = [dict(r) for r in self.db.execute("""SELECT actor,min(t) AS first,max(t) AS last,
            count(*) AS hits,sum(json_extract(data,'$.action')='cooldown') AS holds,
            count(distinct json_extract(data,'$.route')) AS routes,
            count(distinct json_extract(data,'$.reasons[0]')) AS types
            FROM incidents WHERE t>=? GROUP BY actor ORDER BY last DESC LIMIT 100""",(now-30*86400,))]
        active = self.db.execute("SELECT count(*) FROM holds WHERE expiry>?",(now,)).fetchone()[0]
        return dict(series=buckets,events=events,groups=groups,active=active,now=now,
                    heartbeat=self.db.execute("SELECT max(t) FROM metrics").fetchone()[0],
                    model=self.setting('model'),mode=self.setting('mode'))

    def related(self, event):
        # Group only rejected paths on which multiple sources were observed.
        route = event.get("route")
        if not route or event.get("peers_10m",0)<5:
            return 0
        return self.db.execute("""SELECT count(distinct actor) FROM incidents
            WHERE t BETWEEN ? AND ? AND json_extract(data,'$.route')=?""",
            (event["t"]-86400,event["t"],route)).fetchone()[0]

    def history(self, actor):
        return [dict(json.loads(r['data']),id=r['id'],t=r['t']) for r in self.db.execute(
            "SELECT * FROM incidents WHERE actor=? ORDER BY id DESC LIMIT 100",(actor,))]
