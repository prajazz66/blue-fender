"""Optional same-host, same-trust-domain incident correlation. No remote actions."""
from pathlib import Path
import os
import secrets
import sqlite3
import re


class Campaigns:
    def __init__(self, directory, app):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}",app):
            raise ValueError("Set BF_APP_ID to a unique application name")
        self.app=app
        Path(directory).mkdir(parents=True,exist_ok=True)
        self.db=sqlite3.connect(Path(directory)/"campaigns.sqlite3",timeout=0.05)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS realm(id INTEGER PRIMARY KEY, secret BLOB);
            CREATE TABLE IF NOT EXISTS seen(actor TEXT, app TEXT, last INTEGER, PRIMARY KEY(actor,app));
            CREATE INDEX IF NOT EXISTS seen_time ON seen(last);
        """)
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO realm VALUES(1,?)",(secrets.token_bytes(32),))
        self.key=self.db.execute("SELECT secret FROM realm WHERE id=1").fetchone()[0]
        self.cleanup=0

    @classmethod
    def configured(cls):
        if os.getenv("BF_CAMPAIGN_DIR"):
            return cls(os.environ["BF_CAMPAIGN_DIR"],os.getenv("BF_APP_ID",""))
        return None

    def record(self,actor,now):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO seen VALUES(?,?,?)",(actor,self.app,now))
            if now>=self.cleanup:
                self.db.execute("DELETE FROM seen WHERE last<?",(now-86400,))
                self.cleanup=now+300

    def related(self,actors,now):
        if not actors:
            return {}
        marks=','.join('?' for _ in actors)
        result={}
        for actor,app in self.db.execute(
            f"SELECT actor,app FROM seen WHERE actor IN ({marks}) AND last>=? ORDER BY app",
            (*actors,now-86400)):
            result.setdefault(actor,[]).append(app)
        return result
