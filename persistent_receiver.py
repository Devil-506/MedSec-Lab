import sqlite3,time
from contextlib import closing
from main import Receiver

class PersistentReceiver:
    """Local SQLite anti-replay extension for trusted demo deployments."""
    def __init__(self,path,keys,window=60,max_entries=10000,max_message_bytes=65536):
        if window<1 or max_entries<1 or max_message_bytes<1:raise ValueError("Invalid limits")
        self.path=str(path);self.keys=dict(keys);self.window=window
        self.max_entries=max_entries;self.max_message_bytes=max_message_bytes
        with closing(sqlite3.connect(self.path,timeout=5)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS seen (device TEXT NOT NULL, nonce TEXT NOT NULL, expiry INTEGER NOT NULL, PRIMARY KEY(device,nonce))")
            db.execute("CREATE INDEX IF NOT EXISTS seen_expiry ON seen(expiry)")
            db.execute("CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY CHECK(id=1), last_seen INTEGER NOT NULL)")
    def verify(self,message,now=None):
        now=int(time.time() if now is None else now)
        # Verify the signature and timestamp without sharing an ephemeral replay cache.
        checker=Receiver(self.keys,self.window,max_entries=1,max_message_bytes=self.max_message_bytes)
        if not checker.verify(message,now):return False
        try:
            with closing(sqlite3.connect(self.path,timeout=5,isolation_level=None)) as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute("SELECT last_seen FROM clock WHERE id=1").fetchone()
                if row and now<row[0]:
                    db.rollback();return False
                db.execute("INSERT INTO clock(id,last_seen) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen",(now,))
                db.execute("DELETE FROM seen WHERE expiry<?",(now,))
                exists=db.execute("SELECT 1 FROM seen WHERE device=? AND nonce=?",(message["device"],message["nonce"])).fetchone()
                if exists or db.execute("SELECT COUNT(*) FROM seen").fetchone()[0]>=self.max_entries:
                    db.commit();return False
                db.execute("INSERT INTO seen(device,nonce,expiry) VALUES(?,?,?)",(message["device"],message["nonce"],message["timestamp"]+self.window))
                db.commit();return True
        except sqlite3.Error:
            return False
