"""SAPPHON-552: durable TLS activation recovery after a real child process exit.

Reference-only: no externally administered checkpoint; server context is process-local.
"""
import json, os, sqlite3, ssl
from intent551 import Intent551
from tls550 import fingerprint, verify_enrollment
from succession492 import Hold, canonical, digest

class Crash552(Intent551):
    def crash_commit(self,cert,key,enrollment,transition,server,exit_code=76):
        """Child process terminates with os._exit after durable TLS row, before context activation.

        Never call in the principal test process. Caller must fork an isolated child.
        """
        with self.lock:
            self.audit()
            rows,_=self._get()
            if len(rows)!=1 or rows[0][2]!='PREPARED':raise Hold('missing prepared intent')
            b=json.loads(rows[0][1]);old=self.ledger.audit()
            if old['epoch']!=b['epoch']-1 or old['tip']!=b['previous']:raise Hold('changed predecessor')
            if digest(enrollment)!=b['enrollment_digest'] or digest(transition)!=b['transition_digest']:raise Hold('changed evidence')
            state=verify_enrollment(enrollment,old,transition,self.ledger.operator,self.ledger.remote_tip)
            if state['tip']!=b['tip'] or state['tls_fp']!=fingerprint(cert):raise Hold('unexpected successor')
            # Verify the actual private key and certificate before the irreversible commit.
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.verify_mode=ssl.CERT_REQUIRED
            ctx.load_cert_chain(str(cert),str(key))
            ctx.load_verify_locations(cafile=str(server.client_ca_path))
            with self.ledger._db() as db:
                db.execute('BEGIN IMMEDIATE')
                if self.ledger.audit()!=old:raise Hold('concurrent TLS epoch mutation')
                db.execute('INSERT INTO changes VALUES(?,?,?)',
                    (state['epoch'],canonical(enrollment).decode(),canonical(transition).decode()))
            # The TLS ledger has committed; NO server.context assignment and NO intent state update.
            os._exit(exit_code)

    def reconcile_after_crash(self,cert,key,server):
        """Promote PREPARED only when the *original* audited TLS row matches the frozen intent.

        Recovery uses the persisted signed row, not a new enrollment or nonce.
        """
        with self.lock:
            rows,floor=self._get()
            if len(rows)!=1:raise Hold('missing or multiple frozen intents')
            epoch,encoded,stage=rows[0]
            try:b=json.loads(encoded)
            except (TypeError,ValueError) as e:raise Hold('corrupt pending intent') from e
            if canonical(b).decode()!=encoded or stage not in ('PREPARED','COMMITTED','ACTIVE'):
                raise Hold('invalid frozen intent')
            state=self.ledger.audit() # cryptographically verifies exact stored transition
            if state['epoch']!=epoch or state['tip']!=b.get('tip') or state['tls_fp']!=fingerprint(cert):
                raise Hold('no exact committed TLS predecessor transition')
            if b['genesis']!=self.ledger.genesis['tls_fp']:raise Hold('changed genesis')
            if floor and (len(floor)!=1 or floor[0]!=(epoch,state['tip'])):
                raise Hold('retained credential conflict')
            if stage=='PREPARED':
                with sqlite3.connect(self.path) as db:
                    db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
                    updated=db.execute("UPDATE intent SET state='COMMITTED' WHERE epoch=? AND state='PREPARED' AND body=?",(epoch,encoded))
                    if updated.rowcount!=1:raise Hold('conflicting intent writer')
            return self.recover(cert,key,server)
