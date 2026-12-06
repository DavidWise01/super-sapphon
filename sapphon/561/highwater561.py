"""SAPPHON-561 durable custodian highwater reference; independent custody unproven."""
import json, sqlite3
from pathlib import Path
from succession492 import Hold, certified, canonical, digest, public, verify
PROTO='SAPPHON-561-highwater-v1'

def validate(cert, pk, enrollment, deployment):
    if not isinstance(cert,dict):raise Hold('missing certificate')
    b=cert.get('body',{})
    if (not isinstance(b,dict) or b.get('protocol')!=PROTO or b.get('operator_public')!=pk
        or b.get('enrollment_pin')!=enrollment or b.get('deployment_digest')!=deployment
        or not verify(pk,b,cert.get('signature',''))):raise Hold('invalid authority signature')
    if (type(b.get('ordinal')) is not int or b['ordinal']<1 or
        not isinstance(b.get('previous'),str) or len(b['previous'])!=64 or
        not isinstance(b.get('nonce'),str) or len(b['nonce'])!=64 or
        any(c not in '0123456789abcdef' for c in b['nonce'])):raise Hold('invalid ancestry fields')
    return b

class CustodianHighwater561:
    def __init__(self,path,operator_public,enrollment_pin,deployment_digest):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
        self.pk=operator_public;self.enrollment=enrollment_pin;self.deployment=deployment_digest
        db=self.connect()
        try:db.execute('CREATE TABLE IF NOT EXISTS entries (ordinal INTEGER PRIMARY KEY, cert BLOB NOT NULL, hash TEXT UNIQUE NOT NULL, nonce TEXT UNIQUE NOT NULL)')
        finally:db.close()
    def connect(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        return db
    def _audit_rows(self,rows):
        tip='0'*64; chain=[]
        for index,(ordinal,raw,stored,nonce) in enumerate(rows,1):
            try:cert=json.loads(raw);body=validate(cert,self.pk,self.enrollment,self.deployment)
            except (ValueError,TypeError) as e:raise Hold('invalid checkpoint bytes') from e
            if (canonical(cert)!=raw or ordinal!=index or body['ordinal']!=index or
                body['previous']!=tip or body['nonce']!=nonce or digest(cert)!=stored):raise Hold('checkpoint ancestry mismatch')
            chain.append(cert);tip=stored
        return {'ordinal':len(chain),'tip':tip,'certificates':chain}
    def audit(self):
        db=self.connect()
        try:return self._audit_rows(db.execute('SELECT ordinal,cert,hash,nonce FROM entries ORDER BY ordinal').fetchall())
        except sqlite3.DatabaseError as e:raise Hold('checkpoint database corrupt') from e
        finally:db.close()
    def append(self,operator_private,nonce):
        if public(operator_private)!=self.pk:raise Hold('wrong operator')
        if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):raise Hold('invalid nonce')
        db=self.connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            rows=db.execute('SELECT ordinal,cert,hash,nonce FROM entries ORDER BY ordinal').fetchall()
            state=self._audit_rows(rows)
            if any(r[3]==nonce for r in rows):raise Hold('nonce already consumed')
            cert=certified(operator_private,{'protocol':PROTO,'operator_public':self.pk,'enrollment_pin':self.enrollment,
                'deployment_digest':self.deployment,'ordinal':state['ordinal']+1,'previous':state['tip'],'nonce':nonce})
            db.execute('INSERT INTO entries VALUES (?,?,?,?)',(state['ordinal']+1,canonical(cert),digest(cert),nonce))
            db.execute('COMMIT')
            return cert
        except (sqlite3.DatabaseError,ValueError,TypeError) as e:
            if db.in_transaction:db.execute('ROLLBACK')
            raise Hold('checkpoint write failure') from e
        except BaseException:
            if db.in_transaction:db.execute('ROLLBACK')
            raise
        finally:db.close()

class PinnedHighwaterVerifier561:
    def __init__(self,pk,enrollment,deployment,tip,ordinal):
        self.pk=pk;self.enrollment=enrollment;self.deployment=deployment;self.tip=tip;self.ordinal=ordinal
        if not isinstance(tip,str) or len(tip)!=64 or type(ordinal) is not int or ordinal<1:raise Hold('external pin required')
    def check(self,report):
        if not isinstance(report,dict) or not isinstance(report.get('certificates'),list):raise Hold('invalid report')
        chain=report['certificates']
        if len(chain)!=self.ordinal:raise Hold('historical length changed')
        tip='0'*64
        for index,cert in enumerate(chain,1):
            b=validate(cert,self.pk,self.enrollment,self.deployment)
            if b['ordinal']!=index or b['previous']!=tip:raise Hold('historical ancestry changed')
            tip=digest(cert)
        if tip!=self.tip or report.get('ordinal')!=self.ordinal or report.get('tip')!=tip:raise Hold('pinned tip mismatch')
        return True
