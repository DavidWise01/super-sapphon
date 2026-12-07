"""SAPPHON-579: separately pinned enrollment and historical custody verifier.

Local qualification fixture; operator independence is NOT established.
"""
import json, sqlite3
from contextlib import closing
from succession492 import Hold, canonical, certified, digest, public, verify, ZERO

PROTO = 'SAPPHON-579-external-enrollment-v1'

class HistoricalEnrollment579:
    """Install-once enrollment and monotonic witness tips in a separately retained DB."""
    def __init__(self, path, enrollment_key, origin_public, custody_public, witness_public, enrollment_pin):
        self.path = str(path)
        self.key = enrollment_key
        self.enrollment_public = public(enrollment_key)
        self.identity = {'origin_public':origin_public, 'custody_public':custody_public,
                         'witness_public':witness_public, 'enrollment_pin':enrollment_pin,
                         'enrollment_public':self.enrollment_public}
        try:
            with closing(sqlite3.connect(self.path)) as db:
                db.execute('''CREATE TABLE IF NOT EXISTS enrollment(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), document BLOB NOT NULL, tip TEXT NOT NULL)''')
                db.execute('''CREATE TABLE IF NOT EXISTS floors(
                    ordinal INTEGER PRIMARY KEY, previous TEXT NOT NULL,
                    custody_tip TEXT NOT NULL, custody_count INTEGER NOT NULL,
                    document BLOB NOT NULL, tip TEXT NOT NULL UNIQUE)''')
                db.commit()
        except sqlite3.DatabaseError as e:raise Hold('enrollment storage unavailable') from e

    def install(self):
        body={'protocol':PROTO,'kind':'ENROLL','identity':self.identity}
        doc=certified(self.key,body);tip=digest(doc)
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                old=db.execute('SELECT document,tip FROM enrollment WHERE singleton=1').fetchone()
                if old:
                    if old != (canonical(doc),tip):raise Hold('conflicting enrolled identity')
                    return tip
                db.execute('INSERT INTO enrollment VALUES(1,?,?)',(canonical(doc),tip))
                db.commit()
        except sqlite3.DatabaseError as e:raise Hold('enrollment transaction failed') from e
        return tip

    def audit(self,pinned_enrollment_tip,pinned_floor_tip=None):
        try:
            with closing(sqlite3.connect(self.path)) as db:
                record=db.execute('SELECT document,tip FROM enrollment WHERE singleton=1').fetchone()
                if not record:raise Hold('missing original enrollment')
                raw,etip=record
                try:cert=json.loads(raw)
                except (TypeError,ValueError) as e:raise Hold('corrupt enrollment') from e
                body=cert.get('body',{}) if isinstance(cert,dict) else {}
                if (canonical(cert)!=raw or digest(cert)!=etip or etip!=pinned_enrollment_tip
                    or body!={'protocol':PROTO,'kind':'ENROLL','identity':self.identity}
                    or not verify(self.enrollment_public,body,cert.get('signature',''))):
                    raise Hold('enrollment trust changed')
                prior=ZERO;previous_count=0;floor_docs=[]
                for idx,prev,ctip,count,raw_doc,tip in db.execute('SELECT ordinal,previous,custody_tip,custody_count,document,tip FROM floors ORDER BY ordinal'):
                    try:floor=json.loads(raw_doc)
                    except (TypeError,ValueError) as e:raise Hold('corrupt historical floor') from e
                    fb=floor.get('body',{}) if isinstance(floor,dict) else {}
                    if (idx!=len(floor_docs)+1 or prev!=prior or count<=previous_count or
                        not isinstance(fb,dict) or fb!={'protocol':PROTO,'kind':'FLOOR','ordinal':idx,
                        'previous':prev,'custody_tip':ctip,'custody_count':count,
                        'enrollment_tip':etip} or canonical(floor)!=raw_doc or digest(floor)!=tip
                        or not verify(self.enrollment_public,fb,floor.get('signature',''))):
                        raise Hold('historical floor corrupted')
                    prior=tip;previous_count=count;floor_docs.append(floor)
        except sqlite3.DatabaseError as e:raise Hold('historical floor unavailable') from e
        if pinned_floor_tip is not None and prior!=pinned_floor_tip:
            raise Hold('historical floor rollback')
        return {'enrollment_tip':etip,'floor_tip':prior,'count':len(floor_docs),
                'custody_count':previous_count,'documents':floor_docs}

    def preserve(self, pinned_enrollment_tip, current_floor_tip, custody, expected_custody_tip):
        """Only append a floor after live custody history agrees with a prior external tip."""
        # Audit the source's original signed chain before signing a new historic floor.
        current=custody.audit(pinned_tip=expected_custody_tip)
        if current['count']<=0:raise Hold('empty custody cannot be preserved')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                state=self.audit(pinned_enrollment_tip,current_floor_tip)
                if current['count']<=state['custody_count']:
                    raise Hold('stale source custody')
                doc=certified(self.key,{'protocol':PROTO,'kind':'FLOOR','ordinal':state['count']+1,
                    'previous':state['floor_tip'],'custody_tip':current['tip'],
                    'custody_count':current['count'],'enrollment_tip':pinned_enrollment_tip})
                db.execute('INSERT INTO floors VALUES(?,?,?,?,?,?)',(
                    state['count']+1,state['floor_tip'],current['tip'],current['count'],canonical(doc),digest(doc)))
                db.commit()
                return doc
        except sqlite3.DatabaseError as e:raise Hold('historical floor write unavailable') from e

    def verify_custody(self,enrollment_tip, floor_tip, custody):
        state=self.audit(enrollment_tip,floor_tip)
        if not state['documents']:raise Hold('no retained floor admitted')
        last=state['documents'][-1]['body']
        custody.audit(pinned_tip=last['custody_tip'])
        return state
