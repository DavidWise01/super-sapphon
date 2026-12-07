"""SAPPHON-573: signed restart-persistent inventory acknowledgment journal.

Local reference only. Caller-supplied pinned head is the historical trust anchor;
this database is NOT independently administered custody.
"""
import json, sqlite3
from contextlib import closing
from pathlib import Path
from gate572 import InventoryGate572
from inventory571 import PinnedInventory571, ZERO
from succession492 import Hold, canonical, certified, digest, verify

PROTOCOL='SAPPHON-573-inventory-acknowledgment-v1'

class DurableAcknowledgments573:
    def __init__(self,path,operator_public,enrollment_pin,floor_tip,*,pinned_ack_tip=None):
        self.path=str(Path(path));self.operator_public=operator_public
        self.enrollment_pin=enrollment_pin;self.floor_tip=floor_tip
        self.pinned_ack_tip=pinned_ack_tip
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS acknowledgments
                (sequence INTEGER PRIMARY KEY, predecessor TEXT NOT NULL,
                 certificate BLOB NOT NULL, tip TEXT NOT NULL UNIQUE)''')
            db.commit()
        self.audit()

    def audit(self):
        try:
            with closing(sqlite3.connect(self.path)) as db:
                rows=db.execute('SELECT sequence,predecessor,certificate,tip FROM acknowledgments ORDER BY sequence').fetchall()
        except sqlite3.DatabaseError as e:raise Hold('acknowledgment journal unavailable') from e
        predecessor=ZERO;current=None
        for expected,(seq,prior,raw,tip) in enumerate(rows,1):
            try: cert=json.loads(raw)
            except (TypeError,ValueError) as e:raise Hold('ack certificate unreadable') from e
            b=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (seq!=expected or prior!=predecessor or b.get('protocol')!=PROTOCOL or
                b.get('sequence')!=expected or b.get('predecessor')!=predecessor or
                b.get('operator_public')!=self.operator_public or
                b.get('enrollment_pin')!=self.enrollment_pin or b.get('floor_tip')!=self.floor_tip or
                type(b.get('ordinal')) is not int or b['ordinal']<1 or
                not isinstance(b.get('inventory_tip'),str) or len(b['inventory_tip'])!=64 or
                (current is not None and (b['ordinal']!=current['ordinal']+1 or
                    b.get('previous_inventory_tip')!=current['inventory_tip'])) or
                (current is None and b.get('previous_inventory_tip')!=ZERO) or
                not verify(self.operator_public,b,cert.get('signature','')) or
                canonical(cert)!=raw or digest(cert)!=tip):
                raise Hold('acknowledgment history invalid')
            predecessor=tip;current=b
        if self.pinned_ack_tip is not None and predecessor!=self.pinned_ack_tip:
            raise Hold('separately pinned acknowledgment tip mismatch')
        return {'count':len(rows),'tip':predecessor,'current':current}

    def append(self,checkpoint,private,*,prior_ack_tip,prior_inventory_tip):
        if not isinstance(checkpoint,PinnedInventory571):raise Hold('checkpoint required')
        if (checkpoint.pk!=self.operator_public or checkpoint.enrollment!=self.enrollment_pin or
            checkpoint.floor!=self.floor_tip):raise Hold('checkpoint enrollment differs')
        try:
            with closing(sqlite3.connect(self.path,timeout=4)) as db:
                db.execute('BEGIN IMMEDIATE')
                # Check pinned floor and entire local history inside write lock.
                state=self.audit()
                if state['tip']!=prior_ack_tip:raise Hold('stale acknowledgment writer')
                previous=state['current']
                if previous is None:
                    if prior_inventory_tip!=ZERO:raise Hold('initial inventory ancestry wrong')
                    sequence=1
                else:
                    if (prior_inventory_tip!=previous['inventory_tip'] or
                        checkpoint.ordinal!=previous['ordinal']+1):
                        raise Hold('nonsequential inventory acknowledgement')
                    sequence=state['count']+1
                cert=certified(private,{'protocol':PROTOCOL,'sequence':sequence,
                    'predecessor':prior_ack_tip,'operator_public':self.operator_public,
                    'enrollment_pin':self.enrollment_pin,'floor_tip':self.floor_tip,
                    'ordinal':checkpoint.ordinal,'inventory_tip':checkpoint.tip,
                    'previous_inventory_tip':prior_inventory_tip})
                if not verify(self.operator_public,cert['body'],cert['signature']):
                    raise Hold('wrong acknowledgment signer')
                tip=digest(cert)
                db.execute('INSERT INTO acknowledgments VALUES (?,?,?,?)',
                    (sequence,prior_ack_tip,canonical(cert),tip))
                db.commit()
                return tip
        except sqlite3.DatabaseError as e:raise Hold('acknowledgment persistence failed') from e

    def checkpoint(self):
        state=self.audit(); b=state['current']
        if b is None:raise Hold('no retained historical acknowledgment')
        return PinnedInventory571(self.operator_public,self.enrollment_pin,
                    self.floor_tip,b['ordinal'],b['inventory_tip'])

class PersistentGate573(InventoryGate572):
    def __init__(self,*args,ack_path,pinned_ack_tip=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.acks=DurableAcknowledgments573(ack_path,self.body['operator_public'],
            self.pin,self.floor_tip,pinned_ack_tip=pinned_ack_tip)
        state=self.acks.audit()
        if state['count']:
            checkpoint=self.acks.checkpoint()
            self._check(checkpoint)
            self._expected=checkpoint

    def enroll(self,checkpoint):
        if self._expected is not None:raise Hold('acknowledgment already exists')
        self._check(checkpoint)
        prior=self.acks.audit()
        tip=self.acks.append(checkpoint,self.operator_private,prior_ack_tip=prior['tip'],
            prior_inventory_tip=ZERO)
        self._expected=checkpoint
        return tip

    def acknowledge(self,checkpoint,*,prior_tip):
        if self._expected is None:raise Hold('no prior acknowledgement')
        # Validate before writing the durable historical successor.
        if prior_tip!=self._expected.tip or checkpoint.ordinal!=self._expected.ordinal+1:
            raise Hold('wrong acknowledgment predecessor')
        self._check(checkpoint)
        previous=self.acks.audit()
        if previous['current']['inventory_tip']!=prior_tip:
            raise Hold('durable predecessor mismatch')
        tip=self.acks.append(checkpoint,self.operator_private,prior_ack_tip=previous['tip'],
            prior_inventory_tip=prior_tip)
        self._expected=checkpoint
        return tip

    def _check(self,checkpoint):
        if hasattr(self,'acks'):
            state=self.acks.audit()
            if state['count']:
                recorded=state['current']
                if checkpoint.ordinal<recorded['ordinal'] or (
                    checkpoint.ordinal==recorded['ordinal'] and checkpoint.tip!=recorded['inventory_tip']):
                    raise Hold('retained acknowledgement mismatch')
        return super()._check(checkpoint)

    def issue_guarded(self,request,*,expected_tip,before_original=None,before_inventory=None):
        state=self.acks.audit()
        if (not state['count'] or self._expected is None or
            state['current']['inventory_tip']!=self._expected.tip):
            raise Hold('durable acknowledgment missing')
        return super().issue_guarded(request,expected_tip=expected_tip,
            before_original=before_original,before_inventory=before_inventory)
