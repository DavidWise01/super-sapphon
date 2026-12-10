"""CI-only hard-exit worker for SAPPHON-658."""
import base64,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from enrollment_freshness648 import Enrollment648
from reconciliation653 import Reconciliation653
from consumption654 import Consumption654
from recovery658 import Recovery658

x=json.loads(Path(sys.argv[1]).read_bytes())
custodian=Ed25519PublicKey.from_public_bytes(base64.b64decode(x["custodian_pub"],validate=True))
witness=Ed25519PublicKey.from_public_bytes(base64.b64decode(x["witness_pub"],validate=True))
enroll=Enrollment648(x["enroll_path"],x["identity"],x["operator"],
                    x["endpoint"],custodian,x["checkpoint"],x["external_tip"])
admission=Reconciliation653(x["admission653_path"],enroll)
reconciliation=Consumption654(x["reconciliation654_path"],admission)
journal=Recovery658(x["admission658_path"],reconciliation,witness,x["admission_sha"])
try:
    journal.interruptible_admit(x["token"],x["candidates"],x["sequence"],
         x["witness_tip"],x["predecessor"],x["retained_654_tip"],x["interrupt"])
finally:
    journal.close();reconciliation.close();admission.close();enroll.close()
