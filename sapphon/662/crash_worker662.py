"""Subprocess hard-exit harness: SAPPHON-662."""
import base64,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from enrollment_freshness648 import Enrollment648
from reconciliation653 import Reconciliation653
from consumption654 import Consumption654
from recovery658 import Recovery658
from recovery662 import Recovery662

x=json.loads(Path(sys.argv[1]).read_bytes())
cust=Ed25519PublicKey.from_public_bytes(base64.b64decode(x["custodian_pub"],validate=True))
wit=Ed25519PublicKey.from_public_bytes(base64.b64decode(x["witness_pub"],validate=True))
en=Enrollment648(x["enroll_path"],x["identity"],x["operator"],x["endpoint"],
                 cust,x["checkpoint"],x["external_tip"])
a653=Reconciliation653(x["admission653_path"],en)
r654=Consumption654(x["reconciliation654_path"],a653)
a658=Recovery658(x["admission658_path"],r654,wit,x["admission_sha"])
a662=Recovery662(x["admission662_path"],a658)
try:
    a662.interruptible_admit(x["token"],[x["ack_path"]],1,x["ack_highwater"],
         x["previous"],x["ack_challenge"],x["admission_commitment"],
         x["witness_tip"],base64.b64decode(x["original"],validate=True),
         x["interruption"])
finally:
    a662.close();a658.close();r654.close();a653.close();en.close()
