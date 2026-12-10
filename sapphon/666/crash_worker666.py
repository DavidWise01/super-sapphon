"""SAPPHON-666 CI-only exact pre/post-COMMIT subprocess termination."""
import base64,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from enrollment_freshness648 import Enrollment648
from reconciliation653 import Reconciliation653
from consumption654 import Consumption654
from recovery658 import Recovery658
from recovery662 import Recovery662
from recovery666 import Recovery666

p=json.loads(Path(sys.argv[1]).read_bytes())
cust=Ed25519PublicKey.from_public_bytes(base64.b64decode(p["custodian_pub"],validate=True))
wit=Ed25519PublicKey.from_public_bytes(base64.b64decode(p["witness_pub"],validate=True))
en=Enrollment648(p["enroll_path"],p["identity"],p["operator"],p["endpoint"],
                 cust,p["checkpoint"],p["external_tip"])
a653=Reconciliation653(p["admission653_path"],en)
r654=Consumption654(p["reconciliation654_path"],a653)
a658=Recovery658(p["admission658_path"],r654,wit,p["admission_sha"])
a662=Recovery662(p["admission662_path"],a658)
a666=Recovery666(p["admission666_path"],a662)
try:
    a666.interruptible_admit(p["nonce"],[p["candidate_path"]],1,p["retained_highwater"],
         p["predecessor"],p["challenge"],p["admission_token"],
         p["admission_commitment"],p["acknowledgment_checkpoint"],
         base64.b64decode(p["original"],validate=True),p["interrupt"])
finally:
    a666.close();a662.close();a658.close();r654.close();a653.close();en.close()
