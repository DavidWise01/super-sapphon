"""CI-only subprocess for the exact SAPPHON-653 SQLite commit boundary."""
import base64,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from enrollment_freshness648 import Enrollment648
from reconciliation653 import Reconciliation653

x=json.loads(Path(sys.argv[1]).read_bytes())
public=Ed25519PublicKey.from_public_bytes(base64.b64decode(x["public"],validate=True))
parent=Enrollment648(x["enrollment_path"],x["identity"],x["operator"],
                     x["endpoint"],public,x["checkpoint"],x["external_tip"])
journal=Reconciliation653(x["admission_path"],parent)
try:
    journal.interrupted_admit(x["token"],x["candidates"],x["sequence"],x["source_tip"],
                             x["predecessor"],x["source_tip"],x["interrupt"])
finally:
    journal.close();parent.close()
