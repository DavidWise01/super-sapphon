"""Child process used exclusively for SQLite crash-boundary tests."""
import base64,json,os,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from enrollment_freshness648 import Enrollment648
from recovery650 import Recovery650

obj=json.loads(Path(sys.argv[1]).read_bytes())
public=Ed25519PublicKey.from_public_bytes(base64.b64decode(obj["public"]))
enroll=Enrollment648(obj["enrollment_path"],obj["identity"],obj["operator"],
         obj["endpoint"],public,obj["checkpoint"],obj["external_tip"])
store=Recovery650(obj["succession_path"],enroll)
try:
    store.consume_interruptible(obj["nonce"],obj["evidence"],obj["response"],
         obj["external_tip"],obj["predecessor"],obj["interrupt"])
finally:
    store.close()
    enroll.close()
