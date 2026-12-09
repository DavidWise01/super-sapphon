"""Pack the 643 signed source fixture into one canonical public JSON document.

The GitHub Contents API creates a commit on main, yielding a permanently
addressable commit-pinned public URL. No private keys are uploaded.
"""
import os
from pathlib import Path
from public_bundle644 import pack
from hosted_bundle643 import FILES
from dual_highwater614 import H
directory=Path(os.environ["BUNDLE_DIR"])
files={n:(directory/n).read_bytes() for n in FILES}
data=pack(files)
path=directory/"receipt-bundle.json"
path.write_bytes(data)
with open(os.environ["GITHUB_OUTPUT"],"a") as f:
    f.write("digest="+H(data)+"\n")
print("PUBLIC_BUNDLE_SHA256="+H(data))
