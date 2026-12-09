"""SAPPHON-629 — exact frozen SAPPHON-628 verifier acknowledgment export and interruption recovery.

The one-use nonce and original signed verifier acknowledgment commit together in SAPPHON-628
SQLite, BEFORE any detached export attempt. Reconciliation requires caller-
retained signed current response, verifies its exact canonical bytes against
that unchanged committed row, and publishes ONLY those bytes. No re-signing,
new nonce consumption, replacement of a conflicting final, or reconstruction
from absent original history. All CI stores share one administrator: HOLD.
"""
import os
from pathlib import Path
from dual_highwater614 import Hold,H,raw
from checkpoint619 import GENESIS
from verifier_challenge628 import VerifierChallenge628,verify_response

def ack_path629(folder,seq):
    if type(seq) is not int or seq < 1:raise Hold("invalid frozen verifier acknowledgment sequence")
    return Path(folder)/f"verifier-{seq:012d}.ack.json"

class FrozenVerifierAck629(VerifierChallenge628):
    def __init__(self,dbpath,identity,server_key,client_public,highwater,export_folder):
        super().__init__(dbpath,identity,server_key,client_public,highwater)
        self.export_folder=Path(export_folder)
        if self.export_folder.is_symlink() or not self.export_folder.is_dir():
            self.close()
            raise Hold("unsafe frozen verifier acknowledgment export directory")

    def _dirsync(self):
        fd=os.open(self.export_folder,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

    @staticmethod
    def _inspect(path):
        if path.is_symlink():raise Hold("symlinked frozen verifier acknowledgment path")
        if not path.exists():return None
        if not path.is_file():raise Hold("nonregular frozen verifier acknowledgment path")
        return path.read_bytes()

    def _publish(self,seq,exact):
        final=ack_path629(self.export_folder,seq)
        staged=self.export_folder/f".{final.name}.stage"
        existing=self._inspect(final)
        if existing is not None:
            if existing!=exact:raise Hold("conflicting original signed verifier acknowledgment export")
            orphan=self._inspect(staged)
            if orphan is not None:
                if not exact.startswith(orphan):raise Hold("divergent orphaned response stage")
                staged.unlink();self._dirsync()
            return "EXISTING_EXACT"
        leftover=self._inspect(staged)
        if leftover is not None and leftover!=exact:
            if not exact.startswith(leftover):raise Hold("divergent orphaned response stage")
            staged.unlink();self._dirsync();leftover=None
        if leftover is None:
            fd=os.open(staged,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o444)
            with os.fdopen(fd,"wb") as stream:
                stream.write(exact)
                stream.flush()
                os.fsync(stream.fileno())
            self._dirsync()
        else:
            fd=os.open(staged,os.O_RDONLY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
            self._dirsync()
        if self._inspect(staged)!=exact:raise Hold("staged original response altered")
        try:
            os.link(staged,final,follow_symlinks=False)
        except FileExistsError as exc:
            raise Hold("racing final response already exists") from exc
        self._dirsync()
        if self._inspect(final)!=exact:raise Hold("signed response publication readback differs")
        staged.unlink()
        self._dirsync()
        return "NEW_EXACT"

    def reconcile629(self,sequence,trusted_response,retained_previous=None,
                     expected_checkpoint=None):
        """Recover from ORIGINAL SQLite bytes, never from a reconstructed signature."""
        if trusted_response is None:raise Hold("current signed response pin required")
        previous=(GENESIS if retained_previous is None else
                  verify_response(retained_previous,self.public,self.client,self.identity))
        tip=verify_response(trusted_response,self.public,self.client,self.identity,
                            prior=previous,checkpoint=expected_checkpoint)
        if trusted_response["body"]["response_sequence"]!=sequence:
            raise Hold("pinned verifier acknowledgment sequence substituted")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("""SELECT nonce,checkpoint,previous,digest,receipt
                                   FROM consumed WHERE seq=?""",(sequence,)).fetchone()
            if row is None:raise Hold("original committed response absent; no reconstruction")
            nonce,checkpoint,prior,digest,source=row
            if H(source)!=digest or digest!=tip or source!=raw(trusted_response):
                raise Hold("signed original bytes disagree with retained highwater")
            if prior!=previous or nonce!=trusted_response["body"]["nonce"] or checkpoint!=trusted_response["body"]["checkpoint"]:
                raise Hold("original challenge ancestry differs")
            if sequence==1:
                if prior!=GENESIS:raise Hold("genesis signed predecessor substituted")
            else:
                predecessor=self.db.execute(
                    "SELECT digest,receipt FROM consumed WHERE seq=?",(sequence-1,)
                ).fetchone()
                if predecessor is None or predecessor[0]!=previous:
                    raise Hold("original prior signed response missing or rolled back")
                if H(predecessor[1])!=predecessor[0]:
                    raise Hold("original prior response bytes altered")
            exact=source+b"\n"
            status=self._publish(sequence,exact)
            if self._inspect(ack_path629(self.export_folder,sequence))!=exact:
                raise Hold("original signed export parity failed")
            self.db.execute("COMMIT")
            return {"status":status,"sequence":sequence,"tip":tip,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def respond629(self,nonce,ordinal,trusted_checkpoint,client_signature,
                   retained_previous=None,previous_checkpoint=None,
                   previous_ack=None,original_journal=None,interrupt=None):
        result=self.respond(nonce,ordinal,trusted_checkpoint,client_signature,
                            retained_previous,previous_checkpoint,
                            previous_ack,original_journal)
        if interrupt:interrupt("after_commit_before_export")
        receipt=result["receipt"]
        status=self.reconcile629(receipt["body"]["response_sequence"],
                                  receipt,retained_previous,trusted_checkpoint)
        if interrupt:interrupt("after_export_before_return")
        return {"status":status["status"],"receipt":receipt,"tip":result["tip"],
                "independent_custody":"HOLD"}
