"""SAPPHON-623 — exact frozen signed recovery acknowledgment export.

Extends 622 with create-only, fsynced same-directory staged publication.
Only canonical ORIGINAL signed acknowledgment bytes from the committed
SQLite consumed row are exported, with no re-signing and no re-consumption.
The caller must retain current signed highwater independently of this DB;
in CI both stores have the SAME administrator. External custody is HOLD.
"""
import json
import os
from pathlib import Path
from dual_highwater614 import Hold,H,raw
from checkpoint619 import GENESIS,sha64
from recovery_consumption622 import RecoveryConsumption622,verify_ack

def ack_path(folder,ordinal):
    if type(ordinal) is not int or ordinal<1:raise Hold("invalid acknowledgment ordinal")
    return Path(folder)/f"recovery-{ordinal:012d}.ack.json"

class FrozenAcknowledgment623(RecoveryConsumption622):
    def __init__(self,path,server_key,client_public,seal_identity,seal_public,export_folder):
        super().__init__(path,server_key,client_public,seal_identity,seal_public)
        self.export_folder=Path(export_folder)
        if not self.export_folder.is_dir() or self.export_folder.is_symlink():
            self.close();raise Hold("untrusted frozen acknowledgment directory")

    def _dirsync(self):
        fd=os.open(self.export_folder,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

    def _read_file(self,path):
        if path.is_symlink():raise Hold("symlinked acknowledgment export")
        if not path.exists():return None
        if not path.is_file():raise Hold("nonregular acknowledgment export")
        return path.read_bytes()

    def _publish(self,ordinal,exact):
        dest=ack_path(self.export_folder,ordinal)
        stage=self.export_folder/f".{dest.name}.stage"
        previous=self._read_file(dest)
        if previous is not None:
            if previous!=exact:raise Hold("conflicting frozen acknowledgment export")
            orphan=self._read_file(stage)
            if orphan is not None:
                if not exact.startswith(orphan):
                    raise Hold("divergent orphaned acknowledgment stage")
                stage.unlink();self._dirsync()
            return "EXISTING_EXACT"
        staged=self._read_file(stage)
        if staged is not None and staged!=exact:
            if not exact.startswith(staged):
                raise Hold("divergent orphaned acknowledgment stage")
            stage.unlink();self._dirsync();staged=None
        if staged is None:
            fd=os.open(stage,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o444)
            with os.fdopen(fd,"wb") as output:
                output.write(exact);output.flush();os.fsync(output.fileno())
            self._dirsync()
        else:
            fd=os.open(stage,os.O_RDONLY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
            self._dirsync()
        if self._read_file(stage)!=exact:
            raise Hold("staged acknowledgment altered")
        try:os.link(stage,dest,follow_symlinks=False)
        except FileExistsError as exc:raise Hold("racing acknowledgment export") from exc
        self._dirsync()
        if self._read_file(dest)!=exact:
            raise Hold("published frozen acknowledgment differs")
        stage.unlink();self._dirsync()
        return "NEW_EXACT"

    def reconcile623(self,ordinal,trusted_ack,retained_previous=None,
                     trusted_seal=None):
        """No new signatures. Current externally pinned ack mandatory."""
        if trusted_ack is None:raise Hold("trusted current acknowledgment required")
        trusted_tip=verify_ack(trusted_ack,self.public,self.client,self.identity,
                               expected_seq=ordinal,expected_previous=(
                                   GENESIS if retained_previous is None else
                                   verify_ack(retained_previous,self.public,self.client,
                                              self.identity)),
                               expected_seal=trusted_seal)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("""SELECT challenge,predecessor,ack_sha,acknowledgment
                                   FROM consumed WHERE ordinal=?""",(ordinal,)).fetchone()
            if row is None:raise Hold("original signed acknowledgment missing; no reconstruction")
            challenge,previous,tip,exact=row
            if H(exact)!=tip or tip!=trusted_tip or exact!=raw(trusted_ack):
                raise Hold("local signed acknowledgment disagrees with retained highwater")
            if trusted_ack["body"]["challenge"]!=challenge or trusted_ack["body"]["previous_ack"]!=previous:
                raise Hold("acknowledgment challenge or predecessor changed")
            if ordinal!=1:
                prior=self.db.execute("SELECT ack_sha FROM consumed WHERE ordinal=?",
                                      (ordinal-1,)).fetchone()
                if prior is None or prior[0]!=previous:
                    raise Hold("prior local acknowledgment missing or divergent")
            elif previous!=GENESIS:raise Hold("genesis predecessor substituted")
            # Maintain SQLite write lock across publication in one process.
            data=exact+b"\n"
            status=self._publish(ordinal,data)
            if self._read_file(ack_path(self.export_folder,ordinal))!=data:
                raise Hold("frozen acknowledgment readback differs")
            self.db.execute("COMMIT")
            return {"status":status,"ordinal":ordinal,"tip":tip,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def consume623(self,verifier,frozen,seal_folder,seal_ordinal,verifier_tip,
                   trusted_seal,challenge,client_signature,retained_prior,
                   interrupt=None):
        # SAPPHON-622 commits signed ACK and nonce atomically. Publication
        # follows as a separate operation and can be safely reconciled.
        accepted=self.consume(verifier,frozen,seal_folder,seal_ordinal,verifier_tip,
                              trusted_seal,challenge,client_signature,retained_prior)
        if interrupt:interrupt("after_commit_before_export")
        status=self.reconcile623(accepted["receipt"]["body"]["ordinal"],
                                accepted["receipt"],retained_prior,trusted_seal)
        if interrupt:interrupt("after_export_before_return")
        return {"status":status["status"],"receipt":accepted["receipt"],
                "tip":accepted["tip"],"independent_custody":"HOLD"}
