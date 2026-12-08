"""SAPPHON-618: crash-bounded, no-overwrite publication of original signed escrow.

Uses a deterministic PRIVATE stage in the SAME directory as final export.
Stage -> hardlink final is an atomic, non-overwriting namespace operation on
filesystems supporting hardlinks; fsync both file and parent directory.
Only authenticated, exact escrow bytes are published. A truncated stage
containing an exact PREFIX can be discarded and restaged; any divergent stage
or final export forces HOLD. This is NOT an external independent custodian,
a power-failure proof, or a transaction spanning SQLite and the filesystem.
"""
import os
import stat
from pathlib import Path

from dual_highwater614 import Hold,H
from custody_intake615 import export_path
from escrow617 import Custodian617

class Custodian618(Custodian617):
    def stage_path(self,seq):
        dest=export_path(self.folder,self.identity,seq)
        return dest.with_name("."+dest.name+".stage")

    def _sync_directory(self):
        fd=os.open(self.folder,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

    def _inspect_file(self,path):
        if path.is_symlink():raise Hold("symlinked export or stage")
        if not path.exists():return None
        if not path.is_file():raise Hold("nonregular export or stage")
        return path.read_bytes()

    def _publish(self,seq,data):
        final=export_path(self.folder,self.identity,seq)
        stage=self.stage_path(seq)
        existing=self._inspect_file(final)
        if existing is not None:
            if existing!=data:raise Hold("conflicting retained final export")
            # A leftover stage is not evidence of a new publication.
            staged=self._inspect_file(stage)
            if staged is not None:
                if staged!=data and not data.startswith(staged):
                    raise Hold("conflicting orphaned stage")
                stage.unlink()
                self._sync_directory()
            return "EXISTING_EXACT"
        staged=self._inspect_file(stage)
        if staged is not None and staged!=data:
            if not data.startswith(staged):raise Hold("conflicting orphaned stage")
            stage.unlink()
            self._sync_directory()
            staged=None
        if staged is None:
            fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
            with os.fdopen(fd,"wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            self._sync_directory()
        else:
            # Explicitly fsync a verified full stage before admitting its link.
            fd=os.open(stage,os.O_RDONLY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
            self._sync_directory()
        if self._inspect_file(stage)!=data:
            raise Hold("staged original bytes differ")
        try:
            os.link(stage,final,follow_symlinks=False)
        except FileExistsError as exc:
            # No overwrite or promotion of someone else's final file.
            raise Hold("racing existing final export") from exc
        self._sync_directory()
        if self._inspect_file(final)!=data:
            raise Hold("published original bytes differ")
        stage.unlink()
        self._sync_directory()
        return "NEW_EXACT"

    def admit618(self,paired,predecessor,challenge,interrupt=None):
        # Reuse the exact signed receipt + challenge escrow from 617. Only
        # publication changes, through the override of _publish.
        return self.admit617(paired,predecessor,challenge,interrupt)

    def reconcile618(self,seq,paired,predecessor,challenge):
        return self.reconcile617(seq,paired,predecessor,challenge)
