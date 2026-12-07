"""SAPPHON-572: exact external inventory-pin gate, fail-closed reconciliation.

The caller supplies a historical checkpoint from a *separately retained* witness.
Neither this module nor its origin database can establish independent custody.
A committed local write ahead of the external checkpoint blocks subsequent writes.
"""
from inventory571 import InventoryCustodian571, PinnedInventory571
from recovery569 import RECOVERY_PROTO
from succession492 import Hold

class InventoryGate572(InventoryCustodian571):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self._expected=None

    def enroll(self, checkpoint):
        """Install a verifier-supplied checkpoint; no implicit refresh from local data."""
        if self._expected is not None:
            raise Hold('historical checkpoint already enrolled')
        self._check(checkpoint)
        self._expected=checkpoint

    def _check(self,checkpoint):
        if not isinstance(checkpoint,PinnedInventory571):
            raise Hold('external checkpoint required')
        if (checkpoint.pk!=self.body['operator_public'] or
            checkpoint.enrollment!=self.pin or checkpoint.floor!=self.floor_tip):
            raise Hold('external checkpoint authority mismatch')
        checkpoint.verify(self.audit_inventory())

    def respond(self,request):
        body=request.get("body",{}) if isinstance(request,dict) else {}
        if isinstance(body,dict) and body.get("protocol")==RECOVERY_PROTO:
            return super().respond(request)
        if self._expected is None:raise Hold("historical checkpoint absent")
        return self.issue_guarded(request,expected_tip=self._expected.tip)

    def issue_guarded(self,request,*,expected_tip, before_original=None,before_inventory=None):
        """Admit only against exact externally enrolled predecessor.

        The next request remains HOLD after commit until the externally retained
        checkpoint is advanced explicitly. No automatic local-history repair.
        """
        if self._expected is None:raise Hold('historical checkpoint absent')
        if expected_tip!=self._expected.tip:raise Hold('stale writer checkpoint')
        self._check(self._expected)
        result=super().issue_atomic(request,before_original=before_original,before_inventory=before_inventory)
        return result

    def acknowledge(self,checkpoint,*,prior_tip):
        """Supply a newer independently retained tip; never synthesize it here."""
        if self._expected is None:raise Hold('historical checkpoint absent')
        if prior_tip!=self._expected.tip:raise Hold('predecessor checkpoint mismatch')
        if checkpoint.ordinal!=self._expected.ordinal+1:raise Hold('checkpoint advancement not sequential')
        self._check(checkpoint)
        self._expected=checkpoint

    def observe(self):
        """Exact original ledger readback; does not mutate either authority."""
        if self._expected is None:raise Hold('historical checkpoint absent')
        self._check(self._expected)
        return self.audit_inventory()