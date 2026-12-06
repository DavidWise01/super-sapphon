"""SAPPHON-553: supervised full mTLS process restart after durable TLS commit.

Local POSIX process qualification. Not physical power-loss, independent custody,
or a remote third-party deployment. Never reissue a transition or nonce on restart.
"""
import multiprocessing as mp
import os
import threading
from pathlib import Path
from succession492 import Hold, public, ZERO
from tls550 import TLSLedger550, fingerprint
from crash552 import Crash552
from live547 import RemoteTLSServer547


def _serve_after_restart(pipe, root, responder, operator_pub, old_pub, cert_name='successor'):
    """Fresh child process, fresh ledger handles, fresh server socket/context."""
    root=Path(root)
    server=None
    try:
        ledger=TLSLedger550(root/'tls.sqlite', fingerprint(root/'server.crt'), old_pub, operator_pub, ZERO)
        # Reconstruct recovery handle without invoking Intent551.audit():
        # PREPARED + committed TLS row is an intentional interrupted state.
        # reconcile_after_crash performs exact signed transition and floor checks.
        journal=Crash552.__new__(Crash552)
        journal.ledger=ledger
        journal.path=root/'intent.sqlite'
        journal.retained=root/'floor.sqlite'
        journal.lock=threading.RLock()
        server=RemoteTLSServer547(('127.0.0.1',0),responder,root/'server.crt',root/'server.key',root/'ca.pem')
        server.client_ca_path=root/'ca.pem'
        state=journal.reconcile_after_crash(root/f'{cert_name}.crt',root/f'{cert_name}.key',server)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        pipe.send(('READY',server.server_address,state['tip']))
        # Controller holds the child here until a SIGKILL or explicit shutdown.
        try:pipe.recv()
        except EOFError:pass
        server.shutdown();t.join(timeout=3)
    except Exception as e:
        try:pipe.send(('HOLD',type(e).__name__,str(e)))
        except (BrokenPipeError,EOFError):pass
    finally:
        if server is not None:server.server_close()
        pipe.close()


class Supervisor553:
    """POSIX fork-based test supervisor with exact startup attestation."""
    def __init__(self,root,responder,operator_pub,old_pub):
        self.root=Path(root);self.responder=responder
        self.operator_pub=operator_pub;self.old_pub=old_pub
        self.ctx=mp.get_context('fork')
        self.child=None;self.pipe=None

    def start(self,cert_name='successor'):
        if self.child is not None:raise Hold('existing supervised process')
        parent,child=self.ctx.Pipe()
        p=self.ctx.Process(target=_serve_after_restart,args=(child,str(self.root),self.responder,self.operator_pub,self.old_pub,cert_name))
        p.start();child.close()
        try:
            if not parent.poll(8):raise Hold('supervised startup timeout')
            response=parent.recv()
            if response[0]!='READY':raise Hold('supervised startup rejected: '+str(response))
            self.child=p;self.pipe=parent
            return response[1],response[2]
        except (EOFError, OSError) as e:raise Hold('supervised startup interrupted') from e
        finally:
            if self.child is None:
                if p.is_alive():p.kill()
                p.join(timeout=3);parent.close()

    def kill(self):
        if self.child is None:return
        p=self.child
        if p.is_alive():p.kill()
        p.join(timeout=5)
        self.pipe.close();self.pipe=None;self.child=None

    def stop(self):
        if self.child is None:return
        try:self.pipe.send('stop')
        except (BrokenPipeError,EOFError,OSError):pass
        self.child.join(timeout=5)
        if self.child.is_alive():self.child.kill();self.child.join(timeout=5)
        self.pipe.close();self.pipe=None;self.child=None
