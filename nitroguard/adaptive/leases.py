"""Ephemeral internal HMAC authorizations only; never a browser/account credential vault."""
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import threading
import time
from nitroguard.adaptive.profiles import PROFILES

@dataclass(frozen=True, repr=False)
class Lease:
    app: str
    generation: int
    expires: int
    nonce: bytes
    mac: bytes

class LeaseGate:
    """Prototype for future trusted in-process consumers; not an OS security boundary."""
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.RLock()
        self._state = {name:[1,secrets.token_bytes(32),False] for name in PROFILES}

    def _record(self, app):
        if app not in self._state:
            raise ValueError("Unknown application")
        return self._state[app]

    @staticmethod
    def _message(app, generation, expires, nonce):
        return app.encode("ascii")+b"|" + str(generation).encode()+b"|" + str(expires).encode()+b"|" + nonce

    def issue(self, app, ttl=30):
        if type(ttl) is not int or not 1<=ttl<=60:
            raise ValueError("TTL must be 1–60 seconds")
        with self._lock:
            generation,key,blocked=self._record(app)
            if blocked:
                raise PermissionError("Profile suspended")
            expires=int(self._clock()*1000)+ttl*1000
            nonce=secrets.token_bytes(16)
            mac=hmac.digest(key,self._message(app,generation,expires,nonce),hashlib.sha256)
            return Lease(app,generation,expires,nonce,mac)

    def verify(self, app, lease):
        with self._lock:
            generation,key,blocked=self._record(app)
            if (blocked or type(lease) is not Lease or lease.app!=app
                    or lease.generation!=generation or type(lease.expires) is not int
                    or lease.expires<=int(self._clock()*1000)
                    or not isinstance(lease.nonce,bytes) or len(lease.nonce)!=16
                    or not isinstance(lease.mac,bytes) or len(lease.mac)!=32):
                return False
            expected=hmac.digest(key,self._message(app,generation,lease.expires,lease.nonce),hashlib.sha256)
            return hmac.compare_digest(expected,lease.mac)

    def suspend(self, app):
        """Revoke immediately in this process. Do not allow new leases."""
        with self._lock:
            g,_,_=self._record(app)
            self._state[app]=[g+1,secrets.token_bytes(32),True]

    def resume(self, app, *, containment_reviewed=False):
        """Operator assertion only; not verification of a clean machine."""
        if containment_reviewed is not True:
            raise PermissionError("Containment review required")
        with self._lock:
            g,_,blocked=self._record(app)
            if not blocked:
                raise ValueError("Profile not suspended")
            self._state[app]=[g+1,secrets.token_bytes(32),False]

    def status(self, app):
        with self._lock:
            g,_,blocked=self._record(app)
            return {"app":app,"generation":g,"suspended":blocked,
                    "scope":"in_process_only","tpm_backed":False,"persistent":False}
