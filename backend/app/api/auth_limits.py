"""Process-local login admission limits; never store passwords or credentials."""
import threading
import time
from collections import OrderedDict, deque

from fastapi import HTTPException


class LoginLimits:
    def __init__(self,window=60,account_limit=5,client_limit=30,max_buckets=4096):
        self.window=window;self.account_limit=account_limit;self.client_limit=client_limit;self.max_buckets=max_buckets
        self.buckets=OrderedDict();self.lock=threading.Lock()

    def admit(self,client,username,now=None):
        now=time.monotonic() if now is None else now
        cutoff=now-self.window
        keys=[("client",client),("account",client,username)]
        with self.lock:
            # Order follows the last admitted attempt. Remove expired buckets
            # before enforcing the hard cardinality cap; rejected attempts do
            # not keep old buckets alive or evict another client's protection.
            while self.buckets and next(iter(self.buckets.values()))[-1]<=cutoff:self.buckets.popitem(last=False)
            for key,limit in zip(keys,[self.client_limit,self.account_limit]):
                history=self.buckets.get(key,())
                if history:
                    while history and history[0]<=cutoff:history.popleft()
                if len(history)>=limit:raise HTTPException(429,"login_rate_limited")
            if len(self.buckets)+sum(key not in self.buckets for key in keys)>self.max_buckets:
                raise HTTPException(429,"login_capacity_limited")
            for key in keys:
                self.buckets.setdefault(key,deque()).append(now)
                self.buckets.move_to_end(key)
