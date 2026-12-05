"""One verified encrypted archive download, scoped to an authenticated HA admin."""
from contextlib import contextmanager
import re
import secrets
import threading
import time


def byte_range(value,total,if_range=None,etag=None):
    if value is None or if_range is not None and if_range!=etag:return 0,total-1,200
    if type(value) is not str:raise ValueError('Invalid range')
    match=re.fullmatch(r'bytes=([0-9]{1,19})-([0-9]{0,19})',value)
    if not match:raise ValueError('Unsupported range')
    start=int(match[1]);end=int(match[2]) if match[2] else total-1
    if not 0<=start<=end<total:raise ValueError('Range outside archive')
    return start,end,206


class Downloads:
    def __init__(self,*,clock=time.monotonic):
        self.clock=clock;self.lock=threading.RLock();self.ready=None;self.busy=False

    def prepare(self,user,store,record,volume):
        with self.lock:
            if self.busy:raise ValueError('Another download is active')
            self.busy=True
        context=None
        try:
            volume();context=store.open_verified(record);stream,check=context.__enter__();volume()
            with self.lock:
                self._close()
                self.ready=dict(user=user,record=dict(record),token=secrets.token_hex(24),at=self.clock(),
                                context=context,stream=stream,check=check,volume=volume)
                context=None
        finally:
            if context is not None:context.__exit__(None,None,None)
            with self.lock:self.busy=False

    def _close(self):
        ready,self.ready=self.ready,None
        if ready is not None:ready['context'].__exit__(None,None,None)

    def expire(self):
        with self.lock:
            if not self.busy and self.ready and not 0<=self.clock()-self.ready['at']<900:self._close()

    def link(self,user):
        with self.lock:
            self.expire()
            if self.busy or self.ready is None or self.ready['user']!=user:raise ValueError('No prepared download')
            return 'download/'+self.ready['token']

    @contextmanager
    def open(self,user,token,range_header=None,if_range=None):
        with self.lock:
            self.expire();r=self.ready
            if self.busy or r is None or r['user']!=user or not secrets.compare_digest(r['token'],token):
                raise ValueError('No prepared download')
            self.busy=True
        try:
            etag='"'+r['record']['sha256']+'"'
            start,end,status=byte_range(range_header,r['record']['bytes'],if_range,etag)
            r['volume']();r['check']();r['stream'].seek(start)
            yield dict(record=r['record'],etag=etag,start=start,end=end,status=status,stream=r['stream'],
                       check=lambda:(r['volume'](),r['check']()))
        finally:
            with self.lock:self.busy=False

    def close(self):
        with self.lock:
            if not self.busy:self._close()
