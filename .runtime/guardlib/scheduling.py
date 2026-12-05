"""FIFO admission to expensive disk work; lease renewal never uses this gate."""
from collections import deque
from contextlib import contextmanager
import threading
from .ha import GuardError

NATIVE_CHUNK_BYTES=1024*1024
MAX_NATIVE_CLIENTS=8


class FairGate:
    def __init__(self,capacity=2):
        if type(capacity) is not int or not 1<=capacity<=4:raise ValueError('Invalid disk concurrency')
        self.capacity=capacity;self.active=0;self.queue=deque();self.condition=threading.Condition()

    @contextmanager
    def enter(self,*,blocking=True,stop=None):
        ticket=object()
        with self.condition:
            if not blocking and (self.active>=self.capacity or self.queue):raise GuardError('expired_proof')
            self.queue.append(ticket)
            try:
                while self.active>=self.capacity or self.queue[0] is not ticket:
                    if stop is not None and stop.is_set():raise GuardError('paused')
                    self.condition.wait(.2)
                self.queue.popleft();self.active+=1;self.condition.notify_all()
            except BaseException:
                self.queue.remove(ticket);self.condition.notify_all();raise
        try:yield
        finally:
            with self.condition:self.active-=1;self.condition.notify_all()
