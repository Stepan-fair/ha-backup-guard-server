"""One outstanding bounded chunk, with durable receiver acknowledgements.

No local/archive deletion is performed here. The signed job protocol still has
to verify and commit the independent archive before releasing staging or pins.
"""
from copy import deepcopy
import threading
import os

from .chunk_protocol import make_chunk, read_chunk, make_receipt, read_receipt
from .chunks import CHUNK_BYTES, ChunkAssembly, chunk_digest
from .protocol import validate_record


class ChunkSender:
    def __init__(self, signer, peer, binding, *, chunk_bytes=CHUNK_BYTES):
        if type(chunk_bytes) is not int or not 4096 <= chunk_bytes <= CHUNK_BYTES:
            raise ValueError('Invalid chunk size')
        self.signer, self.peer, self.binding = signer, peer, deepcopy(binding)
        self.chunk_bytes = chunk_bytes
        self.lock = threading.RLock()
        self.record = self.factory = self.context = self.reader = self.pending = None
        self.index = 0

    def select(self, record, reader):
        validate_record(record)
        with self.lock:
            if self.record is not None and self.record != record:
                raise ValueError('Another archive is still selected')
            if self.record is None:
                self.record, self.factory = deepcopy(record), reader
                self.index = 0

    @property
    def done(self):
        with self.lock:
            return self.record is not None and self.index * self.chunk_bytes >= self.record['bytes']

    def next(self, grant):
        with self.lock:
            if self.record is None or self.done:
                return None
            if self.pending is not None and self.pending[3] == grant:
                self.reader.read(0)
                return self.pending[:2]
            if self.reader is None:
                context = self.factory(self.record)
                reader = context.__enter__()
                self.context, self.reader = context, reader
            self.reader.seek(self.index * self.chunk_bytes)
            size = min(self.chunk_bytes, self.record['bytes'] - self.index * self.chunk_bytes)
            payload = self.reader.read(size)
            raw = make_chunk(self.signer, self.binding, grant, self.record, self.index,
                             payload, chunk_bytes=self.chunk_bytes)
            request = read_chunk(raw, self.signer.public_key, self.binding, self.record,
                                 chunk_bytes=self.chunk_bytes)
            self.pending = raw, payload, request, deepcopy(grant)
            return raw, payload

    def ack(self, raw, grant):
        with self.lock:
            if self.pending is None or self.pending[3] != grant:
                raise ValueError('No outstanding chunk for this lease')
            position = read_receipt(raw, self.peer, self.pending[2], self.record)
            # Native RangeReader checks the pinned original even for a zero-byte read.
            self.reader.read(0)
            self.index, self.pending = position, None

    def withdraw(self, record):
        with self.lock:
            if self.record is not None and self.record != record:
                raise ValueError('Cannot withdraw another archive')
            self.close()

    def clear(self, record):
        self.withdraw(record)

    def close(self):
        with self.lock:
            context, self.context = self.context, None
            self.record = self.factory = self.reader = self.pending = None
            self.index = 0
            if context is not None:
                context.__exit__(None, None, None)


class ChunkReceiver:
    def __init__(self, root, signer, peer, binding, record, *, check_volume,
                 authorize, admitted, chunk_bytes=CHUNK_BYTES):
        validate_record(record)
        self.signer, self.peer, self.binding = signer, peer, deepcopy(binding)
        self.record, self.authorize, self.admitted = deepcopy(record), authorize, admitted
        self.chunk_bytes = chunk_bytes
        self.lock = threading.RLock()
        self.complete_path = None
        self.completed_generation = None
        check_volume()
        admitted(self.record)
        self.assembly = ChunkAssembly(root, self.record, check_volume=check_volume, chunk_bytes=chunk_bytes)

    def accept(self, raw, payload):
        with self.lock:
            request = read_chunk(raw, self.peer, self.binding, self.record, chunk_bytes=self.chunk_bytes)
            self.authorize(request)
            self.admitted(self.record)
            if len(payload) != request['bytes'] or chunk_digest(payload) != request['sha256']:
                raise ValueError('Received payload does not match signed chunk')
            self.assembly.accept(request['index'], payload, request['sha256'])
            if self.assembly.next_index == self.assembly.count:
                if self.complete_path is None:
                    self.complete_path = self.assembly.complete()
                    self.completed_generation = self._completed_stamp()
                elif self._completed_stamp() != self.completed_generation:
                    raise ValueError('Completed assembly changed after verification')
            # Disk I/O may outlive a lease or an operator revocation.
            self.authorize(request)
            self.admitted(self.record)
            self.assembly._check()
            return make_receipt(self.signer, request, self.assembly.next_index)

    def _completed_stamp(self):
        def stamp(info):
            return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink
        opened = stamp(os.fstat(self.assembly._data_fd))
        if stamp(self.complete_path.lstat()) != opened:
            raise ValueError('Completed assembly name changed')
        return opened

    def close(self):
        with self.lock:
            self.assembly.close()
