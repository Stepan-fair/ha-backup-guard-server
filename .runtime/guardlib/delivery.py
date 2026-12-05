"""One bounded transfer step; orchestration supplies scheduling and reporting.

This module never creates or deletes a local backup and never releases archive
retention. A chunk acknowledgement is not an independent archive receipt.
"""
import threading

from .chunk_protocol import read_chunk
from .chunk_cleanup import retire_chunks
from .chunks import CHUNK_BYTES,ChunkIntegrityError
from .ha import require
from .pipeline import ChunkSender, ChunkReceiver


class SourcePump:
    def __init__(self, channel, transport, slots, *, chunk_bytes=CHUNK_BYTES):
        self.channel, self.transport, self.slots = channel, transport, slots
        self.sender = ChunkSender(channel.journal.signer, channel.peer, channel.binding,
                                  chunk_bytes=chunk_bytes)
        self.lock = threading.RLock()
        self.published = None

    def select(self, record, reader):
        with self.lock:
            self.sender.select(record, reader)

    def _grant(self):
        boot, fence = self.channel.current()
        return dict(receiver_boot=boot, fence=fence, session=self.channel.session)

    def step(self):
        with self.lock:
            record = self.sender.record
            if record is None:
                return 'idle'
            with self.transport.permission(record):
                grant = self._grant()
            try:
                receipt = self.slots.read_receipt()
            except FileNotFoundError:
                receipt = None
            if receipt is not None and self.sender.pending is not None:
                # Old/out-of-order receipt files are expected while Syncthing
                # catches up. They must never advance a different request.
                try:
                    self.sender.ack(receipt, grant)
                except ValueError:
                    pass
            packet = self.sender.next(grant)
            # Full source hash/range reads may outlive the original lease.
            # A fresh check is mandatory before exposing new payload bytes.
            with self.transport.permission(record), self.channel.lease_lock:
                require(grant == self._grant(), 'lease_expired')
                if packet is None:
                    return 'delivered'
                raw, payload = packet
                if raw != self.published:
                    self.slots.send(raw, payload)
                    self.published = raw
            return 'transferring'

    def withdraw(self, record):
        with self.lock:
            require(self.sender.record is None or self.sender.record == record, 'component_mismatch')
            self.transport.pause()
            self.sender.withdraw(record)
            self.slots.clear_payload()
            self.published = None

    def clear(self, record):
        self.withdraw(record)

    def close(self):
        with self.lock:
            self.sender.close()


class ReceiverPump:
    def __init__(self, channel, store, volume, transport, slots, *,
                 chunk_bytes=CHUNK_BYTES, lock=None):
        self.channel, self.store, self.volume = channel, store, volume
        self.transport, self.slots, self.chunk_bytes = transport, slots, chunk_bytes
        self.lock = lock if lock is not None else threading.RLock()
        self.pipeline = None

    def _admitted(self, record):
        require(self.channel.journal.get('active') == record, 'transfer_pending')
        require(not self.channel.journal.get('paused') and not self.channel.journal.get('degraded'),
                'receiver_denied')
        with self.transport.permission(record):
            self.store.confirm_admitted(record)

    def step(self):
        with self.lock:
            record = self.channel.journal.get('active')
            if record is None:
                return 'idle'
            self._admitted(record)
            try:
                raw, payload = self.slots.receive()
            except FileNotFoundError:
                return 'waiting'
            request = read_chunk(raw, self.channel.peer, self.channel.binding, record,
                                 chunk_bytes=self.chunk_bytes)
            self.channel.authorize_chunk(request)
            if self.pipeline is None:
                self.pipeline = ChunkReceiver(self.store.incoming, self.channel.journal.signer,
                    self.channel.peer, self.channel.binding, record, check_volume=self.volume,
                    authorize=self.channel.authorize_chunk, admitted=self._admitted,
                    chunk_bytes=self.chunk_bytes)
            require(self.pipeline.record == record, 'transfer_pending')
            try:ack = self.pipeline.accept(raw, payload)
            except OSError:
                # Discard in-memory progress. Reopen under the same signed
                # record/lease next time; the durable digest journal is truth.
                self.pipeline.close();self.pipeline=None
                raise
            except ChunkIntegrityError:
                self.channel.journal.put(degraded=True)
                self.transport.pause()
                raise
            with self.transport.permission(record), self.channel.chunk_authorization(request):
                self._admitted(record)
                self.volume()
                self.slots.receipt(ack)
            return 'assembled' if self.pipeline.complete_path is not None else 'transferring'

    def close(self):
        with self.lock:
            if self.pipeline is not None:
                self.pipeline.close()
                self.pipeline = None

    def finish_locked(self, record, *, authorization):
        """Called by ReceiverWorker while its shared work lock is held."""
        require(self.channel.journal.get('active') in (None, record), 'transfer_pending')
        self.transport.pause()
        if self.pipeline is not None:
            require(self.pipeline.record == record, 'component_mismatch')
            self.pipeline.close()
            self.pipeline = None
        retire_chunks(self.store, record, check_volume=self.volume, authorization=authorization,
                      chunk_bytes=self.chunk_bytes)
