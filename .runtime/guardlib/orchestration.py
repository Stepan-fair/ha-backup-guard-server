"""Native workers connected to the confined engine, HA and independent HDD store."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import queue
import threading
import time

from .__main__ import code,_daemon,_heartbeat,_monitor_pending,_source_loop,_report
from .approval import RestoreApproval
from .delivery import SourcePump,ReceiverPump
from .ha import GuardError,require
from .native_engine import JAIL
from .native_files import NativeSourceFiles
from .native_transport import NativeTransport
from .protocol import open_message
from .runtime import Mailbox
from .scheduling import FairGate,NATIVE_CHUNK_BYTES
from .service import PUBLIC_CODES,ReceiverWorker,ReceiverChannel,SourceWorker,SourceChannel
from .slots import Slots
from .storage import ArchiveStore
from .transport import TransportError


class RequestLane:
    def __init__(self,lane,box,channel,handler):
        self.lane,self.box,self.channel,self.handler=lane,box,channel,handler
        self.previous=None;self.pending=None

    def step(self):
        # Once the journal consumed a sequence, retry publishing its same reply;
        # never rerun a mutation because a temporary transport write failed.
        if self.pending is not None:
            self.box.write('ack',self.lane,self.pending);self.pending=None
        raw=self.box.read('request',self.lane);digest=hashlib.sha256(raw).digest()
        if digest==self.previous:return
        self.previous=digest
        try:self.pending=self.channel.respond(self.lane,raw,self.handler)
        except (OSError,ValueError,GuardError,KeyError,TypeError,TransportError) as error:
            reason=code(error)
            if reason in ('stale_sequence','invalid_message'):return
            self.pending=self.channel.deny(self.lane,raw,reason if reason in PUBLIC_CODES else 'receiver_denied')
        self.box.write('ack',self.lane,self.pending);self.pending=None


class NativeRuntime:
    def __init__(self,stop):
        self.stop=stop;self.stack=ExitStack();self.threads=[];self.peers={}
        self.gate=FairGate(2)

    def loop(self,fn,delay=.5):
        def run():
            while not self.stop.is_set():
                try:fn()
                except (OSError,ValueError,GuardError,KeyError,TypeError,TransportError):pass
                self.stop.wait(delay)
        self.threads.append(_daemon(run))

    def peer(self,pair,journal,api):
        identifier=pair['binding']['pair_id']
        transport=NativeTransport(api,identifier)
        transport.set_block('operator',journal.get('paused'))
        box=Mailbox(JAIL/identifier,transport,pair['peer_public_key'],self.stop)
        slots=Slots(JAIL/identifier,transport.scan_stream)
        self.stack.callback(box.close);self.stack.callback(slots.close)
        entry=dict(pair=pair,journal=journal,transport=transport,box=box,slots=slots)
        self.peers[identifier]=entry
        return entry

    def client(self,pair,journal,api,ha,local,policy,configuration):
        entry=self.peer(pair,journal,api);transport=entry['transport'];box=entry['box']
        binding=pair['binding']
        channel=SourceChannel(journal,binding,pair['peer_public_key'],box.exchange)
        def grant():transport.require_unblocked();return channel.current()
        box.check_job_grant=grant
        approval=RestoreApproval(journal.root,journal.signer.public_key,binding,
                                 lambda:hashlib.sha256(ha.config().encode()).hexdigest())
        pump=SourcePump(channel,transport,entry['slots'],chunk_bytes=NATIVE_CHUNK_BYTES)
        blobs=NativeSourceFiles(journal,Path('/backup'),local,transport,pump,policy['source_reserve_bytes'])
        worker=SourceWorker(journal,ha,channel,blobs,instance=binding['source_instance'],
            max_bytes=min(policy['max_backup_bytes'],pair['max_backup_bytes']),
            creation=policy['enable_creation'],pruning=policy['enable_pruning'],acceptance=approval,
            halted=self.stop.is_set,policy=dict(policy,keep_local=pair['keep_local']),
            recovery_sha256=configuration.get()['recovery_sha256'],historical=configuration.get().get('historical',{}))
        enrollment=configuration.get()['enrollment']
        if not journal.get('first_seen') and not journal.get('pending') and not journal.get('owned'):
            job=enrollment['job']
            require(job['instance_sha256']==binding['source_instance'],'pair_binding_changed')
            # Resume the first setup backup through the ordinary verified workflow.
            from .policy import local_time
            from datetime import datetime
            day=local_time(datetime.fromisoformat(job['started']).timestamp(),policy).date().isoformat()
            journal.put(pending={'phase':'create','job':job},first_seen=int(time.time()),day=day)
        commands=queue.Queue(8);entry.update(worker=worker,pump=pump,approval=approval,commands=commands,blobs=blobs)
        self.stack.callback(pump.close)
        delay=181 if journal.get('sent')['lease'] else 0
        self.threads.extend((_daemon(_heartbeat,channel,self.stop,delay),
            _daemon(_monitor_pending,worker,journal,self.stop),_daemon(_source_loop,worker,commands,journal,self.stop)))
        self.loop(pump.step)
        return entry

    def server(self,pair,journal,api,root,volume,settings):
        binding=pair['binding']
        if settings.get('backend')=='location':
            from .location_store import LocationStore
            store=LocationStore(root,binding['pair_id'],binding['source_instance'],volume,
                settings['budget_bytes'],settings['reserve_bytes'],pair['quota_bytes'],
                calendar_timezone=settings['timezone'],profile=pair['keep_local'])
        else:
            store=ArchiveStore(root,binding['pair_id'],binding['source_instance'],settings['budget_bytes'],
                settings['reserve_bytes'],private_staging=True,client_budget_bytes=pair['quota_bytes'],
                calendar_timezone=settings['timezone'],profile=pair['keep_local'],recover_pruning=False)
        entry=self.peer(pair,journal,api);transport=entry['transport']
        approval=RestoreApproval(journal.root,pair['peer_public_key'],binding)
        channel=ReceiverChannel(journal,binding,pair['peer_public_key'])
        worker=ReceiverWorker(journal,store,volume,transport,pair['max_backup_bytes'],approval,keep_local=pair['keep_local'])
        pump=ReceiverPump(channel,store,volume,transport,entry['slots'],chunk_bytes=NATIVE_CHUNK_BYTES,lock=worker.work_lock)
        worker.finish_staging=pump.finish_locked
        entry.update(worker=worker,pump=pump,approval=approval,store=store,scrub_requested=threading.Event())
        self.stack.callback(pump.close)
        def handle(kind,args,**kw):
            if kind=='READY':
                fs=os.statvfs(JAIL)
                require(fs.f_bavail*fs.f_frsize>=8*1024**2,'receiver_full')
            with self.gate.enter(blocking=kind!='FINAL',stop=self.stop):
                return worker.handle(kind,args,**kw)
        for lane in ('lease','job'):
            request=RequestLane(lane,entry['box'],channel,handle)
            self.loop(request.step,.25)
        def transfer():
            with self.gate.enter(stop=self.stop):pump.step()
        self.loop(transfer)
        def scrub():
            force=entry['scrub_requested'].is_set()
            if journal.get('paused') and not force:return
            entry['scrub_requested'].clear()
            with self.gate.enter(stop=self.stop):worker.scrub(int(time.time()),force)
        self.loop(scrub,60)
        return entry

    def command(self,pair_id,command):
        entry=self.peers[pair_id];j=entry['journal'];t=entry['transport']
        if command in ('pause','resume'):
            j.put(paused=command=='pause');t.set_block('operator',command=='pause')
        elif command=='recheck' and 'store' in entry:
            entry['scrub_requested'].set()
        elif command in ('create_now','recheck') and 'commands' in entry:
            entry['commands'].put_nowait(command)
        else:raise ValueError('Unknown runtime action')

    def alive(self):return all(thread.is_alive() for thread in self.threads)

    def progress(self,pair_id):
        # A display-only snapshot; never wait behind a full archive read/hash.
        pump=self.peers[pair_id]['pump']
        if not pump.lock.acquire(blocking=False):return None
        try:
            if hasattr(pump,'sender'):
                record=pump.sender.record;index=pump.sender.index;size=pump.sender.chunk_bytes
            else:
                if pump.pipeline is None:return None
                record=pump.pipeline.record;index=pump.pipeline.assembly.next_index;size=pump.chunk_bytes
            if record is None:return None
            return dict(confirmed_bytes=min(record['bytes'],index*size),total_bytes=record['bytes'])
        finally:pump.lock.release()

    def close(self):
        self.stop.set()
        for thread in self.threads:thread.join(.2)
        # Do not close descriptors used by unfinished disk IO. PID 1 exits and
        # the kernel closes them; durable journals reconcile on the next start.
        if not any(thread.is_alive() for thread in self.threads):self.stack.close()
