"""Bounded app-only rebootstrap after a WG endpoint or selected mount changes."""
import ipaddress
import json
import socket
import threading
import time

from .native_volume import NativeVolume,mount_selection
from .state import atomic_file,read_regular


class Rebootstrap:
    def __init__(self,root,restart,*,clock=time.time,cooldown=600):
        self.root,self.restart,self.clock,self.cooldown=root,restart,clock,cooldown
        self.lock=threading.Lock()
        try:
            data=json.loads(read_regular(root/'restart-window.json',256))
            if type(data) is not dict or data.keys()!={'at'} or type(data['at']) is not int or data['at']<0:raise ValueError('Invalid restart window')
            self.last=data['at']
        except FileNotFoundError:self.last=0

    def request(self):
        with self.lock:
            now=int(self.clock())
            if now<self.last or now-self.last<self.cooldown:return False
            atomic_file(self.root,'restart-window.json',json.dumps({'at':now}).encode())
            self.last=now
            # Persist the cooldown before the uncertain Supervisor call.
            self.restart()
            return True


class EndpointWatch:
    def __init__(self,network,rebootstrap,*,lookup=socket.getaddrinfo):
        self.network,self.rebootstrap,self.lookup=network,rebootstrap,lookup
        self.initial=None;self.thread=None;self.result=None;self.lock=threading.Lock()
        self.enabled=network is not None and network['role']=='client' and network['mode']=='wireguard'
        if self.enabled:
            try:ipaddress.ip_address(network['server_host']);self.enabled=False
            except ValueError:pass

    def tick(self):
        if not self.enabled:return
        with self.lock:
            if self.thread is not None and self.thread.is_alive():return
            result,self.result=self.result,None
            if result:
                if self.initial is None:self.initial=result
                elif self.initial!=result:self.rebootstrap.request();return
            def resolve():
                try:
                    result=frozenset(item[4][0] for item in self.lookup(self.network['server_host'],self.network['port'],type=socket.SOCK_DGRAM))
                    with self.lock:self.result=result
                except OSError:pass
            # At most one DNS lookup exists, even if the resolver hangs.
            self.thread=threading.Thread(target=resolve,daemon=True);self.thread.start()


class VolumeWatch:
    def __init__(self,settings,local,current,rebootstrap):
        self.settings,self.local,self.current,self.rebootstrap=settings,local,current,rebootstrap

    def tick(self):
        try:
            if self.current is not None:self.current.check();return
        except (OSError,ValueError):pass
        s=self.settings
        if s.get('backend')=='location':
            from .location_store import Location
            Location(self.local,s['mount'],s['uuid'])
            self.rebootstrap.request()
            return
        from .native_volume import discover_shares
        path=mount_selection(discover_shares(),s['mount'],s['uuid'])
        # A returning expected disk causes a normal app restart. No privileged
        # process or remote command remains to remount or relaunch transport.
        with NativeVolume(path,s['uuid']) as volume:volume.check()
        self.rebootstrap.request()
