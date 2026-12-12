"""Private durable registry with one-time invitation consumption.

Revocation only changes authorization. It never removes an archive namespace.
Runtime peer changes take effect after the normal app restart; the UI must say so.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import stat
import threading
import time

from .pairing import read_invitation, confirm_response, validate_pair, _wire, _integer, _hex
from .native_transport import canonical_network
from .state import atomic_file, read_regular
from .transport import folder_ids, _device_id


from .scheduling import MAX_NATIVE_CLIENTS
MAX_CLIENTS = MAX_NATIVE_CLIENTS
LIMIT = 1024 * 1024
PAIR_FIELDS = {'binding','label','quota_bytes','max_backup_bytes','keep_local','network','client_address',
               'local_public_key','local_device_id','local_wg_public','peer_public_key',
               'peer_device_id','peer_wg_public'}


class ClientRegistry:
    def __init__(self, root, server_id, budget_bytes, *, clock=time.time):
        if type(server_id) is not str or not re.fullmatch('[a-z0-9][a-z0-9_-]{0,127}',server_id):
            raise ValueError('Invalid registry identity')
        _integer(budget_bytes,1,2**63)
        self.root, self.server_id, self.budget = Path(root), server_id, budget_bytes
        self.clock, self.lock, self.fd = clock, threading.RLock(), None
        if not self.root.is_absolute() or self.root.resolve(strict=True) != self.root:
            raise ValueError('Unsafe registry directory')
        info=self.root.lstat()
        self.root_id=(info.st_dev,info.st_ino)
        self._check_root()
        try:
            self.fd=os.open(self.root/'registry.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
            info=os.fstat(self.fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                raise ValueError('Unsafe registry lock')
            import fcntl
            fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            path=self.root/'registry.json'
            try:raw=read_regular(path,LIMIT)
            except FileNotFoundError:
                self.data=dict(version=1,server_id=server_id,budget_bytes=budget_bytes,wall=0,invitations={},clients={})
                self._commit(self.data)
            else:
                def unique(pairs):
                    result=dict(pairs)
                    if len(result)!=len(pairs):raise ValueError('Duplicate registry key')
                    return result
                self.data=json.loads(raw,object_pairs_hook=unique)
                info=path.lstat()
                if info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                    raise ValueError('Unsafe registry state')
                # A configuration transition first revokes every capability.
                # A crash between registry/config commits may leave a different
                # inactive budget; reconciling it cannot authorize any old peer.
                if (self.data.get('budget_bytes')!=self.budget and self.data.get('invitations')=={}
                        and type(self.data.get('clients')) is dict
                        and all(type(e) is dict and e.get('revoked') is True for e in self.data['clients'].values())):
                    self._commit(dict(self.data,budget_bytes=self.budget))
                else:self._validate(self.data)
        except BaseException:
            self.close();raise

    def _check_root(self):
        info=self.root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077
                or (info.st_dev,info.st_ino)!=self.root_id):
            raise ValueError('Registry directory changed')

    def _validate(self,data):
        if (type(data) is not dict or data.keys()!={'version','server_id','budget_bytes','wall','invitations','clients'}
                or type(data['version']) is not int or data['version']!=1
                or data['server_id']!=self.server_id or data['budget_bytes']!=self.budget
                or type(data['invitations']) is not dict or type(data['clients']) is not dict
                or len(data['invitations'])>MAX_CLIENTS or len(data['clients'])>1024):
            raise ValueError('Invalid registry state')
        _integer(data['wall'])
        pair_ids=set(data['clients'])
        quota=0;identities=set();devices=set();keys=set();wg_keys=set();addresses=set();active=0
        context=None
        def same_server(network,volume,device,wg):
            nonlocal context
            current=(network,volume,device,wg)
            if context is not None and current!=context:raise ValueError('Server settings differ between clients')
            context=current
        for pair_id,entry in data['clients'].items():
            folder_ids(pair_id)
            if (type(entry) is not dict or entry.keys()!={'pair','revoked'} or type(entry['revoked']) is not bool
                    or type(entry['pair']) is not dict or entry['pair'].keys()!=PAIR_FIELDS):
                raise ValueError('Invalid registered client')
            pair=entry['pair'];binding=pair['binding']
            validate_pair(pair,'server')
            if (type(binding) is not dict or binding.keys()!={'pair_id','source_instance','receiver_id','volume_uuid','epoch'}
                    or binding['pair_id']!=pair_id or binding['receiver_id']!=self.server_id
                    or not _hex(binding['source_instance'],64) or not _hex(binding['epoch'],32)):
                raise ValueError('Invalid registered binding')
            canonical_network(pair['network'])
            if pair['network']['role']!='server':raise ValueError('Client network in server registry')
            for name in ('local_device_id','peer_device_id'):_device_id(pair[name])
            if not all(_hex(pair[name],64) for name in ('local_public_key','peer_public_key')):
                raise ValueError('Invalid registered key')
            maximum=_integer(pair['max_backup_bytes'],1,2**63)
            if _integer(pair['quota_bytes'],1,2**63)<2*maximum:raise ValueError('Invalid registered quota')
            if entry['revoked']:continue
            same_server(pair['network'],binding['volume_uuid'],pair['local_device_id'],pair['local_wg_public'])
            active+=1;quota+=pair['quota_bytes']
            for value,seen in ((binding['source_instance'],identities),(pair['peer_device_id'],devices),
                               (pair['peer_public_key'],keys)):
                if value in seen:raise ValueError('Duplicate active client identity')
                seen.add(value)
            if pair['peer_wg_public'] is not None:
                if pair['peer_wg_public'] in wg_keys:raise ValueError('Duplicate client tunnel key')
                wg_keys.add(pair['peer_wg_public'])
            if pair['client_address'] is not None:
                if pair['client_address'] in addresses:raise ValueError('Duplicate client tunnel address')
                addresses.add(pair['client_address'])
        for identifier,raw in data['invitations'].items():
            if type(raw) is not str:raise ValueError('Invalid stored invitation')
            preview=_wire(raw.encode(),'server')
            body=read_invitation(raw.encode(),now=preview.get('issued'))
            same_server(body['network'],body['volume_uuid'],body['server']['device_id'],body['server']['wg_public'])
            if body['id']!=identifier or body['receiver_id']!=self.server_id or body['pair_id'] in pair_ids:
                raise ValueError('Invalid stored invitation scope')
            pair_ids.add(body['pair_id']);quota+=body['quota_bytes']
            if body['client_address'] is not None:
                if body['client_address'] in addresses:raise ValueError('Duplicate reserved tunnel address')
                addresses.add(body['client_address'])
        if active+len(data['invitations'])>MAX_CLIENTS or quota>self.budget:
            raise ValueError('Client count or allocated quotas exceed server budget')

    def _commit(self,data):
        self._check_root();self._validate(data)
        raw=json.dumps(data,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
        if len(raw)>LIMIT:raise ValueError('Registry capacity exceeded')
        atomic_file(self.root,'registry.json',raw)
        self._check_root()
        self.data=deepcopy(data)

    def _working(self):
        now=int(self.clock())
        if now<self.data['wall']:raise ValueError('Registry clock moved backwards')
        result=deepcopy(self.data);result['wall']=now
        # Expired unused offers may be discarded, never registered clients/history.
        result['invitations']={key:raw for key,raw in result['invitations'].items()
            if _wire(raw.encode(),'server')['expires']>now}
        # Persist expiry observation even when the subsequent response is denied.
        # Otherwise a clock rollback could resurrect an expired capability.
        if result!=self.data:self._commit(result)
        return result,now

    def offer(self,raw):
        with self.lock:
            data,now=self._working();body=read_invitation(raw,now=now)
            if body['id'] in data['invitations']:raise ValueError('Invitation already exists')
            data['invitations'][body['id']]=raw.decode()
            self._commit(data)
            return body['id']

    def confirm(self,reply):
        with self.lock:
            data,now=self._working()
            response=_wire(reply,'client')
            identifier=response.get('invitation_id')
            if type(identifier) is not str or identifier not in data['invitations']:
                raise ValueError('Invitation expired, consumed or unknown')
            raw=data['invitations'][identifier].encode()
            body=read_invitation(raw,now=now)
            pair=confirm_response(raw,reply,body['server']['public_key'],now=now)
            pair_id=pair['binding']['pair_id']
            if pair_id in data['clients']:raise ValueError('Archive namespace already registered')
            data['clients'][pair_id]=dict(pair=pair,revoked=False)
            del data['invitations'][identifier]
            self._commit(data)
            return deepcopy(pair)

    def raise_maximum(self,pair_id,size):
        from .limits import raised
        with self.lock:
            data,_=self._working()
            entry=data['clients'].get(pair_id)
            if not entry or entry['revoked']:raise ValueError('Inactive client')
            entry['pair']=raised(entry['pair'],'server',size)
            self._commit(data)

    def revoke(self,pair_id):
        with self.lock:
            data,_=self._working()
            if pair_id not in data['clients']:raise ValueError('Unknown client')
            data['clients'][pair_id]['revoked']=True
            self._commit(data)

    def reset_connections(self,budget):
        """Explicit settings transition: preserve history, revoke all authority."""
        _integer(budget,1,2**63)
        with self.lock:
            data,_=self._working();data['invitations']={}
            for entry in data['clients'].values():entry['revoked']=True
            previous=self.budget;self.budget=budget;data['budget_bytes']=budget
            try:self._commit(data)
            except BaseException:self.budget=previous;raise

    def active(self):
        with self.lock:
            self._check_root()
            return [deepcopy(entry['pair']) for entry in self.data['clients'].values() if not entry['revoked']]

    def history(self):
        with self.lock:
            self._check_root()
            return deepcopy(self.data['clients'])

    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None
