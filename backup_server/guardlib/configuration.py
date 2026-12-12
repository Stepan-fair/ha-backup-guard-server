"""Private crash-durable configuration, separate from HA's public app options."""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading

from .ha import JOB_NAME, JOB_ID
from .native_transport import canonical_network
from .pairing import validate_pair, _hex
from .policy import DEFAULT_POLICY,validate_policy
from .state import atomic_file,read_regular

LIMIT=128*1024


def initial(role):
    if role not in ('server','client'):raise ValueError('Invalid app role')
    return dict(version=1,role=role,id=role+'-'+secrets.token_hex(16),server=None,
                policy=dict(DEFAULT_POLICY),pair=None,pair_response=None,enrollment=None,recovery_sha256=None,historical={},
                journal_id='client-state' if role=='client' else None)


def validate_server(value):
    if (type(value) is not dict or (value.keys()-{'backend'})!={'network','mount','uuid','budget_bytes','reserve_bytes','timezone'}
            or value.get('backend','share') not in ('share','location')):
        raise ValueError('Invalid server settings')
    canonical_network(value['network'])
    if (value['network']['role']!='server' or type(value['mount']) is not str
            or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',value['mount'])
            or type(value['uuid']) is not str
            or not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',value['uuid'])):
        raise ValueError('Invalid archive selection')
    budget,reserve=value['budget_bytes'],value['reserve_bytes']
    if type(budget) is not int or type(reserve) is not int or not 1024**2<=reserve<budget<10**16:
        raise ValueError('Invalid archive budget')
    validate_policy(dict(DEFAULT_POLICY,timezone=value['timezone']))


def validate_configuration(value,role):
    if (type(value) is not dict or value.keys()!=initial(role).keys() or type(value['version']) is not int
            or value['version']!=1 or value['role']!=role or type(value['id']) is not str
            or not re.fullmatch(role+'-[a-f0-9]{32}',value['id'])):raise ValueError('Invalid configuration')
    validate_policy(value['policy'])
    j=value['journal_id']
    if (role=='server' and j is not None or role=='client' and
            (type(j) is not str or not re.fullmatch(r'client-state(?:-[a-f0-9]{32})?',j))):
        raise ValueError('Invalid journal namespace')
    h=value['historical']
    if type(h) is not dict or len(h)>1000 or any(not _hex(k,8) or not _hex(v,64) for k,v in h.items()):
        raise ValueError('Invalid historical inventory')
    if value['recovery_sha256'] is not None and not _hex(value['recovery_sha256'],64):
        raise ValueError('Invalid recovery fingerprint')
    if value['server'] is not None:
        if role!='server':raise ValueError('Server settings in client')
        validate_server(value['server'])
    if value['pair'] is not None:
        if role!='client':raise ValueError('Client pair in server')
        validate_pair(value['pair'],'client')
    response=value['pair_response']
    if response is not None:
        from .pairing import RESPONSE,MAX_PAIRING_BYTES
        from .protocol import open_message
        pair=value['pair']
        if pair is None or type(response) is not str or len(response.encode())>MAX_PAIRING_BYTES:
            raise ValueError('Invalid saved pairing response')
        body=open_message(response.encode(),pair['local_public_key'])
        expected=dict(public_key=pair['local_public_key'],device_id=pair['local_device_id'],
                      wg_public=pair['local_wg_public'],instance_sha256=pair['binding']['source_instance'],
                      epoch=pair['binding']['epoch'])
        if body.keys()!=RESPONSE or body['kind']!='pair_response' or body['client']!=expected:
            raise ValueError('Saved pairing response changed')
    e=value['enrollment']
    if e is not None:
        if (role!='client' or type(e) is not dict or e.keys()!={'job','instance_sha256'}
                or type(e['job']) is not dict
                or not {'name','started','components','key_sha256'}<=e['job'].keys()<=
                {'name','started','components','key_sha256','job_id','instance_sha256'}):
            raise ValueError('Invalid enrollment')
        from .state import _check_job
        job=dict(e['job'],instance_sha256=e['instance_sha256'] or '0'*64)
        _check_job(job)
        if e['instance_sha256'] is not None and not _hex(e['instance_sha256'],64):raise ValueError('Invalid enrolled instance')
        if e['job'].get('instance_sha256') not in (None,e['instance_sha256']):raise ValueError('Enrollment identity changed')
    if value['pair'] is not None and (e is None or value['pair']['binding']['source_instance']!=e['instance_sha256']):
        raise ValueError('Paired identity differs from enrollment')
    return value


class Configuration:
    def __init__(self,root,role):
        self.root,self.role,self.lock=Path(root),role,threading.RLock()
        info=self.root.lstat();self.pin=(info.st_dev,info.st_ino)
        self.check()
        try:
            path=self.root/'configuration.json';raw=read_regular(path,LIMIT)
            info=path.lstat()
            if info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:raise ValueError('Unsafe configuration')
            def unique(pairs):
                result=dict(pairs)
                if len(result)!=len(pairs):raise ValueError('Duplicate configuration key')
                return result
            loaded=json.loads(raw,object_pairs_hook=unique)
            # Previous candidates had no baseline. Never infer one implicitly.
            if type(loaded) is dict:
                loaded.setdefault('historical',{})
                if type(loaded.get('policy')) is dict:loaded['policy'].setdefault('hold',False)
                loaded.setdefault('journal_id','client-state' if role=='client' else None)
            self.value=validate_configuration(loaded,role)
        except FileNotFoundError:self.save(initial(role))

    def check(self):
        info=self.root.lstat()
        if (not self.root.is_absolute() or self.root.resolve(strict=True)!=self.root
                or not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077
                or (info.st_dev,info.st_ino)!=self.pin):raise ValueError('Private directory changed')

    def save(self,value):
        with self.lock:
            self.check();validate_configuration(value,self.role)
            raw=json.dumps(value,separators=(',',':'),allow_nan=False).encode()
            if len(raw)>LIMIT:raise ValueError('Configuration too large')
            atomic_file(self.root,'configuration.json',raw);self.check();self.value=deepcopy(value)

    def get(self):
        with self.lock:self.check();return deepcopy(self.value)

    def update(self,**changes):
        with self.lock:
            value=self.get();value.update(changes);self.save(value)
