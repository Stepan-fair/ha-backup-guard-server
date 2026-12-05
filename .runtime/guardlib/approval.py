"""Explicit owner's restore acceptance, separate from transport/hash receipts.

Only a signed statement bound to this pair and a verified archive may be imported.
It carries a recovery-key fingerprint, never the recovery key itself. This is an
operator attestation of an isolated restore, not proof inferred from a checksum.
"""
import hashlib
import os
import stat
from datetime import datetime
from .ha import require
from .protocol import open_message,validate_record
from .state import atomic_file,read_regular


def read_approval(raw,key,binding):
    require(type(raw) is bytes and 0<len(raw)<=16384,'invalid_acceptance')
    body=open_message(raw,key)
    require(type(body) is dict and body.keys()=={'version','kind','binding','record','key_sha256'}
            and type(body['version']) is int and body['version']==1
            and body['kind']=='restore_accepted' and body['binding']==binding,'invalid_acceptance')
    validate_record(body['record'])
    from .pairing import _hex
    require(_hex(body['key_sha256'],64) and body['record']['instance_sha256']==binding['source_instance'],
            'invalid_acceptance')
    return body


def make_approval(signer,binding,record,key_sha256):
    raw=signer.seal(dict(version=1,kind='restore_accepted',binding=binding,record=record,key_sha256=key_sha256))
    read_approval(raw,signer.public_key,binding)
    return raw


class RestoreApproval:
    def __init__(self,root,key,binding,fingerprint=None):
        self.root,self.key,self.binding,self.fingerprint=root,key,binding,fingerprint

    def load(self):
        path=self.root/'restore-approval.json'
        raw=read_regular(path,16384);info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid()
                and not info.st_mode&0o077 and info.st_nlink==1,'invalid_acceptance')
        return read_approval(raw,self.key,self.binding)

    def install(self,raw,records,verify):
        body=read_approval(raw,self.key,self.binding)
        require(body['record'] in records,'invalid_acceptance')
        verify(body['record'])
        if self.fingerprint is not None:require(self.fingerprint()==body['key_sha256'],'encryption_key_changed')
        atomic_file(self.root,'restore-approval.json',raw)

    def __call__(self,records):
        try:body=self.load()
        except FileNotFoundError:return None
        if self.fingerprint is not None and self.fingerprint()!=body['key_sha256']:return None
        approved=body['record']
        # A changed newest scope needs a new genuine restore acceptance. Older
        # local system copies may then be released; ArchiveStore separately
        # preserves each previous scope's calendar history on the HDD.
        if not records or any(r['instance_sha256']!=approved['instance_sha256']
                              or not {'homeassistant','ssl'}<=set(r['components']) for r in records):return None
        newest=max(records,key=lambda r:datetime.fromisoformat(r['date']))
        if newest['type']!=approved['type'] or newest['components']!=approved['components']:return None
        return 'restore_accepted'
