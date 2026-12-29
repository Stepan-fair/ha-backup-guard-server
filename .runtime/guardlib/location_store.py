"""Supervisor archive target with receipt-scoped, opt-in calendar rotation.

A protected inventory witness is a logical identifier, not a physical UUID.
"""
import errno
import json
import os
from pathlib import Path
import shutil
import stat
import threading
import uuid

from .ha import JOB_NAME, SLUG, require
from .native_volume import _NAME
from .protocol import validate_record
from .state import atomic_file, read_regular
from .storage import (_assert_stable, _basename, _copy_payload, _open_regular,
                      _snapshot, _staging_paths, _verify_manifest)


def inventory(api):
    return api.http('GET','/backups/info')['backups']


def locations(api, rows=None):
    """Offer named targets only when at least one encrypted backup is listed."""
    result={}
    for item in sorted(inventory(api) if rows is None else rows,key=lambda x:(x['date'],x['slug'])):
        if not SLUG.fullmatch(item['slug']):
            continue
        for name,attrs in item['location_attributes'].items():
            if (_NAME.fullmatch(name) and attrs.get('protected') is True
                    and type(attrs.get('size_bytes')) is int and attrs['size_bytes']>0):
                witness=[name,item['slug'],item['date'],item['name'],attrs['size_bytes']]
                result.setdefault(name,str(uuid.uuid5(uuid.NAMESPACE_OID,json.dumps(witness))))
    return result


class Location:
    def __init__(self,api,name,witness):
        self.api,self.name,self.witness=api,name,witness
        self.lock=threading.RLock()
        self.reserved={}
        self.check()

    def check(self):
        rows=inventory(self.api)
        require(locations(self.api,rows).get(self.name)==self.witness,'volume_unavailable')
        return rows

    __call__=check


def private(path):
    path.mkdir(mode=0o700,exist_ok=True)
    s=path.lstat()
    if (path.resolve(strict=True)!=path or not stat.S_ISDIR(s.st_mode)
            or s.st_mode&0o077 or s.st_uid!=os.geteuid()):
        raise ValueError('Unsafe staging directory')
    return path


class LocationStore:
    """One local assembly per peer. The only durable archive is the remote readback."""
    private_staging=True
    def __init__(self,root,peer,instance,volume,budget,reserve,quota,*,calendar_timezone='UTC',profile=2):
        from .policy import zone
        self.calendar_zone=zone(calendar_timezone)
        self.profile=profile
        if not _NAME.fullmatch(peer):
            raise ValueError('Invalid peer')
        self.root=private(private(Path(root)/'locations')/peer)
        self.volume,self.peer,self.instance_sha256=volume,peer,instance
        self.budget,self.reserve,self.quota=budget,reserve,quota
        self.incoming=private(self.root/'incoming')
        self.catalog=self.root/'receipts.json'
        try:
            self.data=json.loads(read_regular(self.catalog,2**20))
        except FileNotFoundError:
            self.data=dict(pending=None,ready=[],attempted=False)
        self.data.setdefault('released',[])
        self.data.setdefault('retiring',None)
        if (set(self.data)!={'pending','ready','attempted','released','retiring'} or type(self.data['ready']) is not list
                or type(self.data['attempted']) is not bool):
            raise ValueError('Invalid catalog')
        for record in self.data['ready']:
            self._validate(record)
        slugs=[r['slug'] for r in self.data['ready']]
        released=self.data['released']
        if (len(set(slugs))!=len(slugs) or type(released) is not list
                or len(set(released))!=len(released) or not set(released)<=set(slugs)
                or self.data['retiring'] is not None and self.data['retiring'] not in released):
            raise ValueError('Inconsistent retention journal')
        if self.data['pending'] is not None:
            r=self.data['pending']
            self._validate(r)
            volume.reserved[self.peer]=r['bytes']

    def _validate(self,r):
        validate_record(r)
        if r['instance_sha256']!=self.instance_sha256 or not JOB_NAME.fullmatch(r['name']):
            raise ValueError('Invalid signed source')

    def _save(self,**changes):
        data=dict(self.data,**changes)
        disk=dict(data)
        if not disk['released'] and disk['retiring'] is None:
            del disk['released'],disk['retiring']
        raw=json.dumps(disk,sort_keys=True).encode()
        if len(raw)>2**20:raise OSError(errno.ENOSPC,'Receipt capacity reached')
        atomic_file(self.root,self.catalog.name,raw)
        self.data=data

    def _find(self,rows,r):
        found=[x for x in rows if x['slug']==r['slug']]
        if not found:return False
        item=found[0]
        attrs=item['location_attributes']
        if (len(found)!=1 or set(attrs)!={self.volume.name} or item['name']!=r['name']
                or item['date']!=r['date'] or attrs[self.volume.name].get('protected') is not True
                or attrs[self.volume.name]['size_bytes']!=r['bytes']):
            raise ValueError('Backup identity conflict')
        return True

    def preflight(self,size):
        with self.volume.lock:
            rows=self.volume.check()
            other=sum(self.volume.reserved.values())
            used=sum(e['location_attributes'][self.volume.name]['size_bytes'] for e in rows
                     if self.volume.name in e['location_attributes'])
            if (size+sum(r['bytes'] for r in self.data['ready'])>self.quota
                    or used+other+size+self.reserve>self.budget
                    or shutil.disk_usage(self.root).free<self.reserve+other+size):
                raise OSError(errno.ENOSPC,'Capacity unavailable')

    def admit(self,r):
        self._validate(r)
        with self.volume.lock:
            if self.data['pending']==r:return
            if (self.data['pending'] is not None or any(x['slug']==r['slug'] for x in self.volume.check())
                    or any(x['slug']==r['slug'] for x in self.data['ready'])):
                raise ValueError('Duplicate backup')
            self.preflight(r['bytes'])
            self._save(pending=r,attempted=False)
            self.volume.reserved[self.peer]=r['bytes']

    def confirm_admitted(self,r):
        if self.data['pending']!=r:raise ValueError('Reservation missing')

    def _readback(self,r):
        if not self._find(self.volume.check(),r):raise ValueError('Backup absent')
        with self.volume.api.read_archive(self.volume.name,r['slug']) as stream:
            if _copy_payload(stream,r['bytes'])!=r['sha256']:
                raise ValueError('Backup digest mismatch')
        if not self._find(self.volume.check(),r):raise ValueError('Backup changed')

    def receive(self,path,r):
        self.confirm_admitted(r)
        if path!=self.incoming/_basename(r):raise ValueError('Staging path changed')
        with self.volume.lock, _open_regular(path) as stream:
            info=os.fstat(stream.fileno())
            if (info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=2
                    or info.st_size!=r['bytes'] or _copy_payload(stream,r['bytes'])!=r['sha256']):
                raise ValueError('Staging mismatch')
            _verify_manifest(stream,r)
            _assert_stable(path,stream,_snapshot(info))
            if not self._find(self.volume.check(),r):
                if r in self.data['ready']:raise ValueError('Previously verified archive missing')
                if self.data['attempted']:
                    raise ValueError('Upload result unknown. Reconcile inventory before another write')
                self._save(attempted=True)
                stream.seek(0)
                self.volume.api.send_archive(self.volume.name,r,stream)
                _assert_stable(path,stream,_snapshot(info))
            self._readback(r)
            if r not in self.data['ready']:self._save(ready=[*self.data['ready'],r])
        return r

    def verify(self,records):
        for r in records:
            if r not in self.data['ready']:raise ValueError('No verified receipt')
            self._readback(r)

    def pin_identities(self,records):
        rows=self.volume.check()
        if any(r not in self.data['ready'] or not self._find(rows,r) for r in records):
            raise ValueError('Backup unavailable')
        return tuple((self.volume.witness,r['slug'],r['sha256']) for r in records)

    def finish_transfer(self,r):
        with self.volume.lock:
            self.pin_identities([r])
            if self.data['pending'] is None:return
            self.confirm_admitted(r)
            if any(os.path.lexists(p) for p in _staging_paths(self.incoming,r)):
                raise ValueError('Staging still active')
            self._save(pending=None,attempted=False)
            self.volume.reserved.pop(self.peer,None)

    def receipts(self):return list(self.data['ready'])
    def pinned_records(self):
        return [r for r in self.receipts() if r['slug'] not in self.data['released']]

    def _protected(self):
        from .storage import _calendar
        groups={}
        for r in self.receipts():
            groups.setdefault((r['type'],tuple(r['components'])),[]).append(r)
        keep={r['slug'] for r in self.pinned_records()}
        for group in groups.values():
            keep.update(_calendar(group,self.calendar_zone,self.profile).values())
        return keep

    def release(self,slug,digest,*,authorization):
        from datetime import datetime
        with self.volume.lock:
            if self.data['pending'] is not None:
                raise ValueError('Transfer incomplete')
            matches=[r for r in self.receipts() if r['slug']==slug]
            # RELEASE may be replayed after its signed response was lost.
            # The worker requires an exact match to the durable FINAL intent.
            if not matches:return
            if matches[0]['sha256']!=digest:raise ValueError('Release mismatch')
            if slug in self.data['released']:return
            pins=sorted(self.pinned_records(),key=lambda r:datetime.fromisoformat(r['date']))
            if (self.data['retiring'] or len(pins)<=self.profile or pins[0]!=matches[0]
                    or datetime.fromisoformat(pins[0]['date'])>=datetime.fromisoformat(pins[1]['date'])):
                raise ValueError('Missing newer survivors')
            self.pin_identities(self.receipts())
            with authorization():
                self._save(released=self.data['released']+[slug])

    def _finish_retirement(self,slug,authorization):
        rows=self.volume.check()
        if any(row['slug']==slug for row in rows):
            raise ValueError('Delete outcome unknown. Inspect the archive before retrying')
        left=[r for r in self.receipts() if r['slug']!=slug]
        if len(left)<self.profile or not all(self._find(rows,r) for r in left):
            raise ValueError('Missing survivor')
        with authorization():
            self._save(ready=left,retiring=None,released=[s for s in self.data['released'] if s!=slug])

    def prune(self,enabled,*,authorization):
        if enabled is not True:return
        with self.volume.lock:
            if self.data['pending'] is not None or len(self.pinned_records())<self.profile:
                raise ValueError('Missing survivor or active transfer')
            if self.data['retiring']:
                self._finish_retirement(self.data['retiring'],authorization)
            self.preflight(0)
            targets=[r for r in self.receipts() if r['slug'] not in self._protected()]
            if not targets:return
            # Re-read even calendar survivors before deleting any released bytes.
            self.verify(self.receipts())
            for r in targets:
                slug=r['slug']
                rows=self.volume.check()
                if (slug in self._protected() or slug not in self.data['released']
                        or not all(self._find(rows,item) for item in self.receipts())
                        or locations(self.volume.api,[x for x in rows if x['slug']!=slug]).get(self.volume.name)!=self.volume.witness):
                    raise ValueError('Retention proof changed')
                with authorization():
                    self._save(retiring=slug)
                self.volume.api.delete_archive(self.volume.name,r,authorization)
                self._finish_retirement(slug,authorization)
