"""Read-only discovery after Server reinstall; never restore peer authority."""
import hashlib
import os
import re
import sqlite3
from contextlib import closing
from urllib.parse import quote

from .pinned_tree import check_path
from .storage import ArchiveStore,_directory,_file_stat


def historical_stores(current,volume,settings):
    stores={};labels={};unavailable=0
    volume();check_path(current.parent)
    candidates=[]
    for path in current.parent.iterdir():
        if path!=current and re.fullmatch(r'server-[a-f0-9]{32}',path.name):
            candidates.append(path)
            if len(candidates)>64:raise ValueError('Too many historical vaults; manual inspection required')
    for path in candidates:
        try:
            volume();check_path(path)
            root=_directory(path)
            if root.st_uid!=os.geteuid() or root.st_mode&0o077:raise ValueError('Unsafe historical vault')
            check_path(path/'.guard')
            journal=path/'.guard/archives.sqlite3';info=_file_stat(journal)
            if info is None or info.st_uid!=os.geteuid() or info.st_mode&0o022 or info.st_nlink!=1 or info.st_size>64*1024**2:
                raise ValueError('Unsafe historical database')
            uri='file:'+quote(str(journal),safe='/')+'?mode=ro'
            with closing(sqlite3.connect(uri,uri=True,timeout=2)) as db:
                db.execute('PRAGMA trusted_schema=OFF')
                rows=db.execute('SELECT source,instance FROM sources LIMIT 1025').fetchall()
            if len(rows)>1024:raise ValueError('Too many historical sources')
            for source,instance in rows:
                store=ArchiveStore(path,source,instance,settings['budget_bytes'],settings['reserve_bytes'],
                    private_staging=True,calendar_timezone=settings['timezone'],read_only=True)
                key='history-'+hashlib.sha256((path.name+'/'+source).encode()).hexdigest()[:32]
                stores[key]=store;labels[key]='Прежнее хранилище '+path.name[-8:]+' · '+source[-8:]
        except (OSError,ValueError,sqlite3.DatabaseError):unavailable+=1
    volume()
    return stores,labels,unavailable
