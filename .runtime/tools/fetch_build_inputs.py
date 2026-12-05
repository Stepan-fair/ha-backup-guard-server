"""Fetch only public pinned build inputs; installation/build itself stays offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import urllib.request
from urllib.parse import urlsplit

HOSTS={'dl-cdn.alpinelinux.org','files.pythonhosted.org'}
LIMIT=32*1024**2


def checked_url(url):
    value=urlsplit(url)
    if value.scheme!='https' or value.hostname not in HOSTS or value.username or value.password or value.port not in (None,443):
        raise ValueError('Untrusted build input URL')
    return url


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        return super().redirect_request(request,fp,code,msg,headers,checked_url(newurl))


def entries(lock):
    value=json.loads(lock.read_text(encoding='utf-8'))
    if value.keys()!={'schema','files'} or type(value['schema']) is not int or value['schema']!=1:
        raise ValueError('Invalid input lock')
    seen=set()
    for item in value['files']:
        if (type(item) is not dict or item.keys()!={'file','sha256','url'}
                or not re.fullmatch(r'[A-Za-z0-9_.+-]+\.(?:apk|whl)',item['file'])
                or not re.fullmatch('[a-f0-9]{64}',item['sha256']) or item['file'] in seen):
            raise ValueError('Invalid pinned input')
        checked_url(item['url']);seen.add(item['file'])
    return value['files']


def verify(path,digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>LIMIT:raise ValueError('Unsafe input file')
    with path.open('rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
    if actual!=digest:raise ValueError('Build input checksum mismatch')


def prepare(lock,output,*,verify_only=False):
    output=output.absolute()
    if not verify_only:output.mkdir(parents=True,exist_ok=True)
    if output.resolve(strict=True)!=output:raise ValueError('Build input aliases are forbidden')
    items=entries(lock);expected={i['file'] for i in items}
    if any(p.name not in expected for p in output.iterdir()):raise ValueError('Unexpected build input file')
    opener=urllib.request.build_opener(Redirect())
    for item in items:
        path=output/item['file']
        if path.exists() or path.is_symlink():verify(path,item['sha256']);continue
        if verify_only:raise ValueError('Missing build input')
        fd,temporary=tempfile.mkstemp(prefix='.download-',dir=output)
        try:
            with os.fdopen(fd,'wb') as stream,opener.open(item['url'],timeout=30) as reply:
                total=0
                while block:=reply.read(256*1024):
                    total+=len(block)
                    if total>LIMIT:raise ValueError('Oversized build input')
                    stream.write(block)
                stream.flush();os.fsync(stream.fileno())
            verify(Path(temporary),item['sha256']);os.replace(temporary,path)
        finally:
            if os.path.exists(temporary):os.unlink(temporary)
    return len(items)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--lock',type=Path,default=Path('third_party/build-inputs.lock.json'))
    parser.add_argument('--output',type=Path,default=Path('build_inputs'))
    parser.add_argument('--verify-only',action='store_true')
    args=parser.parse_args()
    print('Verified public build inputs:',prepare(args.lock,args.output,verify_only=args.verify_only))
