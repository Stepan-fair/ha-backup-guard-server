"""Build corresponding-source artifact from pinned public inputs; execute none."""
import argparse
import gzip
import hashlib
import io
import json
import re
from pathlib import Path,PurePosixPath
import subprocess
import tarfile
import tempfile
import urllib.request
import urllib.parse

REPO=Path(__file__).resolve().parents[1]


def checked(entry,cache):
    relative=PurePosixPath(entry['path'])
    if (not relative.parts or relative.is_absolute() or '..' in relative.parts
            or '\\' in str(relative) or ':' in str(relative)):raise ValueError('Unsafe source path')
    expected=entry['sha256'];size=entry['bytes']
    if not re.fullmatch('[a-f0-9]{64}',expected) or type(size) is not int or not 0<size<=256*1024**2:raise ValueError('Invalid source lock')
    url=urllib.parse.urlsplit(entry['url'])
    if url.scheme!='https' or url.username or url.password:raise ValueError('HTTPS source required')
    path=cache.joinpath(*relative.parts)
    if path.parent.resolve()!=path.parent:raise ValueError('Source cache alias forbidden')
    if path.exists():
        if path.is_symlink() or path.stat().st_size!=size:raise ValueError('Source cache changed')
        with path.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=expected:raise ValueError('Source cache digest changed')
        return path
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.parent.resolve()!=path.parent:raise ValueError('Source cache alias forbidden')
    with urllib.request.urlopen(entry['url'],timeout=60) as response:
        if urllib.parse.urlsplit(response.url).scheme!='https':raise ValueError('Insecure source redirect')
        with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
            temporary=Path(out.name);h=hashlib.sha256();count=0
            while block:=response.read(1024**2):
                count+=len(block)
                if count>size:raise ValueError('Source exceeds lock size')
                h.update(block);out.write(block)
    try:
        if count!=size or h.hexdigest()!=expected:raise ValueError('Source digest mismatch')
        temporary.replace(path)
    finally:temporary.unlink(missing_ok=True)
    return path


def build(output,cache):
    if output.exists():raise ValueError('Output must not already exist')
    if subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],cwd=REPO):
        raise ValueError('Corresponding sources require a clean public commit')
    cache=cache.resolve();cache.mkdir(parents=True,exist_ok=True)
    lock=json.loads((REPO/'third_party/corresponding-sources.lock.json').read_text())
    engine=json.loads((REPO/'third_party/syncthing.lock.json').read_text())
    entries=lock['files']+[dict(path='syncthing/upstream-source.tar.gz',url=engine['source_url'],
                              sha256=engine['source_sha256'],bytes=engine['source_bytes'])]
    paths=[(entry,checked(entry,cache)) for entry in entries]
    # Only the isolated public Git checkout, never the owner's workspace.
    public=subprocess.check_output(['git','archive','--format=tar','HEAD'],cwd=REPO)
    with output.open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',mtime=0) as compressed,tarfile.open(fileobj=compressed,mode='w|') as bundle:
        for entry,path in paths:
            info=tarfile.TarInfo('upstream/'+entry['path']);info.size=entry['bytes'];info.mode=0o644
            with path.open('rb') as source:bundle.addfile(info,source)
        info=tarfile.TarInfo('backup-guard-source.tar');info.size=len(public);info.mode=0o644
        bundle.addfile(info,io.BytesIO(public))
    with output.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    output.with_suffix(output.suffix+'.sha256').write_text(digest+'  '+output.name+'\n')
    print(json.dumps(dict(source_inputs=len(paths),sha256=digest)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--cache',type=Path,default=REPO/'.source-cache')
    args=parser.parse_args();build(args.output,args.cache)
