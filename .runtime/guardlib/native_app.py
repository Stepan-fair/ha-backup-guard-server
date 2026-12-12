"""Native HAOS app entry point; all privileged setup precedes worker threads."""
import base64
from contextlib import contextmanager,ExitStack
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import sqlite3
import sys
import threading

from .admin import Admin
from .configuration import Configuration
from .ha import HomeAssistant,LocalAPI,require
from .ingress import IngressServer
from .launcher import CONTROLLER_UID,TRANSPORT_GID,drop_controller_privileges
from .native_engine import NativeEngine
from .native_bootstrap import stage_healthy
from .native_volume import NativeVolume,mount_selection
from .network import new_wireguard_keypair,_key
from .network_bootstrap import bootstrap_network
from .orchestration import NativeRuntime
from .registry import ClientRegistry
from .recovery import Rebootstrap,EndpointWatch,VolumeWatch
from .state import Journal,atomic_file,read_regular
from .storage import ArchiveStore
from .pinned_tree import PinnedTree

ROOT=Path('/data/native')


def private_directory(path):
    """Never recursively chown, follow aliases, or repair unexpected old files."""
    try:path.mkdir(mode=0o700)
    except FileExistsError:pass
    else:os.chown(path,CONTROLLER_UID,TRANSPORT_GID)
    info=path.lstat()
    require(path.is_absolute() and path.resolve(strict=True)==path and stat.S_ISDIR(info.st_mode)
            and info.st_uid==CONTROLLER_UID and not info.st_mode&0o077,'private_directory')
    return path


@contextmanager
def as_controller():
    # Bootstrap only, before any threads exist. Real UID stays root until the
    # final irreversible drop; child engine never inherits Supervisor secrets.
    require(threading.active_count()==1 and os.geteuid()==0,'invalid_bootstrap')
    os.seteuid(CONTROLLER_UID)
    try:yield
    finally:os.seteuid(0)


def load_identity(path):
    raw=read_regular(path,65536);info=path.lstat()
    require(info.st_uid==CONTROLLER_UID and not info.st_mode&0o077 and info.st_nlink==1,'pair_identity_changed')
    value=json.loads(raw)
    require(type(value) is dict and value.keys()=={'device_id','tls','wg_private','wg_public'},'pair_identity_changed')
    from .transport import _device_id
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    _device_id(value['device_id']);_key(value['wg_public'])
    public=X25519PrivateKey.from_private_bytes(_key(value['wg_private'])).public_key().public_bytes_raw()
    require(base64.b64encode(public).decode()==value['wg_public'],'pair_identity_changed')
    require(type(value['tls']) is dict and value['tls'].keys()=={'cert.pem','key.pem'},'pair_identity_changed')
    for data in value['tls'].values():
        require(type(data) is str and 0<len(data)<=24000,'pair_identity_changed')
        base64.b64decode(data,validate=True)
    return value


def _serve(role):
    require(sys.platform=='linux' and os.getpid()==1 and os.geteuid()==0
            and threading.active_count()==1 and role in ('client','server'),'invalid_bootstrap')
    import fcntl
    data_fd=os.open('/data',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    fcntl.flock(data_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    private_directory(ROOT)
    stop=threading.Event()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
    local=LocalAPI(os.environ['SUPERVISOR_TOKEN']);ha=HomeAssistant(local.ws,local.http)
    stack=ExitStack();engine=None;runtime=None;http=None;registry=None;volume=None
    journals={};root=None;network=None;apis={};startup_issue=None
    try:
        with as_controller():
            config=Configuration(ROOT,role)
            c=config.get()
        # A legacy source must be consciously re-enrolled. Its old private state
        # and originals are never imported, removed or reset by this migration.
        legacy=(Path('/data/private/journal.json').exists() and c['pair'] is None)
        def open_journal(identifier,expected):
            from .transport import folder_ids
            folder_ids(identifier)
            if identifier not in journals:
                path=ROOT/identifier
                if os.geteuid()==0:private_directory(path)
                else:
                    path.mkdir(mode=0o700,exist_ok=True)
                journals[identifier]=stack.enter_context(Journal(path,expected))
            require(not expected or journals[identifier].signer.public_key==expected,'pair_identity_changed')
            return journals[identifier]
        with as_controller():
            journal=open_journal(c['journal_id'],c['pair']['local_public_key'] if c['pair'] else '') if role=='client' else None
            if role=='server' and c['server']:
                path=ROOT/'registry';path.mkdir(mode=0o700,exist_ok=True)
                registry=ClientRegistry(path,c['id'],c['server']['budget_bytes']);stack.callback(registry.close)
            pairs=registry.active() if registry else ([c['pair']] if c['pair'] else [])
            for pair in pairs:open_journal(pair['binding']['pair_id'],pair['local_public_key']) if role=='server' else None
        try:identity=load_identity(ROOT/'identity.json')
        except FileNotFoundError:
            require(not pairs,'pair_identity_changed');identity=None
        engine=NativeEngine()
        if identity:
            engine.restore_identity({name:base64.b64decode(value,validate=True) for name,value in identity['tls'].items()})
        device=engine.generate_identity()
        if identity is None:
            private,public=new_wireguard_keypair()
            identity=dict(device_id=device,tls={name:base64.b64encode(value).decode() for name,value in engine.export_identity().items()},wg_private=private,wg_public=public)
            with as_controller():atomic_file(ROOT,'identity.json',json.dumps(identity,separators=(',',':')).encode())
        require(identity['device_id']==device,'pair_identity_changed')
        for pair in pairs:
            require(pair['local_device_id']==device and (pair['local_wg_public'] is None or pair['local_wg_public']==identity['wg_public']),'pair_identity_changed')
        if role=='server' and c['server']:
            network=c['server']['network']
            try:
                s=c['server']
                if s.get('backend')=='location':
                    from .location_store import Location
                    volume=Location(local,s['mount'],s['uuid'])
                    root=ROOT
                else:
                    from .native_volume import discover_shares
                    selection=mount_selection(discover_shares(),s['mount'],s['uuid'])
                    volume=NativeVolume(selection,s['uuid']);stack.callback(volume.close)
                    anchor=PinnedTree(volume.fd);stack.callback(anchor.close)
                    root=anchor.private(('.backup-guard-v1',c['id']),CONTROLLER_UID,TRANSPORT_GID)
                    volume.check()
            except Exception:
                startup_issue='Ожидается выбранный HDD. Запись и передача остановлены; после подключения перезапустите приложение.'
                pairs=[]
        elif role=='client' and c['pair']:network=c['pair']['network']
        if network is not None and pairs:
            try:
                if network['mode']=='wireguard':
                    wg=[dict(address=p['client_address'] if role=='server' else network['server_address'],public_key=p['peer_wg_public']) for p in pairs]
                    bootstrap_network(network,private_key=identity['wg_private'],peers=wg)
                else:bootstrap_network(network)
                apis=engine.start_native(network,[dict(pair_id=p['binding']['pair_id'],device_id=p['peer_device_id']) for p in pairs],secrets.token_hex(32))
            except Exception:
                engine.stop();startup_issue='Защищённое соединение не запущено. Проверьте сетевые параметры и поддержку WireGuard. Прямой обход отключён.'
                pairs=[]
        drop_controller_privileges()
        admin=Admin(config,identity,local,ha,stop,registry=registry,journal=journal,open_journal=open_journal)
        admin.issue=startup_issue or ('Обнаружен прежний Source. Прежние копии сохранены. Для нового Client выполните сопряжение заново.' if legacy else None)
        runtime=NativeRuntime(stop);admin.runtime=runtime
        rebootstrap=Rebootstrap(ROOT,lambda:local.http('POST','/addons/self/restart'))
        runtime.loop(EndpointWatch(network,rebootstrap).tick,30)
        if role=='server' and c['server']:
            runtime.loop(VolumeWatch(c['server'],local,volume,rebootstrap).tick,30)
        for pair in pairs:
            if role=='server':
                try:runtime.server(pair,journals[pair['binding']['pair_id']],apis[pair['binding']['pair_id']],root,volume,c['server'])
                except (OSError,ValueError,sqlite3.DatabaseError):admin.issue='Архив клиента недоступен. Его передача остановлена; проверьте HDD.'
            else:runtime.client(pair,journal,apis[pair['binding']['pair_id']],ha,local,c['policy'],config)
        if role=='server' and root is not None and c['server'].get('backend')=='location':
            admin.stores={k:v['store'] for k,v in runtime.peers.items()}
        elif role=='server' and root is not None:
            admin.volume=volume
            for pair_id,entry in registry.history().items():
                if pair_id in runtime.peers:admin.stores[pair_id]=runtime.peers[pair_id]['store']
                elif (root/'archive'/pair_id).is_dir():
                    pair=entry['pair'];s=c['server']
                    try:
                        admin.stores[pair_id]=ArchiveStore(root,pair_id,pair['binding']['source_instance'],
                            s['budget_bytes'],s['reserve_bytes'],private_staging=True,client_budget_bytes=pair['quota_bytes'],
                            calendar_timezone=s['timezone'],recover_pruning=False,read_only=True)
                    except (OSError,ValueError,sqlite3.DatabaseError):admin.issue='Архив клиента недоступен. Проверьте HDD; сохранённые файлы не изменены.'
            from .history import historical_stores
            try:
                stores,labels,unavailable=historical_stores(root,volume,c['server'])
                admin.stores.update(stores);admin.archive_labels=labels
                if unavailable:admin.issue='Часть прежних хранилищ недоступна для чтения. Файлы сохранены; проверьте HDD.'
            except (OSError,ValueError):admin.issue='Прежнее хранилище недоступно. Файлы сохранены; проверьте HDD.'
        if role=='server':
            try:admin._mounts()
            except Exception:pass
        worker=admin.start()
        # Never publish this port. Ingress itself also checks TCP peer and admin.
        http=IngressServer(('0.0.0.0',8099),admin.status,admin.action,download=admin.downloads.open)
        ui=threading.Thread(target=http.serve_forever,daemon=True);ui.start()
        while not stop.wait(0.20):
            require(stage_healthy(), 'stage_pressure')
            require(ui.is_alive() and worker.is_alive() and runtime.alive(),'worker_stopped')
            if pairs:require(engine.poll() is None,'engine_stopped')
    finally:
        stop.set()
        if http:http.shutdown();http.server_close()
        if runtime:runtime.close()
        if engine:engine.stop()
        if runtime is None or not any(t.is_alive() for t in runtime.threads):stack.close()
        os.close(data_fd)


def main():
    try:_serve(os.environ.get('GUARD_ROLE'))
    except Exception as error:
        # Never log exception values, environment, paths, or request data.
        import traceback
        frame = traceback.extract_tb(error.__traceback__)[-1]
        part = Path(frame.filename).stem
        if part not in {'native_bootstrap','native_app','native_engine','launcher','configuration',
                        'orchestration','admin','state','native_volume','transport','ha','policy'}:
            part = 'runtime'
        print(f'Backup Guard: startup stopped ({part} L{frame.lineno}). '
              'Check private storage, free memory and configuration.',file=sys.stderr,flush=True)
        raise SystemExit(70) from None


if __name__=='__main__':main()
