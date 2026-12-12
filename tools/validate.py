"""The catalog must select one role without altering audited permissions."""
import json,pathlib
root=pathlib.Path(__file__).resolve().parents[1]
release=json.loads((root/'release.json').read_text(encoding='utf-8'))
apps=list(root.glob('**/config.json'))+list(root.glob('**/config.yaml'))+list(root.glob('**/config.yml'))
apps=[p for p in apps if not any(part.startswith('.') for part in p.relative_to(root).parts)]
assert len(apps)==1 and apps[0].parent.name==release['app_folder']
config=json.loads(apps[0].read_text(encoding='utf-8'))
upstream=json.loads((root/'.runtime'/release['app_folder']/'config.json').read_text(encoding='utf-8'))
repository=json.loads((root/'repository.json').read_text(encoding='utf-8'))
assert config['url']==repository['url']
config['url']=upstream['url']
assert config==upstream, 'The role, permissions, mounts, version or runtime changed'
assert config['environment']=={'GUARD_ROLE':release['role']}
assert config['version']==release['version']
print('PASS: one application, audited runtime and permission contract preserved')

role_dir = apps[0].parent
assert 'image' not in config
assert (role_dir/'Dockerfile').read_text() == (
    'FROM ghcr.io/stepan-fair/ha-backup-guard@'+release['base_image_manifest']+'\n'
    'COPY guardlib /app/guardlib\n')
def sources(folder):
    return {path.relative_to(folder):path.read_bytes() for path in folder.rglob('*')
            if path.is_file() and path.suffix in ('.py','.html','.js','.css')}
assert sources(role_dir/'guardlib') == sources(root/'.runtime'/'guardlib')
assert config['hassio_role']=='backup'
assert not any(config[k] for k in ('host_pid','host_network','host_dbus','docker_api'))
print('PASS: digest, packaged code, permission scope')
