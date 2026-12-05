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
