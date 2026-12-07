from pathlib import Path
import shutil, yaml, os
source=Path('/source'); target=Path('/data')
if (target/'homeserver.yaml').exists(): raise SystemExit('Refusing to overwrite an existing Synapse data volume.')
config=yaml.safe_load((source/'homeserver.yaml').read_text())
if config['server_name']!='aegis.localhost': raise SystemExit('Unexpected source identity.')
for entry in source.iterdir():
    if entry.name.endswith(('.db','.db-wal','.db-shm','.log')) or entry.name=='homeserver.pid': continue
    if entry.is_dir(): shutil.copytree(entry,target/entry.name)
    elif entry.is_file(): shutil.copy2(entry,target/entry.name)
shutil.copy2(source/'homeserver.db',target/'migration.db')
config['database']={'name':'psycopg2','args':{'user':'synapse','password':Path('/run/secrets/synapse_password').read_text().strip(),'dbname':'synapse','host':'postgres','port':5432,'cp_min':5,'cp_max':10}}
(target/'homeserver.yaml').write_text(yaml.safe_dump(config))
for root,dirs,files in os.walk(target):
    os.chown(root,991,991)
    for name in files: os.chown(Path(root)/name,991,991)
print('Synapse media, signing identity and configuration prepared; original snapshot unchanged.')
