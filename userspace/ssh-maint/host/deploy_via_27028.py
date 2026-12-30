"""Manage PDX SSH over the existing authorized hotctl channel. No connections on import."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
sys.dont_write_bytecode=True
from ssh_admin import Service, TOP, public, Refusal

def load(path):
    spec=importlib.util.spec_from_file_location('ssh_hotctl',path.resolve(strict=True))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def arguments(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group()
    for action in ('status','start','stop','restart','reregister','migrate','uninstall'):
        group.add_argument('--'+action,action='store_const',dest='action',const=action)
    p.set_defaults(action='install')
    rel=Path('nm-heal8-perf-hotd28/hotd32/host/hotctl.py')
    default=TOP.parent/rel
    if not default.is_file() and TOP.name=='ssh-maint':default=TOP.parent.parent/rel
    p.add_argument('--hotctl',type=Path,default=default)
    p.add_argument('--pubkey',type=Path,help='One public key (never the private half)')
    p.add_argument('--wifi-enable',choices=(0,1),type=int)
    p.add_argument('--owner-trusted',action='store_true',help='Only with these exact three hashes already in owner trust')
    p.add_argument('--key-file',type=Path,help='Existing hotd session key; omit for hotctl auto-key')
    p.add_argument('--device-id',type=int)
    a=p.parse_args(argv)
    if a.action!='install' and (a.pubkey or a.wifi_enable is not None):
        p.error('Key and Wi-Fi options are only valid during installation or update')
    return p,a

def main():
    p,a=arguments()
    if os.environ.get('PDX_OFFLINE')=='1':
        p.error('Offline: the device client is disabled. Use tests/chain_run.sh for the isolated lab.')
    key=None
    if a.pubkey:
        with a.pubkey.open("rb") as f:key=public(f.read(8193))
    wifi=(a.wifi_enable==1) if a.action=='install' else None
    ctl=load(a.hotctl)
    client=ctl.hotlib.Hotd(key_file=a.key_file,auto_key=a.key_file is None,device_id=a.device_id,timeout=25)
    svc=Service(ctl,client)
    out=svc.apply(a.action,key,wifi,a.owner_trusted)
    print(json.dumps(out) if out is not None else a.action+' completed')
if __name__=='__main__':
    try:main()
    except Refusal as exc:sys.exit('Stopped: '+str(exc))
    except (OSError,EOFError,ValueError,KeyError) as exc:
        reason=str(exc) if str(exc) in ('busy','exists','not-found','denied','cdhash-slots-full','no-such-process','path-not-allowed') else type(exc).__name__
        sys.exit('hotctl request or local validation failed: '+reason+'. Inspect --status before retrying.')
