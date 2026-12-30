"""Example: python host/agent_ctl.py tap 541 780"""
import argparse, json, urllib.request, urllib.error
from pathlib import Path

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--port',type=int,default=8765)
    sub=ap.add_subparsers(dest='op',required=True)
    sub.add_parser('status')
    sub.add_parser('frame').add_argument('file',nargs='?',default='frame.png')
    sub.add_parser('key').add_argument('key',choices=['home','back','up','control','vol+','vol-','power','release'])
    for op,args in [('tap','x y'),('swipe','x y x2 y2'),('pinch','start end'),('backlight','level')]:
        p=sub.add_parser(op)
        for k in args.split():p.add_argument(k,type=int)
        if op!='backlight':p.add_argument('--duration',type=int)
    a=vars(ap.parse_args())
    port=a.pop('port')
    if port in (27015,27027):ap.error('reserved port')
    op=a.pop('op')
    path='frame.png' if op=='frame' else op
    body=None if op in ('frame','status') else json.dumps({k:v for k,v in a.items() if v is not None}).encode()
    req=urllib.request.Request(f'http://127.0.0.1:{port}/api/{path}',body,{'Content-Type':'application/json'})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=100) as r:
            if op=='frame':Path(a['file']).write_bytes(r.read())
            else:print(r.read().decode())
    except urllib.error.HTTPError as e:ap.error(e.read().decode())

if __name__=='__main__':main()
