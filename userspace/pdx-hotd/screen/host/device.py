"""The only hardware transport. Never entered by demo."""
import plistlib, socket, struct, time
from codec import H,header,decode,tiles,grid

def exact(s,n):
    b=bytearray()
    while len(b)<n:
        c=s.recv(min(n-len(b),1<<20))
        if not c:raise EOFError('short read')
        b+=c
    return bytes(b)

def rpc(s,**fields):
    data=plistlib.dumps(dict(ClientVersionString='b',ProgName='b',**fields))
    s.sendall(struct.pack('<4I',16+len(data),1,8,1)+data)
    n,v,kind,tag=struct.unpack('<4I',exact(s,16))
    if not 16<n<1048576 or (v,kind,tag)!=(1,8,1):raise ValueError('mux header')
    return plistlib.loads(exact(s,n-16))

def connect():
    addr=('127.0.0.1',27015)
    with socket.create_connection(addr,2) as s:
        devices=rpc(s,MessageType='ListDevices').get('DeviceList',[])
    usb=[d for d in devices if d.get('Properties',{}).get('ConnectionType','USB')=='USB']
    if len(usb)!=1:raise OSError('require one USB device')
    s=socket.create_connection(addr,2)
    try:
        if rpc(s,MessageType='Connect',DeviceID=usb[0]['DeviceID'],PortNumber=socket.htons(27027)).get('Number')!=0:
            raise OSError('mux rejected')
        s.settimeout(5)
        return s
    except Exception:
        s.close()
        raise

def query(cmd):
    with connect() as s:
        s.sendall((cmd+'\n').encode('ascii'))
        with s.makefile('rb') as f:
            line=f.readline(256)
            if not line.endswith(b'\n'):raise EOFError('missing reply')
            line=line.decode('ascii').strip()
            if not cmd.startswith('SHOT '):return line
            if line.startswith('SHOT busy'):raise BlockingIOError('SHOT busy')
            if not line.startswith('SHOT ok '):raise ValueError('SHOT rejected')
            fields=dict(v.split('=',1) for v in line.split()[2:] if '=' in v)
            step=int(cmd.split()[1])
            w,h,_=grid(step)
            if (int(fields['step']),int(fields['w']),int(fields['h']),fields.get('fmt'))!=(step,w,h,'bgra'):
                raise ValueError('SHOT format')
            return tiles(f.read(4*w*h),step)

def stream(s,step,fps):
    s.sendall(f'GSC2 {step} {fps}\n'.encode())
    base=None
    while True:
        head=exact(s,H.size)
        _,scale,_,_,_,n,_=header(head)
        if scale!=step:raise ValueError('unexpected scale')
        packet=head+exact(s,n)
        base=decode(packet,base)
        yield base[2],packet

def number(a,key,lo,hi,default=None):
    v=a.get(key,default)
    if type(v)!=int or not lo<=v<=hi:raise ValueError(key)
    return v

def command(op,data):
    if not isinstance(data,dict):raise ValueError('body')
    a={'op':op}
    if op=='backlight':
        a['level']=number(data,'level',1,2047)
        return 'BL '+str(a['level']),a
    if op=='key':
        key=a['key']=data.get('key')
        if key in ('power','vol+','vol-'):
            return {'power':'PWR','vol+':'BTN 4 100','vol-':'BTN 8 100'}[key],a
        if key=='release':return '',a
        shortcuts={'home':(548,2546,548,900,220),'up':(548,2546,548,680,320),
                   'back':(5,1280,760,1280,260),'control':(996,8,996,1120,300)}
        if key not in shortcuts:raise ValueError('key')
        a['x'],a['y'],a['x2'],a['y2'],a['duration']=shortcuts[key]
    elif op=='pinch':
        a.update(start=number(data,'start',1,545,115),end=number(data,'end',1,545,240),
                 duration=number(data,'duration',90,5000,240))
        a.update(x=548+a['start'],y=1133,x2=548+a['end'],y2=1133)
    elif op in ('tap','swipe'):
        a.update(x=number(data,'x',0,1095),y=number(data,'y',0,2559),
                 duration=number(data,'duration',90,5000,110 if op=='tap' else 280))
        a.update(x2=number(data,'x2',0,1095) if op=='swipe' else a['x'],
                 y2=number(data,'y2',0,2559) if op=='swipe' else a['y'])
    else:raise ValueError('operation')
    xy=[(3*a[k]+1)//2 for k in ('x','y','x2','y2')]
    ms=a['duration']
    hold=10000 if op=='pinch' else 0
    if ms>=500 and op=='tap':hold,ms=ms-100,100
    return 'GESTURE '+' '.join(map(str,xy+[ms,hold])),a

def send(cmd):
    for _ in range(10):
        reply=query(cmd)
        if reply!='ERR GESTURE rc=-2':break
        time.sleep(.06)
    verb=cmd.split()[0]
    if not reply.startswith('OK '+verb+' ') or ('sent=1' not in reply if verb in ('BTN','PWR') else verb=='BL' and 'rc=0 ' not in reply):
        raise OSError(verb+' rejected')
