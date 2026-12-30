"""PDX234 loopback-only local screen bridge. Python 3.10+."""
import zlib, argparse, base64, hashlib, json, queue, socket, struct, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import codec, device, hotd28
from demo import Demo

clock=time.perf_counter
web=Path(__file__).resolve().parents[1]/'web'

def start(func,*args):
    threading.Thread(target=func,args=args,daemon=True).start()

def ws_frame(data,op=2):
    n=len(data)
    return bytes([128+op])+(bytes([n]) if n<126 else struct.pack('>BH',126,n) if n<65536 else struct.pack('>BQ',127,n))+data

def event(**kw):
    return ws_frame(json.dumps(kw,separators=(',',':')).encode(),1)

class Bridge:
    def __init__(self,mode,single_touch=False,link=None):
        self.link=link or device   # touch and keys: port 27027, or hotd28.Transport in hotd28 mode
        self.single_touch=single_touch
        self.mode=mode
        self.demo=Demo() if mode=='demo' else None
        self.settings=dict(step=2,fps_limit=60,delta=True,orientation=0)
        self.telemetry=dict(fps=0,mbps=0,sample_ms=0,ratio=0)
        self.lock=threading.Lock()
        self.clients=set()
        self.resyncs=0
        self.keys=True
        self.seq=self.epoch=0
        self.controls=queue.Queue(16)
        self.error=''
        self.last_error=''
        self.latest=self.cache=None
        self.stamp=0
        self.png_event=threading.Event()
        self.export=threading.Event()
        self.export_done=threading.Event()
        self.original=None
        self.export_lock=threading.Lock()
        self.owner=None
        for task in (self.capture,self.png_worker,self.controller):start(task)

    def status(self):
        w,h,_=codec.grid(self.latest[1] if self.latest else self.settings['step'])
        age=clock()-self.stamp
        return dict(mode=self.mode,connected=age<2,width=w,height=h,seq=self.seq,
                    resolution=[w,h],pinch=not self.single_touch,queue_depth=self.controls.qsize(),resyncs=self.resyncs,
                    error=self.error,last_error=self.last_error,owner=self.owner,**self.settings,**self.telemetry,
                    png_seq=self.cache[0] if self.cache else None,
                    png_age_ms=round((clock()-self.cache[1])*1000,1) if self.cache else None)

    def broadcast(self,msg):
        with self.lock:
            for q in tuple(self.clients):
                try:q.put_nowait(msg)
                except queue.Full:
                    # Keep control events and replace the entire unsent video
                    # chain with a new snapshot of the current sequence.
                    retained=[]
                    while True:
                        try:old=q.get_nowait()
                        except queue.Empty:break
                        if isinstance(old,bytes) and old[0]!=130:retained.append(old)
                    if msg[0]!=130:retained.append(msg)
                    for old in retained[-9:]:q.put_nowait(old)
                    if self.latest and msg[0]==130:
                        q.put_nowait((self.latest,))
                        self.resyncs+=1
                    else:q.put_nowait(('wait',))

    def png_worker(self):
        cache=codec.PngCache()
        while True:
            self.png_event.wait()
            self.png_event.clear()
            seq,step,t,ts=self.latest
            begin=clock()
            try:self.cache=(seq,ts,cache.render(t,step))
            except ValueError as e:self.last_error='PNG: '+str(e)
            # While the whole screen moves, the browser's pictures come first. A still screen is rendered at once.
            if self.mode=='hotd28':time.sleep(min(.25,2*(clock()-begin)))

    def original_png(self):
        with self.export_lock:
            if self.demo:
                t=self.demo.render(1)
            elif self.latest and self.latest[1]==1:
                t=self.latest[2]
            else:
                self.export_done.clear()
                self.export.set()
                if not self.export_done.wait(12):
                    self.export.clear()
                    raise TimeoutError()
                t=self.original
                self.original=None
            return codec.png(codec.flatten(t,1),1096,2560)

    def capture(self):
        prev=stream=conn=last=None
        due=t0=clock()
        size=raw=frames=0
        while True:
            st=self.settings
            step=1 if self.export.is_set() else st['step']
            fps=st['fps_limit']
            try:
                if (step,fps)!=last:
                    if conn:conn.close()
                    last=(step,fps)
                    prev=stream=conn=None
                if self.mode not in ('gsc2','hotd28'):
                    gap=due-clock()
                    if gap>0:time.sleep(gap)
                    due=max(due+1/fps,clock()-1/fps)
                begin=clock()
                packet=None
                if self.demo:t=self.demo.render(step)
                elif self.mode=='compat':t=device.query('SHOT '+str(step))
                elif self.mode=='hotd28':
                    if stream is None:stream=conn=self.link.stream(step,fps)
                    t,packet=next(stream)
                else:
                    if stream is None:
                        conn=device.connect()
                        stream=device.stream(conn,step,fps)
                    t,packet=next(stream)
                us=round((clock()-begin)*1e6) if packet is None else codec.header(packet)[3]
                if step==1 and self.export.is_set():
                    self.original=t
                    self.export.clear()
                    self.export_done.set()
                    if st['step']!=1:continue
                with self.lock:
                    key=self.keys or prev is None or not st['delta']
                    self.keys=False
                seq=(self.seq+1)&0xffffffff
                if packet and not key:
                    # Preserve kernel RLE and bound sequence to this bridge session.
                    h=packet[:4]+struct.pack('<I',seq)+packet[8:32]
                    packet=h+struct.pack('<I',zlib.crc32(memoryview(packet)[36:],zlib.crc32(h)))+packet[36:]
                else:
                    packet=hotd28.snapshot(t,step,seq,us) if self.mode=='hotd28' else codec.encode(t,step,seq,None if key else prev,us)
                prev=t
                self.seq=seq
                self.stamp=clock()
                self.latest=(seq,step,t,self.stamp)
                self.png_event.set()
                self.error=''
                self.broadcast(ws_frame(packet))
                size+=len(packet)
                raw+=codec.H.unpack_from(packet)[8]
                frames+=1
                elapsed=self.stamp-t0
                if elapsed>=.5:
                    self.telemetry=dict(fps=round(frames/elapsed,1),mbps=round(size/elapsed/1e6,2),
                                        sample_ms=round(us/1000,2),ratio=round(raw/size,1))
                    self.broadcast(event(type='status',**self.status()))
                    t0=self.stamp
                    frames=raw=size=0
            except Exception as exc:
                self.last_error=self.error=type(exc).__name__+': '+str(exc)[:80]
                if conn:conn.close()
                stream=conn=prev=None
                if clock()-self.stamp>2:
                    self.telemetry=dict(fps=0,mbps=0,sample_ms=0,ratio=0)
                    self.broadcast(event(type='status',**self.status()))
                time.sleep(.04 if isinstance(exc,BlockingIOError) else .6)

    def controller(self):
        while True:
            epoch,source,cmd,a,done=self.controls.get()
            with self.lock:
                if epoch!=self.epoch:
                    done.put((409,{'error':'cancelled'}))
                    continue
                self.owner=source
            try:
                if self.demo:self.demo.act(a)
                else:self.link.send(cmd)
                self.broadcast(event(type='touch',source=source,**a))
                done.put((200,{'ok':True,'source':source}))
                time.sleep(a.get('duration',100)/1000)
                if not self.demo and cmd.startswith('GESTURE '):
                    for _ in range(40):
                        if self.link.query('GESTURE_STATUS').startswith('GESTURE active=0 '):break
                        time.sleep(.025)
            except Exception as e:
                self.last_error=self.error=str(e)
                if done.empty():done.put((502,{'error':self.error}))
            finally:self.owner=None

    def panel(self,name,data=None):
        try:return 200,self.link.panel(name,data)
        except ValueError as e:return 409 if isinstance(e,hotd28.Refused) else 400,{'error':str(e)[:200]}
        except (OSError,EOFError) as e:return 502,{'error':str(e)[:200]}

    def post(self,op,data,source):
        if op=='respring':
            if self.mode!='hotd28':return 404,{'error':'needs --mode hotd28'}
            return self.panel(op,data)
        if op=='config':
            if not isinstance(data,dict):raise ValueError('config')
            s=self.settings.copy()
            s.update(step=device.number(data,'step',1,4,s['step']),
                     fps_limit=device.number(data,'fps_limit',5,60,s['fps_limit']),
                     orientation=device.number(data,'orientation',0,270,s['orientation']),
                     delta=data.get('delta',s['delta']))
            if type(s['delta'])!=bool or s['orientation']%90:raise ValueError('config')
            self.settings=s
            self.broadcast(event(type='status',**self.status()))
            return 200,s
        if self.mode!='demo' and clock()-self.stamp>2 and not (op=='key' and isinstance(data,dict) and data.get('key') in ('power','release')) and op!='backlight':
            return 503,{'error':'no current frame'}
        if op=='pinch' and self.single_touch:return 409,{'error':'pinch requires c38'}
        cmd,a=device.command(op,data)
        with self.lock:
            if not cmd:
                self.epoch+=1
                while True:
                    try:self.controls.get_nowait()[-1].put((409,{'error':'cancelled'}))
                    except queue.Empty:break
                return 200,dict(ok=True,active=self.owner)
            done=queue.Queue(1)
            try:self.controls.put_nowait((self.epoch,source,cmd,a,done))
            except queue.Full:return 429,dict(error='queue full')
        return done.get()

class Handler(BaseHTTPRequestHandler):
    def handle(self):
        try:super().handle()
        except (ConnectionError,TimeoutError):pass

    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def valid(self):
        hosts={name+':'+str(self.server.server_port) for name in ('127.0.0.1','localhost')}
        return self.headers.get('Host') in hosts and self.headers.get('Origin') in {None,*('http://'+h for h in hosts)}

    def reply(self,code,obj,mime='application/json'):
        if not isinstance(obj,bytes):obj=json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type',mime)
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(obj)))
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(obj)

    def do_GET(self):
        if not self.valid():return self.reply(403,{})
        path=urlsplit(self.path).path
        if path=='/ws':return self.websocket()
        if path=='/api/status':return self.reply(200,bridge.status())
        if path=='/api/frame.png':
            cache=bridge.cache
            if not cache:return self.reply(503,{'error':'warming up'})
            return self.reply(200,cache[2],'image/png')
        if path=='/api/original.png':
            try:return self.reply(200,bridge.original_png(),'image/png')
            except TimeoutError:return self.reply(504,{})
        if path.startswith('/api/hotd/'):
            if bridge.mode!='hotd28' or path[10:] not in ('ping','telem','crashes','hotlist'):return self.reply(404,{'error':'needs --mode hotd28'})
            return self.reply(*bridge.panel(path[10:]))
        name='index.html' if path=='/' else path[1:]
        types={'index.html':'text/html','style.css':'text/css','app.js':'text/javascript','codec.js':'text/javascript'}
        if name in types:return self.reply(200,(web/name).read_bytes(),types[name]+'; charset=utf-8')
        self.reply(404,{})

    def do_POST(self):
        self.close_connection=True
        if not self.valid() or not self.path.startswith('/api/') or self.headers.get_content_type()!='application/json':
            return self.reply(403,{})
        try:
            n=int(self.headers.get('Content-Length',0))
            if not 1<=n<=2048:raise ValueError('size')
            data=json.loads(self.rfile.read(n))
            src='human' if self.headers.get('X-PDX')=='human' else 'agent'
            self.reply(*bridge.post(self.path[5:],data,src))
        except (ValueError,TypeError,RecursionError) as e:self.reply(400,{'error':str(e)[:100]})

    def websocket(self):
        self.close_connection=True
        key=self.headers.get('Sec-WebSocket-Key','')
        try:valid=len(base64.b64decode(key,validate=True))==16
        except ValueError:valid=False
        if not valid or self.headers.get('Upgrade','').lower()!='websocket' or self.headers.get('Sec-WebSocket-Version')!='13' or 'upgrade' not in self.headers.get('Connection','').lower():
            return self.reply(400,{})
        self.send_response(101)
        self.send_header('Upgrade','websocket')
        self.send_header('Connection','Upgrade')
        digest=hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()
        self.send_header('Sec-WebSocket-Accept',base64.b64encode(digest).decode())
        self.end_headers()
        self.connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        self.connection.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,1048576)
        q=queue.Queue(12)
        def read():
            close=b''
            try:
                while True:
                    a,b=self.rfile.read(2)
                    if not b&128 or a not in (136,137,138) or b&127>125:
                        close=struct.pack('>H',1002)
                        break
                    mask=self.rfile.read(4)
                    p=bytes(v^mask[i%4] for i,v in enumerate(self.rfile.read(b&127)))
                    if a==136:
                        close=p if len(p)!=1 else struct.pack('>H',1002)
                        break
                    if a==137:q.put_nowait(ws_frame(p,10))
            except (ValueError,IndexError,OSError,queue.Full):pass
            finally:
                try:q.put_nowait(ws_frame(close,8))
                except queue.Full:pass
        with bridge.lock:
            bridge.keys=True
            bridge.clients.add(q)
        start(read)
        try:
            self.wfile.write(event(type='status',**bridge.status()))
            ready=False
            while True:
                msg=q.get(timeout=15)
                if msg is None:break
                if msg==('wait',):
                    ready=False
                    with bridge.lock:bridge.keys=True
                    continue
                if isinstance(msg,tuple):
                    seq,step,t,_=msg[0]
                    msg=ws_frame(hotd28.snapshot(t,step,seq) if bridge.mode=='hotd28' else codec.encode(t,step,seq))
                if msg[0]==130 and not ready:
                    if not codec.H.unpack_from(msg,10 if msg[1]==127 else 4 if msg[1]==126 else 2)[5]:continue
                    ready=True
                self.wfile.write(msg)
                if msg[0]==136:break
        except (OSError,queue.Empty):pass
        finally:
            with bridge.lock:bridge.clients.discard(q)
            try:self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:pass

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--mode',choices=('demo','compat','gsc2','hotd28'),default='demo')
    parser.add_argument('--port',type=int,default=8765)
    parser.add_argument('--single-touch',action='store_true',help='reject pinch for pre-c38 firmware')
    parser.add_argument('--hotd-host',default='127.0.0.1',choices=('127.0.0.1',),help='local pdx-hotd test service')
    parser.add_argument('--hotd-port',type=int,help='port of the local test service; without it the phone is used over USB')
    parser.add_argument('--key-file',type=Path,help='32-byte service key')
    parser.add_argument('--auto-key',action='store_true',help='read the service key from the phone over port 27027')
    parser.add_argument('--control-port',type=int,help='local stand-in for port 27027 (tests)')
    args=parser.parse_args()
    if args.port in (27015,27027,27028):parser.error('reserved port')
    link=None
    if args.mode=='hotd28':
        if not args.key_file and not args.auto_key:parser.error('hotd28 needs --auto-key or --key-file')
        if args.control_port and not args.hotd_port:parser.error('--control-port needs --hotd-port')
        link=hotd28.Transport(args.hotd_host,args.hotd_port,args.key_file,args.auto_key,args.control_port)
    elif args.hotd_port or args.key_file or args.auto_key or args.control_port:parser.error('these options need --mode hotd28')
    server=ThreadingHTTPServer(('127.0.0.1',args.port),Handler)
    import sys
    sys.setswitchinterval(.002)
    bridge=Bridge(args.mode,args.single_touch,link)
    print(f'http://127.0.0.1:{server.server_port}  [{args.mode}]',flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
