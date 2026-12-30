"""GSC2 LE. Immutable tuples of packed BGRA tiles allow cheap snapshots."""
import functools, struct, zlib

H = struct.Struct('<4sI4H5I')
R = struct.Struct('<HH')

@functools.lru_cache(4)
def grid(step):
    if step not in (1,2,3,4):
        raise ValueError("step")
    w,h = 1096//step,2560//step
    return w,h,[(x,y,min(32,w-x),min(32,h-y)) for y in range(0,h,32) for x in range(0,w,32)]

def tiles(data,step):
    w,h,g=grid(step)
    if len(data)!=4*w*h:
        raise ValueError("size")
    return tuple(b''.join(data[p:p+4*dx] for p in range((y*w+x)*4,((y+dy)*w+x)*4,w*4)) for x,y,dx,dy in g)

def flatten(t,step):
    w,h,g=grid(step)
    cols=(w+31)//32
    return b''.join(b''.join(t[j][r*4*g[j][2]:(r+1)*4*g[j][2]] for j in range(i,i+cols))
                    for i in range(0,len(g),cols) for r in range(g[i][3]))

def png(data,w,h):
    rgba=bytearray(data)
    rgba[0::4],rgba[2::4]=rgba[2::4],rgba[0::4]
    rgba[3::4]=b'\xff'*(w*h)
    rows=b''.join(b'\0'+rgba[q:q+4*w] for q in range(0,len(data),4*w))
    def chunk(k,b):
        return struct.pack('>I',len(b))+k+b+struct.pack('>I',zlib.crc32(b,zlib.crc32(k)))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(rows,1))+chunk(b'IEND',b'')

def encode(t,step,seq,prev=None,us=0):
    w,h,g=grid(step)
    records=[]
    for i,b in enumerate(t):
        if prev is not None and b==prev[i]:
            continue
        if b==b[:4]*(len(b)//4):
            b=b[:4]
        records.extend((R.pack(i,len(b)),b))
    body=b''.join(records)
    head=H.pack(b'GSC2',seq,w,h,step,int(prev is None),us,len(records)//2,w*h*4,len(body),0)[:32]
    return head+struct.pack('<I',zlib.crc32(body,zlib.crc32(head)))+body

def header(p):
    if len(p)<36:
        raise ValueError('truncated')
    magic,seq,w,h,step,key,us,count,raw,n,crc=H.unpack_from(p)
    a,b,g=grid(step)
    if (magic,w,h,raw)!=(b'GSC2',a,b,4*a*b) or key>1 or count>len(g) or (key and count!=len(g)) or n>raw+len(g)*4:
        raise ValueError('header')
    return seq,step,key,us,count,n,crc

def decode(p,base=None):
    seq,step,key,us,count,n,crc=header(p)
    if n+36!=len(p) or crc!=zlib.crc32(memoryview(p)[36:],zlib.crc32(p[:32])):
        raise ValueError('CRC/size')
    if not key and (not base or (base[0]+1)&0xffffffff!=seq or base[1]!=step):
        raise ValueError('gap')
    g=grid(step)[2]
    t=[None]*len(g) if key else list(base[2])
    k=36
    last=-1
    for _ in range(count):
        if k+4>len(p):
            raise ValueError('short tile')
        i,m=R.unpack_from(p,k)
        k+=4
        if not last<i<len(g) or k+m>len(p):
            raise ValueError('index')
        last=i
        size=g[i][2]*g[i][3]*4
        b=p[k:k+m]
        k+=m
        if m==4:
            b=b*(size//4)
        elif m!=size:
            if not 4<m<size:
                raise ValueError('length')
            a=bytearray()
            j=0
            while j<m:
                tag=b[j]
                j+=1
                run=(tag&127)+1
                z=4 if tag&128 else run*4
                if j+z>m or len(a)+run*4>size:
                    raise ValueError('run')
                a.extend(b[j:j+z]*(run if tag&128 else 1))
                j+=z
            if len(a)!=size:
                raise ValueError('pixels')
            b=bytes(a)
        t[i]=b
    if k!=len(p):
        raise ValueError('trailing')
    return seq,step,tuple(t)

class PngCache:
    """Independent deflate blocks for 32-row strips. Reuse unchanged strips."""
    def __init__(self):
        self.parts={}
    def render(self,t,step):
        w,h,g=grid(step)
        cols=(w+31)//32
        out=[b'\x78\x01']
        a,b=1,0
        for i in range(0,len(t),cols):
            row=t[i:i+cols]
            old=self.parts.get((step,i))
            if not old or old[0]!=row:
                dy=g[i][3]
                buf=bytearray(b''.join(t[j][r*g[j][2]*4:(r+1)*g[j][2]*4]
                                      for r in range(dy) for j in range(i,i+cols)))
                buf[0::4],buf[2::4]=buf[2::4],buf[0::4]
                buf[3::4]=b'\xff'*(w*dy)
                data=b''.join(b'\0'+buf[k:k+4*w] for k in range(0,len(buf),4*w))
                enc=zlib.compressobj(1,wbits=-15)
                old=(row,enc.compress(data)+enc.flush(zlib.Z_FULL_FLUSH),zlib.adler32(data),len(data))
                self.parts[step,i]=old
            _,chunk,ad,n=old
            out.append(chunk)
            b=(b+(ad>>16)+(a-1)*n)%65521
            a=(a+(ad&65535)-1)%65521
        out.append(b'\x03\x00'+struct.pack('>I',(b<<16)|a))
        def block(k,data):
            return struct.pack('>I',len(data))+k+data+struct.pack('>I',zlib.crc32(data,zlib.crc32(k)))
        return b'\x89PNG\r\n\x1a\n'+block(b'IHDR',struct.pack('>IIBBBBB',w,h,8,6,0,0,0))+block(b'IDAT',b''.join(out))+block(b'IEND',b'')
