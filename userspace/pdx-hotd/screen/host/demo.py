import gzip, math, time
from pathlib import Path
from functools import lru_cache
from codec import tiles,grid

@lru_cache(4)
def image(scene):
    return gzip.decompress(Path(__file__).with_name(scene+'.gz').read_bytes())

@lru_cache(6)
def layer(scene,step,zoom):
    data=image(scene)
    w,h,g=grid(step)
    if step==1 and not zoom:
        raw=data
    else:
        out=bytearray(4*w*h)
        for y in range(h):
            sy=y*step
            if zoom:
                sy=512+sy*3//5
            line=data[sy*4384:(sy+1)*4384]
            for c in range(4):
                if zoom:
                    channel=line[c::4]
                    row=bytes(channel[219+x*step*3//5] for x in range(w))
                else:
                    row=line[c::4*step][:w]
                out[y*w*4+c:(y+1)*w*4:4]=row
        raw=bytes(out)
    return raw,tiles(raw,step)

class Demo:
    def __init__(self):
        self.scene='home'
        self.offset=0
        self.zoom=False
        self.volume=60
        self.level=2047
        self.hud=0
        self.press=0
        self.motion=None

    def act(self,a):
        key=a.get('key')
        if key=='power':
            self.scene='home' if self.scene=='lock' else 'lock'
        elif key in ('home','back','up'):
            self.scene='home'
        elif key=='control':
            self.scene='control'
        elif key in ('vol+','vol-'):
            self.volume=max(0,min(100,self.volume+(10 if key=='vol+' else -10)))
            self.hud=time.monotonic()+1
        elif a['op']=='backlight':
            self.level=a['level']
        elif a['op']=='pinch':
            self.zoom=a['end']>a['start']
        elif a['op']=='tap':
            if a['duration']>=500:
                self.press=time.monotonic()+.9
                self.point=(a['x'],a['y'])
            else:
                self.scene='app' if self.scene=='home' else 'home'
                self.offset=0
        elif a['op']=='swipe':
            dy=a['y2']-a['y']
            if a['y']<200 and dy>300:
                self.scene='control'
            elif (a['y']>2320 or self.scene in ('control','lock')) and dy<0 or a['x']<45 and a['x2']>300:
                self.scene='home'
            else:
                previous=self.offset
                self.offset=max(-12,min(12,self.offset-round(dy/128)))
                self.motion=(time.monotonic(),a['duration']/1000,previous,self.offset)
                if abs(a['x2']-a['x'])>300:
                    self.scene='app' if self.scene=='home' else 'home'
        if key or self.scene=='lock':
            self.zoom=False
            self.offset=0
            self.motion=None

    def render(self,step):
        scene=self.scene
        raw,base=layer(scene,step,self.zoom)
        w,h,g=grid(step)
        t=list(base)
        now=time.monotonic()
        cols=(w+31)//32
        start=math.ceil((260 if scene=='app' else 360)*2/step/32)
        stop=math.floor(2180/step/32)
        motion=self.motion
        shift=round(self.offset*64/step)
        if motion and scene in ('home','app') and self.offset==motion[3]:
            when,duration,previous,target=motion
            f=max(0,1-(now-when)/duration)
            shift=round((target+(previous-target)*f*f)*64/step)
        if shift:
            dy=shift%32
            for row in range(start,stop):
                a=(start+(row-start+shift//32)%(stop-start))*cols
                b=(start+(row-start+shift//32+1)%(stop-start))*cols
                for j in range(cols):
                    off=dy*g[j][2]*4
                    t[row*cols+j]=base[a+j][off:]+base[b+j][:off]
        # Displace wallpaper scan lines in clear bands between the glass layers.
        if not self.zoom and not self.offset and scene in ('home','lock'):
            center=(2000 if scene=='home' else 1440)//step
            radius=max(1,40//step)
            for y in range(center-radius,center+radius):
                f=(y-center)/radius
                shift=round((1-f*f)**2*(15*math.sin(now*3.3+5*f)+12*math.cos(now*1.6+2*f))/step)
                if not shift:continue
                idx=(y//32)*cols
                p=y*w*4
                row=raw[p:p+4*w]
                row=(row[:4]*shift+row[:(w-shift)*4] if shift>0 else row[-shift*4:]+row[-4:]*(-shift))
                for j in range(idx,idx+cols):
                    x,_,dx,_=g[j]
                    if isinstance(t[j],bytes):t[j]=bytearray(t[j])
                    o=y%32*dx*4
                    t[j][o:o+dx*4]=row[x*4:(x+dx)*4]
        if now<self.hud or now<self.press:
            cx,cy=self.point if now<self.press else (65,1180)
            for i,(x,y,dx,dy) in enumerate(g):
                if abs((x+16)*step-cx)<40 and abs((y+16)*step-cy)<230:
                    t[i]=(b'\xff\xff\xff\xff' if (y+16)*step>cy+230-4.6*self.volume else b'\x55\x44\x33\xff')*(dx*dy)
        if self.level!=2047:
            lut=bytes(round(i*(.12+.88*self.level/2047)) for i in range(256))
            return tuple(bytes(b).translate(lut) for b in t)
        return tuple(b if type(b) is bytes else bytes(b) for b in t)
