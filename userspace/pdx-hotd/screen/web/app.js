'use strict';
const $=s=>document.querySelector(s),canvas=$('canvas'),phone=$('#phone'),view=$('#viewport');
const paths={
 camera:'M3 7H6L8 4H16L18 7H21Q22 7 22 9V18Q22 20 20 20H4Q2 20 2 18V9Q2 7 3 7ZM16 13A4 4 0 1 1 8 13A4 4 0 1 1 16 13',
 rotate:'M3 9V4M3 9H8M3 9Q5 2 14 3Q20 4 21 10M6 13L15 10L18 19L9 22Z',
 full:'M3 9V3H9M15 3H21V9M21 15V21H15M9 21H3V15',
 sun:'M17 12A5 5 0 1 1 7 12A5 5 0 1 1 17 12M12 1V4M1 12H4M20 12H23M12 20V23M4 4L6 6M18 18L20 20M4 20L6 18M18 6L20 4',
 side:'M4 4H20Q22 4 22 6V18Q22 20 20 20H4Q2 20 2 18V6Q2 4 4 4ZM15 4V20',
 back:'M15 5L8 12L15 19',home:'M20 12A8 8 0 1 1 4 12A8 8 0 1 1 20 12',
 up:'M5 21H19M12 16V3M6 9L12 3L18 9',
 minus:'M3 9H7L12 5V19L7 15H3ZM16 12H22',plus:'M3 9H7L12 5V19L7 15H3ZM16 12H22M19 9V15',
 power:'M12 2V11M6 5A9 9 0 1 0 18 5',
 display:'M4 4H20Q22 4 22 6V15Q22 17 20 17H4Q2 17 2 15V6Q2 4 4 4ZM12 17V21M8 21H16',
 mouse:'M5 10Q5 2 12 2Q19 2 19 10V14Q19 22 12 22Q5 22 5 14ZM12 6V10',
 down:'M4 4H20M12 8V21M6 15L12 21L18 15',release:'M4 10A8.5 8.5 0 1 1 5 17M4 4V10H10',
 link:'M10 14Q7 11 11 7L14 4A4.3 4.3 0 0 1 20 10L17 13M14 10Q17 13 13 17L10 20A4.3 4.3 0 0 1 4 14L7 11',
 pause:'M8 5V19M16 5V19',play:'M6 4L20 12L6 20Z',save:'M12 2V15M7 10L12 15L17 10M3 15V21H21V15'
};
function icon(el,name){
 el.insertAdjacentHTML('afterbegin','<svg aria-hidden="true" viewBox="0 0 24 24"><path d="'+paths[name]+'"/></svg>');
}
document.querySelectorAll('[data-icon]').forEach(el=>icon(el,el.dataset.icon));
let timer;
function note(msg,delay=1900){
 clearTimeout(timer);$('#notice').textContent=msg;$('#notice').style.opacity=1;
 if(delay)timer=setTimeout(()=>$('#notice').style.opacity=0,delay);
}
function renderer(el){
 const gl=el.getContext('webgl2',{alpha:false,antialias:false,depth:false,preserveDrawingBuffer:true});
 if(!gl){note('需要启用 WebGL2',0);throw Error('WebGL2')}
 const prog=gl.createProgram();
 function shader(type,src){
   const sh=gl.createShader(type);gl.shaderSource(sh,'#version 300 es\n'+src);gl.compileShader(sh);
   if(!gl.getShaderParameter(sh,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(sh));
   gl.attachShader(prog,sh);
 }
 shader(gl.VERTEX_SHADER,'out vec2 uv;void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);uv=vec2(p.x,1.-p.y);gl_Position=vec4(2.*p-1.,0.,1.);}');
 shader(gl.FRAGMENT_SHADER,'precision highp float;uniform sampler2D tex;in vec2 uv;out vec4 color;void main(){color=vec4(texture(tex,uv).bgr,1.);}');
 gl.linkProgram(prog);
 if(!gl.getProgramParameter(prog,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(prog));
 gl.useProgram(prog);gl.bindTexture(gl.TEXTURE_2D,gl.createTexture());
 for(const p of [gl.TEXTURE_MAG_FILTER,gl.TEXTURE_MIN_FILTER])gl.texParameteri(gl.TEXTURE_2D,p,gl.NEAREST);
 let bounds=null;
 return {
  upload(f){
   if(f.key){
    if(el.width!==f.w||el.height!==f.h){el.width=f.w;el.height=f.h}gl.viewport(0,0,f.w,f.h);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA8,f.w,f.h,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
   }
   const list=Array.from(f.tiles).sort((a,b)=>a.y-b.y||a.x-b.x);
   if(!list.length)return;
   const from=list[0].y,to=list.at(-1).y+list.at(-1).dy;
   bounds=[f.h-to,to-from];
   for(let i=0;i<list.length;){
     const t=list[i];let j=i+1,w=t.dx;
     while(j<list.length&&list[j].y===t.y&&list[j].x===t.x+w)w+=list[j++].dx;
     let bytes=t.pixels;
     if(j>i+1){
       bytes=new Uint8Array(w*t.dy*4);
       for(let k=i;k<j;k++){
         const part=list[k];
         for(let y=0;y<t.dy;y++)bytes.set(part.pixels.subarray(y*part.dx*4,(y+1)*part.dx*4),4*(y*w+part.x-t.x));
       }
     }
     gl.texSubImage2D(gl.TEXTURE_2D,0,t.x,t.y,w,t.dy,gl.RGBA,gl.UNSIGNED_BYTE,bytes);
     i=j;
   }
  },
  draw(){
   if(bounds&&bounds[1]<el.height){
    gl.enable(gl.SCISSOR_TEST);
    gl.scissor(0,bounds[0],el.width,bounds[1]);
   }
   gl.drawArrays(gl.TRIANGLES,0,3);
   gl.disable(gl.SCISSOR_TEST);bounds=null;
  },gl
 };
}
let rotation=0,paused=false,ws,frame,draw=0,drag,wheel=0,wTimer,ready=false;
const gpu=renderer(canvas);
const pending=new Map();
let reset=false,displayFrame=null;
function paint(){
 draw=0;
 if(!displayFrame)return;
 const f=displayFrame;
 gpu.upload({...f,key:reset,tiles:pending.values()});
 if(reset)layout();
 pending.clear();reset=false;
 gpu.draw();
}
function layout(){
 const swap=rotation%180!==0,w=canvas.width,h=canvas.height,W=view.clientWidth,H=view.clientHeight;
 const a=(W-48)/(swap?h:w),b=(H-48)/(swap?w:h);
 const scale=Math.max(.01,[Math.min(a,b),1,Math.max(W/(swap?h:w),H/(swap?w:h))][$('#fit').selectedIndex]);
 Object.assign(phone.style,{width:w*scale+'px',height:h*scale+'px',left:(Math.max(W,(swap?h:w)*scale)-w*scale)/2+'px',
 top:(Math.max(H,(swap?w:h)*scale)-h*scale)/2+'px',transform:'rotate('+rotation+'deg)'});
}
new ResizeObserver(layout).observe(view);
async function send(op,data={}){
 try{
  const r=await fetch('/api/'+op,{method:'POST',headers:{'Content-Type':'application/json','X-PDX':'human'},body:JSON.stringify(data)});
  if(!r.ok)throw Error((await r.json()).error||r.status);
 }catch(e){note('请求失败 · '+e.message)}
}
function input(op,data){
 if(!$('#control').checked||paused||!ready){note('请先连接、恢复画面并打开反控');return}
 send(op,data);
}
function status(s){
 ready=s.connected;
 $('#dot').classList.toggle('on',ready&&!paused);
 $('#info').textContent='·  '+s.width+' × '+s.height+'  ·  '+(paused?'已暂停':ready?Math.round(s.fps)+' fps':'等待画面');
 $('#mode').textContent=({demo:'DEMO',compat:'SHOT27',gsc2:'GSC2',hotd28:'HOTD28'})[s.mode]+' · WebGL2';
 $('#rate').textContent=s.mbps.toFixed(2)+' MB/s';
 $('#sample').textContent=s.sample_ms.toFixed(2)+' ms';
 $('#ratio').textContent=s.ratio.toFixed(1)+'×';
 $('#scale').value=s.step;$('#delta').checked=s.delta;
 if(!$('#fps').matches(':active')){$('#fps').value=s.fps_limit;$('#fpsText').value=s.fps_limit+' fps'}
 rotation=s.orientation;layout();
 if(s.error)note(s.error);
 if(s.mode==='hotd28'&&$('#hotd').hidden){$('#hotd').hidden=false;telemetry()}
}
function spot(x,y,agent=false){
 if(!$('#touch').checked)return;
 const el=document.createElement('i');
 el.style.cssText='left:'+100*x/1096+'%;top:'+100*y/2560+'%;--c:'+(agent?'#ff941c':'#0983ff');
 $('#spots').append(el);setTimeout(()=>el.remove(),650);
}
function touches(a){
 if(a.source!=='agent'&&!a.key)return;
 if(a.x===undefined){if(a.source==='agent')note('Agent · '+(a.key||'亮度'));return}
 const begin=performance.now();
 function step(now){
  const f=Math.min(1,(now-begin)/a.duration),x=a.x+(a.x2-a.x)*f,y=a.y+(a.y2-a.y)*f;
  spot(x,y,a.source==='agent');if(a.op==='pinch')spot(1096-x,y,true);
  if(f<1&&a.op!=='tap')setTimeout(()=>requestAnimationFrame(step),48);
 }
 step(begin);
}
function connect(){
 if(paused)return;
 const sock=ws=new WebSocket('ws://'+location.host+'/ws');sock.binaryType='arraybuffer';frame=null;
 sock.onmessage=e=>{
  if(sock!==ws||paused)return;
  if(typeof e.data==='string'){
   const a=JSON.parse(e.data);if(a.type==='status')status(a);else touches(a);return;
  }
  try{
   frame=GSC2.decode(e.data,frame);
   if(frame.key){pending.clear();reset=true}
   displayFrame=frame;
   for(const t of frame.tiles)pending.set(t.y*1096+t.x,t);
   if(!draw&&(pending.size||reset))draw=requestAnimationFrame(paint);
  }catch(err){note(err.message);sock.close()}
 };
 sock.onclose=()=>{
  if(sock!==ws||paused)return;
  ready=false;$('#dot').classList.remove('on');$('#info').textContent='连接中断 · 重连中';
  setTimeout(()=>{if(ws===sock)connect()},800);
 };
}
canvas.onwebglcontextlost=e=>{e.preventDefault();ws.close()};
canvas.onwebglcontextrestored=()=>location.reload();
function point(e){
 const r=canvas.getBoundingClientRect(),u=(e.clientX-r.x)/r.width,v=(e.clientY-r.y)/r.height;
 const [x,y]=[[u,v],[v,1-u],[1-u,1-v],[1-v,u]][rotation/90];
 return {x:Math.max(0,Math.min(1095,Math.floor(x*1096))),y:Math.max(0,Math.min(2559,Math.floor(y*2560)))};
}
canvas.onpointerdown=e=>{
 if(e.button||!$('#control').checked||paused||!ready)return;
 canvas.setPointerCapture(e.pointerId);drag={...point(e),at:performance.now(),id:e.pointerId};spot(drag.x,drag.y);
};
canvas.onpointermove=e=>{if(drag&&e.pointerId===drag.id){const p=point(e);spot(p.x,p.y)}};
canvas.onpointercancel=()=>drag=null;
canvas.onpointerup=e=>{
 if(!drag||e.pointerId!==drag.id)return;
 const {x,y,at}=drag,p=point(e),duration=Math.min(5000,Math.max(100,Math.round(performance.now()-at)));
 drag=null;
 if(Math.hypot(x-p.x,y-p.y)<16)input('tap',{x,y,duration});
 else input('swipe',{x,y,x2:p.x,y2:p.y,duration:Math.max(150,duration)});
};
canvas.addEventListener('wheel',e=>{
 if(!$('#control').checked||paused)return;
 e.preventDefault();
 const pinch=e.altKey||e.ctrlKey;
 if(!pinch&&!$('#smooth').checked)return;
 wheel+=e.deltaY*(e.deltaMode===1?16:1);
 clearTimeout(wTimer);
 wTimer=setTimeout(()=>{
  const dist=Math.sign(wheel)*Math.min(900,Math.max(200,Math.abs(wheel)*3));wheel=0;
  if(pinch){
   const start=dist>0?290:110,end=400-start;
   spot(548+start,1133);spot(548-start,1133);input('pinch',{start,end});return;
  }
  const [dx,dy]=[[0,-dist],[-dist,0],[0,dist],[dist,0]][rotation/90].map(Math.round);
  const x=548-Math.round(dx/2),y=1280-Math.round(dy/2);
  spot(x,y);input('swipe',{x,y,x2:x+dx,y2:y+dy,duration:280});
 },75);
},{passive:false});
function release(){drag=null;wheel=0;clearTimeout(wTimer);send('key',{key:'release'});$('#spots').replaceChildren()}
document.querySelectorAll('[data-key]').forEach(el=>el.onclick=()=>{
 const key=el.dataset.key;if(key==='release'){release();note('已清空等待队列');return}
 input('key',{key});
});
$('#control').onchange=()=>{if(!$('#control').checked)release()};
$('#fold').onclick=()=>{$('aside').hidden=!$('aside').hidden};
$('aside').hidden=innerWidth<=800;
$('#fit').onchange=layout;
$('#light').onclick=()=>$('#popup').hidden=!$('#popup').hidden;
document.addEventListener('pointerdown',e=>{if(!e.target.closest('#light,#popup'))$('#popup').hidden=true});
$('#bl').oninput=e=>$('#level').value=e.target.value;
$('#bl').onchange=e=>input('backlight',{level:+e.target.value});
$('#rotate').onclick=()=>{rotation=(rotation+90)%360;layout();send('config',{orientation:rotation})};
$('#full').onclick=()=>document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen();
$('#scale').onchange=e=>send('config',{step:+e.target.value});
$('#delta').onchange=e=>send('config',{delta:e.target.checked});
$('#fps').oninput=e=>$('#fpsText').value=e.target.value+' fps';
$('#fps').onchange=e=>send('config',{fps_limit:+e.target.value});
function save(url){
 const a=document.createElement('a');a.download='PDX234-'+Date.now()+'.png';a.href=url;a.click();
}
$('#shot').onclick=()=>{if(frame){if(draw)cancelAnimationFrame(draw);paint();save(canvas.toDataURL())}};
$('#original').onclick=async()=>{
 try{
  const res=await fetch('/api/original.png');
  if(!res.ok)throw Error(res.status);
  const url=URL.createObjectURL(await res.blob());
  save(url);setTimeout(()=>URL.revokeObjectURL(url),3000);
 }catch(e){note('导出失败 · '+e.message)}
};
$('#pause').onclick=()=>{
 paused=!paused;
 $('#pause').textContent=paused?'恢复画面':'暂停画面';icon($('#pause'),paused?'play':'pause');
 if(paused){ws.close();drag=null;$('#dot').classList.remove('on');$('#info').textContent='· 已暂停'}
 else connect();
};
// 27028 quick panel. Hidden in every other mode; refreshes only while the page is visible.
const mib=n=>n>=2**30?(n/2**30).toFixed(1)+' GiB':Math.round(n/2**20)+' MiB';
async function panel(name,body){
 const r=await fetch('/api/'+(body?name:'hotd/'+name),body?{method:'POST',headers:{'Content-Type':'application/json','X-PDX':'human'},body:JSON.stringify(body)}:{});
 const a=await r.json();if(!r.ok)throw Error(a.error||r.status);return a;
}
async function telemetry(){
 try{
  if(!document.hidden&&!paused){
   const t=await panel('telem'),m=t.memory||{};
   $('#t-cpu').textContent=t.cpu?(100-t.cpu.idle).toFixed(0)+'% · '+t.loadavg[0].toFixed(2):'—';
   $('#t-mem').textContent=mib(m.free||0)+' / '+mib(m.total||0);
   $('#t-disk').textContent=t.disk?mib(t.disk.available):'—';
   $('#t-crash').textContent=t.crashes.last_24h+' / '+t.crashes.total;
   $('#t-hot').textContent=t.hotload.enabled?t.hotload.used+' / '+t.hotload.slots:'内核未启用';
  }
 }catch(e){$('#t-cpu').textContent='—'}
 setTimeout(telemetry,3000);
}
$('#crashes').onclick=async()=>{
 try{
  const a=await panel('crashes');
  $('#report').textContent=a.rows.map(r=>new Date(r.mtime*1000).toLocaleString('zh-CN',{hour12:false})+'  '+r.name).join('\n')||'没有崩溃报告';
  $('#report').hidden=false;
 }catch(e){note('读取失败 · '+e.message)}
};
$('#respring').onclick=async()=>{
 if(!confirm('重启 SpringBoard？正在运行的界面会退出。'))return;
 note('正在重启 SpringBoard…',0);
 try{const r=await panel('respring',{confirm:true});note(r.new_pid?'SpringBoard 已重启（PID '+r.new_pid+'）':'SpringBoard 未在时限内重新出现')}
 catch(e){note('重启失败 · '+e.message)}
};
connect();
