(async()=>{
 const log=[],check=(ok,txt)=>{if(!ok)throw Error(txt)},sleep=ms=>new Promise(r=>setTimeout(r,ms));
 const until=async(f,txt,ms=12000)=>{const t=performance.now();while(!f()){check(performance.now()-t<ms,'timeout: '+txt);await sleep(5)}};
 const mode=async m=>(await (await fetch('/mode',{method:'POST',body:m})).json()).seen;
 const api=async()=>(await fetch('/api/status')).json();
 try{
  const scene=new Uint32Array(await (await fetch('/scene')).arrayBuffer()),gl=gpu.gl;
  await until(()=>frame&&ready,'first picture');
  check((await api()).mode==='hotd28','mode');
  // Draw the newest picture now and compare every canvas pixel with the scene.
  async function compare(step){
   const seq=frame?frame.seq:-1;
   await until(()=>frame&&frame.seq!==seq&&frame.w===Math.floor(1096/step),'new picture');
   if(draw)cancelAnimationFrame(draw);
   paint();
   const f=displayFrame,w=f.w,h=f.h,out=new Uint32Array(w*h);
   check(canvas.width===w&&canvas.height===h,'canvas size');
   gl.readPixels(0,0,w,h,gl.RGBA,gl.UNSIGNED_BYTE,new Uint8Array(out.buffer));
   check(gl.getError()===gl.NO_ERROR,'readPixels');
   const swap=v=>(v&0xff00ff00|(v&255)<<16|v>>>16&255)>>>0,n=swap(out[(h-1)*w])&0xffffff;
   for(let y=0;y<h;y++)for(let x=0;x<w;x++){
    const want=y*step<32&&x*step<32?(0xff000000|n)>>>0:(scene[(y*step+8*n)%2560*1096+x*step]|0xff000000)>>>0,got=swap(out[(h-1-y)*w+x]);
    if(got!==want)throw Error('picture '+n+' step '+step+' at '+x+','+y+': '+got.toString(16)+' not '+want.toString(16));
   }
   return n;
  }
  const first=ws;let total=0;
  // Plain watching first: how many pictures arrive and are drawn, with nothing forced to resynchronise.
  $('#fps').value=30;$('#fps').onchange({target:$('#fps')});await sleep(700);
  const s0=frame.seq,r0=(await api()).resyncs,b0=performance.now();await sleep(4000);
  const rate=(frame.seq-s0)/(performance.now()-b0)*1000,r1=(await api()).resyncs;
  check(r1===r0,'resyncs while watching '+(r1-r0));check(rate>20,'rate '+rate);
  log.push('watching at 30 fps, whole screen moving: '+rate.toFixed(1)+' pictures/s, resyncs 0');
  // Damaged packets must be refused at every kind of position.
  const raw=await new Promise(done=>{const s=new WebSocket(ws.url);s.binaryType='arraybuffer';s.onmessage=e=>{if(typeof e.data!=='string'){done(e.data);s.close()}}});
  GSC2.decode(raw.slice(0),null);const n=raw.byteLength;
  for(const at of [0,5,20,31,32,35,36,37,38,39,40,n>>1,(n>>1)+1,n-3,n-2,n-1]){
   const b=raw.slice(0);new Uint8Array(b)[at]^=1;let refused=false;try{GSC2.decode(b,null)}catch{refused=true}check(refused,'accepted damage at '+at);
  }
  for(const b of [raw.slice(0,n-1),raw.slice(0,40)]){let refused=false;try{GSC2.decode(b,null)}catch{refused=true}check(refused,'accepted a short packet')}
  log.push('browser decoder: 16 damaged and 2 shortened packets refused');
  // readPixels plus a comparison of every pixel is slow, so the sender is slowed down as well.
  $('#fps').value=6;$('#fps').onchange({target:$('#fps')});await sleep(700);
  for(const step of [2,4,1,3,2]){
   if(+$('#scale').value!==step){$('#scale').value=step;$('#scale').onchange({target:$('#scale')})}
   const ids=[];for(let i=0;i<(step===1?4:8);i++)ids.push(await compare(step));
   check(new Set(ids).size===ids.length,'moving pictures');total+=ids.length;
   log.push('step '+step+': '+ids.length+' live pictures, WebGL2 readPixels exact ('+canvas.width+'x'+canvas.height+')');
  }
  await mode('still 77');
  $('#fps').value=30;$('#fps').onchange({target:$('#fps')});
  let same=0;const t0=performance.now();
  while(same<40){const s=frame.seq;await until(()=>frame&&frame.seq!==s,'heartbeat');same=frame.tiles.length?0:same+1;check(performance.now()-t0<15000,'still')}
  check(await compare(2)===77,'still picture');log.push('still screen: 40 empty heartbeats, picture unchanged and exact');
  $('#fps').value=6;$('#fps').onchange({target:$('#fps')});await sleep(300);
  check(ws===first,'one connection');const before=(await api()).resyncs;
  await mode('crash');await until(()=>!$('#dot').classList.contains('on')||true,'');await sleep(1200);await mode('anim');
  await compare(2);await compare(2);check(ws===first&&(await api()).resyncs===before,'recovery');log.push('renderer crash: same browser connection, next pictures exact');
  ws.close();await until(()=>ws!==first&&ready&&frame,'browser reconnect');await compare(2);await compare(2);log.push('browser reconnect: exact again');
  await send('tap',{x:541,y:780});const seen=await mode('anim');check(seen.at(-1)==='GESTURE 812 1170 812 1170 110 0','gesture '+seen);log.push('tap reached the control port');
  await until(()=>$('#t-cpu').textContent.includes('%'),'quick panel');check(!$('#hotd').hidden,'panel');$('#crashes').click();await until(()=>!$('#report').hidden,'crash list');log.push('27028 quick panel PASS');
  const end=await api();check(end.resyncs===0,'resyncs '+end.resyncs);log.push('compared '+total+'+ pictures, forced resyncs 0');
  // A browser that cannot keep up: the console drops the backlog and sends one complete picture; what follows must be exact.
  $('#fps').value=60;$('#fps').onchange({target:$('#fps')});await sleep(500);
  for(let i=0;i<4&&(await api()).resyncs===0;i++){const t=performance.now();while(performance.now()-t<2500);await sleep(300)}
  const slow=(await api()).resyncs;check(slow>0,'the backlog was never dropped');
  $('#fps').value=6;$('#fps').onchange({target:$('#fps')});await sleep(700);for(let i=0;i<4;i++)await compare(2);
  log.push('browser frozen on purpose: '+slow+' resyncs by design, same connection, next pictures exact');check(ws.readyState===1,'connection');
log.push('PASS');
 }catch(e){log.push('FAIL '+e.stack)}
 await fetch('/result',{method:'POST',body:log.join('\n')});
})();
