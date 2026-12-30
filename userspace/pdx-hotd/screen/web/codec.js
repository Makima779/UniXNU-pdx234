'use strict';
const GSC2=(()=>{
 const table=Uint32Array.from({length:256},(_,x)=>{
   for(let i=0;i<8;i++)x=(x>>>1)^((x&1)?0xedb88320:0);
   return x>>>0;
 });
 // table applied one, two and three bytes further on: four bytes per step
 const t1=table.map(x=>(x>>>8)^table[x&255]),t2=t1.map(x=>(x>>>8)^table[x&255]),t3=t2.map(x=>(x>>>8)^table[x&255]);
 const little=new Uint8Array(Uint32Array.of(1).buffer)[0]===1;
 function check(b){if(!b)throw Error("无效 GSC2 帧")}
 function decode(buf,base){
   const b=new Uint8Array(buf),v=new DataView(buf);
   const u=i=>v.getUint32(i,true),s=i=>v.getUint16(i,true);
   check(b.length>=36 && u(0)===0x32435347);
   const seq=u(4),w=s(8),h=s(10),step=s(12),key=s(14),count=u(20);
   const nx=Math.ceil(w/32),nt=nx*Math.ceil(h/32);
   check(step>=1&&step<=4&&w===Math.floor(1096/step)&&h===Math.floor(2560/step));
   check(u(24)===w*h*4&&count<=nt&&key<=1&&u(28)===b.length-36&&u(28)<=u(24)+4*nt);
   check(key?count===nt:base&&step===base.step&&seq===((base.seq+1)>>>0));
   let crc=-1;
   for(let j=0;j<32;j++)crc=(crc>>>8)^table[(crc^b[j])&255];
   let from=36;
   if(little){
     const w4=new Uint32Array(buf,36,(b.length-36)>>>2),n4=w4.length;
     for(let j=0;j<n4;j++){const x=crc^w4[j];crc=t3[x&255]^t2[x>>>8&255]^t1[x>>>16&255]^table[x>>>24]}
     from+=4*n4;
   }
   for(let j=from;j<b.length;j++)crc=(crc>>>8)^table[(crc^b[j])&255];
   check((~crc>>>0)===u(32));
   const tiles=[];
   let i=36,last=-1;
   for(let j=0;j<count;j++){
     check(i+4<=b.length);
     const t=s(i),m=s(i+2),end=i+4+m;
     i+=4;
     check(t>last&&t<nt&&end<=b.length);last=t;
     const x=t%nx*32,y=Math.floor(t/nx)*32,dx=Math.min(32,w-x),dy=Math.min(32,h-y),n=dx*dy*4;
     check(m>=4&&m<=n);
     let pixels;
     if(m===n)pixels=b.subarray(i,end);
     else {
       pixels=new Uint8Array(n);
       const words=new Uint32Array(pixels.buffer);
       if(m===4)words.fill(u(i));
       else {
         let k=0;
         while(i<end){
           const a=b[i++],run=1+(a&127),size=a&128?4:run*4;
           check(i+size<=end&&k+run<=words.length);
           // most runs are only a few pixels long: plain loops beat fill() and set()
           if(a&128){const x=u(i);for(let q=k,z=k+run;q<z;q++)words[q]=x}
           else for(let q=4*k,z=q+size,p=i;q<z;)pixels[q++]=b[p++];
           i+=size;k+=run;
         }
         check(k===words.length);
       }
     }
     tiles.push({x,y,dx,dy,pixels});i=end;
   }
   check(i===b.length);
   return {seq,w,h,step,key,tiles}
 }
 return {decode}
})();
if(typeof module!=='undefined')module.exports=GSC2;
