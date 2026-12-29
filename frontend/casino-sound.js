(() => {
"use strict";
let ctx=null, master=null, muted=false, ticker=null, step=0;
try{muted=localStorage.getItem("blackbox_game_muted")==="1";}catch(_){}
function unlock(){
 if(!ctx){
  const C=window.AudioContext||window.webkitAudioContext;
  if(!C)return;
  try{ctx=new C();master=ctx.createGain();master.gain.value=muted?0:.32;master.connect(ctx.destination);}catch(_){return;}
 }
 if(ctx.state!=="running")ctx.resume().catch(()=>{});
}
document.addEventListener("pointerdown",unlock,{capture:true,passive:true});
document.addEventListener("touchend",unlock,{capture:true,passive:true});
document.addEventListener("keydown",unlock,{capture:true});
function tone(freq,dur=.12,type="sine",vol=.3,delay=0,end=0){
 if(muted||!ctx||ctx.state!=="running")return;
 const t=ctx.currentTime+delay,o=ctx.createOscillator(),g=ctx.createGain();
 o.type=type;o.frequency.setValueAtTime(freq,t);
 if(end)o.frequency.exponentialRampToValueAtTime(end,t+dur);
 g.gain.setValueAtTime(.0001,t);g.gain.exponentialRampToValueAtTime(vol,t+.005);g.gain.exponentialRampToValueAtTime(.0001,t+dur);
 o.connect(g);g.connect(master);o.start(t);o.stop(t+dur+.02);
}
function noise(dur=.18,vol=.3,freq=1800){
 if(muted||!ctx||ctx.state!=="running")return;
 const t=ctx.currentTime,b=ctx.createBuffer(1,Math.ceil(ctx.sampleRate*dur),ctx.sampleRate),d=b.getChannelData(0);
 for(let i=0;i<d.length;i++)d[i]=(Math.random()*2-1)*Math.sin(Math.PI*i/d.length);
 const s=ctx.createBufferSource(),f=ctx.createBiquadFilter(),g=ctx.createGain();
 s.buffer=b;f.type="bandpass";f.frequency.setValueAtTime(freq,t);f.frequency.exponentialRampToValueAtTime(freq*.45,t+dur);g.gain.value=vol;
 s.connect(f);f.connect(g);g.connect(master);s.start(t);
}
function stop(){clearInterval(ticker);ticker=null;}
const api={
 unlock,
 spin(){stop();tone(900,.025,"square",.07);ticker=setInterval(()=>tone(step++%2?1050:780,.025,"square",.065),85);},
 stop,
 reel(){tone(170,.13,"triangle",.6,0,65);noise(.07,.35,700);},
 win(big){
  [1568,2093,2637,2093,3136].forEach((f,i)=>{tone(f,.22,"sine",.22,i*.075);tone(f*1.5,.12,"triangle",.07,i*.075);});
  if(big)[523,659,784,1047,784,1047,1319].forEach((f,i)=>{tone(f,i===6?.65:.2,"sawtooth",.09,.15+i*.12);tone(f/2,.25,"triangle",.2,.15+i*.12);});
 },
 card(){noise(.16,.65,3200);},
 chip(){tone(1800,.045,"triangle",.22,0,1100);tone(2600,.06,"sine",.18,.035);noise(.035,.25,3000);},
 lose(){tone(260,.22,"triangle",.2,0,180);tone(180,.3,"triangle",.18,.16,120);},
 push(){tone(440,.15,"sine",.18);tone(440,.18,"sine",.15,.12);}
};
window.CasinoSound=api;
function mount(){
 const target=document.querySelector("header");if(!target)return;
 const b=document.createElement("button");b.type="button";b.className="sound-toggle";
 b.style.cssText="flex:none;width:38px;height:38px;border-radius:50%;border:1px solid #ffffff40;background:#0006;color:#fff;font-size:18px;cursor:pointer;padding:0;";
 function sync(){b.textContent=muted?"🔇":"🔊";b.setAttribute("aria-label",muted?"Включить звук":"Выключить звук");b.setAttribute("aria-pressed",String(!muted));}
 b.addEventListener("click",()=>{unlock();muted=!muted;try{localStorage.setItem("blackbox_game_muted",muted?"1":"0");}catch(_){}if(master)master.gain.value=muted?0:.32;sync();if(!muted)api.chip();});
 window.addEventListener("storage",e=>{if(e.key==="blackbox_game_muted"){muted=e.newValue==="1";if(master)master.gain.value=muted?0:.32;sync();}});
 sync();target.appendChild(b);
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",mount);else mount();
window.addEventListener("pagehide",stop);
})();