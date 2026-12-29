(() => {
"use strict";
const $=id=>document.getElementById(id), KEY="blackbox_game_balance_v1";
const S=window.CasinoSound, reduced=matchMedia("(prefers-reduced-motion: reduce)");
const fmt=n=>n.toLocaleString("ru-RU");
let memory=1000,bet=0,phase="betting",busy=false,player=[],dealer=[],shoe=[],chips=[],ready=false,leaving=false;
function random(n){const a=new Uint32Array(1),lim=4294967296-4294967296%n;do{crypto.getRandomValues(a);}while(a[0]>=lim);return a[0]%n;}
function balance(){try{const r=localStorage.getItem(KEY);if(r!==null){const v=Number(r);if(Number.isSafeInteger(v)&&v>=0)memory=v;}}catch(_){}return memory;}
function save(v){memory=v;try{localStorage.setItem(KEY,String(v));}catch(_){}}
async function change(fn){const run=()=>{const v=fn(balance());if(v!==null)save(v);return v;};return navigator.locks&&navigator.locks.request?navigator.locks.request(KEY,run):run();}
const wait=ms=>new Promise(r=>setTimeout(r,reduced.matches?0:ms));
function value(c){return c.r===1?11:Math.min(c.r,10);}
function score(h){let n=h.reduce((a,c)=>a+value(c),0),aces=h.filter(c=>c.r===1).length;while(n>21&&aces){n-=10;aces--;}return n;}
const natural=h=>h.length===2&&score(h)===21;
function shuffle(){shoe=[];for(let d=0;d<6;d++)for(let s=0;s<4;s++)for(let r=1;r<=13;r++)shoe.push({r,s});for(let i=shoe.length-1;i>0;i--){const j=random(i+1);[shoe[i],shoe[j]]=[shoe[j],shoe[i]];}}
function draw(){if(!shoe.length)shuffle();return shoe.pop();}
function banner(text,type=""){$("banner").textContent=text;$("banner").className="banner "+type;}
const colors={10:"#2563eb",50:"#dc2626",100:"#15803d",500:"#7c3aed"};
function render(){
 const b=balance(),idle=phase==="betting"||phase==="done";
 $("balance").textContent=fmt(b);$("bet").textContent=fmt(bet);
 $("stack").innerHTML=chips.slice(-7).map((c,i)=>'<i style="bottom:'+i*4+'px;--chip:'+c+'"></i>').join("");
 document.querySelectorAll(".chip[data-v]").forEach(el=>el.disabled=busy||!idle||b<1||(phase!=="done"&&bet>=b));
 $("allin").disabled=busy||!idle||b<1;
 $("clear").disabled=busy||!idle||!bet;
 $("refill").hidden=!(b<100&&idle);
 $("refill").disabled=busy;
 $("back").setAttribute("aria-disabled",String(!idle||busy));
 let a="";
 if(idle)a='<button class="primary" data-a="deal" '+(!busy&&bet>=1&&bet<=b?'':'disabled')+'>'+(phase==="done"?"Играть ещё":"Сдать карты")+'</button>';
 else a='<button class="hit" data-a="hit" '+(!busy&&phase==="playing"?"":"disabled")+'>Ещё</button><button class="stand" data-a="stand" '+(!busy&&phase==="playing"?"":"disabled")+'>Хватит</button><button data-a="double" '+(!busy&&phase==="playing"&&player.length===2&&b>=bet?"":"disabled")+'>Удвоить</button>';
 $("actions").innerHTML=a;
}
function scores(reveal=false){
 $("player-score").textContent=player.length?score(player):"—";
 $("dealer-score").textContent=dealer.length?(reveal?score(dealer):score(dealer.slice(0,1))+(dealer.length>1?" + ?":"")):"—";
}
function addCard(who,c,hidden=false){
 const box=$(who),el=document.createElement("div"),suits=["♠","♥","♦","♣"];
 const rank={1:"A",11:"J",12:"Q",13:"K"}[c.r]||String(c.r),suit=suits[c.s];
 el.className="card";
 el.innerHTML='<div class="inner"><div class="face front'+((c.s===1||c.s===2)?' red':'')+(c.r>=11?' court':'')+'"><span class="corner">'+rank+'<small>'+suit+'</small></span><span class="pip">'+(c.r>=11?rank:suit)+'</span></div><div class="face backface"><span>♠</span></div></div>';
 el.setAttribute("aria-label",hidden?"Закрытая карта":rank+suit);
 box.appendChild(el);
 // Overlap cards to keep long hands inside the table.
 const n=box.children.length,w=el.offsetWidth,available=box.parentElement.clientWidth-12;
 box.classList.remove("many");
 Array.from(box.children).forEach((x,i)=>x.style.marginLeft=i?Math.min(12,(available-w)/(n-1))+"px":"0");
 const from=$("shoe").getBoundingClientRect(),to=el.getBoundingClientRect();
 el.style.setProperty("--sx",(from.left-to.left)+"px");el.style.setProperty("--sy",(from.top-to.top)+"px");
 S.card();
 if(!hidden)setTimeout(()=>{void el.offsetWidth;el.classList.add("up");},reduced.matches?0:120);
}
function reveal(){const el=$("dealer").children[1];if(el){el.classList.add("up");const c=dealer[1];if(c)el.setAttribute("aria-label",String(c.r));}scores(true);}
function dealerPlaySync(){while(score(dealer)<17)dealer.push(draw());}
function outcome(){
 const p=score(player),d=score(dealer);
 if(p>21)return {pay:0,type:"lose",text:"Перебор! Вы проиграли"};
 if(natural(player)&&natural(dealer))return {pay:bet,type:"push",text:"Ничья — ставка возвращена"};
 if(natural(player))return {pay:bet+Math.round(bet*1.5),type:"bj",text:"БЛЭКДЖЕК! +"+fmt(Math.round(bet*1.5))};
 if(natural(dealer))return {pay:0,type:"lose",text:"Блэкджек у дилера"};
 if(d>21||p>d)return {pay:bet*2,type:"win",text:"ВЫИГРЫШ +"+fmt(bet)};
 if(p===d)return {pay:bet,type:"push",text:"Ничья — ставка возвращена"};
 return {pay:0,type:"lose",text:"Дилер выиграл"};
}
let settling=false;
async function finish(){
 if(phase==="done"||phase==="betting"||settling)return;
 phase="settling";
 reveal();scores(true);
 const o=outcome();
 settling=true;phase="done";
 if(o.pay){await change(b=>b+o.pay);}
 settling=false;
 banner(o.text,o.type);
 if(o.type==="bj")S.win(true);
 else if(o.type==="win")S.win(bet>=500);
 else if(o.type==="lose")S.lose();
 else S.push();
 if(bet>balance()){bet=balance();chips=bet?["#d4a017"]:[];}
}
async function runDealer(){
 phase="dealer";render();reveal();S.card();await wait(450);
 if(score(player)<=21&&!natural(player)&&!natural(dealer)){
  while(score(dealer)<17){const c=draw();dealer.push(c);addCard("dealer",c);scores(true);await wait(480);}
 }
 await finish();
}
async function start(){
 if(busy||!(phase==="betting"||phase==="done"))return;
 const stake=bet;
 if(!Number.isSafeInteger(stake)||stake<1||stake>balance())return;
 busy=true;render();
 try{
  const paid=await change(b=>b<stake?null:b-stake);
  if(paid===null){bet=Math.min(bet,balance());banner("Недостаточно монет");return;}
  if(shoe.length<60)shuffle();
  player=[];dealer=[];$("player").replaceChildren();$("dealer").replaceChildren();
  phase="dealing";banner("Раздача…");scores();render();
  for(let i=0;i<4;i++){
   await wait(100);
   const c=draw(),who=i%2?"dealer":"player";
   (who==="dealer"?dealer:player).push(c);
   addCard(who,c,i===3);scores();await wait(330);
  }
  if(natural(player)||natural(dealer))await runDealer();
  else{phase="playing";banner("Ещё карта или достаточно? Если 21 — вы остановитесь автоматически.");if(score(player)===21)await runDealer();}
 }finally{busy=false;render();}
}
async function hit(){
 if(busy||phase!=="playing")return;
 busy=true;render();
 try{
  const c=draw();player.push(c);addCard("player",c);scores();await wait(500);
  if(score(player)>21)await finish();
  else if(score(player)===21)await runDealer();
 }finally{busy=false;render();}
}
async function stand(){
 if(busy||phase!=="playing")return;
 busy=true;render();
 try{await runDealer();}finally{busy=false;render();}
}
async function double(){
 if(busy||phase!=="playing"||player.length!==2)return;
 busy=true;render();
 try{
  const extra=bet,paid=await change(b=>b<extra?null:b-extra);
  if(paid===null)return;
  bet*=2;chips.push("#d4a017");S.chip();render();
  const c=draw();player.push(c);addCard("player",c);scores();await wait(500);
  if(score(player)>21)await finish();else await runDealer();
 }finally{busy=false;render();}
}
function addBet(v,all=false){
 if(busy||!(phase==="betting"||phase==="done"))return;
 const b=balance();if(b<1)return;
 if(phase==="done"){
  // A new chip after a completed hand starts a fresh bet.
  bet=0;chips=[];phase="betting";
 }
 bet=all?b:Math.min(b,bet+v);
 if(all)chips=["#d4a017","#7c3aed","#d4a017"];else chips.push(colors[v]);
 S.chip();render();
}
function emergencySettle(){
 if(!ready||leaving||phase==="betting"||phase==="done"||settling)return;
 // Complete an abandoned hand; deduct nothing extra.
 if(score(player)<=21&&!natural(player)&&!natural(dealer))dealerPlaySync();
 const o=outcome();phase="done";
 if(o.pay)save(balance()+o.pay);
}
async function auth(){
 const headers={};try{const t=localStorage.getItem("bbs_token");if(t)headers.Authorization="Bearer "+t;}catch(_){}
 const r=await fetch("/api/me",{headers,credentials:"same-origin",cache:"no-store"});
 if(r.status===401){$("game").hidden=true;$("balance-wrap").hidden=true;location.replace("/");return false;}
 if(!r.ok)throw new Error("auth");return true;
}
async function init(){
 try{if(!await auth())return;}catch(_){$("status").textContent="Не удалось проверить вход. Вернитесь в панель.";return;}
 shuffle();save(balance());ready=true;
 document.querySelectorAll(".chip[data-v]").forEach(el=>el.addEventListener("click",()=>addBet(Number(el.dataset.v))));
 $("allin").addEventListener("click",()=>addBet(0,true));
 $("clear").addEventListener("click",()=>{if(busy||!(phase==="betting"||phase==="done"))return;bet=0;chips=[];S.chip();render();});
 $("actions").addEventListener("click",e=>{const b=e.target.closest("button");if(!b||b.disabled)return;({deal:start,hit,stand,double})[b.dataset.a]?.();});
 $("refill").addEventListener("click",async()=>{if(busy||!(phase==="betting"||phase==="done"))return;busy=true;render();try{await change(b=>b<100?b+1000:null);S.chip();}finally{busy=false;render();}});
 $("back").addEventListener("click",e=>{if(busy||!(phase==="betting"||phase==="done")){e.preventDefault();banner("Завершите текущую раздачу, чтобы выйти");}});
 window.addEventListener("storage",e=>{if(e.key===KEY){if((phase==="betting"||phase==="done")&&bet>balance()){bet=balance();chips=bet?["#d4a017"]:[];}render();}});
 window.addEventListener("pagehide",()=>{emergencySettle();});
 window.addEventListener("pageshow",async e=>{if(e.persisted){try{if(!await auth())return;if(phase==="done"&&player.length){reveal();scores(true);const o=outcome();banner(o.text,o.type);}render();}catch(_){location.replace("/");}}});
 $("status").hidden=true;$("game").hidden=false;$("balance-wrap").hidden=false;render();
}
init();
})();