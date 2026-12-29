(() => {
  "use strict";
  const machines = [
    {name:"Фрукты", c:["#fbbf24","#49351c"], s:["🍒","🍋","🍊","🍉","🍇","🍓"], p:[8,10,12,15,20,30], pair:0.5},
    {name:"Кристаллы", c:["#67e8f9","#173c49"], s:["🔹","🔷","💠","💎","🔮","✨"], p:[7,9,12,18,24,35], pair:0.6},
    {name:"Пираты", c:["#f4c77b","#44352a"], s:["⚓","🗺️","🦜","🧭","⚔️","🏴‍☠️"], p:[8,9,13,16,22,28], pair:0.6},
    {name:"Космос", c:["#a5b4fc","#302b59"], s:["🌙","⭐","🪐","☄️","🚀","👽"], p:[6,10,12,16,25,40], pair:0.5},
    {name:"Египет", c:["#fcd34d","#504021"], s:["🐪","🐍","🏺","👁️","🐈","👑"], p:[9,9,12,15,20,32], pair:0.5},
    {name:"Драконы", c:["#fb7185","#522638"], s:["🥚","🔥","🛡️","🏰","🐲","🐉"], p:[6,8,14,18,26,36], pair:0.6},
    {name:"Вегас 777", c:["#f472b6","#4c2049"], s:["🎲","🃏","🍸","🔔","💰","7️⃣"], p:[5,8,12,16,24,50], pair:0.6},
    {name:"Ниндзя", c:["#5eead4","#153e3a"], s:["🍃","🍙","🪭","🥷","🗡️","🏯"], p:[8,10,14,14,20,30], pair:0.5},
    {name:"Подводный мир", c:["#60a5fa","#193b60"], s:["🐠","🐙","🐢","🐬","🦈","🐋"], p:[7,10,11,17,23,34], pair:0.5},
    {name:"Дикий Запад", c:["#fdba74","#503322"], s:["🌵","🐎","🤠","🥾","🥃","🏦"], p:[8,8,13,18,22,36], pair:0.5}
  ];
  const $ = id => document.getElementById(id);
  const KEY = "blackbox_game_balance_v1";
    const palettes = ["#d92d4a","#0891b2","#0f766e","#6d28d9","#d97706","#dc2626","#db2777","#059669","#2563eb","#c2410c"];
  let bet = 10, current = 0, busy = false, memory = 1000;
  let displayHold = null, shownBalance = 1000, countFrame = 0, fxTimer = 0;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const clampBet = v => {
    const b=getBalance();
    return Math.max(1,Math.min(Math.max(1,b),Math.floor(Number(v)||1)));
  };
  function setBet(v) {
    if(busy)return;
    bet=clampBet(v);
    window.CasinoSound?.chip();
    $("bet-error").hidden=true;
    render();
  }
  function clearFx() {
    clearTimeout(fxTimer);
    $("fx").replaceChildren();
    $("cabinet").classList.remove("shake");
  }
  function celebrate(payout, stake, saved) {
    cancelAnimationFrame(countFrame);
    clearFx();
    const from=Math.max(0,saved-payout);
    displayHold=null;
    window.CasinoSound?.stop();
    window.CasinoSound?.win(payout>=stake*5);
    if(reduced.matches){shownBalance=getBalance();$("balance").textContent=fmt(shownBalance);return;}
    const big=payout>=stake*5;
    const frag=document.createDocumentFragment();
    const m=machines[current];
    const colors=[m.c[0],m.c[1],palettes[current],"#ffe779","#fff"];
    for(let i=0;i<(big?64:30);i++){
      const p=document.createElement("i");
      if(i%3===0)p.className="coin";
      const angle=Math.random()*Math.PI*2;
      const dist=80+Math.random()*(big?240:150);
      p.style.setProperty("--dx",Math.cos(angle)*dist+"px");
      p.style.setProperty("--dy",Math.sin(angle)*dist-60+"px");
      p.style.setProperty("--pc",colors[i%colors.length]);
      p.style.setProperty("--delay",Math.random()*.15+"s");
      frag.appendChild(p);
    }
    $("fx").appendChild(frag);
    if(big){void $("cabinet").offsetWidth;$("cabinet").classList.add("shake");}
    fxTimer=setTimeout(clearFx,1800);
    displayHold=from;
    $("balance-wrap").classList.add("counting");
    const start=performance.now();
    const duration=big?1300:750;
    function tick(now){
      const t=Math.min(1,(now-start)/duration);
      displayHold=Math.round(from+(saved-from)*(1-Math.pow(1-t,3)));
      if(t>=1){displayHold=null;$("balance-wrap").classList.remove("counting");}
      shownBalance=displayHold===null?getBalance():displayHold;
      $("balance").textContent=fmt(shownBalance);
      if(t<1)countFrame=requestAnimationFrame(tick);
    }
    countFrame=requestAnimationFrame(tick);
  }
  function finishCounter(){
    cancelAnimationFrame(countFrame);
    displayHold=null;
    $("balance-wrap").classList.remove("counting");
  }
  const reels = Array.from(document.querySelectorAll(".reel"));
  const fmt = n => n.toLocaleString("ru-RU");

  function random(n) {
    const a = new Uint32Array(1);
    const limit = 4294967296 - (4294967296 % n);
    do { crypto.getRandomValues(a); } while (a[0] >= limit);
    return a[0] % n;
  }
  function getBalance() {
    try {
      const raw = localStorage.getItem(KEY);
      if (raw !== null) {
        const v = Number(raw);
        if (Number.isSafeInteger(v) && v >= 0) memory = v;
      }
    } catch (_) {}
    return memory;
  }
  function setBalance(v) {
    memory = v;
    try { localStorage.setItem(KEY, String(v)); } catch (_) {}
  }
  async function changeBalance(fn) {
    const run = () => {
      const next = fn(getBalance());
      if (next !== null) setBalance(next);
      return next;
    };
    if (navigator.locks && navigator.locks.request) return navigator.locks.request(KEY, run);
    return run();
  }
  function render() {
    const b=getBalance(), m=machines[current];
    if(!busy)bet=clampBet(bet);
    shownBalance=displayHold===null?b:displayHold;
    $("balance").textContent=fmt(shownBalance);
    $("bet").textContent=fmt(bet);
    $("bet-edit").title=fmt(bet)+" — нажмите, чтобы изменить ставку";
    $("less").disabled=busy||bet<=1||b<1;
    $("more").disabled=busy||bet>=b;
    $("half").disabled=busy||bet<=1||b<1;
    $("double").disabled=busy||bet>=b;
    $("allin").disabled=busy||b<1;
    $("bet-edit").disabled=busy||b<1;
    $("spin").disabled=busy||b<bet||b<1;
    $("spin").textContent=busy?"•••":"SPIN";
    $("to-lobby").disabled=busy;
    const low=b<100;
    $("refill-lobby").hidden=!low;
    $("refill-play").hidden=!low;
    $("refill-lobby").disabled=busy;
    $("refill-play").disabled=busy;
    $("pays").innerHTML=m.s.map((s,i)=>'<div class="pay"><span>'+s.repeat(3)+'</span><b>'+fmt(m.p[i]*bet)+' 💰</b></div>').join("");
    $("pair-rule").textContent="Любые два одинаковых символа — выплата "+fmt(Math.max(1,Math.round(bet*m.pair)))+" 💰.";
  }
  function showReel(i, triple) {
    const strip=reels[i].firstElementChild;
    const cells=strip.classList.contains("roll")?[...triple,triple[0]]:triple;
    strip.innerHTML=cells.map((s,j)=>'<div class="cell'+(j===1?' mid':'')+'">'+s+'</div>').join("");
  }
  function column(m, middle) {
    return [m.s[random(m.s.length)], middle, m.s[random(m.s.length)]];
  }
  function lobby() {
    if (busy) return;
    $("play").hidden = true;
    $("lobby").hidden = false;
    $("to-lobby").hidden = true;
    $("home").hidden = false;
    finishCounter();clearFx();
    document.documentElement.style.setProperty("--c1","#f0abfc");
    document.documentElement.style.setProperty("--c2","#2b0b46");
    document.documentElement.style.setProperty("--c3","#a21caf");
    render();
    window.scrollTo(0,0);
  }
  function open(i) {
    if (busy) return;
    current = i;
    const m = machines[i];
    document.documentElement.style.setProperty("--c1",m.c[0]);
    document.documentElement.style.setProperty("--c2",m.c[1]);
    document.documentElement.style.setProperty("--c3",palettes[i]);
    finishCounter();clearFx();
    $("bet-form").hidden=true;$("bet-error").hidden=true;
    $("machine-name").textContent = m.name;
    $("reels").classList.remove("win");
    reels.forEach((r,j) => {r.classList.remove("miss");r.firstElementChild.classList.remove("stop");showReel(j,[m.s[j],m.s[j+1],m.s[(j+2)%m.s.length]]);});
    $("result").className = "result";
    $("result").textContent = "Выигрывает средняя линия";
    $("lobby").hidden = true;
    $("play").hidden = false;
    $("home").hidden = true;
    $("to-lobby").hidden = false;
    render();
    window.scrollTo(0,0);
  }
  const wait = ms => new Promise(resolve => setTimeout(resolve,ms));
  async function spin() {
    if (busy) return;
    finishCounter();clearFx();
    bet=clampBet(bet);
    const m=machines[current], stake=bet;
    $("bet-form").hidden=true;
    $("bet-error").hidden=true;
    busy=true;
    render();
    let timer;
    try {
      const line = [0,1,2].map(() => random(m.s.length));
      let multiplier = 0, winning = [];
      if (line[0] === line[1] && line[1] === line[2]) {
        multiplier = m.p[line[0]];
        winning = [0,1,2];
      } else if (line[0] === line[1]) {
        multiplier = m.pair; winning = [0,1];
      } else if (line[0] === line[2]) {
        multiplier = m.pair; winning = [0,2];
      } else if (line[1] === line[2]) {
        multiplier = m.pair; winning = [1,2];
      }
      const payout = multiplier > 0 ? Math.max(1,Math.round(stake * multiplier)) : 0;
      // Save the completed result before animation so leaving the page cannot lose a spin.
      const saved = await changeBalance(b => b < stake ? null : b - stake + payout);
      if (saved === null) {
        $("result").className = "result";
        $("result").textContent = "Недостаточно монет. Уменьшите ставку или пополните баланс.";
        return;
      }
      $("cabinet").classList.add("playing");
      window.CasinoSound?.spin();
      displayHold=Math.max(0,saved-payout);
      render();
      $("reels").classList.remove("win");
      $("result").className = "result";
      $("result").textContent = "Удачи!";
      reels.forEach(r => {r.classList.remove("miss");r.firstElementChild.classList.remove("stop");r.firstElementChild.classList.add("roll");});
      const stopped = new Set();
      reels.forEach((_,i)=>{
        const c=m.s;
        reels[i].firstElementChild.innerHTML=[...c,...c.slice(0,3)].map(s=>'<div class="cell">'+s+'</div>').join("");
      });
      for (let i=0;i<3;i++) {
        await wait(i===0?550:350);
        stopped.add(i);
        reels[i].firstElementChild.classList.remove("roll");
        showReel(i,column(m,m.s[line[i]]));
        void reels[i].offsetWidth;
        reels[i].firstElementChild.classList.add("stop");
        window.CasinoSound?.reel();
      }
      if (payout > 0) {
        $("reels").classList.add("win");
        reels.forEach((r,i) => r.classList.toggle("miss",!winning.includes(i)));
        $("result").className = "result win";
        $("result").innerHTML='<strong>ВЫИГРЫШ</strong><span>'+(winning.length===3?"Три в ряд! ":"Пара! ")+"+"+fmt(payout)+" 💰</span>";
        celebrate(payout,stake,saved);
      } else {
        $("result").textContent = "В этот раз без выигрыша. Попробуйте ещё!";
      }
    } catch (e) {
      $("result").className = "result";
      $("result").textContent = "Не удалось выполнить вращение. Попробуйте ещё раз.";
    } finally {
      $("cabinet").classList.remove("playing");
      window.CasinoSound?.stop();
      if(!$("balance-wrap").classList.contains("counting"))finishCounter();
      clearInterval(timer);
      reels.forEach(r => r.firstElementChild.classList.remove("roll"));
      busy = false;
      render();
    }
  }
  async function refill() {
    if (busy) return;
    finishCounter();
    busy = true;
    render();
    try {
      const added = await changeBalance(b => b < 100 ? b+1000 : null);
      if (added !== null && !$("play").hidden) {
        $("reels").classList.remove("win");
        reels.forEach(r => r.classList.remove("miss"));
        $("result").className = "result";
        $("result").textContent = "Баланс пополнен на 1000 💰";
      }
    } finally {
      busy = false;
      render();
    }
  }
  async function auth() {
    const headers = {};
    try {
      const token = localStorage.getItem("bbs_token");
      if (token) headers.Authorization = "Bearer " + token;
    } catch (_) {}
    const res = await fetch("/api/me",{headers,credentials:"same-origin",cache:"no-store"});
    if (res.status === 401) {
      $("game").hidden = true;
      $("balance-wrap").hidden = true;
      location.replace("/");
      return false;
    }
    if (!res.ok) throw new Error("auth");
    return true;
  }
  async function init() {
    try {
      if (!await auth()) return;
    } catch (_) {
      $("status-text").textContent = "Не удалось проверить вход. Вернитесь в панель и попробуйте снова.";
      return;
    }
    setBalance(getBalance());
    machines.forEach((m,i) => {
      const card = document.createElement("button");
      card.style.setProperty("--c3",palettes[i]);
      card.type = "button";
      card.className = "card";
      card.style.setProperty("--c1",m.c[0]);
      card.style.setProperty("--c2",m.c[1]);
      card.innerHTML = '<div class="symbols">' + m.s.slice(-3).join("") + '</div><div class="name"></div><div class="info">Выигрыш до ×' + Math.max(...m.p) + '</div>';
      card.querySelector(".name").textContent = m.name;
      card.querySelector(".symbols").innerHTML='<span class="side">'+m.s[0]+'</span><span class="big">'+m.s[m.s.length-1]+'</span><span class="side">'+m.s[1]+'</span>';
      card.addEventListener("click",()=>open(i));
      $("cards").appendChild(card);
    });
    $("to-lobby").addEventListener("click",lobby);
    $("spin").addEventListener("click",spin);
    document.querySelectorAll(".bulbs").forEach(el=>{
      for(let i=0;i<13;i++){
        const bulb=document.createElement("i");
        bulb.style.setProperty("--d",(-((i%3)*.3))+"s");
        el.appendChild(bulb);
      }
    });
    $("less").addEventListener("click",()=>setBet(bet-(bet<=10?1:bet<=100?10:bet<=1000?100:Math.pow(10,Math.floor(Math.log10(bet))-1))));
    $("more").addEventListener("click",()=>setBet(bet+(bet<10?1:bet<100?10:bet<1000?100:Math.pow(10,Math.floor(Math.log10(bet))-1))));
    $("half").addEventListener("click",()=>setBet(Math.max(1,Math.floor(bet/2))));
    $("double").addEventListener("click",()=>setBet(bet*2));
    $("allin").addEventListener("click",()=>setBet(getBalance()));
    $("bet-edit").addEventListener("click",()=>{
      if(busy)return;
      $("bet-form").hidden=false;
      $("bet-input").max=String(getBalance());
      $("bet-input").value=String(bet);
      $("bet-input").focus();
      $("bet-input").select();
    });
    $("bet-cancel").addEventListener("click",()=>{$("bet-form").hidden=true;$("bet-error").hidden=true;});
    $("bet-form").addEventListener("submit",e=>{
      e.preventDefault();
      if(busy)return;
      const v=Number($("bet-input").value), b=getBalance();
      if(!Number.isSafeInteger(v)||v<1||v>b){
        $("bet-error").textContent="Введите целое число от 1 до "+fmt(b)+".";
        $("bet-error").hidden=false;
        return;
      }
      $("bet-form").hidden=true;
      setBet(v);
    });
    $("refill-lobby").addEventListener("click",refill);
    $("refill-play").addEventListener("click",refill);
    window.addEventListener("storage",e=>{if(e.key===KEY){finishCounter();render();}});
    window.addEventListener("pageshow",async e=>{
      if(e.persisted){
        try{if(await auth())render();}catch(_){ $("game").hidden=true; $("status").hidden=false; $("status-text").textContent="Не удалось проверить вход. Вернитесь в панель."; }
      }
    });
    $("status").hidden=true;
    $("game").hidden=false;
    $("balance-wrap").hidden=false;
    render();
  }
  init();
})();
