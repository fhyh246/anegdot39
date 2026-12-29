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
  const bets = [10,20,50,100,200];
  let betIndex = 0, current = 0, busy = false, memory = 1000;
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
    const b = getBalance(), bet = bets[betIndex], m = machines[current];
    $("balance").textContent = fmt(b);
    $("bet").textContent = fmt(bet) + " 💰";
    $("less").disabled = busy || betIndex === 0;
    $("more").disabled = busy || betIndex === bets.length - 1;
    $("spin").disabled = busy || b < bet;
    $("spin").textContent = busy ? "Крутим…" : "Крутить";
    $("to-lobby").disabled = busy;
    const low = b < Math.max(100, bet);
    $("refill-lobby").hidden = !low;
    $("refill-play").hidden = !low;
    $("refill-lobby").disabled = busy;
    $("refill-play").disabled = busy;
    $("pays").innerHTML = m.s.map((s,i) => '<div class="pay"><span>' + s.repeat(3) + '</span><b>' + fmt(m.p[i]*bet) + ' 💰</b></div>').join("");
    $("pair-rule").textContent = "Любые два одинаковых символа — выплата " + fmt(Math.round(bet*m.pair)) + " 💰.";
  }
  function showReel(i, triple) {
    reels[i].firstElementChild.innerHTML = triple.map((s,j) => '<div class="cell' + (j===1?' mid':'') + '">' + s + '</div>').join("");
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
    document.documentElement.style.setProperty("--c1","#14b8a6");
    render();
    window.scrollTo(0,0);
  }
  function open(i) {
    if (busy) return;
    current = i;
    const m = machines[i];
    document.documentElement.style.setProperty("--c1",m.c[0]);
    document.documentElement.style.setProperty("--c2",m.c[1]);
    $("machine-name").textContent = m.name;
    $("reels").classList.remove("win");
    reels.forEach((r,j) => {r.classList.remove("miss");showReel(j,[m.s[j],m.s[j+1],m.s[(j+2)%m.s.length]]);});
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
    const m = machines[current], bet = bets[betIndex];
    busy = true;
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
      const payout = Math.round(bet * multiplier);
      // Save the completed result before animation so leaving the page cannot lose a spin.
      const saved = await changeBalance(b => b < bet ? null : b - bet + payout);
      if (saved === null) {
        $("result").className = "result";
        $("result").textContent = "Недостаточно монет. Уменьшите ставку или пополните баланс.";
        return;
      }
      $("reels").classList.remove("win");
      $("result").className = "result";
      $("result").textContent = "Удачи!";
      reels.forEach(r => {r.classList.remove("miss");r.firstElementChild.classList.add("roll");});
      const stopped = new Set();
      timer = setInterval(() => {
        reels.forEach((_,i) => {
          if (!stopped.has(i)) showReel(i,column(m,m.s[random(m.s.length)]));
        });
      },90);
      for (let i=0;i<3;i++) {
        await wait(i===0?550:350);
        stopped.add(i);
        reels[i].firstElementChild.classList.remove("roll");
        showReel(i,column(m,m.s[line[i]]));
      }
      if (payout > 0) {
        $("reels").classList.add("win");
        reels.forEach((r,i) => r.classList.toggle("miss",!winning.includes(i)));
        $("result").className = "result win";
        $("result").textContent = (winning.length===3?"Три в ряд! ":"Пара! ") + "+" + fmt(payout) + " 💰";
      } else {
        $("result").textContent = "В этот раз без выигрыша. Попробуйте ещё!";
      }
    } catch (e) {
      $("result").className = "result";
      $("result").textContent = "Не удалось выполнить вращение. Попробуйте ещё раз.";
    } finally {
      clearInterval(timer);
      reels.forEach(r => r.firstElementChild.classList.remove("roll"));
      busy = false;
      render();
    }
  }
  async function refill() {
    if (busy) return;
    busy = true;
    render();
    try {
      const added = await changeBalance(b => b < Math.max(100,bets[betIndex]) ? b+1000 : null);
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
      card.type = "button";
      card.className = "card";
      card.style.setProperty("--c1",m.c[0]);
      card.style.setProperty("--c2",m.c[1]);
      card.innerHTML = '<div class="symbols">' + m.s.slice(-3).join("") + '</div><div class="name"></div><div class="info">Выигрыш до ×' + Math.max(...m.p) + '</div>';
      card.querySelector(".name").textContent = m.name;
      card.querySelector(".symbols").innerHTML = m.s.slice(-3).map(s => '<span>'+s+'</span>').join("");
      card.addEventListener("click",()=>open(i));
      $("cards").appendChild(card);
    });
    $("to-lobby").addEventListener("click",lobby);
    $("spin").addEventListener("click",spin);
    $("less").addEventListener("click",()=>{if(!busy&&betIndex>0){betIndex--;render();}});
    $("more").addEventListener("click",()=>{if(!busy&&betIndex<bets.length-1){betIndex++;render();}});
    $("refill-lobby").addEventListener("click",refill);
    $("refill-play").addEventListener("click",refill);
    window.addEventListener("storage",e=>{if(e.key===KEY)render();});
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
