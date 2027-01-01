"use strict";
/* XTT Developer Portal — registered developer account required.
   Accounts reuse the XTT Accounts PeerJS registry (xtt-accounts-registry-v1,
   like Paper Clash multiplayer) account info stored for future sign-ins. Passwords salted +
   PBKDF2-HMAC-SHA-256 (120k iterations); plain passwords never sent. */
const $=(s,r)=>(r||document).querySelector(s), $$=(s,r)=>Array.from((r||document).querySelectorAll(s));
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const store={get(k,d){try{const v=JSON.parse(localStorage.getItem(k));return v??d}catch(e){return d}},
 set(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){toast("Storage blocked by browser")}},
 del(k){try{localStorage.removeItem(k)}catch(e){}}};
let toastTimer=null;
/* XUIDs never appear in UI copy (toasts/logs/profile) — only in ?xuid=. */
const scrubXuid=s=>String(s).replace(/\s*·?\s*XUID\s+(?:xauth|XTT)-[A-Za-z0-9]{8,24}/gi,"")
  .replace(/\b(?:xauth|XTT)-[A-Za-z0-9]{8,24}\b/gi,"").replace(/[ \t]{2,}/g," ").replace(/\n{3,}/g,"\n\n").trim();
function toast(m){const t=$("#toast");t.textContent=scrubXuid(m);t.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.hidden=true,2600)}
async function copyText(text,label){try{await navigator.clipboard.writeText(text);toast((label||"Copied")+" ✓");log("copy",label||"text copied")}catch(e){toast("Copy failed — select and copy manually")}}
function download(name,text,type){const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([text],{type:type||"text/plain"}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)}

/* ---------- accounts ---------- */
const ACCOUNTS="xttdev.accounts.v1", SESSION="xttdev.session.v1", ITER=120000;
const enc=new TextEncoder();
const toB64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const fromB64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
/* Pure-JS PBKDF2-HMAC-SHA-256 fallback for insecure contexts (Safari on HTTP),
   where crypto.subtle is unavailable. Produces identical output to WebCrypto
   so accounts created either way verify either way. Signup never blocks. */
function xttSha256(bytes){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const rr=(x,n)=>(x>>>n)|(x<<(32-n));
  const len=bytes.length,total=((len+9+63)>>6)<<6,msg=new Uint8Array(total);
  msg.set(bytes);msg[len]=0x80;
  const dv=new DataView(msg.buffer);dv.setUint32(total-4,len*8);
  const w=new Uint32Array(64);
  for(let off=0;off<total;off+=64){
    for(let i=0;i<16;i++)w[i]=dv.getUint32(off+i*4);
    for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3),s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0}
    let[a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){
      const S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[i]+w[i])>>>0;
      const S0=rr(a,2)^rr(a,13)^rr(a,22),maj=(a&b)^(a&c)^(b&c),t2=(S0+maj)>>>0;
      hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    h=[(h[0]+a)>>>0,(h[1]+b)>>>0,(h[2]+c)>>>0,(h[3]+d)>>>0,(h[4]+e)>>>0,(h[5]+f)>>>0,(h[6]+g)>>>0,(h[7]+hh)>>>0];
  }
  const out=new Uint8Array(32),od=new DataView(out.buffer);
  h.forEach((v,i)=>od.setUint32(i*4,v));return out;
}
async function xttPbkdf2(passwordBytes,saltBytes,iterations){
  let key=passwordBytes.length>64?xttSha256(passwordBytes):passwordBytes;
  const ipad=new Uint8Array(64),opad=new Uint8Array(64);
  for(let i=0;i<64;i++){const k=i<key.length?key[i]:0;ipad[i]=k^0x36;opad[i]=k^0x5c}
  const hmac=(data)=>{const inner=new Uint8Array(64+data.length);inner.set(ipad);inner.set(data,64);
    const ih=xttSha256(inner);const outer=new Uint8Array(96);outer.set(opad);outer.set(ih,64);return xttSha256(outer)};
  const first=new Uint8Array(saltBytes.length+4);first.set(saltBytes);first[saltBytes.length+3]=1;
  let u=hmac(first);const out=new Uint8Array(u);
  for(let i=1;i<iterations;i++){u=hmac(u);for(let j=0;j<32;j++)out[j]^=u[j];if(i%4000===0)await new Promise(r=>setTimeout(r,0))}
  return out;
}
function xttRandomBytes(n){
  const b=new Uint8Array(n);
  try{if(window.crypto&&crypto.getRandomValues)return crypto.getRandomValues(b)}catch(e){}
  for(let i=0;i<n;i++)b[i]=Math.floor(Math.random()*256);
  return b;
}
const newSalt=()=>toB64(xttRandomBytes(16));
async function hashPassword(pw,saltB64){
  if(!(window.crypto&&crypto.subtle))return toB64(await xttPbkdf2(enc.encode(pw),fromB64(saltB64),ITER));
  const key=await crypto.subtle.importKey("raw",enc.encode(pw),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:fromB64(saltB64),iterations:ITER},key,256);
  return toB64(bits);
}
const FOUNDER_EMAIL="helloitsmilan_@xtt.one";
const normEmail=e=>String(e||"").trim().toLowerCase();
const isFounder=a=>Boolean(a)&&normEmail(a.email)===FOUNDER_EMAIL;
const normXuid=x=>{const m=String(x||"").trim().match(/^(?:xauth|XTT)-([A-Za-z0-9]{8,24})$/i);return m?"xauth-"+m[1].toUpperCase():String(x||"").trim()};
const xuidOf=a=>(typeof xttXuidOf!=="undefined"?xttXuidOf(a||{}):normXuid(a&&a.xuid));
function newXuid(){const taken=new Set(Object.values(loadAccounts()).map(a=>xuidOf(a)));
  for(;;){const xuid="xauth-"+Array.from(xttRandomBytes(12),
    b=>"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[b%36]).join("");
    if(!taken.has(xuid))return xuid}}
const loadAccounts=()=>{const raw=store.get(ACCOUNTS,{}),all={};
  for(const[k,a]of Object.entries(raw)){if(!a||typeof a!=="object")continue;
    const username=String(a.username||k).trim().toLowerCase();
    all[username]={...a,username,email:normEmail(a.email),
      accountRole:isFounder(a)?"founder":"member",xuid:xuidOf({...a,username})}}
  return all};
/* Sign-in accepts username, "@username", or email — any case; also checks
   the registry cache, not just local accounts. */
function findLocalAccount(identifier){
  const id=String(identifier||"").trim().toLowerCase();if(!id)return null;
  const asUser=id.startsWith("@")&&!id.slice(1).includes("@")?id.slice(1):id;
  const all=loadAccounts();
  if(all[asUser])return all[asUser];
  if(id.includes("@")){const hit=Object.values(all).find(a=>normEmail(a.email)===id);if(hit)return hit}
  if(typeof peer!=="undefined"&&peer&&peer.registry){
    const rec=Object.values(peer.registry).find(r=>r&&(r.username===asUser||
      (id.includes("@")&&normEmail(r.email)===id)));
    if(rec){cacheDevRecord(rec);return loadAccounts()[rec.username]||null}}
  return null}
/* ---------- cross-subdomain session cookie ----------
   accounts.xtt.one sets xtt_session on Domain=.xtt.one at sign-in.
   Developer reads it and logs in with NO registry sync — localStorage
   is per-origin, so without the cookie this portal could not see an
   account created on accounts.xtt.one until PeerJS gossip arrived,
   which is the "account hasn't synced" failure. */
function readSessionCookie(){return typeof xttReadSessionCookie!=="undefined"?xttReadSessionCookie():null}
function writeSessionCookie(acc){if(acc&&typeof xttWriteSessionCookie!=="undefined")xttWriteSessionCookie(acc)}
function clearSessionCookie(){if(typeof xttClearSessionCookie!=="undefined")xttClearSessionCookie()}
/* Materialize a local developer account from the cookie payload when the
   full record hasn't synced here. Profile fields come from the cookie;
   salt/hash stay empty (cookieOnly) until registry sync/import fills
   them — never overwrite real credentials with the stub. */
function ensureAccountFromCookie(c){
  if(!c)return null;
  const all=loadAccounts();
  if(all[c.username])return all[c.username];
  all[c.username]={username:c.username,xuid:c.xuid,email:c.email,
    accountRole:isFounder(c)?"founder":"member",display:c.display||c.username,
    company:"",role:"Developer",interest:"",website:"",bio:"",
    color:c.color||"#6f5fe0",created:c.created||new Date().toISOString(),
    updatedAt:0,salt:"",hash:"",cookieOnly:true};
  store.set(ACCOUNTS,all);
  return all[c.username];
}
function loginFromCookie(){
  const c=readSessionCookie();
  if(!c)return false;
  const acc=ensureAccountFromCookie(c);
  if(!acc)return false;
  currentUser=c.username;store.set(SESSION,currentUser);
  return true;
}
/* ---------- peer registry (shared with XTT Accounts) ---------- */
let peer=null;
function registryStatus(mode,detail){const el=$("#registryStatus");if(!el)return;
  el.textContent=mode==="host"?"Account registry: you are hosting it ("+detail+").":
    mode==="client"?"Account registry: online — connected peer-to-peer.":
    "Account registry: syncing — your stored account will connect when a host appears."}
function devRecords(){return Object.values(loadAccounts()).map(a=>({username:a.username,xuid:xuidOf(a),
  display:a.display,email:a.email,bio:a.bio||"",color:a.color||"#9b8cff",created:a.created,
  updatedAt:a.updatedAt||Date.now(),salt:a.salt,hash:a.hash,
  developer:{company:a.company||"",role:a.role||"",interest:a.interest||""}}))}
function cacheDevRecord(r){if(!r)return;const all=loadAccounts();
  all[r.username]={username:r.username,xuid:all[r.username]?xuidOf(all[r.username]):xuidOf(r),email:normEmail(r.email),
    accountRole:isFounder(r)?"founder":"member",display:r.display,
    company:(r.developer||{}).company||"",role:(r.developer||{}).role||"",
    interest:(r.developer||{}).interest||"",website:(all[r.username]||{}).website||"",
    bio:r.bio||"",color:r.color||"#6f5fe0",created:r.created,updatedAt:r.updatedAt,
    salt:r.salt,hash:r.hash};store.set(ACCOUNTS,all)}
async function startPeer(){if(typeof XttAccountsPeer==="undefined"){registryStatus("offline");return}
  peer=new XttAccountsPeer({onStatus:registryStatus,seedRecords:devRecords,
    onRecords:()=>importRegistryCache()});
  await peer.start();importRegistryCache();
  if(peer.online&&devRecords().length)
    peer.request({type:"sync-push",records:devRecords()}).catch(()=>{})}
function importRegistryCache(){if(!peer||!peer.registry)return;const all=loadAccounts();
  for(const rec of Object.values(peer.registry)){if(!rec||!rec.username)continue;
    const cur=all[rec.username];
    /* Never overwrite local credentials with a divergent registry record;
       fill cookie-only stubs, sync profiles when hashes match. */
    if(!cur||!cur.hash||(rec.hash===cur.hash&&
        ((rec.updatedAt||0)>=(cur.updatedAt||0)||isFounder(rec)!==isFounder(cur))))
      cacheDevRecord(rec)}}
const peerReady=startPeer();
let currentUser=null;
const userKey=kind=>"xttdev."+kind+"."+currentUser;
const loadUser=(kind,d)=>store.get(userKey(kind),d);
const saveUser=(kind,v)=>store.set(userKey(kind),v);
function account(){return loadAccounts()[currentUser]||null}
function saveAccount(patch){const all=loadAccounts();all[currentUser]={...all[currentUser],...patch};store.set(ACCOUNTS,all)}
function log(kind,msg){
  if(!currentUser)return;
  const logs=loadUser("logs",[]);logs.push({t:new Date().toISOString(),kind,msg:scrubXuid(msg)});
  while(logs.length>500)logs.shift();saveUser("logs",logs);renderLogs();renderStats();
}
function renderLogs(){
  const out=$("#logsOut");if(!out||!currentUser)return;
  const logs=loadUser("logs",[]);
  /* scrubXuid also cleans log entries stored before XUIDs left the UI */
  out.textContent=logs.length?logs.map(l=>"["+l.t.slice(0,10)+" "+l.t.slice(11,19)+"] "+l.kind+"  "+scrubXuid(l.msg)).join("\n")
    :"No log entries yet. Use a tool and it will show up here.";
  out.scrollTop=out.scrollHeight;
}

/* ---------- clock: real time, Europe/Bucharest + local ---------- */
function settings(){const d={clock:"24",tz:"bucharest",accent:"#9b8cff",motion:"auto"};
  return currentUser?{...d,...loadUser("settings",{})}:d}
function fmtTime(d,tz,h12){
  try{return new Intl.DateTimeFormat("en-GB",{hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:h12,timeZone:tz||undefined}).format(d)}
  catch(e){return d.toLocaleTimeString()}
}
function tickClock(){
  const d=new Date(),s=settings(),h12=s.clock==="12";
  const buch=fmtTime(d,"Europe/Bucharest",h12), local=fmtTime(d,null,h12);
  const date=new Intl.DateTimeFormat("en-GB",{weekday:"short",day:"numeric",month:"short",year:"numeric",timeZone:"Europe/Bucharest"}).format(d);
  if(s.tz==="local"){$("#clockMain").textContent=local;$("#clockSub").textContent=date+" · local";}
  else if(s.tz==="bucharest-only"){$("#clockMain").textContent=buch;$("#clockSub").textContent=date+" · Bucharest";}
  else{$("#clockMain").textContent=buch;$("#clockSub").textContent=date+" · Bucharest · local "+local;}
}
tickClock();setInterval(tickClock,250);

/* ---------- auth gate ---------- */
function showAuth(){$("#authWrap").hidden=false;$("#layout").hidden=true;$("#logoutBtn").hidden=true;$("#menuBtn").style.visibility="hidden"}
function showApp(){
  $("#authWrap").hidden=true;$("#layout").hidden=false;$("#logoutBtn").hidden=false;$("#menuBtn").style.visibility="";
  applySettings();renderIdentity();renderAll();route();
}
$("#tabLogin").addEventListener("click",()=>setTab(true));
$("#tabRegister").addEventListener("click",()=>setTab(false));
function setTab(login){
  $("#tabLogin").classList.toggle("active",login);$("#tabRegister").classList.toggle("active",!login);
  $("#loginForm").hidden=!login;$("#registerForm").hidden=login;
}
$("#registerForm").addEventListener("submit",async e=>{
  e.preventDefault();const err=$("#regError");err.textContent="";
  const user=$("#regUser").value.trim().toLowerCase(),email=normEmail($("#regEmail").value),pass=$("#regPass").value;
  if(!/^[a-z0-9_.-]{3,30}$/.test(user)){err.textContent="Username: 3-30 characters, letters/numbers/._- only.";return}
  if(pass!==$("#regPass2").value){err.textContent="Passwords do not match.";return}
  const salt=newSalt();
  const acc={username:user,xuid:newXuid(),email,accountRole:isFounder({email})?"founder":"member",display:$("#regDisplay").value.trim()||user,
    company:$("#regCompany").value.trim(),role:$("#regRole").value,interest:$("#regInterest").value,
    website:"",bio:"",color:"#6f5fe0",created:new Date().toISOString(),updatedAt:Date.now(),
    salt,hash:await hashPassword(pass,salt)};
  /* Existing account + matching password = sign-in, not a dead end. */
  const existing=findLocalAccount(user)||(email?findLocalAccount(email):null);
  if(existing&&existing.hash&&await hashPassword(pass,existing.salt)===existing.hash){
    currentUser=existing.username;store.set(SESSION,currentUser);writeSessionCookie(existing);
    showApp();log("account","signed in via register recovery");
    toast(isFounder(existing)?"Welcome back, Founder ★":"Welcome back ✓");return}
  await Promise.race([peerReady,new Promise(r=>setTimeout(r,6000))]);
  if(peer&&peer.online){
    const reply=await peer.request({type:"register",record:{...acc,
      developer:{company:acc.company,role:acc.role,interest:acc.interest}}}).catch(()=>null);
    if(reply&&!reply.ok){
      if(reply.error==="username-taken"||reply.error==="email-taken"){
        const ident=reply.error==="email-taken"&&email?email:user;
        const sr=await peer.request({type:"get-salt",identifier:ident}).catch(()=>null);
        if(sr&&sr.ok){
          const hash=await hashPassword(pass,sr.salt);
          const login=await peer.request({type:"login",identifier:ident,hash}).catch(()=>null);
          if(login&&login.ok&&login.record){cacheDevRecord(login.record);
            currentUser=login.record.username;store.set(SESSION,currentUser);
            writeSessionCookie(loadAccounts()[currentUser]);
            showApp();log("account","signed in via register recovery");
            toast("Welcome back ✓");return}
        }
        err.textContent="That account is already registered and that password doesn't match it. Sign in with XTT Account instead.";return}
      err.textContent="Registry rejected the signup ("+reply.error+").";return}
    if(reply&&reply.ok&&reply.record)acc.xuid=xuidOf(reply.record);
  }else if(existing){
    err.textContent="That account already exists on this device and that password doesn't match it. Sign in with XTT Account instead.";return;
  }
  const all=loadAccounts();all[user]=acc;store.set(ACCOUNTS,all);
  currentUser=user;store.set(SESSION,user);writeSessionCookie(acc);
  showApp();log("account","developer account registered");
  toast(isFounder(acc)?"Welcome, Founder ★":"Welcome to XTT Developer ✓");
});
/* Sign-in is its own page: accounts.xtt.one/authorize/?id=#DEVELOPER%/[account]/account.select
   If a developer account is already detected here, preselect it in the literal segment. */
function updateAuthorizeLink(preferred){
  const link=$("#authorizeLink");if(!link)return;
  const known=Object.keys(loadAccounts());
  const seg=preferred?encodeURIComponent(preferred):known.length?encodeURIComponent(known[0]):"[account]";
  link.href="https://accounts.xtt.one/authorize/?id=#DEVELOPER%/"+seg+"/account.select";
}
updateAuthorizeLink();
const shaHex=str=>Array.from(xttSha256(enc.encode(str))).map(b=>b.toString(16).padStart(2,"0")).join("");
/* Authorize proof window: 30 minutes either way (clock skew / slow or
   backgrounded tabs / registry sync must not eat a 5-minute window).
   Sessions themselves never expire by date/year. */
const AUTHORIZE_PROOF_WINDOW_MS=30*60*1000;
function authorizeProofState(acc,username,ts,proof,now){
  if(!acc||!acc.hash)return "not-synced";
  if(shaHex(acc.hash+":"+username+":"+ts)!==proof)return "invalid";
  if(!Number.isFinite(ts)||Math.abs(now-ts)>AUTHORIZE_PROOF_WINDOW_MS)return "expired";
  return "ok";
}
async function handleAuthorizeReturn(){
  const m=(location.hash||"").match(/^#authorize\/([^/]+)\/(\d+)\/([0-9a-f]{64})$/i);
  if(!m)return false;
  let username=decodeURIComponent(m[1]).toLowerCase();const ts=Number(m[2]),proof=m[3].toLowerCase();
  /* Judge the proof against arrival time, and check the local account
     FIRST: awaiting the peer registry before the window check let a slow
     election/sync (or a backgrounded New Year tab) expire a fresh proof. */
  const arrivedAt=Date.now();
  let acc=findLocalAccount(username);
  let state=authorizeProofState(acc,username,ts,proof,arrivedAt);
  if(state==="not-synced"||state==="invalid"){
    /* Account may only exist in the registry / local hash may be stale:
       give sync one bounded chance, then re-check against arrival time. */
    await Promise.race([peerReady,new Promise(r=>setTimeout(r,12000))]);
    importRegistryCache();
    acc=findLocalAccount(username)||acc;
    state=authorizeProofState(acc,username,ts,proof,arrivedAt);
  }
  let ok=state==="ok";
  /* Cookie session beats registry sync: if accounts.xtt.one signed this
     browser in, the .xtt.one cookie is already here even when the
     account record hasn't gossiped to this origin. Log in from it. */
  if(!ok){
    const c=readSessionCookie();
    if(c&&(c.username===username||state==="not-synced")){
      acc=ensureAccountFromCookie(c);
      if(acc){ok=true;state="ok";username=c.username}}
  }
  /* ?xuid= from the authorize redirect: shown in the URL, but the account
     record is the source of truth — a mismatched value is replaced with
     the account's real XUID rather than trusted. */
  const xuid=acc?xuidOf(acc):normXuid(new URLSearchParams(location.search).get("xuid"));
  history.replaceState(null,"",location.pathname+(xuid?"?xuid="+encodeURIComponent(xuid):"")+"#overview");
  if(!ok){showAuth();setTab(true);updateAuthorizeLink(username);
    const e=$("#loginError");
    if(e)e.textContent=(state==="expired"
      ?"That sign-in link expired (links last 30 minutes)."
      :state==="not-synced"
      ?"Your account hasn't synced to this browser yet — the registry may be offline."
      :"That sign-in link couldn't be verified.")
      +" Tap \u201CSign in with XTT Account\u201D to try again; a fresh link is generated each time.";
    return true}
  currentUser=username;store.set(SESSION,currentUser);writeSessionCookie(acc);showApp();
  log("account","signed in via XTT Account authorize");
  toast(isFounder(acc)?"Welcome back, Founder ★":"Welcome back ✓");return true;
}
$("#logoutBtn").addEventListener("click",()=>{log("account","logged out");currentUser=null;store.del(SESSION);clearSessionCookie();showAuth();setTab(true);updateAuthorizeLink()});

/* ---------- routing ---------- */
const ROUTES=["overview","profile","projects","analytics","status","changelog","support","api","keys","embed",
 "docstemplate","gamesubmit","manifest","deeplink","bang","webhooks","json","base64","uuid","color","regex","dns","http","console","logs","jwt","urltools","markdown","cron","timestamp","password","hash","diff","meta","seo","gradient","qr","lorem","convert","founder","settings"];
const TITLES={founder:"Founder Exclusive",api:"API Documentation",docstemplate:"Docs Template",gamesubmit:"Submit a Game",deeplink:"Link Builder",bang:"Bang Creator",http:"HTTP Checker",dns:"DNS Lookup",uuid:"UUID Generator",json:"JSON Formatter"};
function route(){
  if(!currentUser)return;
  let name=(location.hash||"#overview").slice(1).toLowerCase();
  if(name==="websitebuilder")name="founder";
  if(!ROUTES.includes(name))name="overview";
  $$("[data-panel]").forEach(p=>p.hidden=p.dataset.panel!==name);
  $$("#sideNav a").forEach(a=>a.classList.toggle("active",a.dataset.route===name));
  document.title=name==="overview"?"XTT Developer Portal":(TITLES[name]||name[0].toUpperCase()+name.slice(1))+" · XTT Developer";
  if(name==="analytics")renderAnalytics();
  if(name==="overview")renderStats();
  if(name==="founder")renderFounderGate();
  if(name==="console")renderConsole();
  if(name==="logs")renderLogs();
  closeSidebar();window.scrollTo(0,0);
}
window.addEventListener("hashchange",route);
const sidebar=$("#sidebar"),scrim=$("#scrim"),menuBtn=$("#menuBtn");
function closeSidebar(){sidebar.classList.remove("open");scrim.hidden=true;menuBtn.setAttribute("aria-expanded","false")}
menuBtn.addEventListener("click",()=>{const o=sidebar.classList.toggle("open");scrim.hidden=!o;menuBtn.setAttribute("aria-expanded",String(o))});
scrim.addEventListener("click",closeSidebar);
$$("[data-copy]").forEach(b=>b.addEventListener("click",()=>{
  const el=document.getElementById(b.dataset.copy);if(el)copyText(el.textContent.trim(),"Copied");
}));

/* ---------- identity / profile / settings ---------- */
function initials(name){return (name||"?").trim().split(/\s+/).slice(0,2).map(w=>w[0]).join("").toUpperCase()||"?"}
function renderIdentity(){
  const a=account();if(!a)return;
  $("#devName").textContent=a.display;
  /* Display name above, username/email below. No XUID in the UI. */
  $("#devHandle").textContent="@"+a.username+(a.email?" · "+a.email:"")+(isFounder(a)?" · ★ Founder":"");
  $("#welcomeName").textContent=a.display;
  for(const id of["#devAvatar","#profileAvatar"]){const el=$(id);el.textContent=initials(a.display);el.style.background=a.color||"#6f5fe0"}
  $("#profileDisplay").textContent=a.display;
  $("#profileMeta").textContent=(isFounder(a)?"★ Founder of XTT · ":"")+"@"+a.username+(a.email?" · "+a.email:"")+" · "+(a.role||"Developer")+(a.company?" · "+a.company:"")+
    " · developer since "+String(a.created||"").slice(0,10)+(a.bio?" — "+a.bio:"");
  $("#profDisplay").value=a.display;$("#profEmail").value=a.email||"";$("#profCompany").value=a.company||"";
  $("#profWebsite").value=a.website||"";$("#profRole").value=a.role||"Developer";$("#profColor").value=a.color||"#6f5fe0";
  $("#profBio").value=a.bio||"";
  if(!$("#mfDev").value)$("#mfDev").value=a.company||a.display;
  if(!$("#gameDev").value)$("#gameDev").value=a.company||a.display;
  renderFounderGate();
}
$("#profileForm").addEventListener("submit",e=>{
  e.preventDefault();
  saveAccount({display:$("#profDisplay").value.trim()||currentUser,email:normEmail($("#profEmail").value),
    accountRole:isFounder({email:$("#profEmail").value})?"founder":"member",
    company:$("#profCompany").value.trim(),website:$("#profWebsite").value.trim(),
    role:$("#profRole").value,color:$("#profColor").value,bio:$("#profBio").value.trim()});
  writeSessionCookie(account());
  renderIdentity();log("profile","profile updated");toast("Profile saved ✓");
});
$("#passForm").addEventListener("submit",async e=>{
  e.preventDefault();const a=account();
  if(!a||!a.hash){toast("Password is managed on XTT Accounts until the full record syncs here");return}
  if(await hashPassword($("#passCurrent").value,a.salt)!==a.hash){toast("Current password is wrong");return}
  const salt=newSalt();saveAccount({salt,hash:await hashPassword($("#passNew").value,salt)});
  e.target.reset();log("account","password changed");toast("Password changed ✓");
});
function applySettings(){
  const s=settings();
  document.documentElement.style.setProperty("--accent",s.accent);
  document.body.classList.toggle("reduce-motion",s.motion==="reduce");
  $("#setClock").value=s.clock;$("#setTz").value=s.tz;$("#setAccent").value=s.accent;$("#setMotion").value=s.motion;
  tickClock();
}
$("#settingsForm").addEventListener("submit",e=>{
  e.preventDefault();
  saveUser("settings",{clock:$("#setClock").value,tz:$("#setTz").value,accent:$("#setAccent").value,motion:$("#setMotion").value});
  applySettings();log("settings","settings saved");toast("Settings saved ✓");
});
$("#exportBtn").addEventListener("click",()=>{
  const a=account();if(!a)return;
  const data={format:"xtt-developer-account",version:1,exported:new Date().toISOString(),
    account:a,projects:loadUser("projects",[]),tickets:loadUser("tickets",[]),
    bangs:loadUser("bangs",[]),founderSites:loadUser("founderSites",[]),settings:settings(),logs:loadUser("logs",[]).map(l=>({...l,msg:scrubXuid(l.msg)}))};
  download(currentUser+".xttdeveloper.json",JSON.stringify(data,null,2),"application/json");
  log("account","account exported (no API keys included)");
});
$("#importFile").addEventListener("change",async e=>{
  const f=e.target.files[0];if(!f)return;
  try{
    const data=JSON.parse(await f.text());
    if(data.format!=="xtt-developer-account"||!data.account||!data.account.username)throw new Error("bad format");
    const user=data.account.username,all=loadAccounts();
    if(all[user]&&!confirm("Replace the existing stored account @"+user+"?"))return;
    all[user]={...data.account,xuid:xuidOf({...data.account,username:user})};
    store.set(ACCOUNTS,all);currentUser=user;store.set(SESSION,user);writeSessionCookie(all[user]);
    saveUser("projects",data.projects||[]);saveUser("tickets",data.tickets||[]);
    saveUser("bangs",data.bangs||[]);saveUser("founderSites",data.founderSites||[]);saveUser("settings",data.settings||{});saveUser("logs",data.logs||[]);
    showApp();log("account","account imported");toast("Account imported ✓");
  }catch(err){toast("Import failed: not an XTT developer account file")}
  e.target.value="";
});
$("#deleteAccountBtn").addEventListener("click",()=>{
  if(prompt("Type your username to delete your developer account:")!==currentUser){toast("Deletion cancelled");return}
  for(const k of["projects","tickets","bangs","settings","logs","keys","founderSites"])store.del(userKey(k));
  const all=loadAccounts();delete all[currentUser];store.set(ACCOUNTS,all);
  currentUser=null;store.del(SESSION);clearSessionCookie();showAuth();setTab(false);toast("Developer account deleted");
});

/* ---------- stats / analytics ---------- */
function renderStats(){
  if(!currentUser)return;
  $("#statProjects").textContent=loadUser("projects",[]).length;
  $("#statKeys").textContent=loadUser("keys",[]).length;
  $("#statTickets").textContent=loadUser("tickets",[]).length;
  $("#statLogs").textContent=loadUser("logs",[]).length;
}
function bars(el,rows){
  const max=Math.max(1,...rows.map(r=>r[1]));
  el.innerHTML=rows.length?rows.map(r=>'<div class="bar-row"><span>'+esc(r[0])+'</span><div class="bar"><i style="width:'+
    Math.round(r[1]/max*100)+'%"></i></div><strong>'+r[1]+"</strong></div>").join("")
    :'<p class="muted">Nothing yet — use the portal and this fills in.</p>';
}
function renderAnalytics(){
  const logs=loadUser("logs",[]);
  $("#anActions").textContent=logs.length;
  $("#anProjects").textContent=loadUser("projects",[]).length;
  $("#anKeys").textContent=loadUser("keys",[]).length;
  $("#anTickets").textContent=loadUser("tickets",[]).length;
  const byKind={};logs.forEach(l=>byKind[l.kind]=(byKind[l.kind]||0)+1);
  bars($("#anBars"),Object.entries(byKind).sort((a,b)=>b[1]-a[1]));
  const days=[];
  for(let i=6;i>=0;i--){const d=new Date(Date.now()-i*864e5),key=d.toISOString().slice(0,10);
    days.push([d.toLocaleDateString("en-GB",{weekday:"short"}),logs.filter(l=>l.t.slice(0,10)===key).length]);}
  bars($("#anDays"),days);
}

/* ---------- projects CRUD ---------- */
let editingProject=-1;
function renderProjects(){
  const list=loadUser("projects",[]),ul=$("#projectList");
  $("#projectEmpty").hidden=list.length>0;ul.innerHTML="";
  list.forEach((p,i)=>{
    const li=document.createElement("li");li.className="key-item";
    li.innerHTML='<div class="key-meta"><strong>'+esc(p.name)+'</strong><small><span class="tag">'+esc(p.type)+
      '</span> <span class="tag">'+esc(p.status)+"</span> "+esc(p.desc||"")+
      (p.url?' · <a href="'+esc(p.url)+'" target="_blank" rel="noopener">'+esc(p.url)+"</a>":"")+"</small></div>"+
      '<button class="btn btn-small" data-a="edit" type="button">Edit</button>'+
      '<button class="btn btn-small btn-danger" data-a="del" type="button">Delete</button>';
    li.querySelector('[data-a="edit"]').addEventListener("click",()=>{
      editingProject=i;$("#projName").value=p.name;$("#projType").value=p.type;$("#projUrl").value=p.url||"";
      $("#projStatus").value=p.status;$("#projDesc").value=p.desc||"";
      $("#projSubmit").textContent="Save changes";$("#projCancel").hidden=false;$("#projName").focus();
    });
    li.querySelector('[data-a="del"]').addEventListener("click",()=>{
      if(!confirm("Delete project "+p.name+"?"))return;
      list.splice(i,1);saveUser("projects",list);renderProjects();renderStats();log("project","deleted "+p.name);
    });
    ul.appendChild(li);
  });
}
$("#projCancel").addEventListener("click",()=>{editingProject=-1;$("#projectForm").reset();
  $("#projSubmit").textContent="Add project";$("#projCancel").hidden=true});
$("#projectForm").addEventListener("submit",e=>{
  e.preventDefault();const list=loadUser("projects",[]);
  const p={name:$("#projName").value.trim(),type:$("#projType").value,url:$("#projUrl").value.trim(),
    status:$("#projStatus").value,desc:$("#projDesc").value.trim(),updated:new Date().toISOString()};
  if(editingProject>=0){list[editingProject]={...list[editingProject],...p};log("project","updated "+p.name)}
  else{list.push({id:Date.now(),created:p.updated,...p});log("project","added "+p.name)}
  saveUser("projects",list);editingProject=-1;e.target.reset();
  $("#projSubmit").textContent="Add project";$("#projCancel").hidden=true;
  renderProjects();renderStats();toast("Project saved ✓");
});

/* ---------- support tickets ---------- */
function renderTickets(){
  const list=loadUser("tickets",[]),ul=$("#ticketList");
  $("#ticketEmpty").hidden=list.length>0;ul.innerHTML="";
  list.slice().reverse().forEach(t=>{
    const li=document.createElement("li");li.className="key-item";
    li.innerHTML='<div class="key-meta"><strong>#'+t.id+" "+esc(t.subject)+'</strong><small><span class="tag">'+
      esc(t.cat)+'</span> <span class="tag">'+esc(t.pri)+' priority</span> <span class="tag">'+esc(t.status)+
      "</span> "+esc(t.created.slice(0,10))+"</small><small>"+esc(t.body)+"</small></div>"+
      '<button class="btn btn-small" data-a="copy" type="button">Copy</button>'+
      '<button class="btn btn-small" data-a="toggle" type="button">'+(t.status==="Open"?"Close":"Reopen")+"</button>"+
      '<button class="btn btn-small btn-danger" data-a="del" type="button">Delete</button>';
    const real=()=>loadUser("tickets",[]);
    li.querySelector('[data-a="copy"]').addEventListener("click",()=>
      copyText("Ticket #"+t.id+" ["+t.cat+"/"+t.pri+"] "+t.subject+"\nFrom: @"+currentUser+"\n\n"+t.body,"Ticket copied"));
    li.querySelector('[data-a="toggle"]').addEventListener("click",()=>{
      const all=real(),x=all.find(y=>y.id===t.id);if(x)x.status=x.status==="Open"?"Closed":"Open";
      saveUser("tickets",all);renderTickets();log("support","ticket #"+t.id+" "+(x?x.status:""));
    });
    li.querySelector('[data-a="del"]').addEventListener("click",()=>{
      saveUser("tickets",real().filter(y=>y.id!==t.id));renderTickets();renderStats();
    });
    ul.appendChild(li);
  });
}
$("#ticketForm").addEventListener("submit",e=>{
  e.preventDefault();const list=loadUser("tickets",[]);
  const t={id:1000+list.length+Math.floor(Math.random()*90),subject:$("#ticketSubject").value.trim(),
    cat:$("#ticketCat").value,pri:$("#ticketPri").value,project:$("#ticketProject").value.trim(),
    body:$("#ticketBody").value.trim(),status:"Open",created:new Date().toISOString()};
  list.push(t);saveUser("tickets",list);e.target.reset();renderTickets();renderStats();
  log("support","ticket #"+t.id+" created");toast("Ticket #"+t.id+" created — copy it and send it to XTT ✓");
});

/* ---------- changelog ---------- */
const CHANGELOG=[
 ["2026-12-31","Developer accounts","The portal now requires a registered XTT developer account (local, hashed, exportable)."],
 ["2026-12-31","More builder tools","API docs, XTTCHAT embed, Docs template, game submission, app manifest, link builder and bang creator."],
 ["2026-12-31","Pixie bring-your-own-key","NVIDIA Build, Gemini, OpenAI and xAI Grok keys in Pixie, with free-brain fallback."],
 ["2026-12-31","XTT Search keyword URLs","search.xtt.one/keyword:your+query is the canonical search link."],
 ["2026-12-28","XTTPLAY + Paper Clash","Community games shelf and real-multiplayer Paper Clash."]];
function renderChangelog(){
  $("#changelogList").innerHTML=CHANGELOG.map(c=>'<div class="note" style="margin-bottom:12px"><p><span class="tag">'+
    c[0]+"</span> <strong>"+esc(c[1])+"</strong></p><p>"+esc(c[2])+"</p></div>").join("");
}

/* ---------- API docs / link builder / bang ---------- */
const keywordUrl=q=>"https://search.xtt.one/keyword:"+encodeURIComponent(q.trim()).replace(/%20/g,"+");
function updateApiSearch(){
  const url=keywordUrl($("#apiQuery").value||"");
  $("#apiSearchOut").textContent=url;$("#apiSearchOpen").href=url;
}
$("#apiQuery").addEventListener("input",updateApiSearch);
$("#apiSearchForm").addEventListener("submit",e=>{e.preventDefault();updateApiSearch();log("api","search URL built")});
function updateLink(){
  const t=$("#linkType").value,v=$("#linkValue").value.trim();
  const urls={search:keywordUrl(v),pixie:"https://search.xtt.one/pixie/?q="+encodeURIComponent(v).replace(/%20/g,"+"),
    docs:"https://docs.xtt.one/articles/?id="+encodeURIComponent(v.toLowerCase().replace(/\s+/g,"-"))+"/direct:stormy",
    download:"https://download.xtt.one/",play:"https://download.xtt.one/",chat:"https://chat.xtt.one/"};
  $("#linkOut").textContent=urls[t];$("#linkOpen").href=urls[t];
  $("#linkValue").disabled=["download","play","chat","home"].includes(t);
}
$("#linkType").addEventListener("change",updateLink);
$("#linkValue").addEventListener("input",updateLink);
function bangUrl(){return $("#bangTemplate").value.replace("{query}",encodeURIComponent($("#bangTest").value.trim()))}
function renderBangs(){
  const list=loadUser("bangs",[]),ul=$("#bangList");
  $("#bangEmpty").hidden=list.length>0;ul.innerHTML="";
  list.forEach((b,i)=>{
    const li=document.createElement("li");li.className="key-item";
    li.innerHTML='<div class="key-meta"><strong>!'+esc(b.name)+'</strong><small>'+esc(b.site)+" · "+esc(b.template)+"</small></div>"+
      '<button class="btn btn-small btn-danger" type="button">Delete</button>';
    li.querySelector("button").addEventListener("click",()=>{
      list.splice(i,1);saveUser("bangs",list);renderBangs();log("bang","deleted !"+b.name);
    });
    ul.appendChild(li);
  });
}
["bangName","bangSite","bangTemplate","bangTest"].forEach(id=>
  $("#"+id).addEventListener("input",()=>$("#bangOut").textContent=bangUrl()));
$("#bangForm").addEventListener("submit",e=>{
  e.preventDefault();
  const name=$("#bangName").value.trim().toLowerCase().replace(/^!/,"");
  if(!/^[a-z0-9]{1,20}$/.test(name)){toast("Bang: letters/numbers only");return}
  const list=loadUser("bangs",[]).filter(b=>b.name!==name);
  list.push({name,site:$("#bangSite").value.trim(),template:$("#bangTemplate").value.trim()});
  saveUser("bangs",list);renderBangs();log("bang","saved !"+name);toast("Bang !"+name+" saved ✓");
});

/* ---------- keys ---------- */
const mask=k=>"••••"+String(k).slice(-4);
function renderKeys(){
  const keys=loadUser("keys",[]),ul=$("#keyList");
  $("#keyEmpty").hidden=keys.length>0;ul.innerHTML="";
  keys.forEach((entry,i)=>{
    const li=document.createElement("li");li.className="key-item";
    li.innerHTML='<div class="key-meta"><strong>'+esc(entry.label)+'</strong><small><span class="tag">'+
      esc(entry.provider)+'</span> <span class="key-masked">'+esc(mask(entry.key))+"</span></small></div>"+
      '<button class="btn btn-small" data-a="copy" type="button">Copy</button>'+
      '<button class="btn btn-small" data-a="reveal" type="button">Reveal</button>'+
      '<button class="btn btn-small btn-danger" data-a="del" type="button">Delete</button>';
    li.querySelector('[data-a="copy"]').addEventListener("click",()=>copyText(entry.key,entry.label+" key copied"));
    li.querySelector('[data-a="reveal"]').addEventListener("click",ev=>{
      const m=li.querySelector(".key-masked"),shown=m.textContent===entry.key;
      m.textContent=shown?mask(entry.key):entry.key;ev.target.textContent=shown?"Reveal":"Hide";
    });
    li.querySelector('[data-a="del"]').addEventListener("click",()=>{
      keys.splice(i,1);saveUser("keys",keys);renderKeys();renderStats();log("keys","deleted "+entry.label);
    });
    ul.appendChild(li);
  });
}
$("#keyForm").addEventListener("submit",e=>{
  e.preventDefault();const key=$("#keyValue").value.trim();if(!key)return;
  const keys=loadUser("keys",[]);
  keys.push({label:$("#keyLabel").value.trim()||$("#keyProvider").value+" key",
    provider:$("#keyProvider").value,key,added:new Date().toISOString()});
  saveUser("keys",keys);e.target.reset();renderKeys();renderStats();
  log("keys","key saved (masked)");toast("Key saved locally ✓");
});

/* ---------- embed / docs template / game / manifest ---------- */
function updateEmbed(){
  const style=$("#embedStyle").value,text=esc($("#embedText").value||"Chat on XTTCHAT"),
    color=$("#embedColor").value,h=$("#embedHeight").value||560;
  $("#embedOut").textContent=
    style==="iframe"?'<iframe src="https://chat.xtt.one/" title="XTTCHAT" loading="lazy" style="width:100%;height:'+h+'px;border:0;border-radius:16px"></iframe>'
    :style==="card"?'<a href="https://chat.xtt.one/" target="_blank" rel="noopener" style="display:block;padding:20px;border-radius:16px;background:#191919;color:#fff;font-family:sans-serif;text-decoration:none"><strong>'+text+'</strong><br><span style="opacity:.7">Free forever chat on XTT</span></a>'
    :'<a href="https://chat.xtt.one/" target="_blank" rel="noopener" style="display:inline-block;padding:12px 22px;border-radius:999px;background:'+color+';color:#fff;font-family:sans-serif;font-weight:600;text-decoration:none">'+text+"</a>";
}
["embedStyle","embedText","embedColor","embedHeight"].forEach(id=>$("#"+id).addEventListener("input",updateEmbed));
function docsJson(){
  const body=$("#docsBody").value.split("\n").map(s=>s.trim()).filter(Boolean)
    .map(line=>line.startsWith("## ")?{type:"heading",text:line.slice(3)}:{type:"paragraph",text:line});
  return JSON.stringify({slug:$("#docsSlug").value.trim().toLowerCase().replace(/\s+/g,"-"),
    title:$("#docsTitle").value.trim(),summary:$("#docsSummary").value.trim(),
    author:"@"+(currentUser||"developer"),body},null,2);
}
["docsTitle","docsSlug","docsSummary","docsBody"].forEach(id=>
  $("#"+id).addEventListener("input",()=>$("#docsOut").textContent=docsJson()));
$("#docsDownload").addEventListener("click",()=>{download(($("#docsSlug").value||"article")+".json",docsJson(),"application/json");log("docs","article template downloaded")});
$("#gameForm").addEventListener("submit",e=>{
  e.preventDefault();
  $("#gameOut").textContent=["XTTPLAY GAME SUBMISSION","Title: "+$("#gameTitle").value.trim(),
    "Genre: "+$("#gameGenre").value,"Play URL: "+$("#gameUrl").value.trim(),
    "Platforms: "+$("#gamePlatforms").value,"Multiplayer: "+$("#gameMulti").value,
    "Developer: "+($("#gameDev").value.trim()||"@"+currentUser),"Developer account: @"+currentUser,
    "","Description:",""+$("#gameDesc").value.trim()].join("\n");
  log("games","game submission prepared: "+$("#gameTitle").value.trim());
  toast("Submission ready — copy it into a support ticket ✓");
});
function manifestJson(){
  return JSON.stringify({name:$("#mfName").value.trim(),version:$("#mfVersion").value.trim(),
    developer:$("#mfDev").value.trim(),platform:$("#mfPlatform").value,
    homepage:$("#mfHome").value.trim(),download:$("#mfDownload").value.trim(),
    themeColor:$("#mfColor").value,freeForever:$("#mfFree").value==="true",
    description:$("#mfDesc").value.trim()},null,2);
}
["mfName","mfVersion","mfDev","mfPlatform","mfHome","mfDownload","mfColor","mfFree","mfDesc"]
  .forEach(id=>$("#"+id).addEventListener("input",()=>$("#manifestOut").textContent=manifestJson()));
$("#manifestDownload").addEventListener("click",()=>{download("manifest.json",manifestJson(),"application/json");log("manifest","manifest downloaded")});

/* ---------- status ---------- */
const SITES=[["XTT Search","https://search.xtt.one/"],["Pixie","https://search.xtt.one/pixie/"],["XTT Docs","https://docs.xtt.one/index/"],["Downloads","https://download.xtt.one/"],["Developer Portal","https://developer.xtt.one/"],["Accounts","https://accounts.xtt.one/"],["XTTCHAT","https://chat.xtt.one/"]];
async function probe(url){
  const t0=performance.now();
  try{const r=await fetch(url,{cache:"no-store"});return{ok:r.ok,label:"HTTP "+r.status,ms:Math.round(performance.now()-t0)}}
  catch(e){
    try{await fetch(url,{mode:"no-cors",cache:"no-store"});
      return{ok:true,label:"reachable (opaque)",ms:Math.round(performance.now()-t0)}}
    catch(e2){return{ok:false,label:"unreachable",ms:Math.round(performance.now()-t0)}}
  }
}
function renderStatus(){
  const ul=$("#statusList");ul.innerHTML="";
  SITES.forEach(([name,url])=>{
    const li=document.createElement("li");li.className="project-item";
    li.innerHTML='<div class="project-meta"><strong>'+esc(name)+'</strong><small><a href="'+url+
      '" target="_blank" rel="noopener">'+url+'</a></small></div><span class="status status-idle">not checked</span>'+
      '<button class="btn btn-small" type="button">Check</button>';
    li.querySelector("button").addEventListener("click",async()=>{
      const st=li.querySelector(".status");st.className="status status-wait";st.textContent="checking…";
      const r=await probe(url);
      st.className="status "+(r.ok?"status-ok":"status-bad");st.textContent=r.label+" · "+r.ms+" ms";
      log("status",name+": "+r.label);
    });
    ul.appendChild(li);
  });
}
$("#checkAllBtn").addEventListener("click",()=>$$("#statusList button").forEach(b=>b.click()));

/* ---------- tools: webhook / json / base64 / uuid ---------- */
$("#webhookForm").addEventListener("submit",async e=>{
  e.preventDefault();const out=$("#whResult");out.textContent="Sending…";
  let headers={"Content-Type":$("#whType").value};
  try{if($("#whHeaders").value.trim())headers={...headers,...JSON.parse($("#whHeaders").value)}}
  catch(err){out.textContent="Headers are not valid JSON.";return}
  const method=$("#whMethod").value,t0=performance.now();
  try{
    const r=await fetch($("#whUrl").value.trim(),{method,headers,
      body:method==="GET"?undefined:$("#whBody").value});
    out.textContent="HTTP "+r.status+" "+r.statusText+" · "+Math.round(performance.now()-t0)+" ms\n\n"+
      (await r.text()).slice(0,4000);
    log("webhook",method+" "+$("#whUrl").value.trim()+" → "+r.status);
  }catch(err){
    out.textContent="Request blocked or failed ("+err.message+").\nIf the URL is right, the target probably does not allow CORS from browsers.";
    log("webhook",method+" failed/blocked");
  }
});
function jsonRun(mode){
  const out=$("#jsonOutput");
  try{const v=JSON.parse($("#jsonInput").value);
    out.textContent=mode==="minify"?JSON.stringify(v):JSON.stringify(v,null,2);
    if(mode==="validate")out.textContent="Valid JSON ✓\n\n"+out.textContent;
    log("json",mode);
  }catch(err){out.textContent="Invalid JSON: "+err.message}
}
$("#jsonFormat").addEventListener("click",()=>jsonRun("format"));
$("#jsonMinify").addEventListener("click",()=>jsonRun("minify"));
$("#jsonValidate").addEventListener("click",()=>jsonRun("validate"));
$("#b64Encode").addEventListener("click",()=>{
  try{$("#b64Output").textContent=btoa(String.fromCharCode(...enc.encode($("#b64Input").value)));log("base64","encoded")}
  catch(e){$("#b64Output").textContent="Encode failed: "+e.message}
});
$("#b64Decode").addEventListener("click",()=>{
  try{$("#b64Output").textContent=new TextDecoder().decode(fromB64($("#b64Input").value.trim()));log("base64","decoded")}
  catch(e){$("#b64Output").textContent="Decode failed: not valid Base64."}
});
function makeUuid(){
  if(window.crypto&&crypto.randomUUID)return crypto.randomUUID();
  const b=xttRandomBytes(16);
  b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;
  const h=[...b].map(x=>x.toString(16).padStart(2,"0")).join("");
  return h.slice(0,8)+"-"+h.slice(8,12)+"-"+h.slice(12,16)+"-"+h.slice(16,20)+"-"+h.slice(20);
}
$("#uuidGen").addEventListener("click",()=>{
  const n=Math.min(100,Math.max(1,Number($("#uuidCount").value)||1));
  let list=Array.from({length:n},makeUuid);
  if($("#uuidUpper").value==="yes")list=list.map(s=>s.toUpperCase());
  $("#uuidOutput").textContent=list.join("\n");log("uuid",n+" generated");
});

/* ---------- color ---------- */
const hexRgb=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16));
const rgbHex=(r,g,b)=>"#"+[r,g,b].map(v=>Math.round(Math.min(255,Math.max(0,v))).toString(16).padStart(2,"0")).join("");
function luminance(r,g,b){const f=v=>{v/=255;return v<=0.03928?v/12.92:Math.pow((v+0.055)/1.055,2.4)};
  return 0.2126*f(r)+0.7152*f(g)+0.0722*f(b)}
function renderColor(){
  const hex=$("#colorInput").value,[r,g,b]=hexRgb(hex);
  $("#colorSwatch").style.background=hex;
  const max=Math.max(r,g,b),min=Math.min(r,g,b),l=(max+min)/510;
  let h=0;const d=max-min;
  if(d){h=max===r?((g-b)/d)%6:max===g?(b-r)/d+2:(r-g)/d+4;h=Math.round(h*60);if(h<0)h+=360}
  const s=d?Math.round(d/(1-Math.abs(2*l-1))/255*100):0;
  const vals=[hex.toUpperCase(),"rgb("+r+", "+g+", "+b+")","hsl("+h+", "+s+"%, "+Math.round(l*100)+"%)"];
  $("#colorValues").innerHTML=vals.map(v=>'<button class="btn btn-small" type="button" data-v="'+v+'">'+v+"</button>").join("");
  $$("#colorValues button").forEach(btn=>btn.addEventListener("click",()=>copyText(btn.dataset.v,"Color copied")));
  const shades=[];
  for(let i=0;i<6;i++){const f=i/5;shades.push(rgbHex(r*f,g*f,b*f))}
  for(let i=1;i<=5;i++){const f=i/6;shades.push(rgbHex(r+(255-r)*f,g+(255-g)*f,b+(255-b)*f))}
  $("#shadeRow").innerHTML=shades.map(c=>'<button class="shade" type="button" title="'+c+'" style="background:'+c+'" data-c="'+c+'"></button>').join("");
  $$("#shadeRow .shade").forEach(btn=>btn.addEventListener("click",()=>{
    $("#colorInput").value=btn.dataset.c;renderColor();
  }));
  const lum=luminance(r,g,b),vsBlack=(lum+0.05)/0.05,vsWhite=1.05/(lum+0.05);
  $("#contrastNote").textContent="Contrast vs black "+vsBlack.toFixed(2)+":1 · vs white "+vsWhite.toFixed(2)+
    ":1 · better text on this color: "+(vsBlack>vsWhite?"black":"white")+".";
}
$("#colorInput").addEventListener("input",renderColor);

/* ---------- regex ---------- */
function runRegex(){
  const out=$("#regexOutput"),text=$("#regexText").value;
  try{
    let flags=$("#regexFlags").value.replace(/[^dgimsuvy]/g,"");
    if(!flags.includes("g"))flags+="g";
    const re=new RegExp($("#regexPattern").value,flags);
    const matches=[...text.matchAll(re)];
    $("#regexCount").textContent=matches.length;
    let html="",last=0;
    for(const m of matches){
      if(m.index<last)continue;
      html+=esc(text.slice(last,m.index))+"<mark>"+esc(m[0]||"∅")+"</mark>";
      last=m.index+(m[0]?m[0].length:1);
      if(!m[0])html+=esc(text.slice(m.index,m.index+1));
    }
    html+=esc(text.slice(last));
    const groups=matches.filter(m=>m.length>1).map((m,i)=>"#"+(i+1)+": "+m.slice(1).join(" | ")).join("\n");
    out.innerHTML=html+(groups?"\n\nGroups:\n"+esc(groups):"");
  }catch(err){$("#regexCount").textContent="0";out.textContent="Invalid regex: "+err.message}
}
["regexPattern","regexFlags","regexText"].forEach(id=>$("#"+id).addEventListener("input",runRegex));

/* ---------- dns / http ---------- */
$("#dnsForm").addEventListener("submit",async e=>{
  e.preventDefault();const out=$("#dnsResult");out.textContent="Looking up…";
  const name=$("#dnsName").value.trim(),type=$("#dnsType").value;
  try{
    const r=await fetch("https://cloudflare-dns.com/dns-query?name="+encodeURIComponent(name)+"&type="+type,
      {headers:{accept:"application/dns-json"}});
    const j=await r.json();
    out.textContent=(j.Answer&&j.Answer.length)
      ?j.Answer.map(a=>a.name+"  "+a.TTL+"s  "+type+"  "+a.data).join("\n")
      :"No "+type+" records for "+name+" (status "+j.Status+").";
    log("dns",name+" "+type);
  }catch(err){out.textContent="Lookup failed: "+err.message}
});
$("#httpForm").addEventListener("submit",async e=>{
  e.preventDefault();const out=$("#httpResult");out.textContent="Checking…";
  const url=$("#httpUrl").value.trim(),r=await probe(url);
  out.textContent=url+"\n"+r.label+" · "+r.ms+" ms"+(r.label.includes("opaque")
    ?"\n(The site answered, but CORS hides the exact status from browsers.)":"");
  log("http",url+" → "+r.label);
});

/* ---------- console ---------- */
/* Extra commands: help is generated from this table, so the list the
   user sees always matches what actually runs. XUIDs never print
   (whoami/storage show names and counts only), no main-site links,
   no internal install/hidden-app details. */
const CONSOLE_SERVICES=[
  ["chat","XTTCHAT","https://chat.xtt.one/"],
  ["docs","XTT Docs","https://docs.xtt.one/index/"],
  ["search","XTT Search (explore57)","https://search.xtt.one/"],
  ["pixie","Pixie","https://search.xtt.one/pixie/"],
  ["explore57","explore57","https://search.xtt.one/explore57/"],
  ["download","XTT Download","https://download.xtt.one/"],
  ["developer","XTT Developer","https://developer.xtt.one/"],
  ["accounts","XTT Accounts","https://accounts.xtt.one/"]];
const CONSOLE_JOKES=[
  "Why do programmers prefer dark mode? Because light attracts bugs.",
  "Knock knock. Who's there? Cache. Cache who? Cache me if you can — I already loaded.",
  "There are only 10 types of developers: those who understand binary and those who don't.",
  "Why did the developer go broke? He used up all his cache.",
  "A SQL query walks into a bar, sees two tables and asks: mind if I join you?",
  "Why do Java developers wear glasses? Because they don't C#.",
  "Pixie searched for a better joke. explore57 is still ranking the results.",
  "Free forever means the joke budget is exactly zero. You're welcome."];
let consoleJokeIdx=Math.floor(Math.random()*CONSOLE_JOKES.length);
const consoleHistory=[];let consoleHistIdx=-1;
function consoleVersion(){
  const s=document.querySelector('script[src*="app.js"]');
  const m=s&&s.getAttribute("src").match(/[?&]v=(\d+)/);
  return "XTT Developer Portal · build v"+(m?m[1]:"?")+" · free forever";
}
function consoleColorInfo(hex){
  const clean=String(hex||"").trim().replace(/^#?([0-9a-f]{3})$/i,(m,g)=>"#"+[...g].map(c=>c+c).join(""))
    .replace(/^([0-9a-f]{6})$/i,"#$1").toLowerCase();
  if(!/^#[0-9a-f]{6}$/.test(clean))return null;
  const[r,g,b]=hexRgb(clean),max=Math.max(r,g,b),min=Math.min(r,g,b),l=(max+min)/510;
  let h=0;const d=max-min;
  if(d){h=max===r?((g-b)/d)%6:max===g?(b-r)/d+2:(r-g)/d+4;h=Math.round(h*60);if(h<0)h+=360}
  const s=d?Math.round(d/(1-Math.abs(2*l-1))/255*100):0;
  const lum=luminance(r,g,b),vsBlack=(lum+0.05)/0.05,vsWhite=1.05/(lum+0.05);
  return clean.toUpperCase()+" · rgb("+r+", "+g+", "+b+") · hsl("+h+", "+s+"%, "+Math.round(l*100)+"%)"+
    " · contrast vs black "+vsBlack.toFixed(2)+":1 · vs white "+vsWhite.toFixed(2)+":1"+
    " · better text: "+(vsBlack>vsWhite?"black":"white");
}

/* Console transcript is its OWN thing — command input/output only.
   Portal events go to the separate Logs panel via log(). */
/* Organized terminal transcript: every turn is its own block —
   prompt line, speaker label, optional timestamp, then tidy
   wrapped output. No wall of text, PowerShell/Terminal style. */
let consoleShowTime=store.get("xttdev.consoleTimestamps",true)!==false;
const consoleBlocks=[];
function consoleTime(){return new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})}
function consoleBlock(kind,text){
  consoleBlocks.push({kind,text:scrubXuid(String(text)),time:consoleTime()});
  renderConsole();
}
function consoleBanner(title,lines){
  consoleBlock("banner",title+"\n"+lines.join("\n"));
}
function consoleWelcome(){
  consoleBlocks.length=0;
  consoleBanner("XTT Developer Console",[
    "Type  help    list commands",
    "Type  pixie   chat with Pixie CLI",
    "Logs live in their own panel — this is only the command line."]);
}
function formatConsoleText(text){
  return text.split(/\n\n+/).map(para=>{
    const lines=para.split("\n").map(line=>{
      const bullet=line.match(/^\s*[-•]\s+(.*)$/);
      if(bullet)return '<span class="cli-line cli-bullet">'+esc(bullet[1])+"</span>";
      return '<span class="cli-line">'+esc(line)+"</span>";
    }).join("");
    return '<p class="cli-para">'+lines+"</p>";
  }).join("");
}
function renderConsole(){
  const out=$("#consoleOut");if(!out)return;
  const labels={user:"you",pixie:"✦ pixie",output:"output",system:"system",error:"error",banner:""};
  const prompts={user:"you ›",pixie:"pixie ›",output:"›",system:"›",error:"! ›",banner:""};
  out.innerHTML=consoleBlocks.map(b=>{
    if(b.kind==="banner"){
      const [title,...rest]=b.text.split("\n");
      return '<div class="cli-block cli-banner"><div class="cli-banner-title">'+esc(title)+"</div>"+
        rest.map(l=>'<div class="cli-banner-line">'+esc(l)+"</div>").join("")+"</div>";
    }
    const head='<div class="cli-head"><span class="cli-prompt">'+esc(prompts[b.kind]||"›")+"</span>"+
      '<span class="cli-who">'+esc(labels[b.kind]||b.kind)+"</span>"+
      (consoleShowTime?'<span class="cli-time">'+esc(b.time)+"</span>":"")+"</div>";
    return '<div class="cli-block cli-'+b.kind+'">'+head+
      '<div class="cli-body">'+formatConsoleText(b.text)+"</div></div>";
  }).join("");
  out.scrollTop=out.scrollHeight;
}
function consoleSay(msg,kind){consoleBlock(kind||(pixieCli?"pixie":"output"),msg)}
consoleWelcome();

/* ---------- Pixie CLI ----------
   `pixie` enters an inline chat, Gemini-CLI style, for everyone
   signed in — no new tab, no key. Answers come from Pixie's real
   local brain (XTT knowledge, maths, conversions, dates, jokes,
   mature filter), loaded once from XTT Search so there's one
   brain to maintain. If that script can't load, a small offline
   fallback still answers basics and keeps the mature filter. */
let pixieCli=false,pixieBrainPromise=null;
const PIXIE_MATURE_FALLBACK="Sorry, I'm unable to help with mature topics. "+
  "If there's anything else you'd like to know, feel free to ask!\n\n"+
  "Think this was blocked by mistake? Contact XTT at "+
  "helloitsmilan_@xtt.one or submit a ticket and we'll take a look.";
function loadPixieBrain(){
  if(window.XTTPixie&&window.XTTPixie.localAnswer)return Promise.resolve(window.XTTPixie);
  if(!pixieBrainPromise)pixieBrainPromise=new Promise(resolve=>{
    const s=document.createElement("script");
    s.src="https://search.xtt.one/assets/js/pixie.js";
    s.onload=()=>resolve(window.XTTPixie||null);
    s.onerror=()=>{pixieBrainPromise=null;resolve(null)};
    document.head.appendChild(s);
  });
  return pixieBrainPromise;
}
function pixieFallback(q){
  const s=q.toLowerCase();
  if(/\b(porn|nsfw|hentai|erotic|sexy|explicit|naughty|dirty talk|nudes?)\b/.test(s)||
     /\b(mature|adult) (topics?|content|stuff|talk)\b/.test(s)||/(^|\s)18\+(?=$|[\s?.!,])/.test(s))
    return PIXIE_MATURE_FALLBACK;
  if(/^(hi|hello|hey|yo)\b/.test(s))return "Hey! I'm Pixie ✨ Ask me about XTT, maths, or tell me a joke. (/help for commands)";
  if(/who are you|your name/.test(s))return "I'm Pixie, the AI in XTT Search — here in CLI form, free forever.";
  if(/knock knock/.test(s))return "Who's there?";
  return "My full brain didn't load (network?), so I'm on tiny offline mode. "+
    "Try again in a moment, or open the full Pixie with /open.";
}
async function pixieAnswer(q){
  const brain=await loadPixieBrain();
  if(brain){
    const local=brain.localAnswer(q);
    if(local)return local.text||local.headline||"";
    if(/^(hi|hello|hey|yo)\b/i.test(q))
      return "Hey! I'm Pixie ✨ Ask me about XTT, maths, conversions, dates — or a knock-knock joke.";
    if(/who are you|your name/i.test(q))
      return "I'm Pixie, the AI in XTT Search — this is my CLI. Same brain, terminal outfit.";
    return "That one's beyond my local CLI brain. Try XTT questions, maths (15% of 200), "+
      "conversions, dates, or /open for the full Pixie with web answers.";
  }
  return pixieFallback(q);
}
function setPixieCli(on){
  pixieCli=on;
  const prompt=$("#consolePrompt"),input=$("#consoleInput");
  if(prompt)prompt.textContent=on?"pixie ›":"xttdev ›";
  if(input)input.placeholder=on?"Ask Pixie…  (/help, /exit)":"help — pixie, services, clock, joke…";
}
function pixieBanner(){
  consoleBanner("✦  Pixie CLI",[
    "Chat with Pixie, right here. Free, no key, for everyone.",
    "",
    "Ask about   XTT · maths · conversions · dates · jokes",
    "Commands    /help   /open   /clear   /time   /exit"]);
}
async function enterPixieCli(firstQuestion,say){
  setPixieCli(true);
  pixieBanner();
  if(firstQuestion)consoleBlock("pixie",await pixieAnswer(firstQuestion));
}
async function pixieCliInput(raw,say){
  if(raw.startsWith("/")){
    const cmd=raw.slice(1).trim().toLowerCase();
    if(cmd==="exit"||cmd==="quit"){setPixieCli(false);
      consoleBlock("system","Pixie CLI closed.\n\nBack in the developer console — type help for commands.");return}
    if(cmd==="clear"){consoleBlocks.length=0;pixieBanner();return}
    if(cmd==="time"||cmd==="timestamps"||cmd.startsWith("time ")){
      const arg=cmd.split(/\s+/)[1];
      consoleShowTime=arg==="off"?false:arg==="on"?true:!consoleShowTime;
      store.set("xttdev.consoleTimestamps",consoleShowTime);renderConsole();
      consoleBlock("system","Timestamps "+(consoleShowTime?"on":"off")+".  (/time to toggle)");return}
    if(cmd==="help"){consoleBlock("system","Pixie CLI commands\n\n"+
      "- Just type to chat — XTT, maths, conversions, dates, knock-knock jokes\n"+
      "- /open — full Pixie on XTT Search (web answers, your own key)\n"+
      "- /clear — clear this chat and show the banner again\n"+
      "- /time — show or hide timestamps\n"+
      "- /exit — back to the developer console");return}
    if(cmd==="open"){window.open("https://search.xtt.one/pixie/","_blank","noopener");
      consoleBlock("system","Opening full Pixie ↗\n\nYou're still in the CLI here.");return}
    consoleBlock("error","Unknown command /"+cmd+"\n\nTry /help.");return;
  }
  consoleBlock("pixie",await pixieAnswer(raw));
}

const CONSOLE_COMMANDS={
  help:{usage:"help [command]",desc:"list commands, or explain one",run(arg,say){
    const one=arg.trim().toLowerCase();
    if(one){const c=CONSOLE_COMMANDS[one];
      say(c?c.usage+" — "+c.desc:"unknown command: "+one+" (try help)");return}
    say("XTT Developer console — commands\n\n"+Object.values(CONSOLE_COMMANDS)
      .map(c=>"- "+c.usage+" — "+c.desc).join("\n")+
      "\nTip: ↑/↓ recalls previous commands.");}},
  whoami:{usage:"whoami",desc:"who you are signed in as",run(arg,say){
    const a=account()||{};
    say((a.display||currentUser)+" · @"+currentUser+(a.email?" · "+a.email:"")+
      " · "+(a.role||"Developer")+(isFounder(a)?" · ★ Founder":"")+
      (a.created?" · developer since "+String(a.created).slice(0,10):""));}},
  services:{usage:"services",desc:"list XTT services",run(arg,say){
    say("XTT services — open <name> to visit\n\n"+CONSOLE_SERVICES
      .map(s=>"- "+s[0]+" — "+s[1]+" · "+s[2]).join("\n"));}},
  open:{usage:"open <service>",desc:"open a service in a new tab",run(arg,say){
    const name=arg.trim().toLowerCase();
    const hit=CONSOLE_SERVICES.find(s=>s[0]===name);
    if(!hit){say("unknown service: "+(name||"(none)")+" — try: "+CONSOLE_SERVICES.map(s=>s[0]).join(", "));return}
    window.open(hit[2],"_blank","noopener");say("opening "+hit[1]+" ↗");}},
  status:{usage:"status",desc:"check XTT services are reachable",async run(arg,say){
    consoleBlock("system","Checking "+SITES.length+" services…");
    const rows=await Promise.all(SITES.map(async([name,url])=>{
      const r=await probe(url);return"- "+name+": "+r.label+" · "+r.ms+" ms"}));
    say("Service status\n\n"+rows.join("\n"));}},
  clock:{usage:"clock",desc:"real-time clock, Bucharest + local",run(arg,say){
    const d=new Date(),h12=settings().clock==="12";
    say("Bucharest "+fmtTime(d,"Europe/Bucharest",h12)+" · local "+fmtTime(d,null,h12)+
      " · "+new Intl.DateTimeFormat("en-GB",{weekday:"long",day:"numeric",month:"long",year:"numeric",timeZone:"Europe/Bucharest"}).format(d));}},
  date:{usage:"date",desc:"today's date and time",run(arg,say){
    say(new Date().toString()+" · Bucharest "+fmtTime(new Date(),"Europe/Bucharest",false));}},
  version:{usage:"version",desc:"portal build version",run(arg,say){say(consoleVersion())}},
  founder:{usage:"founder",desc:"Founder Exclusive status",run(arg,say){
    if(isFounder(account())){say("★ Founder Exclusive unlocked — Website Builder, powered by Pixel. Opening it…");
      location.hash="#founder"}
    else say("🔒 Founder Exclusive is locked — Website Builder is for the Founder account only.");}},
  pixie:{usage:"pixie [question]",desc:"Pixie CLI — chat inline, /exit to leave",async run(arg,say){
    await enterPixieCli(arg.trim(),say);}},
  logs:{usage:"logs",desc:"open the separate Logs panel",run(arg,say){
    say(loadUser("logs",[]).length+" log entr(ies) — opening Logs…");location.hash="#logs";}},
  explore57:{usage:"explore57 [query]",desc:"explore57, the XTT Search engine",run(arg,say){
    const q=arg.trim();
    if(q){window.open("https://search.xtt.one/keyword:"+encodeURIComponent(q).replace(/%20/g,"+"),"_blank","noopener");
      say("searching explore57: "+q+" ↗")}
    else{window.open("https://search.xtt.one/explore57/","_blank","noopener");say("opening explore57 ↗")}}},
  joke:{usage:"joke",desc:"a joke, free forever",run(arg,say){
    say(CONSOLE_JOKES[consoleJokeIdx++%CONSOLE_JOKES.length])}},
  echo:{usage:"echo <text>",desc:"print text back",run(arg,say){say(arg||"")}},
  goto:{usage:"goto <section>",desc:"jump to a portal section",run(arg,say){
    const name=arg.trim().toLowerCase();
    if(ROUTES.includes(name))location.hash="#"+name;
    else say("unknown section: "+(name||"(none)")+" — sections: "+ROUTES.join(", "));}},
  projects:{usage:"projects",desc:"your project names",run(arg,say){
    say(loadUser("projects",[]).map(p=>p.name).join(", ")||"no projects")}},
  keys:{usage:"keys",desc:"how many API keys are saved",run(arg,say){
    say(loadUser("keys",[]).length+" key(s) saved (masked, obviously)")}},
  tickets:{usage:"tickets",desc:"open support tickets",run(arg,say){
    say(loadUser("tickets",[]).filter(t=>t.status==="Open").length+" open ticket(s)")}},
  uuid:{usage:"uuid [count]",desc:"generate UUIDs (1-20)",run(arg,say){
    const n=Math.min(20,Math.max(1,Number(arg)||1));
    say(Array.from({length:n},makeUuid).join("\n"));}},
  hash:{usage:"hash <text>",desc:"SHA-256 of text",run(arg,say){
    say(arg?"SHA-256: "+shaHex(arg):"usage: hash <text>")}},
  base64:{usage:"base64 encode|decode <text>",desc:"Base64 encode/decode",run(arg,say){
    const m=arg.match(/^(encode|decode)\s+([\s\S]+)$/i);
    const mode=m?m[1].toLowerCase():"encode",text=m?m[2]:arg;
    if(!text){say("usage: base64 encode|decode <text>");return}
    try{say(mode==="encode"
      ?btoa(String.fromCharCode(...enc.encode(text)))
      :new TextDecoder().decode(fromB64(text.trim())))}
    catch(e){say("Base64 "+mode+" failed: "+(mode==="decode"?"not valid Base64.":e.message))}}},
  color:{usage:"color [#hex]",desc:"color values + contrast (default: accent)",run(arg,say){
    const info=consoleColorInfo(arg.trim()||settings().accent);
    say(info||"usage: color #191919 (3 or 6 hex digits)");}},
  theme:{usage:"theme [name|#hex]",desc:"show or set the accent color",run(arg,say){
    const names={violet:"#9b8cff",purple:"#9b8cff",pink:"#ff8fb2",blue:"#4da3ff",
      green:"#3ddc97",orange:"#ffb86b",red:"#ff6b6b",grey:"#191919",gray:"#191919",white:"#ffffff"};
    const want=arg.trim().toLowerCase();
    if(!want){say("accent: "+settings().accent+" — set with theme <name|#hex>; names: "+
      Object.keys(names).join(", "));return}
    const hex=names[want]||(consoleColorInfo(want)?want.replace(/^#?/,"#"):"");
    if(!hex){say("unknown theme: "+want+" — try a name ("+Object.keys(names).join(", ")+") or #hex");return}
    saveUser("settings",{...settings(),accent:hex});applySettings();
    say("accent set to "+hex+" ✓");}},
  storage:{usage:"storage",desc:"local portal storage (sizes only)",run(arg,say){
    let total=0;const rows=[];
    try{for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);
      if(!k||!k.startsWith("xttdev."))continue;
      const bytes=(localStorage.getItem(k)||"").length;total+=bytes;
      rows.push("- "+k+": "+bytes+" B")}}catch(e){}
    say("portal storage in this browser: "+total+" B across "+rows.length+" key(s)"+
      (rows.length?"\n"+rows.sort().join("\n"):"")+
      "\nprojects "+loadUser("projects",[]).length+" · keys "+loadUser("keys",[]).length+
      " · tickets "+loadUser("tickets",[]).length+" · logs "+loadUser("logs",[]).length);}},
  export:{usage:"export [logs|account]",desc:"download logs (default) or account file",run(arg,say){
    const what=arg.trim().toLowerCase()||"logs";
    if(what==="logs"){$("#logExport").click();say("logs exported (.txt) ✓")}
    else if(what==="account"){$("#exportBtn").click();say("account export started ✓")}
    else say("usage: export [logs|account]");}},
  random:{usage:"random [min max]",desc:"random number",run(arg,say){
    const nums=arg.trim()?arg.trim().split(/\s+/).map(Number).filter(n=>Number.isFinite(n)):[];
    let lo=1,hi=100;
    if(nums.length===1)hi=nums[0];else if(nums.length>=2){lo=nums[0];hi=nums[1]}
    if(hi<lo)[lo,hi]=[hi,lo];
    say(String(lo+Math.floor(Math.random()*(hi-lo+1)))+" ("+lo+"-"+hi+")");}},
  coin:{usage:"coin",desc:"flip a coin",run(arg,say){say(Math.random()<0.5?"heads":"tails")}},
  dice:{usage:"dice [sides]",desc:"roll a die",run(arg,say){
    const sides=Math.min(1000,Math.max(2,Number(arg)||6));
    say("🎲 "+(1+Math.floor(Math.random()*sides))+" (d"+sides+")");}},
  clear:{usage:"clear",desc:"clear the console (logs are separate)",run(arg,say){
    consoleWelcome();}}
};
$("#consoleForm").addEventListener("submit",async e=>{
  e.preventDefault();const input=$("#consoleInput"),raw=input.value.trim();input.value="";
  if(!raw)return;
  consoleHistory.push(raw);consoleHistIdx=consoleHistory.length;
  const say=consoleSay;
  consoleBlock("user",raw);
  if(pixieCli){try{await pixieCliInput(raw,say)}catch(err){consoleBlock("error",err.message)}return}
  const splitAt=raw.search(/\s/);
  const cmd=(splitAt<0?raw:raw.slice(0,splitAt)).toLowerCase();
  const arg=splitAt<0?"":raw.slice(splitAt+1).trim();
  const entry=CONSOLE_COMMANDS[cmd];
  if(!entry){consoleBlock("error","Unknown command: "+cmd+"\n\nTry help.");return}
  try{await entry.run(arg,say)}catch(err){consoleBlock("error",cmd+" failed: "+err.message)}
});
$("#consoleInput").addEventListener("keydown",e=>{
  if(e.key!=="ArrowUp"&&e.key!=="ArrowDown")return;
  if(!consoleHistory.length)return;
  e.preventDefault();
  consoleHistIdx=e.key==="ArrowUp"
    ?Math.max(0,consoleHistIdx-1)
    :Math.min(consoleHistory.length,consoleHistIdx+1);
  e.target.value=consoleHistory[consoleHistIdx]||"";
});
$("#logExport").addEventListener("click",()=>{
  download("xtt-developer-logs.txt",loadUser("logs",[]).map(l=>l.t+" "+l.kind+" "+l.msg).join("\n"));
});
$("#logClear").addEventListener("click",()=>{saveUser("logs",[]);renderLogs();renderStats();toast("Logs cleared")});

/* ---------- init ---------- */

/* ---------- extra developer tools ---------- */
const on=(id,ev,fn)=>{const el=document.getElementById(id);if(el)el.addEventListener(ev,fn)};
const val=id=>{const el=document.getElementById(id);return el?el.value:""};
const setOut=(id,t)=>{const el=document.getElementById(id);if(el)el.textContent=t};
on("jwtRun","click",()=>{try{const parts=val("jwtInput").trim().split(".");if(parts.length<2)throw new Error("Need header.payload.signature");
 const dec=x=>JSON.parse(decodeURIComponent(escape(atob(x.replace(/-/g,"+").replace(/_/g,"/")))));
 setOut("jwtOut",JSON.stringify({header:dec(parts[0]),payload:dec(parts[1])},null,2));log("tool","JWT decoded")}catch(e){setOut("jwtOut","Error: "+e.message)}});
on("urlEncode","click",()=>setOut("urlOut",encodeURIComponent(val("urlInput"))));
on("urlDecode","click",()=>{try{setOut("urlOut",decodeURIComponent(val("urlInput")))}catch(e){setOut("urlOut","Error: "+e.message)}});
on("urlParse","click",()=>{try{const u=new URL(val("urlInput"));setOut("urlOut",JSON.stringify({protocol:u.protocol,host:u.host,pathname:u.pathname,search:u.search,hash:u.hash,params:Object.fromEntries(u.searchParams)},null,2))}catch(e){setOut("urlOut","Error: "+e.message)}});
function mdHtml(src){let h=esc(src).replace(/\*\*([^*]+)\*\*/g,"<strong>$1</strong>").replace(/\*([^*]+)\*/g,"<em>$1</em>").replace(/`([^`]+)`/g,"<code>$1</code>");
 return h.split(/\n/).map(l=>/^### /.test(l)?"<h3>"+l.slice(4)+"</h3>":/^## /.test(l)?"<h2>"+l.slice(3)+"</h2>":/^# /.test(l)?"<h1>"+l.slice(2)+"</h1>":/^- /.test(l)?"<li>"+l.slice(2)+"</li>":l.trim()?"<p>"+l+"</p>":"").join("\n")}
function runMd(){const h=mdHtml(val("mdInput"));$("#mdPreview").innerHTML=h;setOut("mdHtml",h)}
on("mdRun","click",runMd);on("mdInput","input",runMd);
function runCron(){const c=[val("cronMin"),val("cronHour"),val("cronDom"),val("cronMon"),val("cronDow")].join(" ");
 setOut("cronOut",c);setOut("cronExplain","Runs at minute "+val("cronMin")+", hour "+val("cronHour")+" (fields: minute hour day month weekday).")}
["cronMin","cronHour","cronDom","cronMon","cronDow"].forEach(id=>on(id,"input",runCron));
function runTs(){let n=Number(val("tsInput"));if(val("tsDate"))n=new Date(val("tsDate")).getTime();
 if(!n){setOut("tsOut","Enter a timestamp or date.");return}const ms=n<1e12?n*1000:n,d=new Date(ms);
 setOut("tsOut","Unix seconds: "+Math.floor(ms/1000)+"\nUnix ms: "+ms+"\nISO: "+d.toISOString()+"\nBucharest: "+d.toLocaleString("en-GB",{timeZone:"Europe/Bucharest"})+"\nLocal: "+d.toLocaleString())}
on("tsRun","click",runTs);on("tsNow","click",()=>{$("#tsInput").value=Math.floor(Date.now()/1000);runTs()});
on("pwRun","click",()=>{const len=Math.min(128,Math.max(8,Number(val("pwLen"))||24));
 let chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";if(val("pwSym")==="yes")chars+="!@#$%^&*()-_=+[]{}";
 const b=xttRandomBytes(len);setOut("pwOut",Array.from(b).map(x=>chars[x%chars.length]).join(""));log("tool","password generated")});
on("hashRun","click",()=>setOut("hashOut",shaHex(val("hashInput"))));
on("diffRun","click",()=>{const a=val("diffA").split("\n"),b=val("diffB").split("\n"),out=[];
 for(let i=0;i<Math.max(a.length,b.length);i++){if(a[i]===b[i])out.push("  "+(a[i]||""));else{if(a[i]!==undefined)out.push("- "+a[i]);if(b[i]!==undefined)out.push("+ "+b[i])}}
 setOut("diffOut",out.join("\n")||"No differences.")});
function runMeta(){const t=esc(val("metaTitle")),d=esc(val("metaDesc")),u=esc(val("metaUrl")),img=esc(val("metaImg"));
 setOut("metaOut",`<title>${t}</title>\n<meta name="description" content="${d}">\n<meta name="theme-color" content="${val("metaColor")}">\n<meta property="og:title" content="${t}">\n<meta property="og:description" content="${d}">\n<meta property="og:url" content="${u}">`+(img?`\n<meta property="og:image" content="${img}">`:"")+`\n<meta name="twitter:card" content="summary_large_image">`)}
["metaTitle","metaDesc","metaUrl","metaImg","metaColor"].forEach(id=>on(id,"input",runMeta));
function runSeo(){const base=val("seoUrl").replace(/\/$/,""),paths=val("seoPaths").split("\n").map(x=>x.trim()).filter(Boolean);
 setOut("robotsOut","User-agent: *\nAllow: /\nSitemap: "+base+"/sitemap.xml");
 setOut("sitemapOut",'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+paths.map(p=>"  <url><loc>"+base+(p.startsWith("/")?p:"/"+p)+"</loc></url>").join("\n")+"\n</urlset>")}
["seoUrl","seoPaths"].forEach(id=>on(id,"input",runSeo));
function runGrad(){const css=`background: linear-gradient(${val("gradAngle")}deg, ${val("gradA")}, ${val("gradB")});\nbox-shadow: 0 18px ${val("shadowBlur")}px rgba(0,0,0,.45);`;
 $("#gradPreview").style.background=`linear-gradient(${val("gradAngle")}deg, ${val("gradA")}, ${val("gradB")})`;
 $("#gradPreview").style.boxShadow=`0 18px ${val("shadowBlur")}px rgba(0,0,0,.45)`;setOut("gradOut",css)}
["gradA","gradB","gradAngle","shadowBlur"].forEach(id=>on(id,"input",runGrad));
function runQr(){$("#qrImg").src="https://api.qrserver.com/v1/create-qr-code/?size=240x240&data="+encodeURIComponent(val("qrInput"))}
on("qrRun","click",runQr);
on("loremRun","click",()=>{const words="xtt free forever pixie search chat docs play launcher developer build create game account".split(" ");
 const n=Math.min(500,Math.max(1,Number(val("loremCount"))||40));let out=[];
 for(let i=0;i<n;i++)out.push(words[Math.floor(Math.random()*words.length)]);
 const slug=val("slugInput").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");
 setOut("loremOut",out.join(" ")+".\n\nSlug: "+slug)});
function runConv(){const v=Number(val("convVal"))||0,f=val("convFrom");const map={"km":v+" km = "+(v*0.621371).toFixed(3)+" mi","mi":v+" mi = "+(v*1.60934).toFixed(3)+" km","kg":v+" kg = "+(v*2.20462).toFixed(3)+" lb","lb":v+" lb = "+(v*0.453592).toFixed(3)+" kg","°C":v+" °C = "+(v*9/5+32).toFixed(1)+" °F","°F":v+" °F = "+((v-32)*5/9).toFixed(1)+" °C","MB":v+" MB = "+(v/1024).toFixed(4)+" GB","GB":v+" GB = "+(v*1024)+" MB"};
 setOut("convOut",map[f]||"")}
["convVal","convFrom"].forEach(id=>on(id,"input",runConv));
runMd();runCron();runMeta();runSeo();runGrad();runQr();runConv();


/* ---------- Founder Exclusive: Website Builder (powered by Pixel) ----------
   Visible as a locked section to everyone; the builder itself only
   opens for the Founder account (role/email). Generation lives in
   founder-builder.js; projects save per-account in this browser. */
let wbSite=null,wbFileIdx=0;
function renderFounderGate(){
  const founder=isFounder(account());
  const locked=$("#founderLocked"),area=$("#founderArea"),nav=$("#founderNav"),quick=$("#founderQuick");
  if(locked)locked.hidden=founder;
  if(area)area.hidden=!founder;
  if(quick)quick.hidden=!founder;
  if(nav){nav.textContent=founder?"★ Website Builder":"🔒 Website Builder";
    nav.classList.toggle("nav-locked",!founder)}
  if(founder)renderWbProjects();
}
function wbInput(){return{name:val("wbName"),url:val("wbUrl"),purpose:val("wbPurpose"),
  does:val("wbDoes"),slugs:val("wbSlugs"),html:val("wbHtml")}}
function wbBuild(){
  if(!isFounder(account())){toast("Founder only ★");return null}
  if(typeof XttFounderBuilder==="undefined"){toast("Builder still loading — try again");return null}
  const input=wbInput();
  if(!input.url.trim()&&!input.name.trim()&&!input.purpose.trim()){
    $("#wbError").textContent="Give Pixel at least a URL (or a name / purpose) to build from.";return null}
  $("#wbError").textContent="";
  wbSite=XttFounderBuilder.buildSite(input);wbFileIdx=0;
  $("#wbResult").hidden=false;
  $("#wbPlan").textContent=wbSite.plan;
  renderWbFiles();
  log("founder","website built: "+(wbSite.host||wbSite.name)+" ("+wbSite.files.length+" files)");
  return wbSite;
}
function renderWbFiles(){
  if(!wbSite)return;
  const tabs=$("#wbFileTabs");tabs.innerHTML="";
  wbSite.files.forEach((f,i)=>{
    const b=document.createElement("button");
    b.type="button";b.className="btn btn-small"+(i===wbFileIdx?" active":"");
    b.textContent=f.path;
    b.addEventListener("click",()=>{wbFileIdx=i;renderWbFiles()});
    tabs.appendChild(b);
  });
  const file=wbSite.files[wbFileIdx];
  $("#wbCode").textContent=file.content;
  const frame=$("#wbPreview");
  if(/\.html$/.test(file.path)){frame.hidden=false;frame.srcdoc=file.content}
  else frame.hidden=true;
}
function downloadBlob(name,bytes,type){
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([bytes],{type:type||"application/octet-stream"}));
  a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}
on("wbForm","submit",e=>{e.preventDefault();
  if(wbBuild())toast("Built it ★ Preview below — ZIP when you're happy")});
on("wbZip","click",()=>{const site=wbSite||wbBuild();if(!site)return;
  const zipName=(XttFounderBuilder.slugify(site.host||site.name)||"xtt-site")+".zip";
  downloadBlob(zipName,XttFounderBuilder.zipFiles(site.files),"application/zip");
  log("founder","website ZIP downloaded: "+zipName);toast("ZIP downloaded ✓")});
on("wbHtmlDl","click",()=>{if(!wbSite)return;const f=wbSite.files[wbFileIdx];
  download(f.path.split("/").pop(),f.content,/\.html$/.test(f.path)?"text/html":"text/plain")});
on("wbSave","click",()=>{
  if(!isFounder(account())){toast("Founder only ★");return}
  const input=wbInput();
  if(!input.url.trim()&&!input.name.trim()){$("#wbError").textContent="Add a URL or name before saving.";return}
  const site=XttFounderBuilder.buildSite(input);
  const projects=loadUser("founderSites",[]);
  const entry={id:Date.now(),savedAt:new Date().toISOString(),name:site.name,url:site.url,input};
  const at=projects.findIndex(x=>x.url&&x.url===site.url);
  if(at>=0)projects[at]=entry;else projects.unshift(entry);
  saveUser("founderSites",projects.slice(0,50));
  renderWbProjects();log("founder","website project saved: "+site.name);
  toast("Project saved ★")});
function renderWbProjects(){
  const list=$("#wbProjects");if(!list||!currentUser)return;
  const projects=isFounder(account())?loadUser("founderSites",[]):[];
  $("#wbNoProjects").hidden=projects.length>0;
  list.innerHTML="";
  projects.forEach(proj=>{
    const li=document.createElement("li");li.className="project-item";
    li.innerHTML='<span class="project-meta"><strong></strong><small></small></span>'+
      '<button class="btn btn-small" data-a="load" type="button">Load</button>'+
      '<button class="btn btn-small btn-danger" data-a="del" type="button">Delete</button>';
    li.querySelector("strong").textContent="★ "+proj.name;
    li.querySelector("small").textContent=(proj.url||"no URL yet")+" · saved "+
      String(proj.savedAt||"").slice(0,10);
    li.querySelector('[data-a="load"]').addEventListener("click",()=>{
      const i=proj.input||{};
      $("#wbName").value=i.name||"";$("#wbUrl").value=i.url||"";
      $("#wbPurpose").value=i.purpose||"";$("#wbDoes").value=i.does||"";
      $("#wbSlugs").value=i.slugs||"";$("#wbHtml").value=i.html||"";
      if(wbBuild())toast("Loaded ★ "+proj.name);
    });
    li.querySelector('[data-a="del"]').addEventListener("click",()=>{
      saveUser("founderSites",loadUser("founderSites",[]).filter(x=>x.id!==proj.id));
      renderWbProjects();toast("Project deleted")});
    list.appendChild(li);
  });
}

function renderAll(){
  renderStats();renderProjects();renderTickets();renderKeys();renderBangs();renderStatus();
  renderChangelog();renderLogs();updateApiSearch();updateLink();updateEmbed();
  $("#docsOut").textContent=docsJson();$("#manifestOut").textContent=manifestJson();
  $("#bangOut").textContent=bangUrl();renderColor();runRegex();renderFounderGate();
}
(async function init(){
  if(await handleAuthorizeReturn())return;
  /* Sessions never expire by date/year: accept a plain username or a
     {username, since} record, and never compare "since" against today. */
  const savedRaw=store.get(SESSION,null);
  const saved=String((typeof savedRaw==="string"?savedRaw:(savedRaw||{}).username)||"").trim().toLowerCase();
  if(saved&&loadAccounts()[saved]){currentUser=saved;writeSessionCookie(loadAccounts()[saved]);
    if(new URLSearchParams(location.search).has("xuid"))
      history.replaceState(null,"",location.pathname+"?xuid="+
        encodeURIComponent(xuidOf(loadAccounts()[saved]))+(location.hash||"#overview"));
    showApp()}
  else if(loginFromCookie()){
    /* Signed in on accounts.xtt.one: cookie session, no sync needed. */
    const acc=account();
    if(new URLSearchParams(location.search).has("xuid")&&acc)
      history.replaceState(null,"",location.pathname+"?xuid="+
        encodeURIComponent(xuidOf(acc))+(location.hash||"#overview"));
    showApp();
    peerReady.then(()=>{importRegistryCache();if(currentUser)renderIdentity()});
  }
  else{showAuth();setTab(true);updateAuthorizeLink();
    peerReady.then(()=>{importRegistryCache();updateAuthorizeLink()})}
})();
