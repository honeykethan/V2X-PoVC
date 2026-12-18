const $=id=>document.getElementById(id);
const localPreview=location.protocol==="file:";
const apiBase=localPreview?"http://127.0.0.1:8080":"";
function storedCameraPort(){try{return localStorage.getItem("v2xCameraPort");}catch{return null;}}
let events=[],apiConnected=false,clearCutoff=0,terminalPaused=false,terminalDisplayedTop=0;
let zoneStatus=null;
const esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const packetEvents=()=>events.filter(e=>e.source==="wifi");
const age=e=>e?.received_at?Date.now()-Date.parse(e.received_at):Infinity;
const STALE_MS=2000;
function setState(id,label,state=""){$(id).className="node-state "+state;$(id).innerHTML="<i></i>"+esc(label);}
function payloadValues(p){
  if(!p||typeof p!=="object")return "—";
  return Object.entries(p).map(([k,v])=>k.replaceAll("_"," ")+": "+(typeof v==="object"?JSON.stringify(v):String(v))).join(" · ")||"—";
}
function zoneValues(p){
  const crossing=p.pedestrian_crossing;
  const fields=[["Light",p.traffic_light_status??"—"],
    ["Pedestrian crossing",crossing===true?"YES":crossing===false?"NO":crossing==null?"UNKNOWN":crossing],
    ["Max speed",p.zone_max_speed_kmh==null?"—":p.zone_max_speed_kmh+" km/h"],
    ["Mode",p.light_mode??"—"]];
  return fields.map(([k,v])=>k+": "+v).join(" · ");
}
function renderVehicle(){
  const p=packetEvents().filter(e=>e.sender==="UNO-Q-01"&&e.verification==="VERIFIED"&&age(e)<5000);
  const current=p.find(e=>e.message_type),bsm=p.find(e=>e.message_type==="BSM");
  setState("stateA",current?"VERIFIED":"WAITING",current?"ok":"");
  $("cardA").classList.toggle("connected",!!current);
  $("speedA").textContent=Number.isFinite(bsm?.payload?.speed_kmh)?bsm.payload.speed_kmh.toFixed(1):"—";
  $("speedNoteA").textContent=bsm?"Latest BSM":"Waiting for speed";
  const hazard=p.find(e=>e.message_type==="HAZARD");
  const signal=$("signalValue").textContent;
  const specs=[["Brake",bsm?.payload?.brake],["Hazard",hazard?.payload?.active],
    ["Signal",signal==="UNKNOWN"?null:signal]];
  $("metricsA").innerHTML=specs.map(([k,v])=>'<div class="metric-tile"><span>'+esc(k)+'</span><b>'+esc(v??"—")+'</b></div>').join("");
  const beacon=$("beaconA");beacon.classList.toggle("hazard",hazard?.payload?.active===true);
  beacon.classList.toggle("traffic-red",$("signalValue").textContent==="RED");
}
function renderSignal(){
  const isZone=e=>e&&e.sender==="RSU-01"&&e.message_type==="ZONE_STATUS"&&["VERIFIED","STALE"].includes(e.verification);
  const candidates=[zoneStatus,...packetEvents()].filter(isZone);
  const e=candidates.sort((a,b)=>Date.parse(b.received_at)-Date.parse(a.received_at))[0]||null;
  const stale=!!e&&(e.verification==="STALE"||age(e)>=5000);
  const p=e?.payload||{};
  const raw=String(p.traffic_light_status||p.signal||p.traffic_light||"UNKNOWN").trim().toUpperCase();
  const color=raw==="AMBER"?"YELLOW":["RED","YELLOW","GREEN"].includes(raw)?raw:"UNKNOWN";
  $("signalValue").textContent=color;$("signalValue").className="signal-value "+color.toLowerCase();
  $("signalDetail").textContent=e?(stale?"Last received status · STALE":"RSU signature verified"):"Waiting for verified RSU zone status";
  const crossing=p.pedestrian_crossing;
  $("crossingValue").textContent=crossing===true?"YES":crossing===false?"NO":"—";
  $("priorityValue").textContent=Number.isFinite(p.zone_max_speed_kmh)?p.zone_max_speed_kmh+" km/h":"—";
  $("signalTime").textContent=e?new Date(e.received_at).toISOString().slice(11,19)+" UTC":"—";
  setState("signalState",stale?"STALE":e?"VERIFIED":"WAITING",stale?"warn":e?"ok":"");
  const blinking=String(p.light_mode||"").trim().toUpperCase()==="BLINKING";
  for(const c of ["Red","Amber","Green"]){
    const lamp=$("signal"+c),active=color===(c==="Amber"?"YELLOW":c.toUpperCase());
    lamp.classList.toggle("active",active);
    lamp.classList.toggle("blinking",active&&blinking);
    lamp.style.fill=active?({Red:"#f34f4f",Amber:"#f2ad38",Green:"#35c780"}[c]):({Red:"#542b32",Amber:"#55452a",Green:"#24483b"}[c]);
  }
}
function matchingEvents(){
  const filter=$("consoleFilter").value;
  return events.filter(e=>{
    if(Date.parse(e.received_at||"")<=clearCutoff)return false;
    const device=e.sender||"";
    if(filter==="all")return true;
    if(filter==="other")return !["UNO-Q-01","UNO-Q-02","RSU-01"].includes(device);
    return device===filter;
  });
}
function renderTerminal(){
  const panel=$("terminal"),filter=$("consoleFilter").value;
  const selection=$("logCount").value;
  const limit=selection==="all"?Infinity:Number(selection);
  const entries=matchingEvents().slice(0,limit);
  $("saveLog").disabled=!entries.length;
  $("feedCount").textContent=`${entries.length} LINES`;
  $("eventCapacity").textContent=`${entries.length} / 500 EVENTS`;
  if(terminalPaused&&panel.dataset.rendered==="true"){
    const buffered=entries.filter(e=>Date.parse(e.received_at||"")>terminalDisplayedTop).length;
    $("feedMode").textContent=buffered?`PAUSED · ${buffered} NEW`:`PAUSED · INSPECTING`;
    return;
  }
  if(!entries.length){
    const title=filter!=="all"?"NO MATCHING MESSAGES":localPreview?(apiConnected?"CONNECTED · WAITING FOR WI-FI MESSAGES":"LOCAL FILE · API OFFLINE"):"Listening for Wi-Fi messages";
    const detail=filter!=="all"?`No messages from ${filter==="other"?"other devices":filter} in the current feed.`:localPreview?(apiConnected?"The local collector is connected; waiting for the next broadcast.":"Start Dashboard/server.py and keep it running to load live messages."):"Waiting for Wi-Fi messages.";
    panel.innerHTML=`<div class="terminal-empty"><span>›</span><div><b>${title}</b><small>${detail}</small></div></div>`;
    panel.dataset.rendered="true";terminalDisplayedTop=0;return;
  }
  const columns='<div class="terminal-columns terminal-line"><span>TIME</span><span>DEVICE ID</span><span>MESSAGE TITLE</span><span>ACTUAL MESSAGE</span><span>VERIFY</span><span>REMARK</span></div>';
  const rows=entries.map(e=>{
    const received=new Date(e.received_at||"");
    const stamp=Number.isNaN(received.getTime())?"—":received.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false})+"."+String(received.getMilliseconds()).padStart(3,"0");
    const message=e.encryption==="XChaCha20-Poly1305"?"Encrypted payload":
      e.message_type==="ZONE_STATUS"?zoneValues(e.payload||{}):payloadValues(e.payload);
    const verification=e.verification||"—";
    return `<div class="terminal-line"><span class="log-time">${esc(stamp)}</span><span class="log-node">${esc(e.sender||e.source||"—")}</span><span class="log-type">${esc(e.message_type||"EVENT")}</span><div class="log-message-cell"><span class="log-values">${esc(message)}</span></div><span class="log-signature ${verification==="VERIFIED"?"ok":verification==="INVALID"?"bad":"warn"}">${esc(verification)}</span><span class="log-remark">${esc(e.reason||e.verdict||"—")}</span></div>`;
  }).join("");
  panel.innerHTML=columns+rows;panel.dataset.rendered="true";terminalDisplayedTop=Date.parse(entries[0]?.received_at||"")||0;
  $("feedMode").textContent=packetEvents().some(e=>age(e)<STALE_MS)?"LIVE":apiConnected?"WAITING":"API OFFLINE";
}
function saveLog(){
  const matching=matchingEvents();
  const selection=$("logCount").value;
  const count=selection==="all"?matching.length:Number(selection);
  const chosen=matching.slice(0,count);
  if(!chosen.length)return;
  const rows=[["received_at_utc","device_id","message_type","sequence","verification","payload_json","details"]];
  for(const event of chosen){
    rows.push([event.received_at||"",event.sender||event.source||"",event.message_type||"EVENT",
      event.sequence??"",event.verification||"",JSON.stringify(event.payload||{}),event.reason||""]);
  }
  const csvCell=value=>{
    const text=String(value??"");
    const safe=/^[\u0000-\u0020]*[=+\-@]/.test(text)?`'${text}`:text;
    return `"${safe.replace(/"/g,'""')}"`;
  };
  const csv="\uFEFF"+rows.map(row=>row.map(csvCell).join(",")).join("\r\n");
  const url=URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
  const link=document.createElement("a"),filename=`v2x-road-safety-messages-${new Date().toISOString().replace(/[:.]/g,"-")}.csv`;
  link.href=url;link.download=filename;document.body.appendChild(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
  const button=$("saveLog");button.textContent="SAVED";button.title=`Saved ${chosen.length} messages as ${filename}`;
  setTimeout(()=>{button.textContent="SAVE LOG";button.title="Save selected messages as a CSV file";},1600);
}

async function refresh(){
  try{
    const r=await fetch(apiBase+"/api/state",{cache:"no-store"});if(!r.ok)throw new Error();
    const d=await r.json();events=d.events||[];zoneStatus=d.zone_status||null;apiConnected=true;
    const observer=events.find(e=>e.source==="observer"),fresh=packetEvents().some(e=>age(e)<STALE_MS);
    $("observerState").textContent=observer?.verdict==="observer unavailable"?"OBSERVER UNAVAILABLE":fresh?"LIVE TRAFFIC":"CONNECTED · WAITING";
    renderSignal();renderVehicle();renderTerminal();
  }catch{
    apiConnected=false;$("observerState").textContent="COLLECTOR OFFLINE · START DASHBOARD SERVER";
    setState("signalState","OFFLINE","warn");
    $("signalDetail").textContent=zoneStatus?"Last received status · collector offline":"Collector offline";
  }
}
let cameraTimer;
function startCamera(){
  clearTimeout(cameraTimer);
  const port=Number($("cameraPort").value);
  if(!Number.isInteger(port)||port<1||port>65535)return;
  const base="http://127.0.0.1:"+port, img=$("cameraImage");
  $("calibrateLink").href=base+"/calibrate";
  try{localStorage.setItem("v2xCameraPort",String(port));}catch{}
  img.onload=()=>{setState("cameraState","LIVE","ok");cameraTimer=setTimeout(()=>{img.src=base+"/snapshot.jpg?t="+Date.now();},250);};
  img.onerror=()=>{setState("cameraState","OFFLINE","warn");cameraTimer=setTimeout(()=>{img.src=base+"/snapshot.jpg?t="+Date.now();},2000);};
  img.src=base+"/snapshot.jpg?t="+Date.now();
}
$("cameraPort").value=storedCameraPort()||"18082";
$("cameraPort").addEventListener("change",startCamera);
$("saveLog").addEventListener("click",saveLog);
$("clearFeed").addEventListener("click",()=>{terminalPaused=false;clearCutoff=Date.now();$("terminal").scrollTop=0;renderTerminal();});
$("consoleFilter").addEventListener("change",()=>{terminalPaused=false;$("terminal").scrollTop=0;renderTerminal();});
$("logCount").addEventListener("change",()=>{terminalPaused=false;$("terminal").scrollTop=0;renderTerminal();});
$("terminal").addEventListener("scroll",()=>{const pause=$("terminal").scrollTop>4;if(pause!==terminalPaused){terminalPaused=pause;renderTerminal();}});
startCamera();refresh();setInterval(refresh,700);
