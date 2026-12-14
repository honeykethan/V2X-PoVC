const $=id=>document.getElementById(id);
let events=[];
let captures=[];
let trustSettings={};
let encryptionKeys={};
let pendingEncryptionFiles={A:null,B:null};
let encryptionFileErrors={A:"",B:""};
let attackSigningKey={selected:false,name:"",sender_id:null};
let pendingAttackSigningFile=null;
let clearCutoff=0;
let terminalPaused=false;
let terminalDisplayedTop=0;
let currentTrafficSignal="UNKNOWN";
let anyVehicleHazard=false;
const localPreview=location.protocol==="file:";
const API_BASE=localPreview?"http://127.0.0.1:8080":"";
let apiConnected=false;
const STALE_MS=1500;
const esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const packetEvents=()=>events.filter(e=>e.source==="wifi");
const age=e=>e?.received_at?Date.now()-Date.parse(e.received_at):Infinity;
const cls=v=>/signature valid/i.test(v||"")?"ok":/stale timestamp/i.test(v||"")?"warn":/valid|accepted|verified/i.test(v||"")?"ok":/mismatch|replay|untrusted|invalid|rejected|blocked|unsigned/i.test(v||"")?"bad":"";
function payloadValues(payload){
  if(!payload||typeof payload!=="object"||Array.isArray(payload))return "—";
  const names={speed_kmh:"Speed",brake:"Brake",povc_valid:"PoVC",active:"Hazard",signal:"Signal",hazard_override:"Hazard override",phase_remaining_s:"Phase",rpm:"Motor RPM",motor_temp_c:"Motor temp",soc_pct:"Battery",soc_percent:"Battery",bat_temp_c:"Battery temp",battery_temp_c:"Battery temp",ecu_status:"ECU",status:"Status",reason:"Reason"};
  const printable=value=>{
    if(value===true)return "TRUE";if(value===false)return "FALSE";
    const text=typeof value==="string"?value:typeof value==="number"?String(value):value===null?"NULL":JSON.stringify(value);
    return text.length>10?`${text.slice(0,10)}…`:text;
  };
  const entries=[];
  for(const [key,value] of Object.entries(payload)){
    if(value&&typeof value==="object"&&!Array.isArray(value)){
      for(const [child,childValue] of Object.entries(value))entries.push(`${names[child]||child.replaceAll("_"," ")}: ${printable(childValue)}`);
    }else{
      const label=names[key]||key.replaceAll("_"," ");
      const unit=key==="speed_kmh"?" km/h":key==="motor_temp_c"||key==="bat_temp_c"||key==="battery_temp_c"?" °C":key==="soc_pct"||key==="soc_percent"?" %":key==="rpm"?" rpm":key==="phase_remaining_s"?" s":"";
      entries.push(`${label}: ${printable(value)}${unit}`);
    }
  }
  return entries.length?entries.join(" · "):"—";
}
function setState(id,label,state=""){$(id).className=`node-state ${state}`;$(id).innerHTML=`<i></i>${esc(label)}`;}
function payloadSummary(e){
  const p=e.payload||{};
  if(e.message_type==="BSM")return `speed=${p.speed_kmh??"—"} km/h · brake=${p.brake??"—"} · PoVC=${p.povc_valid??"—"}`;
  if(e.message_type==="HAZARD")return `hazard=${p.active===true?"ACTIVE":p.active===false?"CLEAR":"UNKNOWN"} · PoVC=${p.povc_valid??"—"}`;
  if(e.message_type==="SPAT")return `signal=${p.signal??"UNKNOWN"} · priority=${p.hazard_override??"UNKNOWN"}`;
  if(["TELEMETRY","DIAGNOSTICS"].includes(e.message_type))return e.decryption_status==="decrypted"?"XChaCha20-Poly1305 · decrypted locally":e.decryption_status==="key mismatch or invalid ciphertext"?"XChaCha20-Poly1305 · key error":`encrypted payload · ${e.encryption||"contents hidden"}`;
  if(e.message_type==="SECURITY_STATUS")return `PoVC=${p.povc_valid??"—"} · ${p.status??"status unavailable"}`;
  return e.reason||"Envelope observed";
}
function metricState(event, field, format=value=>String(value)){
  if(!event)return {value:"—",protected:false};
  const value=field.split(".").reduce((obj,key)=>obj?.[key],event.decrypted_payload||event.payload||{});
  if(value===undefined&&event.encryption==="XChaCha20-Poly1305")return {value:event.decryption_status==="key mismatch or invalid ciphertext"?"KEY ERROR":"ENCRYPTED",protected:true};
  return value===undefined||value===null?{value:"—",protected:false}:{value:format(value),protected:false};
}
function renderMetrics(source,key){
  const telemetry=source.find(e=>e.message_type==="TELEMETRY"&&age(e)<5000);
  const diagnostics=source.find(e=>e.message_type==="DIAGNOSTICS"&&age(e)<5000);
  const bsm=source.find(e=>e.message_type==="BSM"&&age(e)<5000);
  const hazard=source.find(e=>e.message_type==="HAZARD"&&age(e)<5000);
  const formatFault=value=>Number(value)===0?"CLEAR":Number(value)===1?"ACTIVE":String(value);
  const specs=[
    ["Motor RPM",metricState(telemetry,"rpm",v=>`${v} rpm`)],
    ["Motor temp",metricState(telemetry,"motor_temp_c",v=>`${v} °C`)],
    ["Battery",metricState(telemetry,"soc_pct",v=>`${v} %`)],
    ["Battery temp",metricState(telemetry,"bat_temp_c",v=>`${v} °C`)],
    ["Brake",metricState(bsm,"brake",v=>Number(v)===0?"RELEASED":"APPLIED")],
    ["Brake fault",metricState(diagnostics,"faults.brake_fault",formatFault)],
    ["Thermal fault",metricState(diagnostics,"faults.temp_fault",formatFault)],
    ["Hazard",metricState(hazard,"active",v=>v===true?"TRUE":v===false?"FALSE":"—")],
  ];
  $(`metrics${key}`).innerHTML=specs.map(([label,state])=>`<div class="metric-tile ${state.protected?"protected":""}"><span>${esc(label)}</span><b>${esc(state.value)}</b></div>`).join("");
}
function renderVehicle(sender,key){
  const source=packetEvents().filter(e=>e.sender===sender),current=source[0];
  const recent=current&&age(current)<STALE_MS,verified=recent&&current.signature_valid;
  const trusted=trustSettings[key]?.enabled!==false;
  const povcEvent=source.find(e=>Object.prototype.hasOwnProperty.call(e.decrypted_payload||e.payload||{},"povc_valid"));
  let povc=povcEvent?(povcEvent.decrypted_payload||povcEvent.payload||{}).povc_valid:undefined;
  if(typeof povc==="boolean")povc=povc?"TRUE":"FALSE";
  else if(typeof povc==="string"&&/^(true|false|na)$/i.test(povc))povc=povc.toUpperCase();
  else if(povc===undefined||povc===null)povc="—";
  else povc=String(povc);
  const povcBadge=$(key==="A"?"povcA":"povcB");
  povcBadge.querySelector("b").textContent=povc;
  povcBadge.classList.toggle("povc-false",povc==="FALSE");
  povcBadge.classList.toggle("povc-true",povc==="TRUE");
  const unsigned=recent&&(!current.signature||current.verdict==="signature missing"),invalid=recent&&current.verdict==="signature invalid",replayed=verified&&current.verdict==="replay / out of order";
  const state=!trusted?"CA NOT TRUSTED":unsigned?"UNSIGNED":invalid?"SIGNATURE INVALID":recent?(replayed?"SIGNED · REPLAY":verified?"TRUSTED CA":"UNTRUSTED SIGNER"):"TRUSTED CA";
  setState(key==="A"?"stateA":"stateB",state,unsigned||invalid||!trusted||recent&&!verified?"bad":verified?"ok":"");
  const bsm=source.find(e=>e.message_type==="BSM"&&Number.isFinite(e.payload?.speed_kmh)&&age(e)<5000);
  $(key==="A"?"speedA":"speedB").textContent=Number.isFinite(bsm?.payload?.speed_kmh)?Number(bsm.payload.speed_kmh).toFixed(1):"—";
  const speedNote=!bsm?"Waiting for speed":bsm.signature_valid?"SIGNED BSM":!bsm.signature?"UNSIGNED":"SIGNATURE INVALID";
  $(key==="A"?"speedNoteA":"speedNoteB").textContent=speedNote;
  const hazardActive=anyVehicleHazard;
  const beacon=$(key==="A"?"beaconA":"beaconB");
  beacon.classList.toggle("hazard",hazardActive);
  beacon.classList.toggle("traffic-red",!hazardActive&&currentTrafficSignal==="RED");
  const beaconLabel=hazardActive?"Rapidly flashing: verified vehicle hazard":currentTrafficSignal==="RED"?"Steady red: traffic signal is red":"Warning beacon off";
  beacon.setAttribute("aria-label",beaconLabel);beacon.title=beaconLabel;
  renderMetrics(source,key);
  $(key==="A"?"cardA":"cardB").classList.toggle("connected",!!verified&&trusted);
}
function renderSignal(){
  const e=packetEvents().find(x=>x.sender==="RSU-01"&&x.message_type==="SPAT"&&x.signature_valid&&x.verdict!=="replay / out of order");
  const fresh=!!e&&age(e)<STALE_MS,p=fresh?(e.payload||{}):{},signal=fresh?String(p.signal||"").toUpperCase():"UNKNOWN";
  currentTrafficSignal=signal;
  const trusted=trustSettings.traffic?.enabled!==false;
  $("signalValue").textContent=signal;
  $("signalValue").className=`signal-value ${signal.toLowerCase()==="yellow"?"yellow":signal.toLowerCase()}`;
  $("signalDetail").textContent=fresh?"Ed25519 signature verified":"No fresh signed SPAT observed";
  const priority=fresh&&typeof p.hazard_override==="boolean"?(p.hazard_override?"ACTIVE":"INACTIVE"):"UNKNOWN";
  $("priorityValue").textContent=priority;
  $("signalTime").textContent=fresh?new Date(e.received_at).toISOString().slice(11,19)+" UTC":"—";
  setState("signalState",!trusted?"CA NOT TRUSTED":fresh?"TRUSTED CA":"WAITING FOR SIGNED SPAT",!trusted?"bad":fresh?"ok":"");
  for(const color of ["red","amber","green"]){const expected=color==="amber"?"YELLOW":color.toUpperCase();$("signal"+color[0].toUpperCase()+color.slice(1)).classList.toggle("active",fresh&&signal===expected);}
}
function renderTrust(){
  const identities=["A","B","traffic"];
  for(const identity of identities){
    const entry=trustSettings[identity]||{},button=$(identity==="traffic"?"trustToggleTraffic":`trustToggle${identity}`),label=$(identity==="traffic"?"trustLabelTraffic":`trustLabel${identity}`);
    const enabled=!!entry.enabled,available=!!entry.key_available;
    button.classList.toggle("is-trusted",enabled&&available);button.classList.toggle("is-untrusted",!enabled||!available);
    button.setAttribute("aria-pressed",String(enabled&&available));button.disabled=!apiConnected||!available;
    label.textContent=!available?"CA CERTIFICATE MISSING":enabled?"TRUSTED CA":"CA NOT TRUSTED";
  }
  for(const slot of ["A","B"]){
    const info=encryptionKeys[slot]||{},input=$(`encryptionKey${slot}`),status=$(`encryptionStatus${slot}`);
    const applyButton=$(`applyEncryption${slot}`),pending=pendingEncryptionFiles[slot];
    input.disabled=!apiConnected;
    applyButton.disabled=!apiConnected||!pending;
    const sender=slot==="A"?"UNO-Q-01":"UNO-Q-02";
    const latestEncrypted=events.find(e=>e.sender===sender&&e.encryption==="XChaCha20-Poly1305");
    if(pending&&encryptionFileErrors[slot])status.textContent=encryptionFileErrors[slot];
    else if(pending)status.textContent=`${pending.name} selected · click Use Key`;
    else if(!apiConnected)status.textContent="Start the local collector";
    else if(!info.selected)status.textContent="Choose a 32-byte key, then click Use Key";
    else if(latestEncrypted?.decryption_status==="decrypted")status.textContent=`${info.name||"Key"} · DECRYPTION WORKING`;
    else if(latestEncrypted?.decryption_status==="key mismatch or invalid ciphertext")status.textContent=`${info.name||"Key"} · KEY MISMATCH — CHECK FILE`;
    else if(info.summary?.checked&&info.summary.failed)status.textContent=`${info.name||"Key"} · ${info.summary.decrypted}/${info.summary.checked} BUFFERED MESSAGES DECRYPTED`;
    else status.textContent=`${info.name||"Key"} · ACTIVE — WAITING FOR ENCRYPTED DATA`;
  }
}
function renderAttackSigningKey(){
  const input=$("attackSigningKeyFile"),button=$("applyAttackSigningKey"),status=$("attackSigningKeyStatus"),certsChecked=$("attachPoVCCertificates").checked;input.disabled=!apiConnected;button.disabled=!apiConnected||!pendingAttackSigningFile||!certsChecked;
  if(pendingAttackSigningFile){status.textContent=certsChecked?`${pendingAttackSigningFile.name} selected · click Use Key`:`${pendingAttackSigningFile.name} selected · tick Attach certificates to enable Use Key`;return;}
  if(!apiConnected){status.textContent="Start the local collector";return;}
  if(!attackSigningKey.selected){status.textContent="No signing key active · attack messages will be unsigned and rejected by receivers";return;}
  const expected={traffic_red:"RSU-01",hazard_a:"UNO-Q-01",hazard_b:"UNO-Q-02"}[$("attackSelect").value];
  const identity=attackSigningKey.sender_id||"KEY IDENTITY NOT IN TRUST LIST";
  status.textContent=`${attackSigningKey.name||"signing key"} · ${identity}${identity!==expected?` · MISMATCH: ${expected} key required; receivers should reject`:" · matches selected action"}`;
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
  const entries=matchingEvents().slice(0,200);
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
  const columns='<div class="terminal-columns terminal-line"><span>TIME</span><span>DEVICE ID</span><span>MESSAGE TITLE</span><span>ACTUAL MESSAGE</span><span>PoVC</span><span>ENCRYPTION STATUS</span><span>SIGNATURE STATUS</span><span>REMARK</span></div>';
  const rows=entries.map(e=>{
    const received=new Date(e.received_at||"");
    const stamp=Number.isNaN(received.getTime())?"—":`${received.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false})}.${String(received.getMilliseconds()).padStart(3,"0")}`;
    let message=e.wire_message;
    if(!message){
      message={};
      if(e.sender)message.sender_id=e.sender;
      if(e.message_type)message.message_type=e.message_type;
      if(e.sequence!==undefined&&e.sequence!==null)message.sequence=e.sequence;
      if(e.timestamp!==undefined&&e.timestamp!==null)message.timestamp=e.timestamp;
      if(e.payload&&Object.keys(e.payload).length)message.payload=e.payload;
      if(e.signature)message.signature=e.signature;
      if(!Object.keys(message).length)message={source:e.source||"event",reason:e.reason||e.verdict||""};
    }
    const payloadOnWire=message.payload||e.payload||{};
    const encrypted=e.encryption==="XChaCha20-Poly1305";
    const decrypted=encrypted&&e.decryption_status==="decrypted"&&e.decrypted_payload;
    const messagePayload=decrypted||payloadOnWire;
    const messageContent=encrypted&&!decrypted?'<span class="log-payload-hidden">ENCRYPTED PAYLOAD · HIDDEN</span>':`<span class="log-values">${esc(payloadValues(messagePayload))}</span>`;
    const payload=e.decrypted_payload||payloadOnWire;
    const rawPovc=payload.povc_valid;
    const povc=rawPovc===undefined||rawPovc===null?"NA":typeof rawPovc==="boolean"?(rawPovc?"TRUE":"FALSE"):String(rawPovc).toUpperCase();
    const encryption=encrypted?(e.decryption_status==="decrypted"?"ENCRYPTED · DECRYPTED":e.decryption_status==="key mismatch or invalid ciphertext"?"ENCRYPTED · KEY ERROR":e.decryption_status==="key not selected"?"ENCRYPTED · LOCKED":"ENCRYPTED"):"NOT ENCRYPTED";
    const signature=e.source==="dashboard"?"NOT SENT":!e.signature?"UNSIGNED":e.signature_valid?"VERIFIED":/untrusted/i.test(e.verdict||"")?"UNTRUSTED":"INVALID";
    const remark=e.reason||e.verdict||"—";
    return `<div class="terminal-line"><span class="log-time">${esc(stamp)}</span><span class="log-node">${esc(e.sender||e.source||"—")}</span><span class="log-type">${esc(e.message_type||e.mode||"EVENT")}</span><div class="log-message-cell">${messageContent}</div><span class="log-povc ${povc==="FALSE"?"bad":povc==="TRUE"?"ok":""}">${esc(povc)}</span><span class="log-encryption ${encrypted?"protected":""}">${esc(encryption)}</span><span class="log-signature ${signature==="VERIFIED"?"ok":signature==="UNSIGNED"?"warn":"bad"}">${esc(signature)}</span><span class="log-remark">${esc(remark)}</span></div>`;
  }).join("");
  panel.innerHTML=columns+rows;panel.dataset.rendered="true";terminalDisplayedTop=Date.parse(entries[0]?.received_at||"")||0;
  $("feedMode").textContent=packetEvents().some(e=>age(e)<STALE_MS)?"LIVE":apiConnected?"WAITING":"API OFFLINE";
}
function render(){
  const p=packetEvents(),fresh=p.filter(e=>age(e)<STALE_MS),latestObserver=events.find(e=>e.source==="observer"),observerFailure=latestObserver?.verdict==="observer unavailable";
  anyVehicleHazard=["UNO-Q-01","UNO-Q-02"].some(sender=>{
    const hazard=p.find(e=>e.sender===sender&&e.message_type==="HAZARD"&&age(e)<STALE_MS&&e.signature_valid&&e.trusted&&!/replay|out of order|invalid|untrusted/i.test(e.verdict||""));
    return hazard?.payload?.active===true;
  });
  $("observerState").textContent=localPreview&&!apiConnected?"LOCAL FILE · API OFFLINE":observerFailure?"OBSERVER UNAVAILABLE":fresh.length?"LIVE TRAFFIC":apiConnected?"CONNECTED · WAITING":"WAITING FOR TRAFFIC";
  $("feedMode").textContent=localPreview&&!apiConnected?"API OFFLINE":fresh.length?"LIVE":"WAITING";
  $("feedMode").parentElement.classList.toggle("active",fresh.length>0);
  renderSignal();renderVehicle("UNO-Q-01","A");renderVehicle("UNO-Q-02","B");renderTerminal();renderTrust();renderAttackSigningKey();
}
function addLocalEvent(message,verdict="action not available in file preview"){
  events.unshift({source:"dashboard",mode:"status",sender:"DASHBOARD",message_type:"ACTION STATUS",verdict,reason:message,received_at:new Date().toISOString()});
  events=events.slice(0,500);render();
}
async function refresh(){try{const r=await fetch(`${API_BASE}/api/state`,{cache:"no-store"});if(!r.ok)throw new Error(`HTTP ${r.status}`);const d=await r.json();apiConnected=true;events=d.events||[];captures=d.captures||[];trustSettings=d.trust||{};encryptionKeys=d.encryption_keys||{};attackSigningKey=d.attack_signing_key||attackSigningKey;render();}catch{apiConnected=false;if(localPreview)render();else $("observerState").textContent="COLLECTOR DISCONNECTED";}}
async function performAction(){
  const action=$("attackSelect").value;
  if(pendingAttackSigningFile){addLocalEvent(`No packet sent · click Use Key to apply ${pendingAttackSigningFile.name} first.`,"action blocked");return;}
  const button=$("runAttack");button.disabled=true;
  try{
    const response=await fetch(`${API_BASE}/api/action`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action})});
    const data=await response.json();
    if(!response.ok)throw new Error(data.error||"Wi-Fi action failed");
    await refresh();
  }catch(error){addLocalEvent(error.message,"action blocked");}
  finally{button.disabled=false;}
}
function saveLog(){
  const matching=matchingEvents();
  const selection=$("logCount").value;
  const count=selection==="all"?matching.length:Number(selection);
  const chosen=matching.slice(0,count);
  if(!chosen.length)return;
  const rows=[["received_at_utc","device_id","message_type","sequence","verdict","povc_valid","encryption","decryption_status","signature_status","payload_json","details"]];
  for(const event of chosen){
    const payload=event.decrypted_payload||event.payload||{};
    const signatureStatus=!event.signature?"UNSIGNED":event.signature_valid?"VERIFIED":"NOT VERIFIED";
    rows.push([
      event.received_at||"",event.sender||event.source||"",event.message_type||event.mode||"",
      event.sequence??"",event.verdict||"",payload.povc_valid??"",event.encryption||"",
      event.decryption_status||"",signatureStatus,JSON.stringify(payload),event.reason||""
    ]);
  }
  const csvCell=value=>{
    const text=String(value??"");
    const safe=/^[\u0000-\u0020]*[=+\-@]/.test(text)?`'${text}`:text;
    return `"${safe.replace(/"/g,'""')}"`;
  };
  const csv="\uFEFF"+rows.map(row=>row.map(csvCell).join(",")).join("\r\n");
  const url=URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
  const link=document.createElement("a"),filename=`v2x-shield-messages-${new Date().toISOString().replace(/[:.]/g,"-")}.csv`;
  link.href=url;link.download=filename;document.body.appendChild(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
  const button=$("saveLog");button.textContent="SAVED";button.title=`Saved ${chosen.length} messages as ${filename}`;
  setTimeout(()=>{button.textContent="SAVE LOG";button.title="Save selected messages as a CSV file";},1600);
}
async function toggleTrust(identity){
  if(!apiConnected){addLocalEvent("Start the local collector to change signature trust.");return;}
  const button=$(identity==="traffic"?"trustToggleTraffic":`trustToggle${identity}`);button.disabled=true;
  try{
    const enabled=trustSettings[identity]?.enabled===false;
    const response=await fetch(`${API_BASE}/api/trust`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({identity,enabled})});
    const data=await response.json();if(!response.ok)throw new Error(data.error||"Could not update trust");
    trustSettings=data.trust||trustSettings;render();await refresh();
  }catch(error){addLocalEvent(error.message,"trust update failed");}
  finally{button.disabled=false;}
}
async function selectEncryptionKey(slot){
  const file=pendingEncryptionFiles[slot];
  if(!file)return;
  const status=$(`encryptionStatus${slot}`);
  if(!apiConnected){status.textContent="Start the local collector before selecting a key";return;}
  let keyBytes;
  try{
    const bytes=new Uint8Array(await file.arrayBuffer());
    if(bytes.length===32)keyBytes=bytes;
    else{
      const text=new TextDecoder().decode(bytes).trim().replace(/^0x/i,"").replace(/[\s:]/g,"");
      if(!/^[0-9a-f]{64}$/i.test(text))throw new Error("Key file must contain 32 raw bytes or 64 hexadecimal characters");
      keyBytes=Uint8Array.from(text.match(/.{2}/g),pair=>parseInt(pair,16));
    }
    encryptionFileErrors[slot]="";
  }catch(error){encryptionFileErrors[slot]=error.message;renderTrust();return;}
  const input=$(`encryptionKey${slot}`),applyButton=$(`applyEncryption${slot}`);input.disabled=true;applyButton.disabled=true;status.textContent="Applying key and checking buffered messages…";
  try{
    const response=await fetch(`${API_BASE}/api/encryption-key/${slot}`,{method:"POST",headers:{"Content-Type":"application/octet-stream","X-Key-Name":file.name},body:new Blob([keyBytes],{type:"application/octet-stream"})});
    const data=await response.json();if(!response.ok)throw new Error(data.error||"Could not load encryption key");
    pendingEncryptionFiles[slot]=null;encryptionFileErrors[slot]="";input.value="";encryptionKeys=data.encryption_keys||encryptionKeys;await refresh();
  }catch(error){status.textContent=error.message;}
  finally{input.disabled=false;renderTrust();}
}
async function applyAttackSigningKey(){
  const file=pendingAttackSigningFile;if(!file)return;
  const status=$("attackSigningKeyStatus"),input=$("attackSigningKeyFile"),button=$("applyAttackSigningKey");
  if(!$("attachPoVCCertificates").checked){status.textContent="Tick Attach certificates before using this key";return;}
  let keyBytes=new Uint8Array(await file.arrayBuffer());
  if(keyBytes.length!==32){
    const text=new TextDecoder().decode(keyBytes).trim().replace(/^0x/i,"").replace(/\s+/g,"");
    if(!/^[0-9a-fA-F]{64}$/.test(text)){status.textContent="Invalid key · use a 32-byte seed or 64-character hex key";return;}
    keyBytes=Uint8Array.from(text.match(/.{2}/g),pair=>parseInt(pair,16));
  }
  input.disabled=true;button.disabled=true;status.textContent="Loading signing key into memory…";
  try{
    const response=await fetch(`${API_BASE}/api/attack-signing-key`,{method:"POST",headers:{"Content-Type":"application/octet-stream","X-Key-Name":file.name},body:new Blob([keyBytes],{type:"application/octet-stream"})});
    const data=await response.json();if(!response.ok)throw new Error(data.error||"Could not load signing key");
    attackSigningKey=data.attack_signing_key||attackSigningKey;pendingAttackSigningFile=null;input.value="";renderAttackSigningKey();
  }catch(error){status.textContent=error.message;}
  finally{input.disabled=false;button.disabled=false;renderAttackSigningKey();}
}
async function start(){await refresh();setInterval(refresh,700);}
function updateActionControls(){
  const labels={traffic_red:"SEND RED TEST",hazard_a:"SEND VEHICLE A HAZARD",hazard_b:"SEND VEHICLE B HAZARD"};
  $("runAttack").querySelector("span").textContent=labels[$("attackSelect").value];
  renderAttackSigningKey();
}
$("attackSelect").addEventListener("change",updateActionControls);
$("runAttack").addEventListener("click",performAction);
$("saveLog").addEventListener("click",saveLog);
$("clearFeed").addEventListener("click",()=>{terminalPaused=false;clearCutoff=Date.now();$("terminal").scrollTop=0;renderTerminal();});
$("consoleFilter").addEventListener("change",()=>{terminalPaused=false;$("terminal").scrollTop=0;renderTerminal();});
$("terminal").addEventListener("scroll",()=>{const pause=$("terminal").scrollTop>4;if(pause!==terminalPaused){terminalPaused=pause;renderTerminal();}});
$("terminal").addEventListener("toggle",event=>{if(event.target.matches(".log-message")&&event.target.open){terminalPaused=true;$("feedMode").textContent="PAUSED · INSPECTING";}},true);
document.querySelectorAll(".trust-toggle").forEach(button=>button.addEventListener("click",()=>toggleTrust(button.dataset.identity)));
$("encryptionKeyA").addEventListener("change",event=>{pendingEncryptionFiles.A=event.target.files?.[0]||null;encryptionFileErrors.A="";renderTrust();});
$("encryptionKeyB").addEventListener("change",event=>{pendingEncryptionFiles.B=event.target.files?.[0]||null;encryptionFileErrors.B="";renderTrust();});
$("applyEncryptionA").addEventListener("click",()=>selectEncryptionKey("A"));
$("applyEncryptionB").addEventListener("click",()=>selectEncryptionKey("B"));
$("attackSigningKeyFile").addEventListener("change",event=>{pendingAttackSigningFile=event.target.files?.[0]||null;renderAttackSigningKey();});
$("attachPoVCCertificates").addEventListener("change",renderAttackSigningKey);
$("applyAttackSigningKey").addEventListener("click",applyAttackSigningKey);
updateActionControls();
start();
