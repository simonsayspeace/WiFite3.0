#!/usr/bin/env python3
"""
Wifite 3.0 FINAL - No airmon-ng check kill, bulletproof scanning
Run: sudo python3 wifite30_final.py
Open Firefox: http://localhost:8080
"""

import subprocess, threading, re, os, time, tempfile
from flask import Flask, render_template_string, jsonify, request

app = Flask(__name__)

state = {
    "status": "idle",
    "networks": [],
    "selected": None,
    "log": [],
    "cracked_password": None,
}

proc = None

def log(msg, level="info"):
    msg = str(msg).strip()
    if not msg: return
    print(f"[{level}] {msg}")
    state["log"].append({"msg": msg, "level": level})
    if len(state["log"]) > 500:
        state["log"].pop(0)

def pipeline(target_name):
    global proc, state
    state.update({"status":"scanning","networks":[],"selected":None,"log":[],"cracked_password":None})

    # Check wlan0 exists — reload driver if needed
    result = subprocess.run(["iwconfig"], capture_output=True, text=True)
    if "wlan0" not in result.stdout:
        log("Reloading Alfa driver...", "warn")
        subprocess.run(["sudo","modprobe","rtw88_8812au"], capture_output=True)
        time.sleep(3)

    # Scan — NO airmon-ng check kill
    tmpdir = tempfile.mkdtemp()
    outfile = os.path.join(tmpdir, "scan")
    log("Scanning for 20 seconds...", "warn")

    scan = subprocess.Popen(
        ["sudo","airodump-ng","wlan0","--output-format","csv","--write",outfile],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    for i in range(20, 0, -1):
        log(f"Scanning... {i}s remaining", "info")
        time.sleep(1)

    scan.terminate()
    try: scan.wait(timeout=3)
    except: scan.kill()
    time.sleep(2)

    csv_path = outfile + "-01.csv"
    if not os.path.exists(csv_path):
        log("No scan results! Check Alfa adapter is connected.", "error")
        state["status"] = "error"
        return

    networks = parse_csv(csv_path)
    if not networks:
        log("No networks found. Check adapter and router are on.", "error")
        state["status"] = "error"
        return

    state["networks"] = networks
    log(f"Found {len(networks)} networks!", "success")

    target = None
    for n in networks:
        if target_name.lower() in n["ssid"].lower():
            target = n
            state["selected"] = n
            break

    if not target:
        seen = ", ".join(n["ssid"] for n in networks)
        log(f"'{target_name}' not found! Networks seen: {seen}", "error")
        state["status"] = "error"
        return

    log(f"YOUR NETWORK: {target['ssid']} ({target['bssid']})", "success")
    state["status"] = "capturing"
    log("Capturing — turn phone WiFi OFF then ON now!", "warn")
    log("Wordlist: /usr/share/wordlists/rockyou.txt", "info")

    try:
        proc = subprocess.Popen(
            ["sudo","wifite","--wpa",
             "--bssid", target["bssid"],
             "--dict", "/usr/share/wordlists/rockyou.txt",
             "--no-deauth", "--kill"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
    except Exception as e:
        log(f"Wifite error: {e}", "error")
        state["status"] = "error"
        return

    strip = lambda t: re.sub(r'\x1b\[[0-9;]*m|\[[0-9]+m','',str(t)).strip()

    for line in iter(proc.stdout.readline, ''):
        c = strip(line)
        if not c: continue
        log(c, "raw")
        if re.search(r'handshake',c,re.IGNORECASE) and re.search(r'captured|saved',c,re.IGNORECASE):
            log("Handshake captured! Cracking...", "success")
            state["status"] = "cracking"
        m = re.search(r'(?:key|password)\s*[:\s]+(\S+)',c,re.IGNORECASE)
        if m and state["status"] == "cracking":
            pwd = m.group(1)
            if len(pwd) >= 4:
                state["cracked_password"] = pwd
                log(f"PASSWORD: {pwd}", "success")
                state["status"] = "done"
                proc.terminate()
                return

    proc.wait()
    if state["status"] not in ("done","error"):
        state["status"] = "idle"
    log("Finished.", "info")


def parse_csv(path):
    networks = []
    try:
        with open(path,'r',errors='ignore') as f:
            lines = f.readlines()
        records = []
        current = ""
        past_station = False
        for line in lines:
            line = line.strip()
            if not line: continue
            if 'Station MAC' in line: past_station = True
            if past_station: continue
            if re.match(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', line):
                if current: records.append(current)
                current = line
            else:
                current += " " + line if current else line
        if current and not past_station: records.append(current)
        num = 1
        for rec in records:
            if 'BSSID' in rec: continue
            parts = [p.strip() for p in rec.split(',')]
            if len(parts) < 14: continue
            bssid = parts[0].strip()
            if not re.match(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', bssid): continue
            try:
                ch=int(parts[3].strip()); pwr=int(parts[8].strip())
                enc=parts[5].strip(); ssid=parts[13].strip()
            except: continue
            if not ssid or pwr == 0: continue
            networks.append({"num":num,"ssid":ssid,"bssid":bssid,"ch":str(ch),"enc":enc,"signal":abs(pwr)})
            log(f"Found: {ssid} | {enc} | {abs(pwr)}db | Ch{ch}", "success")
            num += 1
    except Exception as e:
        log(f"CSV error: {e}", "error")
    return networks


HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Wifite 3.0</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@700;900&family=Exo+2:wght@300;400;600&display=swap" rel="stylesheet">
<style>
:root{--bg:#050a0f;--panel:#0a1520;--border:#0d2f4a;--accent:#00d4ff;--green:#00ff88;--warn:#ffb300;--orange:#ff6b35;--text:#c8e6f0;--dim:#4a7a90;--glow:0 0 20px rgba(0,212,255,0.3);--glow-g:0 0 20px rgba(0,255,136,0.3);}
*{margin:0;padding:0;box-sizing:border-box;}
body{background:var(--bg);color:var(--text);font-family:"Exo 2",sans-serif;min-height:100vh;background-image:radial-gradient(ellipse at 15% 15%,rgba(0,80,120,0.15) 0%,transparent 55%),radial-gradient(ellipse at 85% 85%,rgba(0,40,80,0.2) 0%,transparent 55%);}
body::before{content:'';position:fixed;inset:0;pointer-events:none;z-index:999;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,0.025) 2px,rgba(0,0,0,0.025) 4px);}
header{padding:14px 28px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;background:rgba(10,21,32,0.97);position:sticky;top:0;z-index:100;}
.logo{font-family:"Orbitron",monospace;font-size:20px;font-weight:900;color:var(--accent);letter-spacing:3px;text-shadow:var(--glow);}
.logo span{color:var(--green);}
.logo small{font-size:11px;color:var(--dim);font-weight:400;letter-spacing:1px;margin-left:6px;}
#badge{padding:5px 14px;border-radius:20px;font-family:"Share Tech Mono",monospace;font-size:12px;border:1px solid var(--dim);color:var(--dim);transition:all 0.3s;}
#badge.ready{border-color:var(--green);color:var(--green);}
#badge.scanning,#badge.capturing{animation:pulse 1.4s infinite;}
#badge.scanning{border-color:var(--accent);color:var(--accent);}
#badge.capturing{border-color:var(--warn);color:var(--warn);}
#badge.cracking{border-color:var(--orange);color:var(--orange);animation:pulse 0.9s infinite;}
#badge.done{border-color:var(--green);color:var(--green);box-shadow:var(--glow-g);}
#badge.error{border-color:#f44;color:#f44;}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.35}}
.main{padding:20px 28px;max-width:1440px;margin:0 auto;}
.step-label{font-family:"Orbitron",monospace;font-size:9px;letter-spacing:4px;color:var(--dim);margin-bottom:10px;}
.steps{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:18px;}
.step{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 8px;text-align:center;position:relative;overflow:hidden;transition:all 0.35s;}
.step::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--dim);transition:all 0.35s;}
.step.done{border-color:rgba(0,255,136,0.4);background:rgba(0,255,136,0.05);}
.step.done::before{background:var(--green);box-shadow:var(--glow-g);}
.step.active{border-color:rgba(0,212,255,0.4);background:rgba(0,212,255,0.05);}
.step.active::before{background:var(--accent);box-shadow:var(--glow);}
.s-icon{font-size:14px;margin-bottom:3px;}
.s-num{font-family:"Orbitron",monospace;font-size:16px;font-weight:700;color:var(--dim);margin-bottom:2px;transition:color 0.35s;}
.step.done .s-num{color:var(--green);}
.step.active .s-num{color:var(--accent);}
.s-name{font-size:10px;font-weight:600;color:var(--text);}
.s-desc{font-size:8px;color:var(--dim);margin-top:1px;}
.warn-bar{background:rgba(255,179,0,0.07);border:1px solid rgba(255,179,0,0.3);border-radius:8px;padding:9px 14px;font-size:11px;color:var(--warn);font-family:"Share Tech Mono",monospace;margin-bottom:16px;display:flex;gap:10px;align-items:center;}
.input-box{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:18px 20px;margin-bottom:12px;}
.input-box label{display:block;font-family:"Orbitron",monospace;font-size:9px;letter-spacing:2px;color:var(--accent);margin-bottom:10px;}
.row{display:flex;gap:10px;flex-wrap:wrap;}
input{flex:1;min-width:220px;background:#020608;border:1px solid var(--border);color:var(--text);padding:12px 16px;border-radius:8px;font-family:"Share Tech Mono",monospace;font-size:14px;outline:none;transition:border-color 0.3s,box-shadow 0.3s;}
input:focus{border-color:var(--accent);}
input.typed{border-color:var(--green);box-shadow:0 0 8px rgba(0,255,136,0.15);}
.btn{padding:12px 22px;border-radius:8px;cursor:pointer;font-family:"Orbitron",monospace;font-size:11px;font-weight:700;letter-spacing:2px;transition:all 0.2s;white-space:nowrap;}
.btn-go{background:rgba(0,212,255,0.12);border:2px solid var(--accent);color:var(--accent);}
.btn-go:hover:not(:disabled){background:rgba(0,212,255,0.22);box-shadow:var(--glow);}
.btn-stop{background:rgba(255,68,68,0.12);border:2px solid #f44;color:#f44;display:none;}
.btn:disabled{opacity:0.35;cursor:not-allowed;}
.hint{font-size:10px;color:var(--dim);font-family:"Share Tech Mono",monospace;margin-top:8px;}
#sbar{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:11px 18px;margin-bottom:14px;font-family:"Share Tech Mono",monospace;font-size:12px;color:var(--dim);transition:all 0.3s;}
#sbar.ready{border-color:var(--green);color:var(--green);}
#sbar.scanning{border-color:var(--accent);color:var(--accent);}
#sbar.capturing{border-color:var(--warn);color:var(--warn);}
#sbar.cracking{border-color:var(--orange);color:var(--orange);}
#sbar.done{border-color:var(--green);color:var(--green);}
#sbar.error{border-color:#f44;color:#f44;}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden;}
.phdr{padding:10px 14px;border-bottom:1px solid var(--border);font-family:"Orbitron",monospace;font-size:9px;letter-spacing:2px;color:var(--accent);background:rgba(0,0,0,0.2);display:flex;justify-content:space-between;align-items:center;}
.pcnt{font-size:10px;color:var(--dim);font-family:"Share Tech Mono",monospace;}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(145px,1fr));gap:8px;padding:12px;max-height:320px;overflow-y:auto;}
.tile{background:#020608;border:1px solid var(--border);border-radius:8px;padding:11px;position:relative;transition:all 0.2s;}
.tile.mine{border-color:var(--green);background:rgba(0,255,136,0.06);box-shadow:0 0 14px rgba(0,255,136,0.12);}
.tile.mine::after{content:"YOUR NETWORK ✓";position:absolute;top:-1px;right:4px;background:var(--green);color:#000;font-size:7px;font-family:"Share Tech Mono",monospace;padding:2px 5px;border-radius:0 0 4px 4px;font-weight:700;}
.t-name{font-family:"Share Tech Mono",monospace;font-size:11px;color:var(--text);margin-bottom:4px;word-break:break-all;font-weight:600;}
.t-meta{font-size:10px;color:var(--dim);font-family:"Share Tech Mono",monospace;}
.sg{color:var(--green);}.so{color:var(--warn);}.sr{color:#f44;}
.empty-msg{padding:28px;text-align:center;color:var(--dim);font-family:"Share Tech Mono",monospace;font-size:11px;line-height:2.2;}
.term{background:#020608;padding:11px;font-family:"Share Tech Mono",monospace;font-size:11px;height:320px;overflow-y:auto;line-height:1.8;}
.l-raw{color:var(--dim);}.l-info{color:var(--accent);}.l-success{color:var(--green);}.l-warn{color:var(--warn);}.l-error{color:#f44;}
.result{background:rgba(0,255,136,0.05);border:2px solid var(--green);border-radius:12px;padding:26px;text-align:center;margin-top:16px;display:none;}
.result.show{display:block;animation:pop 0.5s ease;}
@keyframes pop{from{opacity:0;transform:scale(0.95)}to{opacity:1;transform:scale(1)}}
.result h2{font-family:"Orbitron",monospace;color:var(--green);font-size:19px;margin-bottom:10px;text-shadow:var(--glow-g);}
.pwd-box{background:#020608;border:2px solid var(--green);border-radius:8px;padding:14px;font-family:"Share Tech Mono",monospace;font-size:24px;color:var(--green);letter-spacing:4px;margin:10px 0;}
.result p{color:var(--dim);font-size:12px;margin-top:6px;}
@media(max-width:800px){.steps{grid-template-columns:repeat(3,1fr);}.grid{grid-template-columns:1fr;}}
</style>
</head>
<body>
<header>
  <div class="logo">WIFITE <span>3.0</span><small>WiFi Security Auditor</small></div>
  <div id="badge">IDLE</div>
</header>
<div class="main">
  <div class="step-label">— WORKFLOW —</div>
  <div class="steps">
    <div class="step" id="s1"><div class="s-icon">⚙️</div><div class="s-num">01</div><div class="s-name">Setup</div><div class="s-desc">Enter network name</div></div>
    <div class="step" id="s2"><div class="s-icon">📡</div><div class="s-num">02</div><div class="s-name">Scan</div><div class="s-desc">Discover networks</div></div>
    <div class="step" id="s3"><div class="s-icon">🎯</div><div class="s-num">03</div><div class="s-name">Found</div><div class="s-desc">Your network located</div></div>
    <div class="step" id="s4"><div class="s-icon">🤝</div><div class="s-num">04</div><div class="s-name">Capture</div><div class="s-desc">Grab handshake</div></div>
    <div class="step" id="s5"><div class="s-icon">🔓</div><div class="s-num">05</div><div class="s-name">Cracked</div><div class="s-desc">Password revealed!</div></div>
  </div>
  <div class="warn-bar"><span style="font-size:15px">⚠️</span><span>Authorised use only — only enter YOUR OWN network name. Testing others without permission is illegal.</span></div>
  <div class="input-box">
    <label>STEP 1 — ENTER YOUR WIFI NETWORK NAME</label>
    <div class="row">
      <input id="net" placeholder="Type your WiFi name exactly as it appears on your router..." oninput="onType()" />
      <button class="btn btn-go" id="goBtn" onclick="go()" disabled>▶ START</button>
      <button class="btn btn-stop" id="stopBtn" onclick="stop()">⏹ STOP</button>
    </div>
    <div class="hint">✅ Rockyou wordlist built-in &nbsp;|&nbsp; Ensure Alfa adapter is connected before clicking START</div>
  </div>
  <div id="sbar">IDLE — Type your WiFi name above to begin</div>
  <div class="grid">
    <div class="panel">
      <div class="phdr"><span>📡 NETWORKS FOUND</span><span class="pcnt" id="ncnt"></span></div>
      <div id="tiles" class="tiles"><div class="empty-msg">Networks appear here<br>after the 20 second scan<br><br>📡 Ensure Alfa adapter<br>is plugged in!</div></div>
    </div>
    <div class="panel">
      <div class="phdr"><span>🖥 LIVE OUTPUT</span><span class="pcnt" id="lcnt"></span></div>
      <div class="term" id="term"></div>
    </div>
  </div>
  <div class="result" id="result">
    <h2>🔓 PASSWORD CRACKED!</h2>
    <div class="pwd-box" id="pwd"></div>
    <p>Store this password safely!</p>
  </div>
</div>
<script>
let running=false,lastLen=0;
function onType(){
  const v=document.getElementById('net').value.trim();
  const inp=document.getElementById('net');
  const btn=document.getElementById('goBtn');
  if(v){inp.classList.add('typed');btn.disabled=false;step(1,'done');sbar('✅ Network name entered — click START when ready','ready');badge('READY','ready');}
  else{inp.classList.remove('typed');btn.disabled=true;step(0,'');sbar('IDLE — Type your WiFi name above to begin','');badge('IDLE','');}
}
function step(done_up_to,active_class){
  ['s1','s2','s3','s4','s5'].forEach((id,i)=>{
    const n=i+1,el=document.getElementById(id);
    if(n<done_up_to)el.className='step done';
    else if(n===done_up_to)el.className='step '+(active_class||'done');
    else if(n===done_up_to+1)el.className='step active';
    else el.className='step';
  });
}
function sbar(msg,cls){const el=document.getElementById('sbar');el.textContent=msg;el.className=cls;}
function badge(msg,cls){const el=document.getElementById('badge');el.textContent=msg;el.className=cls;}
async function go(){
  const name=document.getElementById('net').value.trim();
  if(!name){alert('Enter your WiFi network name first!');return;}
  lastLen=0;
  document.getElementById('term').innerHTML='';
  document.getElementById('tiles').innerHTML='<div class="empty-msg">Scanning...</div>';
  document.getElementById('ncnt').textContent='';
  document.getElementById('result').classList.remove('show');
  document.getElementById('goBtn').disabled=true;
  document.getElementById('stopBtn').style.display='inline-block';
  step(1,'done');document.getElementById('s2').className='step active';
  sbar('SCANNING — Please wait 20 seconds...','scanning');badge('SCANNING...','scanning');
  try{
    const r=await fetch('/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({network:name})});
    const d=await r.json();
    if(d.ok){running=true;poll();}
    else{alert('Error: '+d.error);document.getElementById('goBtn').disabled=false;}
  }catch(e){alert('Cannot reach server!');document.getElementById('goBtn').disabled=false;}
}
async function stop(){
  running=false;
  await fetch('/stop',{method:'POST'});
  document.getElementById('goBtn').disabled=false;
  document.getElementById('stopBtn').style.display='none';
  sbar('STOPPED — Click START to try again','');badge('STOPPED','');
}
async function poll(){
  if(!running)return;
  try{
    const r=await fetch('/state');
    const d=await r.json();
    render(d);
    if(d.status==='done'||d.status==='error'){running=false;document.getElementById('goBtn').disabled=false;document.getElementById('stopBtn').style.display='none';}
  }catch(e){}
  if(running)setTimeout(poll,1200);
}
function render(d){
  const nets=d.networks||[];
  const hasnets=nets.length>0;
  const hasmine=d.selected!=null;
  if(d.status==='done'){step(5,'done');}
  else if(d.status==='cracking'){step(3,'done');document.getElementById('s4').className='step active';}
  else if(d.status==='capturing'){step(hasmine?3:2,'done');document.getElementById(hasmine?'s4':'s3').className='step active';}
  else if(d.status==='scanning'){step(hasnets?2:1,'done');if(!hasnets)document.getElementById('s2').className='step active';}
  const bmap={scanning:hasnets?`SCAN DONE — ${nets.length} found`:'SCANNING...',capturing:hasmine?'NETWORK FOUND — Reconnect a device!':'CAPTURING...',cracking:'CRACKING WITH ROCKYOU...',done:'DONE!',error:'ERROR'};
  const smap={scanning:hasnets?`Scan complete — ${nets.length} networks found!`:'Scanning — please wait 20 seconds...',capturing:hasmine?`${d.selected.ssid} found — turn phone WiFi OFF then ON now!`:'Capturing...',cracking:'Cracking password with Rockyou wordlist...',done:'Done! Password found below ⬇',error:'Error — check terminal output on the right'};
  const cmap={scanning:'scanning',capturing:'capturing',cracking:'cracking',done:'done',error:'error'};
  badge(bmap[d.status]||d.status.toUpperCase(),cmap[d.status]||'');
  sbar(smap[d.status]||d.status,cmap[d.status]||'');
  const tl=document.getElementById('tiles');
  const nc=document.getElementById('ncnt');
  if(nets.length>0){
    nc.textContent=nets.length+' found';
    tl.innerHTML=nets.map(n=>{
      const mine=d.selected&&d.selected.num===n.num;
      const sc=n.signal<40?'sg':n.signal<70?'so':'sr';
      return `<div class="tile ${mine?'mine':''}"><div class="t-name">${n.ssid}</div><div class="t-meta"><span class="${sc}">📶${n.signal}db</span> ${n.enc} Ch${n.ch}</div></div>`;
    }).join('');
  }
  const term=document.getElementById('term');
  const lc=document.getElementById('lcnt');
  (d.log||[]).slice(lastLen).forEach(e=>{const div=document.createElement('div');div.className='l-'+e.level;div.textContent=e.msg;term.appendChild(div);});
  lastLen=(d.log||[]).length;
  term.scrollTop=term.scrollHeight;
  lc.textContent=lastLen+' lines';
  if(d.cracked_password){document.getElementById('result').classList.add('show');document.getElementById('pwd').textContent=d.cracked_password;}
}
</script>
</body>
</html>'''

@app.route('/')
def index(): return render_template_string(HTML)

@app.route('/start',methods=['POST'])
def start():
    if state["status"] in ("scanning","capturing","cracking"):
        return jsonify({"ok":False,"error":"Already running — click STOP first"})
    data=request.get_json()
    name=data.get("network","").strip()
    if not name: return jsonify({"ok":False,"error":"No network name entered"})
    threading.Thread(target=pipeline,args=(name,),daemon=True).start()
    return jsonify({"ok":True})

@app.route('/stop',methods=['POST'])
def do_stop():
    global proc,state
    if proc:
        try: proc.terminate()
        except: pass
    state["status"]="idle"
    return jsonify({"ok":True})

@app.route('/state')
def get_state(): return jsonify(state)

if __name__=='__main__':
    print("\n"+"="*55)
    print("  Wifite 3.0 FINAL")
    print("  Open Firefox: http://localhost:8080")
    print("  Rockyou: /usr/share/wordlists/rockyou.txt")
    print("  Authorised networks only!")
    print("="*55+"\n")
    app.run(host='0.0.0.0',port=8080,debug=False)
