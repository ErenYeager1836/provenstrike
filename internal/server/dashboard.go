package server

// dashboardHTML is the single-page operator console, served inline with no
// external assets so the binary stays self-contained.
const dashboardHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>provenstrike console</title>
<style>
:root{--bg:#0b0e14;--panel:#141922;--line:#232b39;--fg:#e6e9ef;--muted:#8a94a7;--crit:#ff4d6d;--high:#ff8a3d;--med:#ffd23d;--low:#6fd3ff;--info:#8a94a7;--acc:#7c5cff;--ok:#51d88a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:12px;padding:14px 22px;border-bottom:1px solid var(--line);background:var(--panel)}
header b{font-size:18px}.dot{width:9px;height:9px;border-radius:50%;background:var(--muted)}.dot.live{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.tag{margin-left:auto;color:var(--muted);font-size:12px}
main{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:18px 22px;max-width:1200px;margin:0 auto}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.card h2{margin:0 0 12px;font-size:14px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.counts{display:flex;gap:8px}.count{flex:1;text-align:center;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:10px 4px}
.count b{display:block;font-size:22px}.count span{font-size:10px;text-transform:uppercase;color:var(--muted)}
.c-crit b{color:var(--crit)}.c-high b{color:var(--high)}.c-med b{color:var(--med)}.c-low b{color:var(--low)}
#log{height:300px;overflow:auto;font-family:ui-monospace,monospace;font-size:12px}
.ev{padding:3px 0;border-bottom:1px solid #1a2030}.ev .k{display:inline-block;width:70px;color:var(--muted)}
.ev.finding{color:var(--high)}.ev.done{color:var(--ok)}.ev.phase{color:var(--acc)}
.full{grid-column:1/3}
.f{border-left:3px solid var(--line);padding:8px 0 8px 12px;margin:10px 0}
.f.crit{border-color:var(--crit)}.f.high{border-color:var(--high)}.f.med{border-color:var(--med)}.f.low{border-color:var(--low)}
.f h3{margin:0;font-size:15px}.f .m{color:var(--muted);font-size:12px}
.pill{font-size:10px;padding:1px 7px;border-radius:999px;text-transform:uppercase;font-weight:600}
.pill.crit{background:rgba(255,77,109,.16);color:var(--crit)}.pill.high{background:rgba(255,138,61,.16);color:var(--high)}
.pill.med{background:rgba(255,210,61,.16);color:var(--med)}.pill.low{background:rgba(111,211,255,.16);color:var(--low)}.pill.info{background:rgba(138,148,167,.16);color:var(--info)}
.ok{color:var(--ok);font-weight:600;font-size:12px}
a.btn{display:inline-block;margin-right:8px;color:var(--low);text-decoration:none;border:1px solid var(--line);padding:5px 12px;border-radius:8px;font-size:12px}
code{background:var(--bg);border:1px solid var(--line);border-radius:5px;padding:1px 5px;font-size:11px}
</style></head><body>
<header><span class="dot" id="dot"></span><b>provenstrike</b><span class="tag" id="tag">connecting…</span></header>
<main>
<div class="card"><h2>Findings</h2>
<div class="counts">
<div class="count c-crit"><b id="n-crit">0</b><span>crit</span></div>
<div class="count c-high"><b id="n-high">0</b><span>high</span></div>
<div class="count c-med"><b id="n-med">0</b><span>med</span></div>
<div class="count c-low"><b id="n-low">0</b><span>low</span></div>
<div class="count"><b id="n-info">0</b><span>info</span></div>
</div></div>
<div class="card"><h2>Live activity</h2><div id="log"></div></div>
<div class="card full"><h2>Confirmed &amp; firm findings</h2><div id="findings"><p class="m" style="color:var(--muted)">waiting…</p></div></div>
<div class="card full"><h2>Reports</h2>
<a class="btn" href="/api/report?format=html" target="_blank">HTML</a>
<a class="btn" href="/api/report?format=md" target="_blank">Markdown</a>
<a class="btn" href="/api/report?format=sarif" target="_blank">SARIF</a>
<a class="btn" href="/api/report" target="_blank">JSON</a>
<span class="m" id="ledger" style="color:var(--muted);margin-left:10px"></span>
</div>
</main>
<script>
var es=new EventSource('/api/events');
var log=document.getElementById('log');
function line(ev){var d=document.createElement('div');d.className='ev '+ev.kind;
 d.innerHTML='<span class="k">'+ev.kind+'</span>'+esc(ev.message)+(ev.detail?' <span style="color:var(--muted)">— '+esc(ev.detail)+'</span>':'');
 log.appendChild(d);log.scrollTop=log.scrollHeight;}
function esc(s){return (s||'').replace(/[&<>]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;'}[c];});}
es.onopen=function(){document.getElementById('dot').className='dot live';document.getElementById('tag').textContent='live';};
es.onmessage=function(e){try{line(JSON.parse(e.data));}catch(_){}};
['phase','action','finding','note','done'].forEach(function(k){es.addEventListener(k,function(e){try{var ev=JSON.parse(e.data);line(ev);if(k==='finding'||k==='done')refresh();if(k==='done'){document.getElementById('tag').textContent='complete';document.getElementById('dot').className='dot';}}catch(_){}});});
function refresh(){fetch('/api/state').then(function(r){return r.json();}).then(function(s){
 var c=s.counts||{};['crit:critical','high:high','med:medium','low:low','info:info'].forEach(function(p){var kv=p.split(':');document.getElementById('n-'+kv[0]).textContent=c[kv[1]]||0;});
 if(s.planner)document.getElementById('tag').textContent=(s.finished?'complete':'live')+' · planner: '+s.planner;
 if(s.ledger)document.getElementById('ledger').textContent='evidence: '+s.ledger;
 var fd=document.getElementById('findings');var fs=s.findings||[];
 if(!fs.length){fd.innerHTML='<p class="m" style="color:var(--muted)">no findings yet</p>';return;}
 fd.innerHTML=fs.map(function(f){var sv=f.severity;return '<div class="f '+sv+'"><h3>'+esc(f.title)+' <span class="pill '+sv+'">'+sv+'</span> '+(f.verification?'<span class="ok">✓ confirmed by replay</span>':'<span class="m">'+f.confidence+'</span>')+'</h3><div class="m">'+esc(f.location)+(f.param?' · param <code>'+esc(f.param)+'</code>':'')+(f.cwe?' · '+f.cwe:'')+'</div><div style="margin-top:4px">'+esc(f.summary)+'</div></div>';}).join('');
});}
refresh();setInterval(refresh,4000);
</script></body></html>`
