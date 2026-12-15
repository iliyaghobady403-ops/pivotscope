"""Single-file, offline, dark HTML report with an interactive correlation graph."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape

from pivotscope import __creator__, __creator_url__, __repo_url__, __version__
from pivotscope.models import Investigation


def render_html(inv: Investigation, title: str | None = None) -> str:
    data = json.dumps(inv.to_dict(), ensure_ascii=False, default=str).replace("</", "<\\/").replace("<!--", "<\\!--")
    when = datetime.fromtimestamp(inv.started, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    t = title or ("PivotScope report — " + ", ".join(inv.seeds[:3]) + ("…" if len(inv.seeds) > 3 else ""))
    return (
        TEMPLATE.replace("__TITLE__", escape(t))
        .replace("__WHEN__", escape(when))
        .replace("__VERSION__", __version__)
        .replace("__CREATOR__", escape(__creator__))
        .replace("__CREATOR_URL__", escape(__creator_url__))
        .replace("__REPO__", escape(__repo_url__))
        .replace("__DATA__", data)
    )


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="generator" content="PivotScope __VERSION__ by __CREATOR__">
<title>__TITLE__</title>
<style>
:root{--bg:#07090f;--panel:#0e131d;--panel2:#121927;--line:#1e2738;--text:#dbe4f3;--mute:#7d8aa5;--acc:#5ee7ff;--acc2:#3ddc97;--ok:#3ddc97;--low:#ffcb6b;--med:#ff9f43;--high:#ff5c7a}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
code,.mono{font-family:JetBrains Mono,ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.wrap{max-width:1280px;margin:0 auto;padding:28px 22px 60px}
header{display:flex;flex-wrap:wrap;gap:18px;align-items:center;justify-content:space-between;padding:22px 26px;border:1px solid var(--line);border-radius:18px;
 background:radial-gradient(1200px 300px at 0% 0%,rgba(94,231,255,.12),transparent 60%),radial-gradient(900px 300px at 100% 0%,rgba(167,139,250,.14),transparent 60%),var(--panel)}
.brand{display:flex;gap:14px;align-items:center}.logo{width:46px;height:46px;border-radius:12px;display:grid;place-items:center;background:linear-gradient(135deg,#5ee7ff,#3ddc97);color:#07090f;font-weight:900;font-size:20px;box-shadow:0 0 30px rgba(94,231,255,.35)}
h1{font-size:20px;margin:0}h2{font-size:15px;letter-spacing:.08em;text-transform:uppercase;color:var(--mute);margin:34px 0 12px}
h3{margin:0 0 10px;font-size:15px}.sub{color:var(--mute);font-size:13px}
.seeds{display:flex;gap:8px;flex-wrap:wrap}.chip{display:inline-flex;gap:6px;align-items:center;padding:3px 10px;border-radius:999px;border:1px solid var(--line);background:var(--panel2);font-size:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 16px}.card b{display:block;font-size:26px;font-weight:800}.card span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:16px 18px;overflow:auto}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mute);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
tr:hover td{background:rgba(94,231,255,.03)}
.sev{display:inline-block;min-width:62px;text-align:center;padding:2px 8px;border-radius:7px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em}
.sev.info{background:#14243a;color:#82b1ff}.sev.low{background:#2d2610;color:var(--low)}.sev.medium{background:#33200d;color:var(--med)}.sev.high{background:#3a1019;color:var(--high)}
.st{font-weight:700;font-size:12px}.st.found{color:var(--ok)}.st.unreliable{color:var(--low)}.st.blocked{color:var(--med)}.st.error{color:var(--high)}.st.not_found,.st.invalid{color:var(--mute)}
.grade{display:inline-grid;place-items:center;width:44px;height:44px;border-radius:12px;font-weight:900;font-size:22px}
.gA{background:#0f2d22;color:var(--ok)}.gB{background:#13261f;color:#8be9b4}.gC{background:#2d2610;color:var(--low)}.gD{background:#33200d;color:var(--med)}.gF{background:#3a1019;color:var(--high)}
#graphbox{position:relative;height:620px;padding:0;overflow:hidden;background:radial-gradient(circle at 50% 40%,#0d1422,#07090f)}
#graph{width:100%;height:100%;display:block;cursor:grab}#graph:active{cursor:grabbing}
.legend{position:absolute;left:14px;top:12px;display:flex;flex-wrap:wrap;gap:6px;max-width:70%}
.legend .chip{background:rgba(14,19,29,.85);cursor:pointer;user-select:none}.legend .chip.off{opacity:.35}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block}
#inspect{position:absolute;right:12px;top:12px;width:320px;max-height:590px;overflow:auto;background:rgba(14,19,29,.94);border:1px solid var(--line);border-radius:14px;padding:12px 14px;display:none;font-size:12.5px}
.tools{position:absolute;right:14px;bottom:12px;display:flex;gap:6px}
button,.btn{background:var(--panel2);color:var(--text);border:1px solid var(--line);border-radius:9px;padding:6px 11px;font:inherit;font-size:12px;cursor:pointer}button:hover{border-color:var(--acc)}
input.search{background:var(--panel2);border:1px solid var(--line);color:var(--text);border-radius:9px;padding:6px 10px;font:inherit;width:240px}
.kv{display:grid;grid-template-columns:150px 1fr;gap:4px 12px}.kv div:nth-child(odd){color:var(--mute)}
.pill{display:inline-block;margin:2px 4px 2px 0;padding:2px 8px;border-radius:7px;background:var(--panel2);border:1px solid var(--line);font-size:12px}
.muted{color:var(--mute)}.small{font-size:12px}.flex{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
footer{margin-top:46px;padding:22px;border-top:1px solid var(--line);color:var(--mute);font-size:13px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px}
footer b{color:var(--text)}
.ethics{font-size:12px;color:var(--mute)}
</style></head><body><div class="wrap">
<header><div class="brand"><div class="logo">P</div><div><h1>__TITLE__</h1><div class="sub">Generated __WHEN__ · PivotScope v__VERSION__ · passive public-data recon</div></div></div>
<div class="flex"><button id="dl">Download JSON</button><a class="btn" href="__REPO__" target="_blank" rel="noopener">GitHub</a></div></header>
<div class="cards" id="cards"></div>
<h2>Correlation graph</h2>
<div class="panel" id="graphbox"><canvas id="graph"></canvas><div class="legend" id="legend"></div><div id="inspect"></div>
<div class="tools"><button id="fit">Fit</button><button id="labels">Labels</button><button id="png">PNG</button></div></div>
<h2>Findings</h2><div class="panel"><table id="findings"><thead><tr><th>Severity</th><th>Finding</th><th>Entity</th><th>Module</th></tr></thead><tbody></tbody></table></div>
<div id="modules"></div>
<h2>Entities</h2><div class="panel"><div class="flex" style="margin-bottom:10px"><input class="search" id="esearch" placeholder="Filter entities…"></div><table id="entities"><thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Depth</th></tr></thead><tbody></tbody></table></div>
<h2>Links and evidence</h2><div class="panel"><table id="links"><thead><tr><th>From</th><th>Relation</th><th>To</th><th>Score</th><th>Evidence</th></tr></thead><tbody>${[...D.edges].sort((a,b)=>(b.relation==="correlated")-(a.relation==="correlated")||(b.score||0)-(a.score||0)).map(e=>`<tr><td class="mono small">${esc((e.source.split(":").slice(1).join(":")))}</td><td>${esc(e.relation)}</td><td class="mono small">${esc(e.target.split(":").slice(1).join(":"))}</td><td>${e.score!=null?Number(e.score).toFixed(2):""}</td><td class="small muted">${esc((e.evidence||[]).join("; "))}</td></tr>`).join("")}</tbody></table></div>
<div id="errors"></div>
<footer><div>Created by <b><a href="__CREATOR_URL__" target="_blank" rel="noopener">__CREATOR__</a></b> (<a href="__CREATOR_URL__">t.me/qyyur</a>) · PivotScope v__VERSION__ · <a href="__REPO__">source</a> · MIT</div>
<div class="ethics">Passive, public-data reconnaissance only. Use lawfully, with authorization, and respect privacy.</div></footer>
</div>
<script type="application/json" id="data">__DATA__</script>
<script>
(()=>{"use strict";
const D=JSON.parse(document.getElementById("data").textContent);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safeUrl=u=>/^https?:\/\//i.test(String(u||""))?esc(u):"#";
const link=(u,t)=>`<a href="${safeUrl(u)}" target="_blank" rel="noopener noreferrer">${esc(t??u)}</a>`;
const $=s=>document.querySelector(s);
const COLORS={username:"#5ee7ff",account:"#3ddc97",email:"#ffcb6b",domain:"#a78bfa",subdomain:"#7c6cf0",ip:"#ff9f43",asn:"#ff7a93",organization:"#f472b6",country:"#94a3b8",nameserver:"#60a5fa",mailserver:"#fbbf24",technology:"#2dd4bf",hostname:"#fb923c",phone:"#4ade80",file:"#e879f9",location:"#ff5c7a",device:"#c084fc"};
const color=t=>COLORS[t]||"#9aa5b1";
const st=D.stats,sev=st.severities||{};
$("#cards").innerHTML=[["Entities",st.entities],["Links",st.edges],["Findings",st.findings],["High",sev.high||0],["Medium",sev.medium||0],["Duration",st.duration_s+"s"]].map(([k,v])=>`<div class="card"><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join("")+
`<div class="card" style="grid-column:1/-1"><span>Seeds</span><div class="seeds" style="margin-top:6px">${D.seeds.map(s=>`<span class="chip mono">${esc(s)}</span>`).join("")}</div></div>`;
const order={high:0,medium:1,low:2,info:3};
const ent=Object.fromEntries(D.entities.map(e=>[e.id,e]));
$("#findings tbody").innerHTML=D.findings.slice().sort((a,b)=>order[a.severity]-order[b.severity]).map(f=>`<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td><td><b>${esc(f.title)}</b>${f.detail?`<div class="muted small">${esc(String(f.detail).slice(0,600))}</div>`:""}</td><td class="mono">${esc(ent[f.entity]?.value??f.entity)}</td><td>${esc(f.module)}</td></tr>`).join("")||`<tr><td colspan=4 class="muted">No findings.</td></tr>`;
const renderEnt=q=>{q=(q||"").toLowerCase();$("#entities tbody").innerHTML=D.entities.filter(e=>!q||(e.type+" "+e.value).toLowerCase().includes(q)).map(e=>`<tr><td><span class="chip"><i class="dot" style="background:${color(e.type)}"></i>${esc(e.type)}</span></td><td class="mono">${/^https?:/.test(e.value)?link(e.value):esc(e.value)}</td><td class="small muted">${esc(e.sources.join(", "))}</td><td>${e.depth}</td></tr>`).join("")};
renderEnt();$("#esearch").addEventListener("input",e=>renderEnt(e.target.value));
const R=D.results||{};let html="";
const kv=o=>`<div class="kv">${Object.entries(o).filter(([k,v])=>v!==null&&v!==undefined&&v!==""&&!(Array.isArray(v)&&!v.length)).map(([k,v])=>`<div>${esc(k)}</div><div class="mono">${Array.isArray(v)?v.map(x=>`<span class="pill">${esc(typeof x==="object"?JSON.stringify(x):x)}</span>`).join(""):(typeof v==="object"?esc(JSON.stringify(v)):(/^https?:\/\//.test(String(v))?link(v):esc(v)))}</div>`).join("")}</div>`;
for(const [u,r] of Object.entries(R.username||{})){const s=r.summary;
 html+=`<h2>Username · ${esc(u)}</h2><div class="panel"><div class="flex" style="margin-bottom:10px">${["found","unreliable","blocked","not_found","error","invalid"].map(k=>`<span class="chip"><span class="st ${k}">${esc(k.replace("_"," "))}</span> ${s[k]||0}</span>`).join("")}<span class="chip">checked ${s.checked}</span>
 <label class="small muted"><input type="checkbox" class="allsites"> show all sites</label></div><table><thead><tr><th>Site</th><th>Category</th><th>Status</th><th>Confidence</th><th>Profile</th></tr></thead><tbody>${r.results.map(x=>`<tr data-s="${esc(x.status)}" ${x.status==="found"||x.status==="unreliable"?"":'style="display:none"'}><td><b>${esc(x.site)}</b></td><td class="muted">${esc(x.category)}</td><td><span class="st ${esc(x.status)}">${esc(x.status.replace("_"," "))}</span>${x.reason?`<div class="small muted">${esc(x.reason)}</div>`:""}</td><td class="small">${x.confidence?esc(x.confidence):""}</td><td class="mono small">${x.status==="found"||x.status==="unreliable"?link(x.url):esc(x.url)}</td></tr>`).join("")}</tbody></table></div>`}
for(const [d,r] of Object.entries(R.domain||{})){const m=r.email_security,h=r.http||{},g=r.registration||{},ct=r.certificate_transparency||{};
 html+=`<h2>Domain · ${esc(d)}</h2><div class="grid2"><div class="panel"><h3>DNS</h3><table>${Object.entries(r.dns||{}).map(([t,v])=>`<tr><td><b>${esc(t)}</b></td><td class="mono small">${v.map(esc).join("<br>")}</td></tr>`).join("")}</table></div>
 <div class="panel"><h3>Registration <span class="muted small">(${esc(g.source)})</span></h3>${kv({registrar:g.registrar,created:g.created,updated:g.updated,expires:g.expires,dnssec:g.dnssec,status:g.status,nameservers:g.nameservers})}</div>
 <div class="panel"><h3>Email security</h3><div class="flex"><span class="grade g${esc(m.grade)}">${esc(m.grade)}</span><div><div>SPF <b>${esc(m.spf.grade)}</b> · DMARC <b>${esc(m.dmarc.grade)}</b> · DKIM <b>${m.dkim_selectors.length?esc(m.dkim_selectors.join(", ")):"not found"}</b></div><div class="small muted">MTA-STS ${m.mta_sts?"✔":"✘"} · TLS-RPT ${m.tls_rpt?"✔":"✘"} · BIMI ${m.bimi?"✔":"✘"}</div></div></div>
 <div class="small mono" style="margin-top:10px;word-break:break-all">${esc(m.spf.record||"no SPF")}<br>${esc(m.dmarc.record||"no DMARC")}</div></div>
 <div class="panel"><h3>Website</h3>${h.error?`<span class="muted">${esc(h.error)}</span>`:kv({url:h.url,status:h.status,title:h.title,server:h.server,"security headers":h.security_score})+`<div style="margin-top:8px">${Object.entries(h.security_headers||{}).map(([k,v])=>`<span class="pill" style="color:${v?"var(--ok)":"var(--high)"}">${v?"✔":"✘"} ${esc(k)}</span>`).join("")}</div><div style="margin-top:8px">${(h.tech||[]).map(t=>`<span class="pill">${esc(t.name)} <span class="muted">· ${esc(t.category)}</span></span>`).join("")}</div>`}</div></div>
 <div class="panel" style="margin-top:14px"><h3>${r.discovery?"Subdomains":"Certificate transparency"} <span class="muted small">${r.discovery?"":esc(ct.source||"")+" · "}${(ct.subdomains||[]).length} hostnames</span></h3><div>${(ct.subdomains||[]).map(s=>`<span class="pill mono">${esc(s)}</span>`).join("")||'<span class="muted">none</span>'}</div></div>`;
 const dv=r.discovery; if(dv){const src=Object.entries(dv.sources||{});
  html+=`<div class="grid2" style="margin-top:14px"><div class="panel"><h3>Emails found in public sources <span class="muted small">${Object.keys(dv.emails||{}).length}</span></h3><table><tr><th>Address</th><th>Seen in</th></tr>${Object.entries(dv.emails||{}).map(([e,s])=>`<tr><td class="mono">${esc(e)}</td><td class="small muted">${esc((s||[]).join(", "))}</td></tr>`).join("")||'<tr><td colspan="2" class="muted">none</td></tr>'}</table>${Object.keys(dv.external_emails||{}).length?`<div class="small muted" style="margin-top:8px">External contacts: ${Object.keys(dv.external_emails).map(esc).join(", ")}</div>`:""}${dv.email_format&&dv.email_format.pattern?`<div style="margin-top:8px">Likely format: <b>${esc(dv.email_format.pattern)}</b> <span class="muted small">(${Math.round(dv.email_format.confidence*100)}% of ${dv.email_format.samples})</span></div>`:""}${(dv.candidate_emails||[]).length?`<div class="small mono">Registrant candidates: ${dv.candidate_emails.map(esc).join(", ")}</div>`:""}</div>
  <div class="panel"><h3>Passive sources <span class="muted small">${src.filter(([,v])=>v.ok).length}/${src.length} answered</span></h3><table><tr><th>Source</th><th>Status</th><th>Hosts</th><th>Emails</th><th>URLs</th><th>Time</th></tr>${src.map(([n,v])=>`<tr><td>${esc(n)}${v.keyed?' <span class="muted small">(key)</span>':""}</td><td style="color:${v.ok?"var(--ok)":"var(--muted)"}">${v.ok?"ok":esc(v.error||"failed")}</td><td>${v.subdomains??""}</td><td>${v.emails??""}</td><td>${v.urls??""}</td><td class="muted">${esc(v.seconds)}s</td></tr>`).join("")}</table></div></div>
  <div class="panel" style="margin-top:14px"><h3>Archived / indexed URLs <span class="muted small">${dv.url_count||0}</span></h3><div class="mono small" style="max-height:260px;overflow:auto">${Object.keys(dv.urls||{}).map(u=>link(u)).join("<br>")||'<span class="muted">none</span>'}</div></div>`}
}
for(const [e,r] of Object.entries(R.email||{})){const g=r.gravatar||{};
 html+=`<h2>Email · ${esc(e)}</h2><div class="grid2"><div class="panel"><h3>Address</h3>${kv({syntax:r.valid_syntax?"valid":"invalid",domain:r.domain,canonical:r.canonical,"plus tag":r.plus_tag,"role account":r.role_account,"free provider":r.free_provider,disposable:r.disposable,deliverable:r.deliverable_domain,mx:r.mx})}</div>
 <div class="panel"><h3>Gravatar</h3>${g.exists?`<div class="flex">${g.avatar?`<img src="${safeUrl(g.avatar)}" width="56" height="56" style="border-radius:12px" alt="">`:""}<div>${kv({name:g.display_name,username:g.username,location:g.location,profile:g.profile})}</div></div>${(g.accounts||[]).map(a=>`<span class="pill">${esc(a.service)}: ${link(a.url)}</span>`).join("")}`:'<span class="muted">No public Gravatar profile.</span>'}</div></div>`}
for(const [i,r] of Object.entries(R.ip||{})){html+=`<h2>IP · ${esc(i)}</h2><div class="grid2"><div class="panel"><h3>Ownership (RDAP)</h3>${kv(Object.assign({},r.rdap||{},{ptr:r.ptr}))}</div><div class="panel"><h3>Network &amp; location</h3>${kv(r.geo||{global:r.global})}${r.geo&&r.geo.lat!=null?`<div style="margin-top:8px">${link(`https://www.openstreetmap.org/?mlat=${r.geo.lat}&mlon=${r.geo.lon}#map=8/${r.geo.lat}/${r.geo.lon}`,"Open approximate location ↗")}</div>`:""}</div></div>`}
for(const [p,r] of Object.entries(R.phone||{})){html+=`<h2>Phone · ${esc(p)}</h2><div class="panel">${kv(r)}</div>`}
for(const [f,r] of Object.entries(R.exif||{})){html+=`<h2>Image · ${esc(f)}</h2><div class="grid2"><div class="panel"><h3>Summary</h3>${kv({format:r.format,size:(r.size||[]).join("×"),camera:r.camera,taken:r.taken,software:r.software})}${r.gps&&r.gps.lat!=null?`<div style="margin-top:8px"><span class="sev high">GPS</span> ${link(r.gps.map,`${r.gps.lat}, ${r.gps.lon}`)}</div>`:""}</div><div class="panel"><h3>EXIF tags</h3>${kv(r.exif||{})}</div></div>`}
$("#modules").innerHTML=html;
document.querySelectorAll(".allsites").forEach(cb=>cb.addEventListener("change",e=>{e.target.closest(".panel").querySelectorAll("tbody tr").forEach(tr=>{if(!["found","unreliable"].includes(tr.dataset.s))tr.style.display=e.target.checked?"":"none"})}));
if(D.errors.length)$("#errors").innerHTML=`<h2>Errors</h2><div class="panel"><table>${D.errors.map(e=>`<tr><td>${esc(e.module)}</td><td class="mono">${esc(e.target)}</td><td class="muted">${esc(e.error)}</td></tr>`).join("")}</table></div>`;
$("#dl").onclick=()=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(D,null,2)],{type:"application/json"}));a.download="pivotscope-report.json";a.click()};
const cv=$("#graph"),ctx=cv.getContext("2d"),box=$("#graphbox");let W,H;const dpr=window.devicePixelRatio||1;
const nodes=D.entities.map((e,i)=>({...e,x:Math.cos(i*2.4)*(40+i*3),y:Math.sin(i*2.4)*(40+i*3),vx:0,vy:0,deg:0}));
const idx=Object.fromEntries(nodes.map((n,i)=>[n.id,i]));
const links=D.edges.filter(e=>e.source in idx&&e.target in idx).map(e=>({s:nodes[idx[e.source]],t:nodes[idx[e.target]],rel:e.relation,score:e.score,evidence:e.evidence}));
links.forEach(l=>{l.s.deg++;l.t.deg++});
nodes.forEach(n=>{n.r=n.depth===0?11:Math.min(4+Math.sqrt(n.deg)*2.2,12)});
const hidden=new Set();let showLabels=nodes.length<120,view={x:0,y:0,k:1},sel=null,drag=null,pan=null,alpha=1;
const types=[...new Set(nodes.map(n=>n.type))];
$("#legend").innerHTML=types.map(t=>`<span class="chip" data-t="${esc(t)}"><i class="dot" style="background:${color(t)}"></i>${esc(t)} ${nodes.filter(n=>n.type===t).length}</span>`).join("");
$("#legend").querySelectorAll(".chip").forEach(c=>c.onclick=()=>{const t=c.dataset.t;hidden.has(t)?hidden.delete(t):hidden.add(t);c.classList.toggle("off");alpha=Math.max(alpha,.3)});
function size(){W=box.clientWidth;H=box.clientHeight;cv.width=W*dpr;cv.height=H*dpr}size();window.addEventListener("resize",size);
const vis=n=>!hidden.has(n.type);
function tick(){const N=nodes.filter(vis);
 for(let i=0;i<N.length;i++)for(let j=i+1;j<N.length;j++){const a=N[i],b=N[j];let dx=a.x-b.x,dy=a.y-b.y;const d2=dx*dx+dy*dy+.01;if(d2>90000)continue;const f=320/d2;dx*=f;dy*=f;a.vx+=dx;a.vy+=dy;b.vx-=dx;b.vy-=dy}
 for(const l of links){if(!vis(l.s)||!vis(l.t))continue;const dx=l.t.x-l.s.x,dy=l.t.y-l.s.y,d=Math.sqrt(dx*dx+dy*dy)||1,k=(d-48)*.035,fx=dx/d*k,fy=dy/d*k;l.s.vx+=fx;l.s.vy+=fy;l.t.vx-=fx;l.t.vy-=fy}
 for(const n of N){if(n===drag)continue;n.vx-=n.x*.004;n.vy-=n.y*.004;n.x+=n.vx*alpha;n.y+=n.vy*alpha;n.vx*=.55;n.vy*=.55}alpha=Math.max(alpha*.985,.02)}
function draw(){ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,W,H);ctx.translate(W/2+view.x,H/2+view.y);ctx.scale(view.k,view.k);
 const nb=sel?new Set(links.filter(l=>l.s===sel||l.t===sel).flatMap(l=>[l.s,l.t])):null;
 for(const l of links){if(!vis(l.s)||!vis(l.t))continue;ctx.strokeStyle=nb&&!(l.s===sel||l.t===sel)?"rgba(120,140,170,.06)":"rgba(140,170,220,.28)";ctx.lineWidth=(l.s===sel||l.t===sel)?1.6:.8;ctx.beginPath();ctx.moveTo(l.s.x,l.s.y);ctx.lineTo(l.t.x,l.t.y);ctx.stroke()}
 for(const n of nodes){if(!vis(n))continue;const dim=nb&&!nb.has(n);ctx.globalAlpha=dim?.25:1;ctx.beginPath();ctx.arc(n.x,n.y,n.r,0,7);ctx.fillStyle=color(n.type);ctx.shadowColor=color(n.type);ctx.shadowBlur=n.depth===0?18:6;ctx.fill();ctx.shadowBlur=0;
  if(n.depth===0||n===sel){ctx.lineWidth=2;ctx.strokeStyle="#fff";ctx.stroke()}
  if((showLabels||n.depth===0||n===sel||(nb&&nb.has(n)))&&view.k>.3){ctx.fillStyle=dim?"rgba(219,228,243,.3)":"#dbe4f3";ctx.font=(n.depth===0?"600 12px ":"11px ")+"Inter,system-ui,sans-serif";let t=n.value.replace(/^https?:\/\/(www\.)?/,"");if(t.length>34)t=t.slice(0,33)+"…";ctx.fillText(t,n.x+n.r+4,n.y+4)}}
 ctx.globalAlpha=1}
function loop(){tick();draw();requestAnimationFrame(loop)}
const toWorld=(x,y)=>({x:(x-W/2-view.x)/view.k,y:(y-H/2-view.y)/view.k});
const hit=(x,y)=>{const p=toWorld(x,y);let best=null,bd=1e9;for(const n of nodes){if(!vis(n))continue;const d=(n.x-p.x)**2+(n.y-p.y)**2;if(d<(n.r+5)**2&&d<bd){bd=d;best=n}}return best};
cv.addEventListener("mousedown",e=>{const r=cv.getBoundingClientRect(),n=hit(e.clientX-r.left,e.clientY-r.top);if(n){drag=n;select(n)}else{pan={x:e.clientX-view.x,y:e.clientY-view.y};select(null)}});
window.addEventListener("mousemove",e=>{const r=cv.getBoundingClientRect();if(drag){const p=toWorld(e.clientX-r.left,e.clientY-r.top);drag.x=p.x;drag.y=p.y;drag.vx=drag.vy=0;alpha=Math.max(alpha,.2)}else if(pan){view.x=e.clientX-pan.x;view.y=e.clientY-pan.y}});
window.addEventListener("mouseup",()=>{drag=null;pan=null});
cv.addEventListener("wheel",e=>{e.preventDefault();const f=e.deltaY<0?1.12:1/1.12;view.k=Math.min(4,Math.max(.15,view.k*f))},{passive:false});
function select(n){sel=n;const I=$("#inspect");if(!n){I.style.display="none";return}
 const rel=links.filter(l=>l.s===n||l.t===n).map(l=>`<div class="small"><span class="muted">${esc(l.s===n?"→ "+l.rel:"← "+l.rel)}</span> ${esc((l.s===n?l.t:l.s).value)}</div>`).join("");
 I.innerHTML=`<div class="flex"><i class="dot" style="background:${color(n.type)}"></i><b>${esc(n.type)}</b></div><div class="mono" style="margin:6px 0 10px;word-break:break-all">${/^https?:/.test(n.value)?link(n.value):esc(n.value)}</div>${Object.keys(n.data).length?kv(n.data):""}<div style="margin-top:10px">${rel}</div>`;I.style.display="block"}
$("#fit").onclick=()=>{const N=nodes.filter(vis);if(!N.length)return;const xs=N.map(n=>n.x),ys=N.map(n=>n.y),w=Math.max(...xs)-Math.min(...xs)+160,h=Math.max(...ys)-Math.min(...ys)+120;view.k=Math.min(2,Math.min(W/w,H/h));view.x=-(Math.max(...xs)+Math.min(...xs))/2*view.k;view.y=-(Math.max(...ys)+Math.min(...ys))/2*view.k};
$("#labels").onclick=()=>{showLabels=!showLabels};
$("#png").onclick=()=>{const a=document.createElement("a");a.href=cv.toDataURL("image/png");a.download="pivotscope-graph.png";a.click()};
for(let i=0;i<300;i++)tick();alpha=.35;$("#fit").click();loop();
})();
</script></body></html>"""
