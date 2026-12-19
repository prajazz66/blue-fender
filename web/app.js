const $=id=>document.getElementById(id), fmt=n=>n.toLocaleString('en-US')
const paths={
 grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 pulse:'M2 12h5l3-9 4 18 3-9h5',network:'M9 3h6v6H9z M3 15h6v6H3z M15 15h6v6h-6z M12 9v3H6v3 M12 12h6v3',
 lab:'M8 3h8 M10 3v7L4 20q0 1 1 1h14q1 0 1-1l-6-10V3 M8 14h8',
 spark:'M10 3Q10 12 2 13Q10 14 10 22Q11 14 19 13Q11 12 10 3 M19 2v6 M16 5h6',
 shield:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6z M8 12l3 3 5-6',
 alert:'M12 3 2 21h20z M12 9v5 M12 17v.5',
 pause:'M8 5v14 M16 5v14',play:'M6 3v18l14-9z'}
const icon=k=>'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[k]+'"/></svg>'
document.querySelectorAll('[data-i]').forEach(i=>i.innerHTML=icon(i.dataset.i))
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const time=t=>new Date(t*1000).toISOString().slice(11,19)
const date=t=>new Date(t*1000).toISOString().slice(5,19).replace('T',' ')
const names={buffer_busy:'Request buffer capacity',request_rate:'Request rate limit',body_limit:'Body size limit',query_limit:'Query size limit',
 header_limit:'Header size limit',invalid_length:'Invalid request length',body_timeout:'Body read timeout',
 waf_denied:'WAF decision',server_error:'Server error',request_exception:'Request exception',
 sensitive_success:'Sensitive operation completed',access_restored:'Access restored',file_restored:'File digest restored',many_rejected_paths:'Rejected path burst',access_denials:'Repeated access denials',multiple_sources:'Multi-source activity',outside_baseline:'Behavioral anomaly',sustained_rejections:'Sustained rejections',file_integrity:'File integrity change',privilege_change:'Privilege change',endpoint_alert:'Endpoint alert',step_up:'Verification required'}
const title=e=>names[e.reasons[0]]||'Security event'
const action=e=>({deny:'Denied / '+e.status,would_deny:'Would deny / '+e.status,recovered:'Recovered',cooldown:'Cooldown · '+e.seconds+'s',review:'Review',challenge:'Step-up',would_cooldown:'Simulated hold'})[e.action]
const tag=e=>'<span class="tag '+(e.action==='cooldown'?'green':e.action==='review'?'blue':'purple')+'">'+action(e)+'</span>'
let data,token='',page='overview',paused=false,loading=false,selection=0,detailEvents=[]
async function api(path){
 const r=await fetch('/api/'+path,{headers:{Authorization:'Bearer '+token}})
 if(r.status===401&&!$('login').open)$('login').showModal()
 if(!r.ok)throw Error(r.status===401?'Console token required':'Console unavailable')
 const d=await r.json()
 if(d.error)throw Error(d.error)
 return d
}
function line(values,w,h,max,x=0,y=0){
 const points=values.map((v,i)=>[x+i*w/(values.length-1),y+h-v*h/max])
 return points.map(([a,b],i)=>i?'L'+a.toFixed(1)+' '+b.toFixed(1):'M'+a+' '+b).join('')
}
function area(id,color,d,left,right,bottom){
 return '<defs><linearGradient id="'+id+'" x2="0" y2="1"><stop stop-color="'+color+'" stop-opacity=".33"/><stop offset="1" stop-color="'+color+'" stop-opacity=".01"/></linearGradient></defs><path d="'+d+' L'+right+' '+bottom+' H'+left+' Z" fill="url(#'+id+')"/><path d="'+d+'" fill="none" stroke="'+color+'" stroke-width="2" stroke-linejoin="round"/>'
}
function chart(){
 if(!data||page!=='overview')return
 const w=$('graph').clientWidth,h=$('graph').clientHeight,x=43,b=h-26,wide=w-x-6
 const max=Math.max(4,Math.ceil(Math.max(...data.series.map(r=>r[1]))/4/10)*40)
 let html=''
 for(let i=0;i<=4;i++){
  let y=b-i*(b-10)/4
  html+='<path d="M'+x+' '+y+'H'+w+'" stroke="#29364a" stroke-dasharray="4 5"/><text x="0" y="'+(y+4)+'">'+fmt(max*i/4)+'</text>'
 }
 for(let i=0;i<=4;i++)html+='<text x="'+(x+i*(wide-34)/4)+'" y="'+(h-3)+'">'+time(data.series[Math.round(i*59/4)][0]).slice(0,5)+'</text>'
 ;['#5197ff','#ffae60','#43dfb2'].forEach((c,i)=>html+=area('area'+i,c,line(data.series.map(r=>r[i+1]),wide,b-10,max,x,10),x,x+wide,b))
 $('graph').innerHTML='<svg font-size="11" fill="#92a5bf">'+html+'</svg>'
}
$('graph').onpointermove=e=>{
 if(!data)return
 const rect=$('graph').getBoundingClientRect(),p=e.clientX-rect.left
 const [t,n,r,b]=data.series[Math.max(0,Math.min(59,Math.round((p-43)*59/(rect.width-49))))]
 $('tip').hidden=false
 $('tip').style.left=Math.min(rect.width-105,p+25)+'px'
 $('tip').style.top='64px'
 $('tip').innerHTML=time(t)+' UTC · '+($('span').value/60)+'s<br>'+fmt(n)+' requests<br>'+fmt(r)+' rejected<br>'+fmt(b)+' blocked'
}
$('graph').onpointerleave=()=>$('tip').hidden=true
function metrics(){
 $('metrics').innerHTML=[['Requests','pulse','blue',1],['Incidents','alert','orange',5],['Blocked requests','shield','green',3],['AI evaluations','spark','purple',4]].map(([name,k,c,j])=>{
 let vals=data.series.map(r=>r[j]),total=vals.reduce((a,b)=>a+b,0)
 let v=vals.filter((_,i)=>i%2===0).map((n,i)=>n+vals[2*i+1])
 return '<article class="metric"><div class="label"><i class="'+c+'">'+icon(k)+'</i>'+name+'</div><div class="value">'+fmt(total)+'</div><svg class="mini '+c+'" viewBox="0 0 130 50" preserveAspectRatio="none">'+area('mini'+j,'currentColor',line(v,130,43,Math.max(1,...v),0,4),0,130,50)+'</svg></article>'
 }).join('')
 chart()
 let wave=''
 for(let j=0;j<18;j++){
  const points=Array.from({length:161},(_,i)=>.5+Math.sin(i/12+j/5+data.now/6)*Math.sin(i*Math.PI/160)*(.26+.18*Math.cos(i/19+j/7)))
  wave+='<path d="'+line(points,360,70,1)+'" stroke="'+(j<9?'#9872ff':'#679fff')+'" opacity=".52" fill="none"/>'
 }
 $('wave').innerHTML='<svg viewBox="0 0 360 70" preserveAspectRatio="none">'+wave+'</svg>'
 const e=data.events[0]
 $('model').textContent=data.model||'Waiting for app'
 $('insight').innerHTML=e?'<h3>'+title(e)+'</h3><p>'+esc(e.analysis.summary)+'</p><button class="link" data-id="'+e.id+'">Inspect evidence →</button>':'<p>No incidents in this window.</p>'
}
function table(head,rows){
 return '<table><thead><tr>'+head.map(h=>'<th>'+h+'</th>').join('')+'</tr></thead><tbody>'+rows.join('')+'</tbody></table>'
}
function events(){
 if(!data)return
 const q=$('search').value.toLowerCase()
 const rows=data.events.filter(e=>(!$('filter').value||$('filter').value===e.action)&&(page==='overview'||(title(e)+e.actor+products[productOf(e)]).toLowerCase().includes(q))).slice(0,page==='overview'?6:150)
 $('events').innerHTML=table(['Time (UTC)','Detection','Source ID','Priority','Response',''],rows.map(e=>{
 const high=e.action!=='recovered'&&(e.seconds||(!e.features&&e.action!=='would_deny'&&e.reasons[0]!=='sensitive_success'))
 return '<tr tabindex="0" data-id="'+e.id+'"><td class="mono">'+time(e.t)+'</td><td>'+title(e)+identityLine(e)+'</td><td><code>'+esc(e.actor.slice(0,10))+'</code></td><td><span class="tag '+(high?'red':'')+'">'+(e.action==='recovered'?'Info':high?'High':'Medium')+'</span></td><td>'+tag(e)+'</td><td>›</td></tr>'
 }))+(rows.length?'':'<p>　No matching incidents.</p>')
}
function render(){
 if(!data)return
 $('env').textContent=data.demo?'Simulation':(data.mode||'Local console')
 $('clock').textContent=time(data.now)+' UTC'
 $('foot').textContent=(data.demo?'Synthetic traffic · ':'')+(data.mode||'Waiting for app')+' · '+data.active+' active cooldowns · '+(data.heartbeat?'Latest metric '+time(data.heartbeat)+' UTC':'No metrics received')
 if(page==='overview'){metrics();drillView();topology()}
 if(['overview','incidents'].includes(page))events()
 if(page==='campaigns')$('groups').innerHTML=table(['Source ID','First seen (UTC)','Latest (UTC)','Signals','Incident paths','Cooldowns','Apps / 24h',''],data.groups.map(g=>'<tr tabindex="0" data-actor="'+esc(g.actor)+'"><td><code>'+esc(g.actor.slice(0,10))+'</code></td><td>'+date(g.first)+'</td><td>'+date(g.last)+'</td><td>'+g.hits+'</td><td>'+g.routes+'</td><td>'+g.holds+'</td><td>'+esc(g.apps?.join(', ')||'-')+'</td><td>›</td></tr>'))
}
function navigate(p){
 page=p
 document.querySelectorAll('[data-page]').forEach(b=>b.classList.toggle('chosen',b.dataset.page===p))
 $('heading').textContent=({overview:'Security overview',incidents:'Incidents',campaigns:'Campaigns',lab:'Policy lab'})[p]
 for(const id of ['overview','campaigns','lab'])$(id).hidden=p!==id
 $('feed').hidden=$('span').hidden=!['overview','incidents'].includes(p)
 $('search').hidden=p!=='incidents'
 $('all').hidden=p!=='overview'
 $('stream').textContent=p==='overview'?'Live incidents':'Latest 150 incidents'
 render()
}
async function refresh(force=false){
 if(loading||(paused&&!force))return
 loading=true
 try{
  data=await api('live?span='+$('span').value)
  const stale=!data.heartbeat||data.now-data.heartbeat>15
  $('notice').textContent=data.index_error?'Campaign index unavailable. Local monitoring continues.':stale?'No recent telemetry. Verify the app connection or check for idle traffic.':''
  $('live').textContent=paused?'Paused':stale?'Idle':'Live'
  $('live').classList.toggle('on',!paused&&!stale)
  render()
 }catch(e){$('notice').textContent=e.message;$('live').textContent='Offline';$('live').classList.remove('on');$('map').classList.add('frozen')}
 finally{loading=false}
}
$('pause').onclick=()=>{
 paused=!paused
 $('map').classList.toggle('frozen',paused)
 $('pause').innerHTML='<i>'+icon(paused?'play':'pause')+'</i>'+(paused?'Resume':'Pause')
 if(paused){$('live').textContent='Paused';$('live').classList.remove('on')}else refresh()
}
$('pause').innerHTML='<i>'+icon('pause')+'</i>Pause'
$('span').onchange=()=>refresh(true)
$('filter').onchange=$('search').oninput=events
$('all').onclick=()=>navigate('incidents')
$('connect').onclick=()=>{token=$('token').value;$('token').value='';$('login').close();refresh(true)}
$('close').onclick=()=>$('detail').close()
$('run').onclick=async()=>{
 if(!$('limit').reportValidity())return
 $('results').textContent='Replaying captured decisions…'
 try{
 const value=$('limit').value
 const r=await api('replay?limit='+value)
 $('results').innerHTML=r.samples?'<p>'+fmt(r.samples)+' responses · '+(r.model?'Model enabled':'Rules only')+'</p><div class="overflow">'+table(['Burst threshold','Alerts','Cooldowns','Sources held','Blocked','2xx/3xx affected'],[r.current,r.candidate].map((x,i)=>'<tr><td>'+(i?'Candidate':'Default · 12')+'</td><td>'+x.alerts+'</td><td>'+x.cooldowns+'</td><td>'+x.affected+'</td><td>'+x.blocked+'</td><td>'+x.successes+'</td></tr>'))+'</div><p>Successful responses are a proxy for potential disruption. Replay cannot reconstruct traffic already blocked.'+(data.demo?' Only the scenario stream is captured in simulation.':'')+'</p>':'No traces available. Enable BF_CAPTURE on the protected app to collect samples.'
 }catch(e){$('results').textContent=e.message}
}
document.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.matches('tr'))e.target.click()})
document.addEventListener('click',async ev=>{
 const el=ev.target.closest('[data-page],[data-id],[data-actor]')
 if(!el)return
 if(el.dataset.page)return navigate(el.dataset.page)
 const seq=++selection
 $('content').textContent='Reading evidence…'
 if(!$('detail').open)$('detail').showModal()
 try{
 if(el.dataset.actor){
 const a=el.dataset.actor,history=await api('history?actor='+encodeURIComponent(a))
 if(seq!==selection)return
 detailEvents=history
 $('content').innerHTML='<h2>Source '+esc(a.slice(0,10))+'</h2><p>Latest 100 signals · UTC</p><div class="overflow">'+table(['Time','Signal'],history.map(e=>'<tr tabindex="0" data-id="'+e.id+'"><td>'+date(e.t)+'</td><td>'+title(e)+'</td></tr>'))+'</div>'
 }else{
 const id=Number(el.dataset.id),e=[...data.events,...detailEvents].find(x=>x.id===id)
 const a=await api('analyze?id='+id)
 if(seq!==selection)return
 $('content').innerHTML='<h2>'+title(e)+'</h2>'+identityLine(e)+'<p>'+date(e.t)+' UTC · '+esc(a.engine)+'</p>'+tag(e)+'<h3>Evidence</h3><p>'+esc(a.summary)+'</p><p>'+esc(a.confidence)+' · '+a.correlated.map(k=>names[k]).join(' / ')+'</p>'+(e.features?'<p>Rejected responses in one hour · '+e.failures_1h+'<br>Sources on this path in ten minutes · '+e.peers_10m+(a.related_sources?'<br>Sources with incidents on this path in 24 hours · '+a.related_sources:'')+'<br>Path ID · '+esc(e.route.slice(0,10))+'</p>':'')+'<h3>Recommended check</h3><p>'+esc(a.recommendation)+'</p>'+(a.advisory?'<h3>Local LLM advisory</h3><p>'+esc(a.advisory)+'</p>':'')+'<button data-actor="'+esc(e.actor)+'">Source history · '+esc(e.actor.slice(0,10))+' →</button>'
 }
 }catch(e){$('content').textContent=e.message}
})
window.onresize=()=>{chart();if(data&&page==='overview')topology()}

function drillView(){
 $('drill').hidden=!data.demo
 const d=selectedDrill()
 $('exercise').hidden=!d
 $('drill').disabled=!!d?.running
 $('drill').textContent=d?.running?'Running…':'Run drill'
 if(!d)return
 const pass=d.gate===403&&d.mfa===403&&d.detected&&d.blocked>0&&d.other===200&&d.recovered===200
 $('stages').innerHTML='<p>Source '+esc(d.actor.slice(0,10))+' · '+(d.running?'Live middleware test':pass?'Passed · cooldown expired and access restored':'Check results')+'</p><div class="steps">'+[
 ['WAF signal',d.gate?'HTTP '+d.gate:'Pending'],['MFA gate',d.mfa?'HTTP '+d.mfa:'Pending'],['Synthetic rejections',d.records+' / 12'],['Local AI',d.detected?'Anomaly detected':'Evaluating'],['Enforcement',d.blocked?'HTTP 429 × '+d.blocked:'Pending'],['Other client',d.other?'HTTP '+d.other:'Pending'],['Recovery',d.recovered?'HTTP '+d.recovered:d.remaining?d.remaining+'s remaining':'Pending']
 ].map(([k,v])=>'<div>'+k+'<strong>'+v+'</strong></div>').join('')+'</div>'
}
$('drill').onclick=async()=>{
 try{
 const r=await fetch('/api/drill',{method:'POST',headers:{'X-Blue-Drill':'1','X-Drill-Framework':profileBar()}})
 if(!r.ok)throw Error()
 if(paused)$('pause').click()
 await refresh(true)
 }catch{$('notice').textContent='Could not start simulation.'}
}

// A logical topology of observed signals, not a discovered network inventory.

const products={artex:'ARTEX',hexstrike:'HexStrike',strix:'Strix',shannon:'Shannon',pentestgpt:'PentestGPT',unknown:'Unknown'}
const productOf=e=>Object.hasOwn(products,e?.framework)?e.framework:'unknown'
const origin=e=>({simulation:'Simulation',integration:'Integration label',self_reported:'Self-reported'}[e?.attribution]||'Unattributed')
const robot=`<g stroke="#ff6880" fill="#331229" stroke-width="3" stroke-linejoin="round">
<path d="M0-24V-33M-29-4H-35V11H-29M29-4H35V11H29"/>
<circle cy="-34" r="4" fill="#ff7189"/><path d="M-29-12-19-23H19L29-12V15L15 28H-15L-29 15Z"/>
<path fill="#ff4668" stroke="none" d="M-22-9-4-3V5L-18 2ZM22-9 4-3V5L18 2Z"/>
<path d="M-12 18V12H12V18M-4 12V19M4 12V19"/></g>`
function emblem(id){
 if(id==='artex')return '<circle r="42" fill="white"/><svg x="-35" y="-22" width="70" height="44" viewBox="56 90 288 202"><image href="/logos/artex.png" width="400" height="400"/></svg>'
 if(id==='hexstrike'||id==='strix')return `<image href="/logos/${id}.png" x="-33" y="-33" width="66" height="66"/>`
 if(id==='shannon')return '<svg x="-40" y="-17" width="80" height="34" viewBox="110 0 2340 940"><image href="/logos/shannon.png" width="2560" height="1280"/></svg>'
 return robot
}
function miniLogo(id){
 return '<svg aria-hidden="true" class="miniLogo" viewBox="-44 -44 88 88">'+emblem(id)+'</svg>'
}
function identityLine(e){
 if(!e.features&&!e.phase)return ''
 const id=productOf(e)
 return '<span class="identity">'+miniLogo(id)+products[id]+' · '+origin(e)+'</span>'
}
let chosenProfile=null,profileList=''
function selectedDrill(){
 return data.demo&&(data.drill?.running||!chosenProfile||chosenProfile===data.drill?.framework)?data.drill:null
}
function profileBar(){
 const rows=data.events.filter(e=>e.features||e.phase==='request')
 const options=data.demo?Object.keys(products):[...new Set(rows.map(productOf))]
 const id=data.demo?(selectedDrill()?.framework||chosenProfile||'artex'):(options.includes(chosenProfile)?chosenProfile:productOf(rows[0]))
 const markup=options.map(k=>'<button data-profile="'+k+'" aria-pressed="'+(k===id)+'" '+(data.demo&&data.drill?.running?'disabled':'')+'>'+miniLogo(k)+products[k]+(data.demo?'':' · '+rows.filter(e=>productOf(e)===k).length)+'</button>').join('')
 const content=options.length?'<span>'+(data.demo?'Drill identity':'Recent labels')+'</span>'+markup:''
 if(content!==profileList){$('profiles').innerHTML=content;profileList=content}
 return id
}
$('profiles').onclick=event=>{
 const button=event.target.closest('button')
 if(!button||button.disabled)return
 chosenProfile=button.dataset.profile
 drillView()
 topology()
}


const glyphs={
 shield:`<path fill="url(#armor)" stroke="#9de6ff" stroke-width="1.7" d="M0-34 31-23 29 4Q26 23 0 36-26 23-29 4L-31-23Z"/>
 <path fill="#15367f" d="M0-27 24-18 22 4Q18 19 0 28Z"/>
 <path fill="#f2fcff" d="M-17-12 1-20 17-14-7-4V1L10-6V2L-7 10V17L-17 7Z"/>`,
 app:`<g stroke="currentColor" stroke-width="2" fill="#0c3536"><path d="M-27-13 0-26 27-13V-2L0 12-27-2ZM-27 2 0 16 27 2V13L0 27-27 13Z"/><path fill="#1a7368" d="M-27-13 0 0 27-13 0-26Z"/><path d="M0 0V12M0 16V27M-21-5l6 3m-6 12 6 3"/></g>`,
 peers:'<circle cx="0" cy="-16" r="6"/><circle cx="-17" cy="13" r="6"/><circle cx="17" cy="13" r="6"/><path d="M0-10V2l-12 8M0 2l12 8"/>',
 key:'<circle cx="-9" cy="-8" r="12"/><path d="M0 0 20 20m-5-5 6-6m-13 0 5-5M-12-11h1"/>',
 model:'<path d="M0-24 21-12V12L0 24-21 12V-12ZM0-24V0L21 12M0 0-21 12M-21-12 0 24 21-12Z"/>',
 host:'<rect x="-23" y="-19" width="46" height="32" rx="4"/><path d="M0 14v7m-12 0h24M-17-2h9l5-9L3 5l5-8h9"/>',
 burst:'<path d="M-23-7v-14h14M9-21h14v14M-23 7v14h14M23 7v14H9M-22 0h44"/><circle r="12"/>'
}
const mapColors={enemy:'#ff516a',burst:'#ff5975',peers:'#ffad55',key:'#db91ff',shield:'#599fff',model:'#9e8aff',host:'#56d7ed',app:'#42e4bc'}
let mapNodes=[],mapSignature=''
function topology(){
 $('map').classList.toggle('frozen',paused||!data.heartbeat||data.now-data.heartbeat>15)
 const compact=$('map').clientWidth<740
 const d=selectedDrill(), events=data.events, profile=profileBar()
 const matching=(...keys)=>events.filter(e=>e.reasons.some(k=>keys.includes(k)))
 const totals=i=>data.series.reduce((sum,row)=>sum+row[i],0)
 const drillEvents=d?events.filter(e=>e.actor===d.actor):[]
 const primary=data.demo?drillEvents:events.filter(e=>(e.features||e.phase==='request')&&productOf(e)===profile)
 const identity=data.demo?products[profile]+' · SIM':products[profile]
 const source=profile==='unknown'?'Generic AI icon. The origin and use of AI are unknown.':profile==='pentestgpt'?'Generic AI icon for PentestGPT.':''
 const evidence=data.demo?'Synthetic drill identity. All profiles use the same defensive exercise.':profile==='unknown'?'No framework label was available.':'Labels come from the reporting integration or the client itself. A client can misrepresent its identity.'
 const node=(key,label,rows,value,description)=>({key,label,rows,value:value??(rows.length+' signal'+(rows.length===1?'':'s')),description})
 const hold=d?.running&&d.remaining>0
 const drillStatus=hold?'HTTP 429 · '+d.remaining+'s':d?.running?(d.detected?'Anomaly detected':'Monitoring'):d?'Drill ended':'Drill ready'
 mapNodes=[
 node('enemy',identity,primary,data.demo?drillStatus:primary.length?origin(primary[0]):'No incidents',evidence+' '+source),
 node('peers','Multiple sources',matching('multiple_sources'),null,'Several sources received rejections on the same path.'),
 node('key','Access denials',matching('access_denials','step_up'),null,'Repeated access denials or requests for additional verification.'),
 node('shield','Blue Fender',events.filter(e=>e.action==='cooldown'||e.phase==='request'||e.phase==='recovery'),data.active+' active holds','Active holds come from the latest cooldown records. The list shows recent pre-dispatch decisions, cooldowns and recovery checks.'),
 node('model','Anomaly model',matching('outside_baseline'),fmt(totals(4))+' checks','Local model evaluations in the selected window. The list shows flagged anomalies.'),
 node('host','Host & runtime',matching('file_integrity','file_restored','endpoint_alert','privilege_change','server_error','request_exception','sensitive_success'),null,'Reported endpoint, privilege and file integrity changes. No signals does not establish host health.'),
 node('app','Web application',events.filter(e=>e.features),fmt(totals(1)-totals(3))+' responses','Application responses in this window, excluding blocked requests. The list shows recent application incidents.')]
 const positions=compact?[[180,56],[57,144],[303,144],[180,242],[57,344],[303,344],[180,427]]:
 [[113,148],[322,59],[322,237],[555,148],[784,59],[784,237],[995,148]]
 const active=mapNodes.map((n,i)=>i===0&&data.demo?!!d?.running:i===6?totals(1)>totals(3):i===4?totals(4)>0:n.rows.length>0)
 const key=JSON.stringify([compact,active,hold,data.demo,profile])
 if(key!==mapSignature){
  mapSignature=key
  let svg=`<svg viewBox="0 0 ${compact?'360 520':'1100 316'}" aria-label="Logical defense topology" role="group">
  <defs><linearGradient id="armor" x2="0.7" y2="1"><stop stop-color="#65deff"/><stop offset=".52" stop-color="#327dff"/><stop offset="1" stop-color="#1838ce"/></linearGradient>
  <filter id="halo" x="-100%" y="-100%" width="300%" height="300%"><feGaussianBlur stdDeviation="9"/></filter></defs>`
  const links=compact?['M180 161V186','M57 170V225Q57 242 76 242H128','M303 170V225Q303 242 284 242H232',null,'M57 318V264Q57 242 80 242H129','M303 318V264Q303 242 280 242H231','M180 347V386']:
  ['M160 148H481','M350 59H399Q420 59 437 76L488 127H507','M350 237H399Q420 237 437 220L488 169H507',null,'M755 59H701Q686 59 667 78L616 129H599','M755 237H701Q686 237 667 218L616 167H599','M612 148H952']
  links.forEach((path,i)=>{
   if(!path)return
   const color=mapColors[mapNodes[i].key]
   svg+=`<g fill="none" stroke="${color}"><path d="${path}" opacity=".09" stroke-width="7"/><path d="${path}" opacity=".58" stroke-width="1.6" ${active[i]?'':'stroke-dasharray="4 6"'}/>${active[i]?`<path class="packet" d="${path}" pathLength="100" stroke-width="3" stroke-linecap="round" stroke-dasharray="4 46"/>`:''}</g>`
  })
  if(!compact){
   const captions=[[321,hold?'BLOCKED':data.demo&&!d?.running?'DRILL PATH':'INBOUND','#ff8493'],[785,'APP TRAFFIC','#5cdcc1']]
   for(const [x,label,c] of captions)svg+=`<text x="${x}" y="173" fill="${c}" class="mapcap">${label}</text>`
  }
  if(hold)svg+=`<g transform="translate(${compact?'180 176':'476 148'})"><circle r="13" fill="#451728" stroke="#ff607b" stroke-width="2"/><path d="M-5-5 5 5M-5 5 5-5" stroke="#fff" stroke-width="2.5"/></g>`
  mapNodes.forEach(({key:k,label},i)=>{
   const [x,y]=positions[i],big=[0,3,6].includes(i),r=(big?(i===3?54:43):28)*(compact?.84:1),color=mapColors[k]
   const art=k==='enemy'?emblem(profile):big?glyphs[k]:`<g stroke="currentColor" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round">${glyphs[k]}</g>`
   svg+=`<g transform="translate(${x} ${y})" class="station ${big?'major':''}" color="${color}" role="button" tabindex="0" data-node="${i}">
   <circle r="${r+4}" fill="currentColor" filter="url(#halo)" opacity=".24"/>
   <circle class="rim" r="${r+5}" fill="#0b1324" stroke="currentColor" stroke-opacity=".45"/>
   <circle r="${r}" fill="currentColor" fill-opacity=".10" stroke="currentColor" stroke-width="1.5"/>
   ${big?`<circle r="${r+10}" fill="none" stroke="currentColor" stroke-opacity=".44" stroke-dasharray="18 6 2 6"/>`:''}
   <g transform="scale(${r/44})">${art}</g>
   <text y="${r+27}" class="maplabel">${label}</text><text y="${r+44}" fill="currentColor" class="mapvalue"></text></g>`
  })
  $('map').innerHTML=svg+'</svg>'
 }
 $('map').querySelectorAll('.mapvalue').forEach((v,i)=>v.textContent=mapNodes[i].value)
 $('mapstatus').textContent=hold?'Drill source contained · '+d.blocked+' requests blocked':data.demo?'Simulation · '+fmt(totals(3))+' blocked in window':(data.mode||'Waiting for telemetry')+' · '+fmt(totals(3))+' blocked in window'
}
$('map').onclick=e=>{
 const el=e.target.closest('[data-node]')
 if(!el)return
 const n=mapNodes[+el.dataset.node]
 selection++
 detailEvents=n.rows.slice(0,25)
 $('content').innerHTML='<h2>'+n.label+'</h2><p>'+esc(n.value)+' · '+esc(n.description)+'</p><h3>Recent evidence</h3>'+(detailEvents.length?'<div class="overflow">'+table(['UTC','Detection','Response'],detailEvents.map(e=>'<tr tabindex="0" data-id="'+e.id+'"><td>'+time(e.t)+'</td><td>'+title(e)+'</td><td>'+tag(e)+'</td></tr>'))+'</div>':'<p>No matching incidents in the current feed.</p>')
 $('detail').showModal()
}
$('map').onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();e.target.closest('[data-node]')?.dispatchEvent(new MouseEvent('click',{bubbles:true}))}}
$('expand').onclick=()=>{
 const open=$('topology').classList.toggle('expanded')
 $('expand').textContent=open?'Collapse':'Expand'
 $('expand').setAttribute('aria-pressed',String(open))
 topology()
}
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('detail').open&&$('topology').classList.contains('expanded'))$('expand').click()})
refresh()
setInterval(()=>refresh(),2000)
