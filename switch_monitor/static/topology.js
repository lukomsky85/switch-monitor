(function(){
'use strict';
var C=window.TOPOLOGY_CONFIG;if(!C)return;
var SVGNS='http://www.w3.org/2000/svg',svg=document.getElementById('topologySvg'),inspector=document.getElementById('topologyInspector');
var data=C.initial||{nodes:[],links:[],neighbors:[],counts:{}},positions={},allNodes=[],allEdges=[],selected=null,filter='all',zoom=1,drag=null,loading=null,toastTimer=null;
var realNames={};
function esc(value){return String(value==null?'':value).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function el(name,attrs,text){var node=document.createElementNS(SVGNS,name);Object.keys(attrs||{}).forEach(function(k){node.setAttribute(k,attrs[k]);});if(text!=null)node.textContent=text;return node;}
function clamp(value,min,max){return Math.max(min,Math.min(max,value));}
function short(value,length){value=String(value||'');return value.length>length?value.slice(0,length-1)+'…':value;}
function fmtRate(value){value=Number(value)||0;var units=[[1e9,'Гбит/с'],[1e6,'Мбит/с'],[1e3,'Кбит/с']];for(var i=0;i<units.length;i++)if(value>=units[i][0])return (value/units[i][0]).toFixed(value/units[i][0]>=100?0:1)+' '+units[i][1];return Math.round(value)+' бит/с';}
function sourceLabel(source){return {manual:'Вручную',lldp:'LLDP',cdp:'CDP',mac:'MAC-кандидат'}[source]||source;}
function statusLabel(status){return {up:'Доступен',down:'Недоступен',unknown:'Нет данных',paused:'Пауза'}[status]||status;}
function toast(message,error){var box=document.getElementById('topologyToast');box.textContent=message;box.classList.toggle('error',!!error);box.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(function(){box.classList.remove('show');},4200);}
function nodeKey(id){return 's:'+id;}
function autoLayout(save,onlyMissing){
 var targets=onlyMissing?allNodes.filter(function(n){return typeof positions[n.key].x!=='number';}):allNodes;var count=targets.length;if(!count)return;
 var rx=Math.min(385,150+allNodes.length*16),ry=Math.min(245,90+allNodes.length*9);
 targets.forEach(function(node,index){var angle=count===1?0:(-Math.PI/2+index*2*Math.PI/count);var p=positions[node.key]||{};p.x=count===1?500:500+Math.cos(angle)*rx;p.y=count===1?300:310+Math.sin(angle)*ry;positions[node.key]=p;});
 renderMap();
 if(save&&C.canOperator){var values=allNodes.filter(function(n){return !n.unknown;}).map(function(n){return {switch_id:n.id,x:Math.round(positions[n.key].x*10)/10,y:Math.round(positions[n.key].y*10)/10};});post(C.positions,{positions:values}).then(function(){toast('Расположение узлов сохранено');}).catch(function(e){toast(e.message,true);});}
}
function syncModel(){
 realNames={};data.nodes.forEach(function(n){realNames[n.id]=n.name;});
 var nodes=data.nodes.map(function(n){return Object.assign({},n,{key:nodeKey(n.id),unknown:false});});
 var groups={};
 (data.neighbors||[]).filter(function(n){return n.remote_switch_id==null;}).forEach(function(n){
  var identity=n.remote_id||n.remote_name||('neighbor-'+n.id),key='u:'+n.source+':'+identity;
  if(!groups[key])groups[key]={key:key,id:key,name:n.remote_name||identity,ip:n.remote_id||'',platform:n.remote_platform||'',status:'unknown',unknown:true,neighbors:[]};
  groups[key].neighbors.push(n);
 });
 Object.keys(groups).forEach(function(key){nodes.push(groups[key]);});
 allNodes=nodes;
 nodes.forEach(function(n){var p=positions[n.key]||{};if(typeof n.x==='number'&&typeof n.y==='number'){p.x=n.x;p.y=n.y;}positions[n.key]=p;});
 var missing=nodes.filter(function(n){return typeof positions[n.key].x!=='number';});
 if(missing.length)autoLayout(false,true);
 var edgeGroups={};
 (data.links||[]).forEach(function(link){
  var low=Math.min(link.a_switch_id,link.b_switch_id),high=Math.max(link.a_switch_id,link.b_switch_id),key='e:'+low+':'+high;
  if(!edgeGroups[key])edgeGroups[key]={key:key,aKey:nodeKey(low),bKey:nodeKey(high),links:[],unknown:false};
  edgeGroups[key].links.push(link);
 });
 allEdges=Object.keys(edgeGroups).map(function(key){return edgeGroups[key];});
 Object.keys(groups).forEach(function(key){groups[key].neighbors.forEach(function(n){allEdges.push({key:'e:'+key+':'+n.id,aKey:nodeKey(n.switch_id),bKey:key,unknown:true,neighbor:n,links:[]});});});
}
function edgeIssue(edge){return edge.links.some(function(l){return l.a_state==='down'||l.b_state==='down'||Math.max((l.a_traffic||{}).load_pct||0,(l.b_traffic||{}).load_pct||0)>=80;});}
function viewModel(){
 var visibleNodes={},edges=[];
 if(filter==='all'){allNodes.forEach(function(n){visibleNodes[n.key]=true;});edges=allEdges.slice();}
 else if(filter==='candidates'){
  edges=allEdges.filter(function(e){return !e.unknown&&e.links.some(function(l){return l.status==='candidate';});});
  edges.forEach(function(e){visibleNodes[e.aKey]=true;visibleNodes[e.bKey]=true;});
 }else{
  allNodes.forEach(function(n){if(n.status==='down'||n.loop||n.incidents>0)visibleNodes[n.key]=true;});
  edges=allEdges.filter(function(e){return visibleNodes[e.aKey]||visibleNodes[e.bKey]||edgeIssue(e);});
  edges.forEach(function(e){visibleNodes[e.aKey]=true;visibleNodes[e.bKey]=true;});
 }
 return {nodes:allNodes.filter(function(n){return visibleNodes[n.key];}),edges:edges.filter(function(e){return visibleNodes[e.aKey]&&visibleNodes[e.bKey];})};
}
function edgeClass(edge){
 if(edge.unknown)return 'unknown';
 var classes=[];
 if(edge.links.some(function(l){return l.a_state==='down'||l.b_state==='down';}))classes.push('down');
 if(edge.links.some(function(l){return l.status==='candidate';}))classes.push('candidate');
 if(edgeIssue(edge))classes.push('loaded');
 if(edge.links.some(function(l){return l.source==='manual';}))classes.push('manual');
 return classes.join(' ');
}
function edgeLabel(edge){
 if(edge.unknown)return (edge.neighbor.local_port||('#'+edge.neighbor.if_index))+' → '+(edge.neighbor.remote_port||'?');
 var link=edge.links[0],sources=edge.links.map(function(l){return sourceLabel(l.source);}).filter(function(v,i,a){return a.indexOf(v)===i;}).join('+');
 return short(link.a_port+' → '+link.b_port+' · '+sources,45);
}
function selectItem(type,key){selected={type:type,key:key};renderMap();renderInspector();}
function renderMap(){
 var view=viewModel();svg.innerHTML='';var viewport=el('g',{transform:'translate(500 310) scale('+zoom+') translate(-500 -310)'});svg.appendChild(viewport);
 if(!view.nodes.length){viewport.appendChild(el('text',{x:500,y:290,'text-anchor':'middle',fill:'var(--muted)','font-size':18},filter==='all'?'Устройства ещё не добавлены':'По этому фильтру элементов нет'));viewport.appendChild(el('text',{x:500,y:320,'text-anchor':'middle',fill:'var(--muted)','font-size':13},filter==='all'?'Добавьте устройства на главной странице или создайте ручную связь':'Выберите «Все»'));return;}
 var positionsByKey={};allNodes.forEach(function(n){positionsByKey[n.key]=positions[n.key];});
 view.edges.forEach(function(edge){
  var a=positionsByKey[edge.aKey],b=positionsByKey[edge.bKey];if(!a||!b)return;
  var cls=edgeClass(edge),group=el('g',{class:'topology-edge '+cls+(selected&&selected.type==='edge'&&selected.key===edge.key?' selected':''),tabindex:'0',role:'button','aria-label':edgeLabel(edge),'data-edge':edge.key});
  group.appendChild(el('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:'edge-hit'}));group.appendChild(el('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:'edge-line'}));
  group.appendChild(el('text',{x:(a.x+b.x)/2,y:(a.y+b.y)/2-8,'text-anchor':'middle'},edgeLabel(edge)));
  group.addEventListener('click',function(){selectItem('edge',edge.key);});group.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();selectItem('edge',edge.key);}});viewport.appendChild(group);
 });
 view.nodes.forEach(function(node){
  var p=positions[node.key],classes=['topology-node'];if(node.status==='down')classes.push('down');if(node.loop)classes.push('loop');if(node.unknown)classes.push('unknown');if(selected&&selected.type==='node'&&selected.key===node.key)classes.push('selected');
  var group=el('g',{class:classes.join(' '),transform:'translate('+p.x+' '+p.y+')',tabindex:'0',role:'button','aria-label':node.name+', '+statusLabel(node.status)+(node.loop?', возможная петля':''),'data-node':node.key});
  group.appendChild(el('rect',{x:-82,y:-32,width:164,height:64,rx:10,class:'node-box'}));group.appendChild(el('circle',{cx:-67,cy:-17,r:4,fill:node.status==='down'?'var(--bad)':node.unknown?'var(--warn)':node.status==='up'?'var(--ok)':'var(--muted)'}));
  group.appendChild(el('text',{x:-56,y:-12,class:'node-status',fill:node.status==='down'?'var(--bad)':node.unknown?'var(--warn)':'var(--ok)'},node.unknown?'НЕИЗВЕСТНО':node.enabled?(node.loop?'ПЕТЛЯ?':statusLabel(node.status).toUpperCase()):'ПАУЗА'));
  group.appendChild(el('text',{x:-70,y:8,class:'node-name'},short(node.name,23)));group.appendChild(el('text',{x:-70,y:25,class:'node-ip'},short(node.ip||node.platform||'LLDP/CDP-сосед',27)));
  if(node.incidents)group.appendChild(el('text',{x:70,y:25,'text-anchor':'end',class:'node-alert'},'⚠ '+node.incidents));
  group.addEventListener('click',function(){selectItem('node',node.key);});group.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();selectItem('node',node.key);}});
  group.addEventListener('pointerdown',function(e){if(e.button!==0)return;drag={key:node.key,pointerId:e.pointerId,moved:false};try{svg.setPointerCapture(e.pointerId);}catch(ignore){}e.preventDefault();});viewport.appendChild(group);
 });
}
function mapPoint(event){var point=svg.createSVGPoint();point.x=event.clientX;point.y=event.clientY;var matrix=svg.getScreenCTM();if(!matrix)return {x:500,y:310};var p=point.matrixTransform(matrix.inverse());return {x:(p.x-500)/zoom+500,y:(p.y-310)/zoom+310};}
svg.addEventListener('pointermove',function(e){if(!drag||e.pointerId!==drag.pointerId)return;var p=mapPoint(e),pos=positions[drag.key];pos.x=clamp(p.x,90,910);pos.y=clamp(p.y,45,575);drag.moved=true;renderMap();});
svg.addEventListener('pointerup',function(e){if(!drag||e.pointerId!==drag.pointerId)return;var finished=drag;drag=null;try{svg.releasePointerCapture(e.pointerId);}catch(ignore){}if(finished.moved){var node=allNodes.find(function(n){return n.key===finished.key;});if(node&&!node.unknown&&C.canOperator)post(C.positions,{positions:[{switch_id:node.id,x:positions[node.key].x,y:positions[node.key].y}]}).catch(function(err){toast(err.message,true);});}selectItem('node',finished.key);});
svg.addEventListener('pointercancel',function(){drag=null;});
function trafficHtml(traffic){if(!traffic)return 'Нет актуального агрегата';return esc(traffic.load_pct.toFixed(1))+'% · in '+esc(fmtRate(traffic.in_bps))+' / out '+esc(fmtRate(traffic.out_bps))+' · '+esc(fmtRate(traffic.speed_bps));}
function linkActions(link){if(!C.canOperator)return '';var html='';if(link.status==='candidate')html+='<button type="button" class="btn primary" data-link-action="confirm" data-link-id="'+link.id+'">Подтвердить</button>';if(link.source==='manual')html+='<button type="button" class="btn danger" data-link-action="delete" data-link-id="'+link.id+'">Удалить</button>';return html;}
function linkDetails(link){return '<article><p><b>'+esc(realNames[link.a_switch_id]||('#'+link.a_switch_id))+' · '+esc(link.a_port)+'</b> ↔ <b>'+esc(realNames[link.b_switch_id]||('#'+link.b_switch_id))+' · '+esc(link.b_port)+'</b></p><dl class="inspector-grid"><div><dt>Источник / состояние</dt><dd>'+esc(sourceLabel(link.source))+' · '+esc(link.status==='confirmed'?'подтверждена':'кандидат')+'</dd></div><div><dt>Достоверность</dt><dd>'+esc(link.confidence)+'%</dd></div><div><dt>Нагрузка A</dt><dd>'+trafficHtml(link.a_traffic)+'</dd></div><div><dt>Нагрузка B</dt><dd>'+trafficHtml(link.b_traffic)+'</dd></div><div><dt>Последнее наблюдение</dt><dd class="mono">'+esc(link.last_seen)+'</dd></div><div><dt>Подтверждение</dt><dd>'+esc(link.confirmed_by||'Ещё не подтверждено')+'</dd></div></dl><div class="inspector-evidence">'+esc(link.evidence||'Дополнительных доказательств нет')+'</div><div class="inspector-actions">'+linkActions(link)+'</div></article>';}
function renderInspector(){
 if(!selected){inspector.innerHTML='<div class="inspector-kind">Просмотр</div><h2>Выберите элемент карты</h2><p class="muted">Здесь появятся доступность, инциденты, нагрузка, порты и источник связи.</p>';return;}
 if(selected.type==='node'){
  var node=allNodes.find(function(n){return n.key===selected.key;});if(!node){selected=null;renderInspector();return;}
  if(node.unknown){inspector.innerHTML='<div class="inspector-kind">Неизвестный сосед</div><h2>'+esc(node.name)+'</h2><p class="mono muted">'+esc(node.ip)+'</p><dl class="inspector-grid"><div><dt>Идентификатор</dt><dd>'+esc(node.ip||'Не сообщён')+'</dd></div><div><dt>Платформа</dt><dd>'+esc(node.platform||'Не сообщена')+'</dd></div></div><h3>Обнаружен на</h3><ul class="inspector-links">'+node.neighbors.map(function(n){return '<li><b>'+esc(n.observer_name)+'</b><br><span class="muted">'+esc(n.local_port)+' → '+esc(n.remote_port||'порт не указан')+' · '+esc(n.source.toUpperCase())+'</span></li>';}).join('')+'</ul><p class="muted">Добавьте это устройство в мониторинг с совпадающим именем/IP или собственным MAC, затем повторите обнаружение.</p>';return;}
  var connected=allEdges.filter(function(e){return !e.unknown&&(e.aKey===node.key||e.bKey===node.key);});
  inspector.innerHTML='<div class="inspector-kind">Устройство</div><h2>'+esc(node.name)+'</h2><p class="mono muted">'+esc(node.ip)+'</p><dl class="inspector-grid"><div><dt>Доступность</dt><dd>'+esc(node.enabled?statusLabel(node.status):'Пауза')+'</dd></div><div><dt>Задержка</dt><dd>'+esc(node.latency_ms==null?'—':node.latency_ms+' мс')+'</dd></div><div><dt>Открытые инциденты</dt><dd>'+esc(node.incidents||0)+'</dd></div><div><dt>Петли</dt><dd>'+esc(node.loop?'Есть подозрение — откройте раздел «Петли»':'Не обнаружены')+'</dd></div><div><dt>Последняя проверка</dt><dd class="mono">'+esc(node.last_check||'—')+'</dd></div><div><dt>Тип проверки</dt><dd>'+esc(node.check_type.toUpperCase())+'</dd></div></dl><h3>Связи: '+connected.length+'</h3><ul class="inspector-links">'+connected.map(function(e){return '<li><button type="button" data-select-edge="'+esc(e.key)+'">'+esc(edgeLabel(e))+'</button></li>';}).join('')+'</ul>'+(connected.length?'':'<p class="muted">Линий пока нет. Запустите обнаружение или добавьте связь вручную.</p>');return;
 }
 var edge=allEdges.find(function(e){return e.key===selected.key;});if(!edge){selected=null;renderInspector();return;}
 if(edge.unknown){selectItem('node',edge.bKey);return;}
 inspector.innerHTML='<div class="inspector-kind">Линия · '+edge.links.length+' запис.</div><h2>'+esc(realNames[edge.links[0].a_switch_id])+' ↔ '+esc(realNames[edge.links[0].b_switch_id])+'</h2>'+edge.links.map(linkDetails).join('');
}
function renderTables(){
 var body=document.getElementById('topologyLinksBody'),span=C.canOperator?4:3;
 if(!data.links.length)body.innerHTML='<tr><td colspan="'+span+'" class="topology-empty-row">Связи ещё не обнаружены. Добавьте первую вручную или запустите опрос.</td></tr>';
 else body.innerHTML=data.links.map(function(l){return '<tr><td><span class="link-title">'+esc(realNames[l.a_switch_id])+' · '+esc(l.a_port)+'</span><span class="link-meta">↔ '+esc(realNames[l.b_switch_id])+' · '+esc(l.b_port)+'</span></td><td>'+esc(sourceLabel(l.source))+'<span class="link-meta">'+esc(l.status==='confirmed'?'Подтверждена':'Требует проверки')+' · '+esc(l.confidence)+'%</span></td><td class="mono">'+esc(l.last_seen)+'<span class="link-meta">'+esc(l.evidence)+'</span></td>'+(C.canOperator?'<td><div class="actions">'+linkActions(l)+'</div></td>':'')+'</tr>';}).join('');
 var neighbors=document.getElementById('topologyNeighborsBody');
 if(!data.neighbors.length)neighbors.innerHTML='<tr><td colspan="3" class="topology-empty-row">LLDP/CDP-соседи пока не получены. Для устройств без этих протоколов используйте MAC или ручную связь.</td></tr>';
 else neighbors.innerHTML=data.neighbors.map(function(n){return '<tr><td><span class="topology-unknown-name">'+esc(n.remote_name||n.remote_id||'Без имени')+'</span><span class="link-meta">'+esc(n.remote_switch_name||'Неизвестное устройство')+(n.remote_port?' · '+esc(n.remote_port):'')+'</span></td><td>'+esc(n.observer_name)+'<span class="link-meta">'+esc(n.local_port)+' · '+esc(n.last_seen)+'</span></td><td><span class="tag">'+esc(n.source.toUpperCase())+'</span></td></tr>';}).join('');
}
function renderSummary(){var c=data.counts||{};document.getElementById('metricDevices').textContent=c.devices||0;document.getElementById('metricDown').textContent=c.down||0;document.getElementById('metricConfirmed').textContent=c.confirmed||0;document.getElementById('metricCandidates').textContent=c.candidates||0;document.getElementById('metricUnknown').textContent=c.unknown||0;document.getElementById('metricLoops').textContent=c.loops||0;}
function render(){renderSummary();renderMap();renderTables();renderInspector();}
function post(url,payload){return fetch(url,{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload||{})}).then(function(response){return response.json().catch(function(){return {ok:false,err:'Некорректный ответ сервера'};}).then(function(result){if(!response.ok||!result.ok)throw new Error(result.err||('HTTP '+response.status));return result;});});}
function load(){
 if(loading)return loading;
 loading=fetch(C.api,{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.json().then(function(d){if(!r.ok||!d.ok)throw new Error(d.err||'Ошибка API');return d;});}).then(function(result){data=result;syncModel();render();var state=document.getElementById('topologyRefresh');state.classList.remove('error');state.textContent='Обновлено '+new Date().toLocaleTimeString('ru-RU')+' · каждые 15 с';return result;}).catch(function(error){var state=document.getElementById('topologyRefresh');state.classList.add('error');state.textContent='Ошибка обновления · повтор через 15 с';throw error;});
 loading=loading.then(function(result){loading=null;return result;},function(error){loading=null;throw error;});return loading;
}
function mutateLink(action,id){var base=action==='confirm'?C.confirmBase:C.deleteBase,url=base.replace('ID/'+action,id+'/'+action);return post(url,{}).then(load).then(function(){toast(action==='confirm'?'Связь подтверждена':'Ручная связь удалена');}).catch(function(e){toast(e.message,true);});}
document.addEventListener('click',function(event){
 var filterButton=event.target.closest('[data-filter]');if(filterButton){filter=filterButton.getAttribute('data-filter');document.querySelectorAll('.topology-filter').forEach(function(b){b.classList.toggle('on',b===filterButton);});renderMap();return;}
 var edgeButton=event.target.closest('[data-select-edge]');if(edgeButton){selectItem('edge',edgeButton.getAttribute('data-select-edge'));return;}
 var action=event.target.closest('[data-link-action]');if(action){var type=action.getAttribute('data-link-action'),id=action.getAttribute('data-link-id');if(type==='delete'&&!window.confirm('Удалить ручную связь?'))return;action.disabled=true;mutateLink(type,id).finally(function(){action.disabled=false;});}
});
document.querySelectorAll('.topology-filter').forEach(function(button){button.addEventListener('keydown',function(){});});
document.getElementById('layoutBtn').addEventListener('click',function(){autoLayout(true);});
document.getElementById('zoomIn').addEventListener('click',function(){zoom=clamp(zoom+0.15,0.7,1.8);renderMap();});
document.getElementById('zoomOut').addEventListener('click',function(){zoom=clamp(zoom-0.15,0.7,1.8);renderMap();});
document.getElementById('zoomFit').addEventListener('click',function(){zoom=1;renderMap();});
var discover=document.getElementById('discoverBtn');if(discover)discover.addEventListener('click',function(){discover.disabled=true;discover.textContent='Опрос LLDP/CDP…';post(C.discover,{}).then(function(result){return load().then(function(){var d=result.discovery;toast('Опрос завершён: соседей '+d.neighbors+', неизвестных '+d.unknown+(d.last_error?'. Есть ошибки: '+d.last_error:''),!!d.last_error);});}).catch(function(e){toast(e.message,true);}).finally(function(){discover.disabled=false;discover.textContent='Обнаружить связи';});});
var form=document.getElementById('manualLinkForm');if(form)form.addEventListener('submit',function(event){event.preventDefault();var button=form.querySelector('button[type=submit]'),payload={};new FormData(form).forEach(function(value,key){payload[key]=value;});button.disabled=true;post(C.addLink,payload).then(load).then(function(){toast('Ручная связь сохранена');document.getElementById('manualLinkPanel').open=false;form.reset();document.getElementById('aIf').value=0;document.getElementById('bIf').value=0;}).catch(function(e){toast(e.message,true);}).finally(function(){button.disabled=false;});});
syncModel();render();setInterval(function(){if(!document.hidden)load().catch(function(){});},15000);
})();
