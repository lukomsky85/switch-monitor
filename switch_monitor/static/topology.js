(function(){
'use strict';
var C=window.TOPOLOGY_CONFIG;
if(!C)return;
var SVGNS='http://www.w3.org/2000/svg';
var svg=document.getElementById('topologySvg');
var canvas=document.getElementById('topologyCanvas');
var workspace=document.getElementById('topologyWorkspace');
var inspector=document.getElementById('topologyInspector');
var data=C.initial||{nodes:[],links:[],neighbors:[],counts:{}};
var positions={},allNodes=[],allEdges=[],realNames={};
var selected=null,filter='all',zoom=1,drag=null,loading=null,toastTimer=null;
var selectionStorage='switch-monitor.topology.devices.v1';
var visibleSelection=readSelection(),pendingSelection=null,discoveryPolling=false;
var baseTitle=document.title,prevLost=null,freshDown={},blinkKey='switch-monitor.topology.blink.v1';
var blinkOn=(function(){try{return window.localStorage.getItem(blinkKey)!=='0';}catch(ignore){return true;}})();
function isLost(n){return n.status==='down'&&n.enabled&&!n.maintenance&&!n.parent_down&&!n.unknown;}

function esc(value){
 return String(value==null?'':value).replace(/[&<>"']/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
 });
}
function el(name,attrs,text){
 var node=document.createElementNS(SVGNS,name);
 Object.keys(attrs||{}).forEach(function(k){node.setAttribute(k,attrs[k]);});
 if(text!=null)node.textContent=text;
 return node;
}
function clamp(value,min,max){return Math.max(min,Math.min(max,value));}
function short(value,length){
 value=String(value||'');
 return value.length>length?value.slice(0,length-1)+'…':value;
}
function shortName(value){
 value=String(value||'');
 return value.length>23?value.slice(0,13)+'…'+value.slice(-8):value;
}
function fmtRate(value){
 value=Number(value)||0;
 var units=[[1e9,'Гбит/с'],[1e6,'Мбит/с'],[1e3,'Кбит/с']];
 for(var i=0;i<units.length;i++)if(value>=units[i][0]){
  return (value/units[i][0]).toFixed(value/units[i][0]>=100?0:1)+' '+units[i][1];
 }
 return Math.round(value)+' бит/с';
}
function sourceLabel(source){return {manual:'Вручную',uplink:'Аплинк',lldp:'LLDP',cdp:'CDP',mac:'MAC-кандидат'}[source]||source;}
function statusLabel(status){return {up:'Доступен',down:'Недоступен',unknown:'Нет данных',paused:'Пауза'}[status]||status;}
function toast(message,error){
 var box=document.getElementById('topologyToast');
 box.textContent=message;
 box.classList.toggle('error',!!error);
 box.classList.add('show');
 clearTimeout(toastTimer);
 toastTimer=setTimeout(function(){box.classList.remove('show');},5200);
}
function nodeKey(id){return 's:'+id;}
function readSelection(){
 try{
  var raw=window.localStorage.getItem(selectionStorage);
  if(raw===null)return null;
  var values=JSON.parse(raw);
  if(!Array.isArray(values))return null;
  return new Set(values.map(function(value){return String(value);}));
 }catch(ignore){return null;}
}
function saveSelection(){
 try{
  if(visibleSelection===null)window.localStorage.removeItem(selectionStorage);
  else window.localStorage.setItem(selectionStorage,JSON.stringify(Array.from(visibleSelection)));
 }catch(ignore){}
}
function layoutTargets(targets,onlyMissing){
 if(!targets.length)return;
 var basis=onlyMissing?allNodes:targets;
 var columns=Math.max(1,Math.min(6,Math.ceil(Math.sqrt(Math.max(1,basis.length)*0.75))));
 var targetKeys={};
 targets.forEach(function(node){targetKeys[node.key]=true;});
 var occupied=allNodes.filter(function(node){
  var p=positions[node.key];
  return !targetKeys[node.key]&&p&&typeof p.x==='number'&&typeof p.y==='number';
 }).map(function(node){return positions[node.key];});
 var slot=0;
 targets.forEach(function(node){
  var candidate,blocked;
  do{
   candidate={x:100+(slot%columns)*190,y:60+Math.floor(slot/columns)*110};
   slot++;
   blocked=occupied.some(function(p){return Math.abs(p.x-candidate.x)<175&&Math.abs(p.y-candidate.y)<92;});
  }while(blocked&&slot<10000);
  var p=positions[node.key]||{};
  p.x=candidate.x;
  p.y=candidate.y;
  positions[node.key]=p;
  occupied.push(candidate);
 });
}
function autoLayout(save,onlyMissing){
 var targets=onlyMissing?allNodes.filter(function(node){
  var p=positions[node.key];
  return !p||typeof p.x!=='number'||typeof p.y!=='number';
 }):viewModel().nodes;
 if(!targets.length)return;
 layoutTargets(targets,onlyMissing);
 renderMap();
 if(save&&C.canOperator){
  var values=targets.filter(function(node){return !node.unknown;}).map(function(node){
   return {switch_id:node.id,x:Math.round(positions[node.key].x*10)/10,y:Math.round(positions[node.key].y*10)/10};
  });
  post(C.positions,{positions:values}).then(function(){toast('Расположение узлов сохранено');}).catch(function(e){toast(e.message,true);});
 }
}
function syncModel(){
 realNames={};
 data.nodes.forEach(function(n){realNames[n.id]=n.name;});
 var nodes=data.nodes.map(function(n){return Object.assign({},n,{key:nodeKey(n.id),unknown:false});});
 var groups={};
 (data.neighbors||[]).filter(function(n){return n.remote_switch_id==null;}).forEach(function(n){
  var identity=n.remote_id||n.remote_name||('neighbor-'+n.id),key='u:'+n.source+':'+identity;
  if(!groups[key])groups[key]={key:key,id:key,name:n.remote_name||identity,ip:n.remote_id||'',platform:n.remote_platform||'',status:'unknown',unknown:true,neighbors:[]};
  groups[key].neighbors.push(n);
 });
 Object.keys(groups).forEach(function(key){nodes.push(groups[key]);});
 allNodes=nodes;
 var edgeGroups={};
 (data.links||[]).forEach(function(link){
  var low=Math.min(link.a_switch_id,link.b_switch_id),high=Math.max(link.a_switch_id,link.b_switch_id),key='e:'+low+':'+high;
  if(!edgeGroups[key])edgeGroups[key]={key:key,aKey:nodeKey(low),bKey:nodeKey(high),links:[],unknown:false};
  edgeGroups[key].links.push(link);
 });
 allEdges=Object.keys(edgeGroups).map(function(key){return edgeGroups[key];});
 Object.keys(groups).forEach(function(key){
  groups[key].neighbors.forEach(function(n){
   allEdges.push({key:'e:'+key+':'+n.id,aKey:nodeKey(n.switch_id),bKey:key,unknown:true,neighbor:n,links:[]});
  });
 });
 var currentIds=new Set(data.nodes.map(function(n){return String(n.id);}));
 if(visibleSelection){
  visibleSelection=new Set(Array.from(visibleSelection).filter(function(id){return currentIds.has(id);}));
 }
 if(!pendingSelection)pendingSelection=new Set(visibleSelection||currentIds);
 if(!visibleSelection)currentIds.forEach(function(id){pendingSelection.add(id);});
 if(visibleSelection){
  pendingSelection=new Set(Array.from(pendingSelection).filter(function(id){return currentIds.has(id);}));
 }
 nodes.forEach(function(n){
  var p=positions[n.key]||{};
  if(typeof n.x==='number'&&typeof n.y==='number'&&(!drag||drag.key!==n.key)){p.x=n.x;p.y=n.y;}
  positions[n.key]=p;
 });
 autoLayout(false,true);
}
function edgeIssue(edge){
 return edge.links.some(function(l){
  return l.a_state==='down'||l.b_state==='down'||Math.max((l.a_traffic||{}).load_pct||0,(l.b_traffic||{}).load_pct||0)>=80;
 });
}
function viewModel(){
 var allowed={},visible={},edges=[];
 allNodes.forEach(function(n){
  if(!n.unknown&&(visibleSelection===null||visibleSelection.has(String(n.id))))allowed[n.key]=true;
 });
 if(filter==='all'){
  edges=allEdges.filter(function(edge){
   if(edge.unknown){
    if(!allowed[edge.aKey])return false;
    allowed[edge.bKey]=true;
    return true;
   }
   return !!allowed[edge.aKey]&&!!allowed[edge.bKey];
  });
  visible=allowed;
 }else if(filter==='candidates'){
  edges=allEdges.filter(function(edge){
   return !edge.unknown&&allowed[edge.aKey]&&allowed[edge.bKey]&&edge.links.some(function(l){return l.status==='candidate';});
  });
  edges.forEach(function(edge){visible[edge.aKey]=true;visible[edge.bKey]=true;});
 }else{
  allNodes.forEach(function(n){
   if(allowed[n.key]&&(n.status==='down'||n.loop||n.incidents>0))visible[n.key]=true;
  });
  edges=allEdges.filter(function(edge){
   if(edge.unknown)return !!visible[edge.aKey];
   if(!allowed[edge.aKey]||!allowed[edge.bKey])return false;
   return !!visible[edge.aKey]||!!visible[edge.bKey]||edgeIssue(edge);
  });
  edges.forEach(function(edge){visible[edge.aKey]=true;visible[edge.bKey]=true;});
 }
 return {
  nodes:allNodes.filter(function(n){return !!visible[n.key];}),
  edges:edges.filter(function(edge){return !!visible[edge.aKey]&&!!visible[edge.bKey];})
 };
}
function edgeClass(edge){
 if(edge.unknown)return 'unknown';
 var classes=[];
 if(edge.links.some(function(l){return l.a_state==='down'||l.b_state==='down';}))classes.push('down');
 if(edge.links.some(function(l){return l.status==='candidate';})&&!edge.links.some(function(l){return l.status==='confirmed';}))classes.push('candidate');
 if(edgeIssue(edge))classes.push('loaded');
 if(edge.links.some(function(l){return l.source==='manual'||l.source==='uplink';}))classes.push('manual');
 return classes.join(' ');
}
function edgeLabel(edge){
 if(edge.unknown)return (edge.neighbor.local_port||('#'+edge.neighbor.if_index))+' → '+(edge.neighbor.remote_port||'?');
 var link=edge.links[0],sources=edge.links.map(function(l){return sourceLabel(l.source);}).filter(function(v,i,a){return a.indexOf(v)===i;}).join('+');
 return short(link.a_port+' → '+link.b_port+' · '+sources,45);
}
function selectItem(type,key){selected={type:type,key:key};renderMap();renderInspector();}
function applySvgSize(worldHeight){
 var width=Math.max(640,Math.round(canvas.clientWidth*zoom));
 svg.style.width=width+'px';
 svg.style.height=Math.round(width*worldHeight/1200)+'px';
 document.getElementById('zoomFit').textContent=Math.round(zoom*100)+'%';
}
function renderMap(){
 var view=viewModel(),worldHeight=900;
 svg.classList.toggle('dense',view.nodes.length>12);
 view.nodes.forEach(function(node){
  var p=positions[node.key];
  if(p&&typeof p.y==='number')worldHeight=Math.max(worldHeight,p.y+80);
 });
 svg.setAttribute('viewBox','0 0 1200 '+worldHeight);
 applySvgSize(worldHeight);
 svg.innerHTML='';
 var viewport=el('g',{});
 svg.appendChild(viewport);
 if(!view.nodes.length){
  var empty=visibleSelection&&visibleSelection.size===0?'Устройства не выбраны':filter==='all'?'Устройства ещё не добавлены':'По этому фильтру элементов нет';
  viewport.appendChild(el('text',{x:600,y:420,'text-anchor':'middle',fill:'var(--muted)','font-size':18},empty));
  viewport.appendChild(el('text',{x:600,y:450,'text-anchor':'middle',fill:'var(--muted)','font-size':13},visibleSelection&&visibleSelection.size===0?'Откройте «Устройства на карте» и примените выбор':'Измените фильтр или набор устройств'));
  return;
 }
 var lost={};
 allNodes.forEach(function(n){if(isLost(n))lost[n.key]=true;});
 view.edges.forEach(function(edge){
  var a=positions[edge.aKey],b=positions[edge.bKey];
  if(!a||!b)return;
  var cls=edgeClass(edge)+((lost[edge.aKey]||lost[edge.bKey])?' lost':''),group=el('g',{class:'topology-edge '+cls+(selected&&selected.type==='edge'&&selected.key===edge.key?' selected':''),tabindex:'0',role:'button','aria-label':edgeLabel(edge),'data-edge':edge.key});
  group.appendChild(el('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:'edge-hit'}));
  group.appendChild(el('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:'edge-line'}));
  group.appendChild(el('text',{x:(a.x+b.x)/2,y:(a.y+b.y)/2-8,'text-anchor':'middle'},edgeLabel(edge)));
  group.addEventListener('click',function(){selectItem('edge',edge.key);});
  group.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();selectItem('edge',edge.key);}});
  viewport.appendChild(group);
 });
 view.nodes.forEach(function(node){
  var p=positions[node.key],classes=['topology-node'];
  if(node.status==='down')classes.push('down');
   if(lost[node.key]){classes.push('lost');if(freshDown[node.key]&&Date.now()-freshDown[node.key]<30000)classes.push('fresh');}
   else if(node.status==='down'&&(node.maintenance||node.parent_down))classes.push('maint');
  if(node.loop)classes.push('loop');
  if(node.unknown)classes.push('unknown');
  if(selected&&selected.type==='node'&&selected.key===node.key)classes.push('selected');
  var group=el('g',{class:classes.join(' '),transform:'translate('+p.x+' '+p.y+')',tabindex:'0',role:'button','aria-label':node.name+', '+statusLabel(node.status)+(node.loop?', возможная петля':''),'data-node':node.key});
  group.appendChild(el('rect',{x:-82,y:-32,width:164,height:64,rx:10,class:'node-box'}));
  group.appendChild(el('circle',{cx:-67,cy:-17,r:4,fill:node.status==='down'?'var(--bad)':node.unknown?'var(--warn)':node.status==='up'?'var(--ok)':'var(--muted)'}));
  group.appendChild(el('text',{x:-56,y:-12,class:'node-status',fill:node.status==='down'?'var(--bad)':node.unknown?'var(--warn)':'var(--ok)'},node.unknown?'НЕИЗВЕСТНО':node.enabled?(node.loop?'ПЕТЛЯ?':statusLabel(node.status).toUpperCase()):'ПАУЗА'));
  group.appendChild(el('text',{x:-70,y:8,class:'node-name'},shortName(node.name)));
  group.appendChild(el('text',{x:-70,y:25,class:'node-ip'},short(node.ip||node.platform||'LLDP/CDP-сосед',27)));
  if(node.incidents)group.appendChild(el('text',{x:70,y:25,'text-anchor':'end',class:'node-alert'},'⚠ '+node.incidents));
  group.addEventListener('click',function(){selectItem('node',node.key);});
  group.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();selectItem('node',node.key);}});
  group.addEventListener('pointerdown',function(e){
   if(e.button!==0)return;
   drag={key:node.key,pointerId:e.pointerId,moved:false};
   try{svg.setPointerCapture(e.pointerId);}catch(ignore){}
   e.preventDefault();
  });
  viewport.appendChild(group);
 });
}
function mapPoint(event){
 var point=svg.createSVGPoint();
 point.x=event.clientX;
 point.y=event.clientY;
 var matrix=svg.getScreenCTM();
 if(!matrix)return {x:600,y:450};
 return point.matrixTransform(matrix.inverse());
}
svg.addEventListener('pointermove',function(e){
 if(!drag||e.pointerId!==drag.pointerId)return;
 var p=mapPoint(e),pos=positions[drag.key],height=parseFloat(svg.getAttribute('viewBox').split(' ')[3])||900;
 pos.x=clamp(p.x,90,1110);
 pos.y=clamp(p.y,45,height-45);
 drag.moved=true;
 renderMap();
});
svg.addEventListener('pointerup',function(e){
 if(!drag||e.pointerId!==drag.pointerId)return;
 var finished=drag;
 drag=null;
 try{svg.releasePointerCapture(e.pointerId);}catch(ignore){}
 if(finished.moved){
  var node=allNodes.find(function(n){return n.key===finished.key;});
  if(node&&!node.unknown&&C.canOperator)post(C.positions,{positions:[{switch_id:node.id,x:positions[node.key].x,y:positions[node.key].y}]}).catch(function(err){toast(err.message,true);});
 }
 selectItem('node',finished.key);
});
svg.addEventListener('pointercancel',function(){drag=null;});
function trafficHtml(traffic){
 if(!traffic)return 'Нет актуального агрегата';
 return esc(traffic.load_pct.toFixed(1))+'% · in '+esc(fmtRate(traffic.in_bps))+' / out '+esc(fmtRate(traffic.out_bps))+' · '+esc(fmtRate(traffic.speed_bps));
}
function linkActions(link){
 if(!C.canOperator)return '';
 var html='';
 if(link.status==='candidate')html+='<button type="button" class="btn primary" data-link-action="confirm" data-link-id="'+link.id+'">Подтвердить</button>';
 if(link.source==='manual')html+='<button type="button" class="btn danger" data-link-action="delete" data-link-id="'+link.id+'">Удалить</button>';
 else if(link.status==='candidate')html+='<button type="button" class="btn danger" data-link-action="delete" data-link-kind="hide" data-link-id="'+link.id+'" title="Скрыть неподтверждённую связь; вернуть можно в разделе «Скрытые связи»">Скрыть</button>';
 if(link.source==='uplink'&&link.owner_switch_id)html+='<a class="btn" href="'+esc(C.portsBase.replace('ID',link.owner_switch_id))+'">Изменить аплинк</a>';
 return html;
}
function linkDetails(link){
 return '<article><p><b>'+esc(realNames[link.a_switch_id]||('#'+link.a_switch_id))+' · '+esc(link.a_port)+'</b> ↔ <b>'+esc(realNames[link.b_switch_id]||('#'+link.b_switch_id))+' · '+esc(link.b_port)+'</b></p>'+
  '<dl class="inspector-grid"><div><dt>Источник / состояние</dt><dd>'+esc(sourceLabel(link.source))+' · '+esc(link.status==='confirmed'?'подтверждена':'кандидат')+'</dd></div>'+
  '<div><dt>Достоверность</dt><dd>'+esc(link.confidence)+'%</dd></div><div><dt>Нагрузка A</dt><dd>'+trafficHtml(link.a_traffic)+'</dd></div>'+
  '<div><dt>Нагрузка B</dt><dd>'+trafficHtml(link.b_traffic)+'</dd></div><div><dt>Последнее наблюдение</dt><dd class="mono">'+esc(link.last_seen)+'</dd></div>'+
  '<div><dt>Подтверждение</dt><dd>'+esc(link.confirmed_by||'Ещё не подтверждено')+'</dd></div></dl>'+
  '<div class="inspector-evidence">'+esc(link.evidence||'Дополнительных доказательств нет')+'</div><div class="inspector-actions">'+linkActions(link)+'</div></article>';
}
function hideNodeButton(node){
 if(node.unknown||visibleSelection===null)return '';
 return '<div class="inspector-actions"><button type="button" data-hide-node="'+esc(node.id)+'">Убрать с карты</button></div>';
}
function renderInspector(){
 if(!selected){
  inspector.innerHTML='<div class="inspector-kind">Просмотр</div><h2>Выберите элемент карты</h2><p class="muted">Здесь появятся доступность, инциденты, нагрузка, порты и источник связи.</p>';
  return;
 }
 if(selected.type==='node'){
  var node=allNodes.find(function(n){return n.key===selected.key;});
  if(!node){selected=null;renderInspector();return;}
  if(node.unknown){
   inspector.innerHTML='<div class="inspector-kind">Неизвестный сосед</div><h2>'+esc(node.name)+'</h2><p class="mono muted">'+esc(node.ip)+'</p>'+
    '<dl class="inspector-grid"><div><dt>Идентификатор</dt><dd>'+esc(node.ip||'Не сообщён')+'</dd></div><div><dt>Платформа</dt><dd>'+esc(node.platform||'Не сообщена')+'</dd></div></dl>'+
    '<h3>Обнаружен на</h3><ul class="inspector-links">'+node.neighbors.map(function(n){
     return '<li><b>'+esc(n.observer_name)+'</b><br><span class="muted">'+esc(n.local_port)+' → '+esc(n.remote_port||'порт не указан')+' · '+esc(n.source.toUpperCase())+'</span></li>';
    }).join('')+'</ul><p class="muted">Добавьте это устройство в мониторинг с совпадающим именем/IP или собственным MAC, затем повторите обнаружение.</p>';
   return;
  }
  var connected=allEdges.filter(function(e){return !e.unknown&&(e.aKey===node.key||e.bKey===node.key);});
  inspector.innerHTML='<div class="inspector-kind">Устройство</div><h2>'+esc(node.name)+'</h2><p class="mono muted">'+esc(node.ip)+'</p>'+
   '<dl class="inspector-grid"><div><dt>Доступность</dt><dd>'+esc(node.enabled?statusLabel(node.status):'Пауза')+'</dd></div>'+
   '<div><dt>Задержка</dt><dd>'+esc(node.latency_ms==null?'—':node.latency_ms+' мс')+'</dd></div><div><dt>Открытые инциденты</dt><dd>'+esc(node.incidents||0)+'</dd></div>'+
   '<div><dt>Петли</dt><dd>'+esc(node.loop?'Есть подозрение — откройте раздел «Петли»':'Не обнаружены')+'</dd></div>'+
   '<div><dt>Последняя проверка</dt><dd class="mono">'+esc(node.last_check||'—')+'</dd></div><div><dt>Тип проверки</dt><dd>'+esc(node.check_type.toUpperCase())+'</dd></div></dl>'+
   '<h3>Связи: '+connected.length+'</h3><ul class="inspector-links">'+connected.map(function(e){
    return '<li><button type="button" data-select-edge="'+esc(e.key)+'">'+esc(edgeLabel(e))+'</button></li>';
   }).join('')+'</ul>'+(connected.length?'':'<p class="muted">Линий пока нет. Запустите обнаружение или добавьте связь вручную.</p>')+hideNodeButton(node);
  return;
 }
 var edge=allEdges.find(function(e){return e.key===selected.key;});
 if(!edge){selected=null;renderInspector();return;}
 if(edge.unknown){selectItem('node',edge.bKey);return;}
 inspector.innerHTML='<div class="inspector-kind">Линия · '+edge.links.length+' запис.</div><h2>'+esc(realNames[edge.links[0].a_switch_id])+' ↔ '+esc(realNames[edge.links[0].b_switch_id])+'</h2>'+edge.links.map(linkDetails).join('');
}
function renderTables(){
 var body=document.getElementById('topologyLinksBody'),span=C.canOperator?4:3;
 if(!data.links.length)body.innerHTML='<tr><td colspan="'+span+'" class="topology-empty-row">Связи ещё не обнаружены. Добавьте первую вручную или запустите опрос.</td></tr>';
 else body.innerHTML=data.links.map(function(l){
  return '<tr><td><span class="link-title">'+esc(realNames[l.a_switch_id])+' · '+esc(l.a_port)+'</span><span class="link-meta">↔ '+esc(realNames[l.b_switch_id])+' · '+esc(l.b_port)+'</span></td>'+
   '<td>'+esc(sourceLabel(l.source))+'<span class="link-meta">'+esc(l.status==='confirmed'?'Подтверждена':'Требует проверки')+' · '+esc(l.confidence)+'%</span></td>'+
   '<td class="mono">'+esc(l.last_seen)+'<span class="link-meta">'+esc(l.evidence)+'</span></td>'+(C.canOperator?'<td><div class="actions">'+linkActions(l)+'</div></td>':'')+'</tr>';
 }).join('');
 var neighbors=document.getElementById('topologyNeighborsBody');
 if(!data.neighbors.length)neighbors.innerHTML='<tr><td colspan="3" class="topology-empty-row">LLDP/CDP-соседи пока не получены. Для устройств без этих протоколов используйте MAC или ручную связь.</td></tr>';
 else neighbors.innerHTML=data.neighbors.map(function(n){
  return '<tr><td><span class="topology-unknown-name">'+esc(n.remote_name||n.remote_id||'Без имени')+'</span><span class="link-meta">'+esc(n.remote_switch_name||'Неизвестное устройство')+(n.remote_port?' · '+esc(n.remote_port):'')+'</span></td>'+
   '<td>'+esc(n.observer_name)+'<span class="link-meta">'+esc(n.local_port)+' · '+esc(n.last_seen)+'</span></td><td><span class="tag">'+esc(n.source.toUpperCase())+'</span></td></tr>';
 }).join('');
}
function renderSummary(){
 var c=data.counts||{};
 document.getElementById('metricDevices').textContent=c.devices||0;
 document.getElementById('metricDown').textContent=c.down||0;
 document.getElementById('metricConfirmed').textContent=c.confirmed||0;
 document.getElementById('metricCandidates').textContent=c.candidates||0;
 document.getElementById('metricUnknown').textContent=c.unknown||0;
 document.getElementById('metricLoops').textContent=c.loops||0;
 var dismissAll=document.getElementById('dismissAllBtn');
 if(dismissAll){dismissAll.hidden=!(c.candidates>0);dismissAll.textContent='Скрыть все кандидаты ('+(c.candidates||0)+')';}
}
function renderDiscovery(){
 var d=data.discovery||{},panel=document.getElementById('discoveryPanel'),summary=document.getElementById('discoverySummary'),body=document.getElementById('discoveryBody');
 panel.classList.toggle('running',!!d.running);
 panel.classList.toggle('failed',!!d.last_error);
 if(d.running)summary.textContent='Выполняется SNMP-опрос…';
 else if(d.last_run)summary.textContent='Устройств: '+(d.devices||0)+' · соседей: '+(d.neighbors||0)+' · ошибок: '+(d.errors||0);
 else summary.textContent='Опрос ещё не запускался';
 if(!d.last_run&&!d.running){
  body.innerHTML='<p class="topology-discovery-hint">Запустите обнаружение всех или только выбранных устройств. Здесь появятся длительность, число наблюдений, причины пропусков и ошибки LLDP/CDP по каждому устройству.</p>';
  return;
 }
 var html='<div class="topology-discovery-stats"><span>Опрошено: <strong>'+esc(d.devices||0)+'</strong></span><span>Пропущено: <strong>'+esc(d.skipped||0)+'</strong></span>'+
  '<span>Соседей: <strong>'+esc(d.neighbors||0)+'</strong></span><span>Неизвестных: <strong>'+esc(d.unknown||0)+'</strong></span><span>FDB в кэше: <strong>'+esc(d.fdb_cached||0)+'</strong></span>'+
  '<span>Длительность: <strong>'+esc(((d.duration_ms||0)/1000).toFixed(1))+' с</strong></span></div>';
 if(d.last_error)html+='<p class="topology-discovery-error">'+esc(d.last_error)+'</p>';
 if(!d.fdb_cached)html+='<p class="topology-discovery-hint">FDB-кэш пуст: MAC-кандидаты появятся только после успешного чтения BRIDGE/Q-BRIDGE таблиц основным мониторингом. Пустой LLDP/CDP обычно означает, что протокол выключен или не поддерживается устройством; такие линии можно добавить вручную.</p>';
 if(d.details&&d.details.length){
  html+='<div class="topology-discovery-list">'+d.details.map(function(item){
   var state=item.skipped?'Пропущено: '+item.skipped:'Соседей: '+(item.neighbors||0)+' · сопоставлено: '+(item.resolved||0)+' · собственных MAC: '+(item.macs||0);
   var detail=item.skipped?item.skipped:(item.errors&&item.errors.length?item.errors.join('; '):item.neighbors?'Ошибок опроса нет':'LLDP/CDP-соседи не получены: протокол выключен, не поддерживается или таблица пуста');
   return '<div class="discovery-device"><b>'+esc(item.name)+'</b><span class="muted">'+esc(state)+'</span><span class="muted">'+esc(detail)+'</span></div>';
  }).join('')+'</div>';
 }
 body.innerHTML=html;
}
function renderDeviceList(){
 var list=document.getElementById('deviceList'),search=document.getElementById('deviceSearch').value.trim().toLocaleLowerCase('ru-RU');
 var nodes=data.nodes.filter(function(n){return !search||(n.name+' '+n.ip).toLocaleLowerCase('ru-RU').indexOf(search)>=0;});
 if(!nodes.length)list.innerHTML='<div class="topology-device-empty">По этому запросу устройств нет.</div>';
 else list.innerHTML=nodes.map(function(n){
  var id=String(n.id),checked=pendingSelection&&pendingSelection.has(id)?' checked':'';
  return '<label class="topology-device-option"><input type="checkbox" data-device-check value="'+esc(id)+'"'+checked+'><span><b>'+esc(n.name)+'</b><small>'+esc(n.ip)+' · '+esc(n.enabled?statusLabel(n.status):'Пауза')+'</small></span></label>';
 }).join('');
 var summary=visibleSelection===null?'Все ('+data.nodes.length+')':visibleSelection.size+' из '+data.nodes.length;
 document.getElementById('deviceSelectionSummary').textContent=summary;
}
function render(){
 renderSummary();
 renderAlert();
 renderIgnored();
 renderMap();
 renderTables();
 renderInspector();
 renderDiscovery();
 renderDeviceList();
}
function post(url,payload){
 return fetch(url,{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload||{})}).then(function(response){
  return response.json().catch(function(){return {ok:false,err:'Некорректный ответ сервера'};}).then(function(result){
   if(!response.ok||!result.ok)throw new Error(result.err||('HTTP '+response.status));
   return result;
  });
 });
}
function load(){
 if(loading)return loading;
 loading=fetch(C.api,{credentials:'same-origin',cache:'no-store'}).then(function(r){
  return r.json().then(function(d){if(!r.ok||!d.ok)throw new Error(d.err||'Ошибка API');return d;});
 }).then(function(result){
  data=result;
  trackStatus(result.nodes||[]);
  syncModel();
  render();
  var state=document.getElementById('topologyRefresh');
  state.classList.remove('error');
  state.textContent='Обновлено '+new Date().toLocaleTimeString('ru-RU')+' · каждые 15 с';
  return result;
 }).catch(function(error){
  var state=document.getElementById('topologyRefresh');
  state.classList.add('error');
  state.textContent='Ошибка обновления · повтор через 15 с';
  throw error;
 });
 loading=loading.then(function(result){loading=null;return result;},function(error){loading=null;throw error;});
 return loading;
}
function mutateLink(action,id){
 var base=action==='confirm'?C.confirmBase:C.deleteBase,url=base.replace('ID/'+action,id+'/'+action);
 return post(url,{}).then(function(result){return load().then(function(){return result;});}).then(function(result){
  toast(action==='confirm'?'Связь подтверждена':result.action==='dismissed'?'Связь скрыта. Вернуть: раздел «Скрытые связи» ниже':'Ручная связь удалена');
 }).catch(function(e){toast(e.message,true);});
}
function renderIgnored(){
 var panel=document.getElementById('ignoredPanel'),list=data.ignored||[];
 if(!panel)return;
 panel.hidden=!list.length;
 document.getElementById('ignoredSummary').textContent=list.length;
 document.getElementById('ignoredBody').innerHTML=list.map(function(i){
  return '<tr><td><span class="link-title">'+esc(i.a_name)+' · '+esc(i.a_port)+'</span><span class="link-meta">↔ '+esc(i.b_name)+' · '+esc(i.b_port)+'</span></td>'+
   '<td>'+esc(sourceLabel(i.source))+'</td><td class="mono">'+esc(i.ignored_at)+'<span class="link-meta">'+esc(i.ignored_by)+'</span></td>'+
   (C.canOperator?'<td><div class="actions"><button type="button" class="btn" data-restore-id="'+esc(i.id)+'" data-restore-source="'+esc(i.source)+'">Вернуть</button></div></td>':'')+'</tr>';
 }).join('');
}
function trackStatus(nodes){
 var current={},down=[],up=[];
 nodes.forEach(function(n){current[n.id]=isLost(n);});
 if(prevLost){
  nodes.forEach(function(n){
   if(current[n.id]&&!prevLost[n.id]){freshDown[nodeKey(n.id)]=Date.now();down.push(n.name);}
   else if(!current[n.id]&&prevLost[n.id]){delete freshDown[nodeKey(n.id)];if(n.status==='up')up.push(n.name);}
  });
  if(down.length)toast('Недоступен: '+down.join(', '),true);
  else if(up.length)toast('Снова доступен: '+up.join(', '));
 }
 prevLost=current;
}
function renderAlert(){
 var box=document.getElementById('topologyAlert'),lost=(data.nodes||[]).filter(isLost);
 if(!box)return;
 if(!lost.length){box.hidden=true;box.textContent='';document.title=baseTitle;return;}
 var text='Недоступно: '+lost.map(function(n){return n.name;}).join(', ')+' ('+lost.length+')';
 if(box.textContent!==text)box.textContent=text;      // role=alert озвучивает только изменения
 box.hidden=false;
 document.title='⚠ '+lost.length+' · '+baseTitle;
}
var discover=document.getElementById('discoverBtn');
function watchDiscovery(announce){
 if(discoveryPolling)return;
 discoveryPolling=true;
 if(discover){discover.disabled=true;discover.textContent='Опрашиваем устройства…';}
 var started=Date.now();
 function poll(){
  return load().then(function(result){
   var d=result.discovery||{};
   if(!d.running)return d;
   if(Date.now()-started>600000)throw new Error('Опрос продолжается дольше 10 минут; откройте диагностику позже');
   return new Promise(function(resolve){setTimeout(resolve,1500);}).then(poll);
  });
 }
 poll().then(function(d){
  if(announce)toast('Опрос завершён: соседей '+(d.neighbors||0)+', неизвестных '+(d.unknown||0)+', ошибок '+(d.errors||0)+(d.last_error?'. Подробности в диагностике':''),!!d.last_error);
 }).catch(function(e){toast(e.message,true);}).finally(function(){
  discoveryPolling=false;
  if(discover){discover.disabled=false;discover.textContent='Обнаружить связи';}
 });
}
document.addEventListener('click',function(event){
 var filterButton=event.target.closest('[data-filter]');
 if(filterButton){
  filter=filterButton.getAttribute('data-filter');
  document.querySelectorAll('.topology-filter').forEach(function(b){b.classList.toggle('on',b===filterButton);});
  renderMap();
  return;
 }
 var edgeButton=event.target.closest('[data-select-edge]');
 if(edgeButton){selectItem('edge',edgeButton.getAttribute('data-select-edge'));return;}
 var hideButton=event.target.closest('[data-hide-node]');
 if(hideButton&&visibleSelection){
  var id=String(hideButton.getAttribute('data-hide-node'));
  visibleSelection.delete(id);
  pendingSelection.delete(id);
  saveSelection();
  selected=null;
  renderMap();
  renderInspector();
  renderDeviceList();
  return;
 }
 var action=event.target.closest('[data-link-action]');
 if(action){
  var type=action.getAttribute('data-link-action'),id=action.getAttribute('data-link-id');
  if(type==='delete'&&!window.confirm(action.getAttribute('data-link-kind')==='hide'?'Скрыть неподтверждённую связь? Опрос её не вернёт; вернуть можно в разделе «Скрытые связи».':'Удалить ручную связь?'))return;
  action.disabled=true;
  mutateLink(type,id).finally(function(){action.disabled=false;});
 }
});
document.getElementById('layoutBtn').addEventListener('click',function(){autoLayout(true,false);});
var dismissAllBtn=document.getElementById('dismissAllBtn');
if(dismissAllBtn)dismissAllBtn.addEventListener('click',function(){
 var n=(data.counts&&data.counts.candidates)||0;
 if(!n||!window.confirm('Скрыть все неподтверждённые связи ('+n+')? Опрос их не вернёт; вернуть можно в разделе «Скрытые связи».'))return;
 dismissAllBtn.disabled=true;
 post(C.dismissAll,{}).then(load).then(function(){toast('Скрыто связей: '+n);}).catch(function(e){toast(e.message,true);}).finally(function(){dismissAllBtn.disabled=false;});
});
var ignoredBody=document.getElementById('ignoredBody');
if(ignoredBody)ignoredBody.addEventListener('click',function(event){
 var button=event.target.closest('[data-restore-id]');
 if(!button)return;
 var source=button.getAttribute('data-restore-source');
 button.disabled=true;
 post(C.restoreBase.replace('ID/restore',button.getAttribute('data-restore-id')+'/restore'),{}).then(load).then(function(){
  toast(source==='uplink'?'Связь возвращена':'Связь возвращена: MAC-кандидат появится при следующем обнаружении');
 }).catch(function(e){toast(e.message,true);}).finally(function(){button.disabled=false;});
});
var blinkToggle=document.getElementById('blinkToggle');
function applyBlink(){canvas.classList.toggle('no-blink',!blinkOn);if(blinkToggle)blinkToggle.checked=blinkOn;}
if(blinkToggle)blinkToggle.addEventListener('change',function(){
 blinkOn=blinkToggle.checked;
 try{window.localStorage.setItem(blinkKey,blinkOn?'1':'0');}catch(ignore){}
 applyBlink();
});
applyBlink();
document.getElementById('zoomIn').addEventListener('click',function(){zoom=clamp(zoom+0.15,0.6,2.5);renderMap();});
document.getElementById('zoomOut').addEventListener('click',function(){zoom=clamp(zoom-0.15,0.6,2.5);renderMap();});
document.getElementById('zoomFit').addEventListener('click',function(){zoom=1;renderMap();});

var fullscreenButton=document.getElementById('fullscreenBtn'),fallbackExpanded=false;
function isExpanded(){return document.fullscreenElement===workspace||fallbackExpanded;}
function updateFullscreen(){
 fullscreenButton.textContent=isExpanded()?'Свернуть':'Развернуть';
 fullscreenButton.setAttribute('aria-pressed',isExpanded()?'true':'false');
 setTimeout(function(){renderMap();},30);
}
function setFallback(active){
 fallbackExpanded=active;
 workspace.classList.toggle('is-expanded',active);
 document.body.style.overflow=active?'hidden':'';
 updateFullscreen();
}
fullscreenButton.addEventListener('click',function(){
 if(document.fullscreenElement===workspace){
  document.exitFullscreen().catch(function(){setFallback(false);});
  return;
 }
 if(fallbackExpanded){setFallback(false);return;}
 if(workspace.requestFullscreen)workspace.requestFullscreen().then(updateFullscreen).catch(function(){setFallback(true);});
 else setFallback(true);
});
document.addEventListener('fullscreenchange',updateFullscreen);
document.addEventListener('keydown',function(event){
 if(event.key==='Escape'&&fallbackExpanded)setFallback(false);
});
window.addEventListener('resize',function(){
 var parts=svg.getAttribute('viewBox').split(' ');
 applySvgSize(parseFloat(parts[3])||900);
});

document.getElementById('deviceSearch').addEventListener('input',renderDeviceList);
document.getElementById('deviceList').addEventListener('change',function(event){
 var checkbox=event.target.closest('[data-device-check]');
 if(!checkbox)return;
 var id=String(checkbox.value);
 if(checkbox.checked)pendingSelection.add(id);
 else pendingSelection.delete(id);
});
document.getElementById('devicesAll').addEventListener('click',function(){
 pendingSelection=new Set(data.nodes.map(function(n){return String(n.id);}));
 renderDeviceList();
});
document.getElementById('devicesNone').addEventListener('click',function(){
 pendingSelection=new Set();
 renderDeviceList();
});
document.getElementById('devicesApply').addEventListener('click',function(){
 visibleSelection=new Set(pendingSelection);
 saveSelection();
 selected=null;
 autoLayout(false,true);
 renderMap();
 renderInspector();
 renderDeviceList();
 document.getElementById('devicePanel').open=false;
 toast('На карте: '+visibleSelection.size+' из '+data.nodes.length);
});
if(discover)discover.addEventListener('click',function(){
 if(visibleSelection&&visibleSelection.size===0){toast('Сначала выберите хотя бы одно устройство',true);return;}
 var payload={};
 if(visibleSelection)payload.switch_ids=Array.from(visibleSelection);
 discover.disabled=true;
 discover.textContent='Запуск опроса…';
 post(C.discover,payload).then(function(){
  toast('Опрос запущен в фоне; страница остаётся доступной');
  watchDiscovery(true);
 }).catch(function(e){
  toast(e.message,true);
  discover.disabled=false;
  discover.textContent='Обнаружить связи';
 });
});
var form=document.getElementById('manualLinkForm');
if(form)form.addEventListener('submit',function(event){
 event.preventDefault();
 var button=form.querySelector('button[type=submit]'),payload={};
 new FormData(form).forEach(function(value,key){payload[key]=value;});
 button.disabled=true;
 post(C.addLink,payload).then(load).then(function(){
  toast('Ручная связь сохранена');
  document.getElementById('manualLinkPanel').open=false;
  form.reset();
  document.getElementById('aIf').value=0;
  document.getElementById('bIf').value=0;
 }).catch(function(e){toast(e.message,true);}).finally(function(){button.disabled=false;});
});
trackStatus(data.nodes||[]);
syncModel();
render();
if(data.discovery&&data.discovery.running)watchDiscovery(false);
setInterval(function(){if(!document.hidden)load().catch(function(){});},15000);
})();
