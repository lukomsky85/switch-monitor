/* Симуляция карты топологии: настоящий topology.js выполняется на заглушках DOM с данными приложения.
   Проверяет мигание при аварии, баннер, уведомления, тумблер, скрытие связей. Запускается из tests/test_topology_hide.py. */
const fs=require('fs');
// Использование: node topology_sim.js <конфиг-страницы.js> <topology.js>
const cfgSrc=fs.readFileSync(process.argv[2],'utf8'), js=fs.readFileSync(process.argv[3],'utf8');
function cl(){const s=new Set();return{_s:s,add:c=>s.add(c),remove:c=>s.delete(c),toggle(c,f){if(f===undefined){s.has(c)?s.delete(c):s.add(c);}else{f?s.add(c):s.delete(c);}return s.has(c);},contains:c=>s.has(c)};}
function mkEl(name){const e={name,attrs:{},children:[],style:{},dataset:{},classList:cl(),textContent:'',hidden:false,value:'',checked:true,disabled:false,_html:'',listeners:{},
 setAttribute(k,v){this.attrs[k]=v;},getAttribute(k){return this.attrs[k]===undefined?null:this.attrs[k];},appendChild(c){this.children.push(c);return c;},
 addEventListener(ev,f){this.listeners[ev]=f;},querySelector(){return null;},querySelectorAll(){return [];},closest(){return null;},focus(){},
 getBoundingClientRect(){return{width:1200,height:700,left:0,top:0};},setPointerCapture(){},releasePointerCapture(){},
 get clientWidth(){return 1200;},get innerHTML(){return this._html;},set innerHTML(v){this._html=v;this.children=[];},
 get parentNode(){return mkEl('p');}};return e;}
const els={}, docListeners={}; const getEl=id=>els[id]||(els[id]=mkEl(id));
const timers=[]; let toasts=[];
global.window=global; global.document={title:'Топология',hidden:false,fullscreenElement:null,getElementById:getEl,createElementNS:(ns,n)=>mkEl(n),createElement:n=>mkEl(n),
 addEventListener(ev,f){docListeners[ev]=f;},querySelector(){return null;},querySelectorAll(){return [];}};
const store={}; global.localStorage={getItem:k=>k in store?store[k]:null,setItem:(k,v)=>{store[k]=String(v);}};
global.confirm=()=>true; global.addEventListener=()=>{}; global.innerWidth=1400;
global.setInterval=(f,ms)=>{timers.push(f);return timers.length;}; 
let nextData=null; global.fetch=(url)=>Promise.resolve({ok:true,json:()=>Promise.resolve(Object.assign({ok:true},nextData))});
(0,eval)(cfgSrc);
const initial=window.TOPOLOGY_CONFIG.initial;
const ok=(c,m)=>{console.log((c?'OK  ':'FAIL')+' '+m);if(!c)process.exitCode=1;};
const viewportOf=()=>getEl('topologySvg').children[0];
const gs=cls=>viewportOf().children.filter(g=>(g.attrs.class||'').split(' ').includes(cls));
const nodeGroup=name=>viewportOf().children.find(g=>g.attrs['data-node']&&g.attrs['aria-label'].startsWith(name+','));
(async()=>{
 (0,eval)(js);
 ok(true,'topology.js выполнен на реальных данных приложения ('+initial.nodes.length+' узла, '+initial.links.length+' связи)');
 ok(gs('lost').length===0&&getEl('topologyAlert').hidden===true,'всё доступно: ничего не мигает, баннер скрыт');
 ok(getEl('dismissAllBtn').hidden===false&&/\(1\)/.test(getEl('dismissAllBtn').textContent),'есть 1 кандидат: показана кнопка «Скрыть все кандидаты (1)»');
 const rows=getEl('topologyLinksBody').innerHTML;
 ok((rows.match(/data-link-kind="hide"/g)||[]).length===1&&/>Скрыть</.test(rows)&&/>Подтвердить</.test(rows),'в таблице связей: у кандидата «Скрыть» и «Подтвердить», у LLDP-связи кнопок нет');
 // --- опрос: CORE упал
 const down=JSON.parse(JSON.stringify(initial)); down.nodes.find(n=>n.name==='CORE').status='down'; nextData=down;
 await timers[timers.length-1](); await new Promise(r=>setTimeout(r,20));
 ok(/lost/.test(nodeGroup('CORE').attrs.class)&&/fresh/.test(nodeGroup('CORE').attrs.class),'CORE упал: узел получил lost + fresh (быстрое мигание сразу после падения)');
 ok(!/lost/.test(nodeGroup('ACC').attrs.class),'ACC доступен: не мигает');
 const edges=viewportOf().children.filter(g=>g.attrs['data-edge']);
 const coreEdge=edges.find(g=>/#3 → #4/.test(g.attrs['aria-label'])), otherEdge=edges.find(g=>/#5 → #6/.test(g.attrs['aria-label']));
 ok(coreEdge&&/lost/.test(coreEdge.attrs.class)&&otherEdge&&!/lost/.test(otherEdge.attrs.class),'линия к упавшему CORE мигает, остальные — нет');
 ok(getEl('topologyAlert').hidden===false&&/Недоступно: CORE \(1\)/.test(getEl('topologyAlert').textContent),'баннер: «'+getEl('topologyAlert').textContent+'»');
 ok(/^⚠ 1 · /.test(document.title),'заголовок вкладки: «'+document.title+'»');
 ok(getEl('topologyToast').classList.contains('show')&&getEl('topologyToast').classList.contains('error')&&/Недоступен: CORE/.test(getEl('topologyToast').textContent),'всплывающее уведомление: «'+getEl('topologyToast').textContent+'»');
 // --- повторный опрос: CORE всё ещё лежит — нового уведомления нет
 getEl('topologyToast').textContent='';
 await timers[timers.length-1](); await new Promise(r=>setTimeout(r,20));
 ok(getEl('topologyToast').textContent==='','пока CORE лежит, повторных уведомлений нет');
 // --- ACC упал из-за родителя / обслуживание: не мигает
 const both=JSON.parse(JSON.stringify(down)); const acc=both.nodes.find(n=>n.name==='ACC'); acc.status='down'; acc.parent_down=true; nextData=both;
 await timers[timers.length-1](); await new Promise(r=>setTimeout(r,20));
 ok(!/lost/.test(nodeGroup('ACC').attrs.class)&&/maint/.test(nodeGroup('ACC').attrs.class),'ACC упал из-за родителя: статичная красная рамка, без мигания');
 ok(/Недоступно: CORE \(1\)/.test(getEl('topologyAlert').textContent),'баннер показывает только первопричину');
 // --- пауза не считается аварией
 ok(!/lost/.test(nodeGroup('PAUSED').attrs.class),'выключенный мониторинг (пауза) не мигает');
 // --- восстановление
 const up=JSON.parse(JSON.stringify(initial)); nextData=up;
 await timers[timers.length-1](); await new Promise(r=>setTimeout(r,20));
 ok(gs('lost').length===0&&getEl('topologyAlert').hidden===true&&document.title==='Топология','CORE восстановился: мигание и баннер сняты, заголовок вернулся');
 ok(/Снова доступен: CORE/.test(getEl('topologyToast').textContent),'уведомление о восстановлении: «'+getEl('topologyToast').textContent+'»');
 // --- тумблер
 const t=getEl('blinkToggle'); t.checked=false; t.listeners.change();
 ok(getEl('topologyCanvas').classList.contains('no-blink')&&store['switch-monitor.topology.blink.v1']==='0','тумблер выключен: класс no-blink на карте, выбор сохранён');
 t.checked=true; t.listeners.change();
 ok(!getEl('topologyCanvas').classList.contains('no-blink')&&store['switch-monitor.topology.blink.v1']==='1','тумблер включён обратно');
 // --- скрытые связи
 const hid=JSON.parse(JSON.stringify(initial)); hid.ignored=[{id:7,a_name:'ACC',a_port:'#5',b_name:'PAUSED',b_port:'#6',source:'mac',ignored_at:'2026-01-01 10:00:00',ignored_by:'alice'}]; hid.counts.ignored=1; hid.counts.candidates=0; hid.links=hid.links.filter(l=>l.status!=='candidate'); nextData=hid;
 await timers[timers.length-1](); await new Promise(r=>setTimeout(r,20));
 ok(getEl('ignoredPanel').hidden===false&&String(getEl('ignoredSummary').textContent)==='1'&&/data-restore-id="7"/.test(getEl('ignoredBody').innerHTML)&&/alice/.test(getEl('ignoredBody').innerHTML),'раздел «Скрытые связи»: строка с кнопкой «Вернуть» и именем скрывшего');
 ok(getEl('dismissAllBtn').hidden===true,'кандидатов нет: кнопка массового скрытия убрана');
})().catch(e=>{console.log('ERROR',e&&e.stack||e);process.exitCode=1;});
