'use strict';
const $=id=>document.getElementById(id);
const repo='HoriFox/AEVRELIS-Horarium-Urbium';
const api='https://api.github.com/repos/'+repo;
let token='', releases=[], epoch=0;
function status(id,message,kind=''){$(id).textContent=message;$(id).className=kind;}
function safeLink(a,url){a.classList.add('hidden');a.removeAttribute('href');if(!url)return;try{const u=new URL(url);if(u.origin!=='https://github.com'||!u.pathname.startsWith('/'+repo+'/releases/'))return;a.href=u.href;a.classList.remove('hidden');}catch{}}
function resetVersion(){const v=$('version');v.replaceChildren(new Option('Подключитесь к GitHub',''));v.disabled=true;$('notes').textContent='Выберите версию.';$('releaseinfo').textContent='';for(const id of ['download','source','sums'])safeLink($(id),null);}
function disconnect(){++epoch;token='';releases=[];$('token').value='';$('connect').disabled=false;$('disconnect').disabled=true;resetVersion();status('connection','Не подключено');}
async function request(path,secret){
 const controller=new AbortController();
 const timeout=setTimeout(()=>controller.abort(),15000);
 try{
  let r;
  try{r=await fetch(api+path,{headers:{Authorization:'Bearer '+secret,Accept:'application/vnd.github+json'},cache:'no-store',credentials:'omit',redirect:'error',signal:controller.signal});}
  catch(e){
   if(controller.signal.aborted)throw Error('Превышено время ожидания GitHub (15 секунд). Проверьте соединение и повторите попытку.');
   throw Error('Не удалось установить соединение с API GitHub. HTTP-ответ не получен; токен не проверен. Возможны ошибка TLS-сертификата, DNS, VPN, прокси или блокировка запроса браузером. Откройте https://api.github.com/ в новой вкладке. Не обходите предупреждение о сертификате.');
  }
  if(!r.ok){
   const code=r.status;
   if(code===401)throw Error('HTTP 401: токен недействителен, просрочен или отозван.');
   if(code===429||(code===403&&r.headers.get('x-ratelimit-remaining')==='0'))throw Error('HTTP '+code+': превышен лимит запросов GitHub. Повторите попытку позднее.');
   if(code===403)throw Error('HTTP 403: GitHub запретил запрос. Проверьте разрешение Contents: Read-only, ограничения аккаунта и лимиты API.');
   if(code===404)throw Error('HTTP 404: репозиторий не найден или недоступен этому токену. Проверьте выбор приватного репозитория AEVRELIS-Horarium-Urbium.');
   if(code>=500)throw Error('HTTP '+code+': временная ошибка сервера GitHub. Повторите попытку позднее.');
   throw Error('GitHub вернул HTTP '+code+'.');
  }
  try{return await r.json();}catch(e){if(controller.signal.aborted)throw Error('Превышено время получения ответа GitHub.');throw Error('GitHub вернул некорректный или неполный JSON.');}
 }finally{clearTimeout(timeout);}
}
$('connect').onclick=async()=>{const secret=$('token').value.trim();if(!secret){status('connection','Введите токен GitHub.','error');return;}const generation=++epoch;token=secret;$('token').value='';$('connect').disabled=true;$('disconnect').disabled=false;resetVersion();status('connection','Получение списка версий…');try{let all=[];for(let page=1;page<=10;page++){const batch=await request('/releases?per_page=100&page='+page,secret);if(generation!==epoch)return;if(!Array.isArray(batch))throw Error('Некорректный ответ GitHub');all.push(...batch);if(batch.length<100)break;}releases=all.filter(r=>!r.draft&&/^v\d+\.\d+\.\d+$/.test(r.tag_name)).sort((a,b)=>{const x=a.tag_name.slice(1).split('.').map(Number),y=b.tag_name.slice(1).split('.').map(Number);return y[0]-x[0]||y[1]-x[1]||y[2]-x[2];});const v=$('version');v.replaceChildren(...releases.map(r=>new Option(r.tag_name+(r.prerelease?' (предварительная)':''),String(r.id))));v.disabled=!releases.length;status('connection','Подключено. Версий: '+releases.length,'ok');showRelease();}catch(e){if(generation!==epoch)return;disconnect();status('connection',e.message,'error');}};
$('disconnect').onclick=disconnect;
function showRelease(){const r=releases.find(r=>String(r.id)===$('version').value);if(!r)return;const version=r.tag_name.slice(1);$('notes').textContent=r.body||'Описание отсутствует.';$('releaseinfo').textContent=r.published_at?'Опубликовано: '+new Date(r.published_at).toLocaleString('ru-RU'):'';const asset=name=>(r.assets||[]).find(a=>a.name===name)?.browser_download_url;safeLink($('download'),asset('AEVRELIS-'+version+'-esp32c3.zip'));safeLink($('source'),asset('AEVRELIS-'+version+'-source.zip'));safeLink($('sums'),asset('SHA256SUMS'));status('verification','');}
$('version').onchange=showRelease;
function checkFiles(){$('verify').disabled=!$('package').files[0]||!$('checksum').files[0];status('verification','');}
$('package').onchange=$('checksum').onchange=checkFiles;
$('verify').onclick=async()=>{const file=$('package').files[0],sum=$('checksum').files[0];if(!file||!sum)return;$('verify').disabled=true;try{if(file.size>64*1024*1024||sum.size>1024*1024)throw Error('Слишком большой файл.');if(!crypto.subtle)throw Error('Для проверки необходим защищённый контекст HTTPS или localhost.');const r=releases.find(r=>String(r.id)===$('version').value);if(r&&file.name!=='AEVRELIS-'+r.tag_name.slice(1)+'-esp32c3.zip')throw Error('Файл не соответствует выбранной версии ESP32-C3.');const entries=(await sum.text()).split(/\r?\n/).map(l=>/^([a-f0-9]{64}) [ *](.+)$/i.exec(l)).filter(Boolean).filter(m=>m[2]===file.name);if(entries.length!==1)throw Error('В SHA256SUMS нет единственной записи для выбранного файла.');const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await file.arrayBuffer())),b=>b.toString(16).padStart(2,'0')).join('');if(digest!==entries[0][1].toLowerCase())throw Error('Контрольная сумма не совпадает. Не прошивайте этот файл.');status('verification','SHA-256 совпадает: '+digest,'ok');}catch(e){status('verification',e.message,'error');}finally{checkVerifyButton();}};
function checkVerifyButton(){$('verify').disabled=!$('package').files[0]||!$('checksum').files[0];}
$('report').onchange=async()=>{const f=$('report').files[0];if(!f){status('reportstatus','Файл не выбран.');return;}try{if(f.size>5*1024*1024)throw Error('Файл больше 5 МБ.');let message=f.name+' · '+f.size+' байт';if(/\.json$/i.test(f.name)){const data=JSON.parse(await f.text());if(!data||typeof data!=='object'||Array.isArray(data))throw Error('Ожидается объект JSON.');message+='\nJSON корректен. Разделов: '+Object.keys(data).length;}status('reportstatus',message+'\nПроверьте содержимое перед загрузкой в приватный GitHub.','ok');}catch(e){status('reportstatus',e.message,'error');}};
window.addEventListener('pagehide',disconnect);
