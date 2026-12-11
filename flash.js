const $=id=>document.getElementById(id);
const assert=(ok,msg)=>{if(!ok)throw Error(msg);};
const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const sha=async a=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',a)),x=>x.toString(16).padStart(2,'0')).join('');
const view=a=>new DataView(a.buffer,a.byteOffset,a.byteLength);
const log=s=>{$('log').textContent=($('log').textContent+String(s)+'\n').slice(-40000);};
const status=s=>{$('status').textContent=s;};
const APP=0x10000, CAP=0x140000, TABLE=0x8000, OTA=0xe000;
let pkg=null, loader=null, transport=null, ready=false, busy=false;
function controls(){for(const id of ['zip','sha','prepare'])$(id).disabled=busy||!!transport;$('connect').disabled=busy||!!transport||!pkg||!navigator.serial;$('disconnect').disabled=busy||!transport;$('confirm').disabled=busy||!ready;$('write').disabled=busy||!ready||!$('confirm').checked;}
async function unzip(bytes,wanted){
 const d=view(bytes);let e=-1;
 for(let i=bytes.length-22;i>=Math.max(0,bytes.length-65557);i--)if(d.getUint32(i,true)===0x06054b50&&i+22+d.getUint16(i+20,true)===bytes.length){e=i;break;}
 assert(e>=0,'ZIP: нет центрального каталога');assert(d.getUint16(e+4,true)===0&&d.getUint16(e+6,true)===0,'Многотомный ZIP не поддерживается');
 const n=d.getUint16(e+10,true),end=d.getUint32(e+16,true)+d.getUint32(e+12,true);let p=d.getUint32(e+16,true);const result=new Map();
 assert(n<=200&&end===e&&p<=end,'Некорректный ZIP');
 for(let i=0;i<n;i++){
  assert(p+46<=end&&d.getUint32(p,true)===0x02014b50,'ZIP: повреждён каталог');
  const flags=d.getUint16(p+8,true),method=d.getUint16(p+10,true),cs=d.getUint32(p+20,true),us=d.getUint32(p+24,true),nl=d.getUint16(p+28,true),el=d.getUint16(p+30,true),cl=d.getUint16(p+32,true),off=d.getUint32(p+42,true);
  assert(p+46+nl+el+cl<=end,'ZIP: выход за границы');
  const name=new TextDecoder().decode(bytes.subarray(p+46,p+46+nl));p+=46+nl+el+cl;
  if(!wanted.includes(name))continue;
  assert(!result.has(name)&&!(flags&1)&&us<=8*1024*1024&&cs<=bytes.length&&off+30<=end,'ZIP: недопустимый файл');
  assert(d.getUint32(off,true)===0x04034b50&&d.getUint16(off+8,true)===method,'ZIP: неверный заголовок');
  const start=off+30+d.getUint16(off+26,true)+d.getUint16(off+28,true);assert(start+cs<=end,'ZIP: неверный размер');
  let data=bytes.slice(start,start+cs);
  if(method===8){const reader=new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();let total=0;const chunks=[];try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.length;assert(total<=us,'ZIP: превышен размер');chunks.push(value);}}finally{await reader.cancel();}data=new Uint8Array(total);let at=0;for(const c of chunks){data.set(c,at);at+=c.length;}}
  else assert(method===0,'ZIP: неподдерживаемое сжатие');
  assert(data.length===us,'ZIP: размер не совпадает');result.set(name,data);
 }
 assert(p===end&&wanted.every(x=>result.has(x)),'ZIP: отсутствуют обязательные файлы');return result;
}
function expectedHash(text,name){const hits=text.split(/\r?\n/).map(x=>/^([a-f0-9]{64}) [ *](.+)$/i.exec(x)).filter(x=>x&&x[2]===name);assert(hits.length===1,'Нет уникальной SHA-256 для '+name);return hits[0][1].toLowerCase();}
function partitionCheck(t){
 assert(t.length===0xc00||t.length===0x1000,'Неверный размер таблицы разделов');
 const d=view(t),parts=[];let md5=false;
 for(let i=0;i+32<=t.length;i+=32){const magic=d.getUint16(i,true);if(magic===0xebeb){md5=true;break;}assert(magic===0x50aa,'Неизвестный формат таблицы');parts.push({type:t[i+2],sub:t[i+3],off:d.getUint32(i+4,true),size:d.getUint32(i+8,true),flags:d.getUint32(i+28,true)});}
 assert(md5&&parts.length>=3,'Таблица без контрольной записи');
 for(const p of parts)assert(p.off>=0x9000&&p.off%4096===0&&p.size>0&&p.size%4096===0&&p.off+p.size<=0x400000&&!p.flags,'Неподдерживаемый раздел');
 const sorted=parts.slice().sort((a,b)=>a.off-b.off);assert(sorted.every((p,i)=>!i||sorted[i-1].off+sorted[i-1].size<=p.off),'Пересечение разделов');
 assert(parts.filter(p=>p.type===0).length===2&&parts.some(p=>p.type===0&&p.sub===0x10&&p.off===APP&&p.size===CAP)&&parts.some(p=>p.type===0&&p.sub===0x11&&p.off===0x150000&&p.size===CAP)&&parts.some(p=>p.type===1&&p.sub===0&&p.off===OTA&&p.size===8192)&&parts.some(p=>p.type===1&&p.sub===2&&p.off===0x9000&&p.size===0x5000),'Поддерживается только стандартная таблица Arduino 4 МБ');
}
function invalidate(){pkg=null;ready=false;$('confirm').checked=false;$('details').textContent='';$('progress').value=0;controls();}
$('zip').onchange=$('sha').onchange=invalidate;
$('prepare').onclick=async()=>{if(busy||transport)return;invalidate();busy=true;controls();try{
 const z=$('zip').files[0],s=$('sha').files[0];assert(z&&s,'Выберите ZIP и SHA256SUMS');assert(/^AEVRELIS-\d+\.\d+\.\d+-esp32c3\.zip$/.test(z.name)&&z.size<=32*1024*1024&&s.size<=1048576,'Не подходит имя или размер пакета');
 const bytes=new Uint8Array(await z.arrayBuffer());assert(await sha(bytes)===expectedHash(await s.text(),z.name),'SHA-256 ZIP не совпадает');
 const names=['AEVRELIS.ino.bin','AEVRELIS.ino.partitions.bin','AEVRELIS.ino.merged.bin','SHA256SUMS'];const m=await unzip(bytes,names);const sums=new TextDecoder().decode(m.get(names[3]));
 for(const n of names.slice(0,3))assert(await sha(m.get(n))===expectedHash(sums,n),'SHA-256 не совпадает: '+n);
 const app=m.get(names[0]),table=m.get(names[1]),merged=m.get(names[2]);partitionCheck(table);
 assert(app.length>=256&&Math.ceil(app.length/4096)*4096<=CAP&&app[0]===0xe9&&view(app).getUint16(12,true)===5,'Неверный образ приложения ESP32-C3');
 assert(merged.length>=APP+app.length&&same(merged.subarray(APP,APP+app.length),app)&&same(merged.subarray(TABLE,TABLE+table.length),table),'Несогласованный пакет');
 const ota=merged.slice(OTA,OTA+8192);assert(view(ota).getUint32(0,true)===1&&ota.subarray(4096).every(x=>x===255),'Неизвестное начальное состояние OTA в пакете');
 pkg={app,table,ota,name:z.name};status('Пакет проверен. '+(navigator.serial?'Подключите ESP32-C3.':'Web Serial недоступен в этом браузере.'));
 }catch(e){pkg=null;status(e.message);}finally{busy=false;controls();}};
async function closePort(reset){ready=false;$('confirm').checked=false;try{if(reset&&loader)await loader.after('hard_reset');}catch(e){log('Сброс: '+e.message);}try{if(transport)await transport.disconnect();}catch(e){log('Отключение: '+e.message);}transport=null;loader=null;}
async function checkDevice(){const t=await loader.readFlash(TABLE,4096);assert(same(t.subarray(0,pkg.table.length),pkg.table)&&t.subarray(pkg.table.length).every(x=>x===255),'Таблица разделов отличается. Запись запрещена.');
 const o=await loader.readFlash(OTA,8192);assert(same(o,pkg.ota),'OTA-метаданные отличаются от стандартного app0. Запись запрещена.');
 const old=await loader.readFlash(APP,24);assert(old[0]===0xe9&&view(old).getUint16(12,true)===5,'На app0 нет распознаваемого приложения ESP32-C3');}
$('connect').onclick=async()=>{if(busy||!pkg||transport)return;busy=true;controls();try{
 const port=await navigator.serial.requestPort();const {ESPLoader,Transport}=await import('https://unpkg.com/esptool-js@0.7.1/bundle.js');
 transport=new Transport(port,false);loader=new ESPLoader({transport,baudrate:115200,terminal:{clean:()=>{},writeLine:log,write:log},debugLogging:false});
 const chip=await loader.main();assert(/^ESP32-C3(?:$|[\s(])/.test(chip),'Подключён не ESP32-C3: '+chip);await checkDevice();ready=true;status('ESP32-C3 проверен. Можно обновлять приложение.');$('details').textContent=pkg.name+'\nАдрес: 0x10000\nРазмер: '+pkg.app.length+' байт\nNVS и остальные разделы не записываются.';
 }catch(e){status(e.message);log(e.message);await closePort(true);}finally{busy=false;controls();}};
$('confirm').onchange=controls;
$('disconnect').onclick=async()=>{if(busy)return;busy=true;controls();await closePort(true);busy=false;status('Отключено.');controls();};
$('write').onclick=async()=>{if(busy||!ready||!pkg||!loader||!$('confirm').checked)return;if(!confirm('Записать '+pkg.name+'? Не отключайте питание до завершения.'))return;busy=true;ready=false;controls();let verified=false;try{
 await checkDevice();await loader.writeFlash({fileArray:[{data:pkg.app,address:APP}],flashSize:'detect',flashMode:'keep',flashFreq:'keep',eraseAll:false,compress:true,reportProgress:(_,written,total)=>{$('progress').value=100*written/total;}});
 status('Проверка записанного приложения…');const actual=await loader.readFlash(APP,pkg.app.length);assert(await sha(actual)===await sha(pkg.app),'SHA-256 записанного приложения не совпадает');verified=true;$('progress').value=100;status('Запись и SHA-256 подтверждены. Перезапуск устройства.');await closePort(true);
 }catch(e){status('Ошибка: '+e.message+'. При необходимости восстановите приложение через Arduino IDE.');log(e.message);await closePort(false);}finally{busy=false;controls();if(!verified)$('progress').value=0;}};
window.addEventListener('beforeunload',e=>{if(busy&&transport){e.preventDefault();e.returnValue='';}});
controls();
