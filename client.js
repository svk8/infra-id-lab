import {TonConnectUI} from '@tonconnect/ui';
import {startRegistration,startAuthentication} from '@simplewebauthn/browser';
const $=id=>document.getElementById(id);const status=t=>{$('status').textContent=t;};
async function api(path,body){const r=await fetch('/api/'+path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const d=await r.json();if(!r.ok)throw Error(d.error||'Ошибка');return d;}
const ui=new TonConnectUI({manifestUrl:location.origin+'/tonconnect-manifest.json'});let pending=false;
async function refresh(){const {user}=await api('me');$('logged').hidden=!user;$('actions').hidden=!!user;if(user){$('method').textContent=user.method;const {resources}=await api('resources');$('resources').textContent=resources.join(' · ');}}
function run(fn){return async()=>{try{status('Выполняется запрос…');await fn();}catch(e){status(e.message);}};}
$('ton').onclick=run(async()=>{pending=false;if(ui.connected)await ui.disconnect();const {value}=await api('ton/challenge',{});ui.setConnectRequestParameters({state:'ready',value:{tonProof:value}});pending=true;await ui.openModal();status('Подтвердите подключение в кошельке');});
ui.onStatusChange(async w=>{if(!pending||!w)return;pending=false;try{const item=w.connectItems?.tonProof;if(!item||!('proof' in item))throw Error('Кошелёк не вернул TON Proof');await api('ton/verify',{account:w.account,proof:item.proof,code:$('code').value});status('Подпись TON проверена сервером');await refresh();}catch(e){status(e.message);}});
$('register').onclick=run(async()=>{const optionsJSON=await api('passkey/register/options',{code:$('code').value});const response=await startRegistration({optionsJSON});await api('passkey/register/verify',response);status('Passkey зарегистрирован');await refresh();});
$('passkey').onclick=run(async()=>{const optionsJSON=await api('passkey/login/options',{});const response=await startAuthentication({optionsJSON});await api('passkey/login/verify',response);status('Подпись Passkey проверена сервером');await refresh();});
$('logout').onclick=run(async()=>{await api('logout',{});if(ui.connected)await ui.disconnect();status('Сессия закрыта');await refresh();});refresh().catch(e=>status(e.message));
