import express from 'express';
import session from 'express-session';
import rateLimit from 'express-rate-limit';
import {randomBytes,timingSafeEqual,createHash,createPublicKey,verify} from 'node:crypto';
import fs from 'node:fs';
import {Address,Cell} from '@ton/core';
import {WalletContractV3R2,WalletContractV4,WalletContractV5R1} from '@ton/ton';
import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
const origin=new URL(process.env.PUBLIC_ORIGIN || (process.env.RAILWAY_PUBLIC_DOMAIN?'https://'+process.env.RAILWAY_PUBLIC_DOMAIN:'http://localhost:3000'));
if(origin.protocol!=='https:'&&origin.hostname!=='localhost')throw Error('HTTPS required');
const secret=process.env.SESSION_SECRET,invite=process.env.ENROLL_CODE;
if(!secret||secret.length<32||!invite||invite.length<16)throw Error('Set SESSION_SECRET (32+) and ENROLL_CODE (16+)');
const app=express();if(process.env.TRUST_PROXY==='1')app.set('trust proxy',1);
app.get('/health',(req,res)=>res.send('OK'));
app.use(express.json({limit:'64kb'}));
app.use(session({name:'infra.sid',secret,resave:false,saveUninitialized:false,cookie:{httpOnly:true,secure:origin.protocol==='https:',sameSite:'strict',maxAge:3600000}}));
app.use('/api',rateLimit({windowMs:60000,limit:60}));
app.use('/api',(req,res,next)=>{res.set('Cache-Control','no-store');if(req.method==='POST'&&req.get('origin')!==origin.origin)return res.status(403).json({error:'Origin rejected'});next();});
const file=process.env.DATA_FILE||'./users.json';
let db=fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):{wallets:{},credentials:{}};
function save(){fs.writeFileSync(file+'.tmp',JSON.stringify(db),{mode:0o600});fs.renameSync(file+'.tmp',file);}
const hash=b=>createHash('sha256').update(b).digest();
function checkInvite(v){return typeof v==='string'&&timingSafeEqual(hash(v),hash(invite));}
const pending=new Map();
setInterval(()=>{for(const [id,p] of pending)if(p.expires<Date.now())pending.delete(id);},60000).unref();
function issue(req,kind,value){req.session.initialized=true;pending.set(req.sessionID,{kind,value,expires:Date.now()+120000});}
function consume(req,kind){const p=pending.get(req.sessionID);pending.delete(req.sessionID);if(!p||p.kind!==kind||p.expires<Date.now())throw Error('Запрос истёк. Начните заново.');return p.value;}
async function login(req,res,user,method){await new Promise((ok,no)=>req.session.regenerate(e=>e?no(e):ok()));req.session.user={user,method};res.json({ok:true});}
app.get('/tonconnect-manifest.json',(req,res)=>res.json({url:origin.origin,name:'Infra ID Lab',iconUrl:origin.origin+'/icon.png'}));
app.get('/icon.png',(req,res)=>res.type('png').send(Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jR1sAAAAASUVORK5CYII=','base64')));
app.get('/api/me',(req,res)=>res.json({user:req.session.user||null}));
app.post('/api/logout',(req,res)=>(pending.delete(req.sessionID),req.session.destroy(()=>res.json({ok:true}))));
app.post('/api/ton/challenge',(req,res)=>{const value=randomBytes(32).toString('hex');issue(req,'ton',value);res.json({value});});
app.post('/api/ton/verify',async(req,res)=>{
const nonce=consume(req,'ton');const {account:a,proof:p,code}=req.body;
if(!a||!p||a.chain!=='-239'||p.payload!==nonce||p.domain?.value!==origin.host||p.domain.lengthBytes!==Buffer.byteLength(origin.host)||!Number.isSafeInteger(p.timestamp)||Math.abs(Date.now()/1000-p.timestamp)>120)throw Error('Недействительный TON Proof');
if(!/^[a-f0-9]{64}$/i.test(a.publicKey||''))throw Error('Кошелёк не предоставил публичный ключ');
const key=Buffer.from(a.publicKey,'hex'),addr=Address.parse(a.address);if(addr.workChain!==0)throw Error('Поддерживается workchain 0');
const state=Cell.fromBase64(a.walletStateInit);if(!state.hash().equals(addr.hash))throw Error('StateInit не соответствует адресу');
const supported=[WalletContractV3R2,WalletContractV4,WalletContractV5R1].some(W=>{try{return W.create({workchain:0,publicKey:key}).address.equals(addr);}catch{return false;}});
if(!supported)throw Error('Неподдерживаемая версия кошелька: используйте стандартный V4/V5R1 или V3R2');
const wc=Buffer.alloc(4);wc.writeInt32BE(addr.workChain);const len=Buffer.alloc(4);len.writeUInt32LE(p.domain.lengthBytes);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(p.timestamp));
const msg=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,addr.hash,len,Buffer.from(p.domain.value),ts,Buffer.from(nonce)]);
const digest=hash(Buffer.concat([Buffer.from([255,255]),Buffer.from('ton-connect'),hash(msg)]));
const pk=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),key]),format:'der',type:'spki'});
if(!verify(null,digest,pk,Buffer.from(p.signature,'base64')))throw Error('Подпись не прошла проверку');
const id=addr.toRawString();if(!Object.hasOwn(db.wallets,id)){if(!checkInvite(code))throw Error('Кошелёк не зарегистрирован. Нужен код приглашения.');db.wallets[id]=true;save();}await login(req,res,id,'TON Proof');
});
app.post('/api/passkey/register/options',async(req,res)=>{if(!checkInvite(req.body.code))throw Error('Нужен код приглашения');const id=randomBytes(24);const options=await generateRegistrationOptions({rpName:'Infra ID Lab',rpID:origin.hostname,userName:'lab-'+id.toString('hex').slice(0,8),userID:id,attestationType:'none',authenticatorSelection:{residentKey:'required',userVerification:'required'},preferredAuthenticatorType:'remoteDevice'});issue(req,'register',options.challenge);res.json(options);});
app.post('/api/passkey/register/verify',async(req,res)=>{const expectedChallenge=consume(req,'register');const result=await verifyRegistrationResponse({response:req.body,expectedChallenge,expectedOrigin:origin.origin,expectedRPID:origin.hostname,requireUserVerification:true});if(!result.verified||!result.registrationInfo)throw Error('Регистрация отклонена');const c=result.registrationInfo.credential;if(Object.hasOwn(db.credentials,c.id))throw Error('Ключ уже зарегистрирован');db.credentials[c.id]={...c,publicKey:Buffer.from(c.publicKey).toString('base64')};save();await login(req,res,c.id,'Passkey');});
app.post('/api/passkey/login/options',async(req,res)=>{const options=await generateAuthenticationOptions({rpID:origin.hostname,userVerification:'required'});issue(req,'passkey',options.challenge);res.json(options);});
app.post('/api/passkey/login/verify',async(req,res)=>{const expectedChallenge=consume(req,'passkey');const c=Object.hasOwn(db.credentials,req.body.id)?db.credentials[req.body.id]:null;if(!c)throw Error('Неизвестный ключ');const result=await verifyAuthenticationResponse({response:req.body,expectedChallenge,expectedOrigin:origin.origin,expectedRPID:origin.hostname,credential:{...c,publicKey:Buffer.from(c.publicKey,'base64')},requireUserVerification:true});if(!result.verified)throw Error('Подпись не прошла проверку');c.counter=result.authenticationInfo.newCounter;save();await login(req,res,c.id,'Passkey');});
app.get('/api/resources',(req,res)=>{if(!req.session.user)return res.status(401).json({error:'Войдите'});res.json({resources:['CRM — тестовый доступ','Финансовый кабинет — тестовый доступ']});});
app.use(express.static('public'));app.use((err,req,res,next)=>{console.error(err.message);res.status(400).json({error:err.message||'Ошибка'});});
app.listen(process.env.PORT||3000,'0.0.0.0',()=>console.log('Infra ID Lab:',origin.origin));
