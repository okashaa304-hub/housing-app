/* المهندس لخدمات الإسكان — shared app code.
   Extracted verbatim from frozen-final-2026-12-22.html (<script id="app-src">)
   by src/tools/extract.py; only the documented patches P1-P10 differ
   (save-into-file wording removed, __appImport hook added).
   Storage globals (NSLS/NSSS/DBN/PORT/__EMB) come from storage/storage.js,
   which replaces the frozen file's port-boot embedded-file saving with a
   local encrypted store (IndexedDB, localStorage fallback).
   Crypto unchanged: random 32-byte master key wrapped by
   PBKDF2-SHA-256 (210000 iter, 16-byte salt) -> AES-GCM-256;
   secret-phrase (الاسم السري) wrap identical. */
const DB_KEY='cust_db_v1', AUTH_KEY='cust_auth_v4', FIXED_USER='ENG/ Ahmed Okasha';
const FIELDS=['name','phone','ad','wa','city','reg','paid','cert','pass','email','reason','follow'];
const TABLE_ORDER=['name','ad','city','follow','paid','cert','phone','wa','reg','pass','email'];
const SOCIAL7='إسكان اجتماعي 7 (2025)';
const SOCIAL9='إسكان اجتماعي 9 (2027)';
const SUB_READY='جاهزة التسليم'; /* social9 sub-choice, Ahmed 2026-12-25 */
const SUB_THREE='تسليم 3 سنين';
const SOCIAL9_READY=SOCIAL9+' — '+SUB_READY;
const SOCIAL9_THREE=SOCIAL9+' — '+SUB_THREE;
const GRIEV='التظلمات (9) (2027)';
const RENT='الإيجار منتهي بالتملك (2026)';
const RENT_OLD='إيجار منتهي بالتملك'; /* legacy ad value, still routes to sheet 2 */
const ALT='السكن البديل (2025)';
const MIDDLE='متوسط الدخل (2025)'; /* exact label, Ahmed 2026-12-25, after السكن البديل */
const MASKAN6='مسكن 6 (2025)';
const MASKAN='مسكن 7 (2026)'; /* exact label incl. parentheses, Ahmed 2026-12-25 */
let curSheet=1;
let currentId=null;
let fileList=[];

/* ================= الخزنة المشفرة (نسخة محسّنة) =================
   البيانات والملفات مشفرة AES-GCM بمفتاح رئيسي عشوائي، والمفتاح نفسه
   مشفر بكلمة السر (PBKDF2). كلمة السر مش بتتخزن في أي مكان.
   بيشتغل على كروم وإيدج وفايرفوكس (file:// سياق آمن في التلاتة). */
let MEM={};            /* كل البيانات في الذاكرة بعد فك التشفير */
let MK=null;           /* المفتاح الرئيسي الخام Uint8Array */
let MKKEY=null;        /* CryptoKey */
let VPASS='';          /* كلمة السر الحالية في الذاكرة بس */
let VUNLOCKED=false;
let SESSION_BIO=false; /* الجلسة دي اتفتحت بالبصمة فعلاً (فون بس) — app18 */
const META_KEY='cust_meta_v2', WA_KEY='wa_cfg_v1';
const load=k=>(k in MEM?MEM[k]:null);
const save=(k,v)=>{MEM[k]=v;schedulePersist();PORT.dirty();};
const delKey=k=>{delete MEM[k];schedulePersist();PORT.dirty();};
const b64e=u8=>{let s='';for(let i=0;i<u8.length;i+=32768)s+=String.fromCharCode.apply(null,u8.subarray(i,i+32768));return btoa(s);};
const b64d=s=>{const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const te=new TextEncoder(), td=new TextDecoder();
function cryptoOK(){return !!(window.crypto&&crypto.subtle&&window.isSecureContext);}
async function deriveKEK(pass,salt,iter){
  const base=await crypto.subtle.importKey('raw',te.encode(pass),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:salt,iterations:iter||210000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function aesEnc(key,plainU8){const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,plainU8));
  return {iv:b64e(iv),data:b64e(ct)};}
async function aesDec(key,ivB64,dataB64){
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(ivB64)},key,b64d(dataB64));
  return new Uint8Array(pt);}
/* مغلف مشفر: {v:2,stamp,savedAt,enc:1,kdf:{salt,iter},wrapIv,wrapped,iv,data} */
async function encryptEnvelope(plain,pass,mkRaw,extra){
  const salt=crypto.getRandomValues(new Uint8Array(16)), iter=210000;
  const kek=await deriveKEK(pass,salt,iter);
  const wrapped=await aesEnc(kek,mkRaw);
  const mkKey=await crypto.subtle.importKey('raw',mkRaw,{name:'AES-GCM'},false,['encrypt','decrypt']);
  const body=await aesEnc(mkKey,te.encode(JSON.stringify(plain)));
  const env=Object.assign({v:2,enc:1,kdf:{salt:b64e(salt),iter:iter},
    wrapIv:wrapped.iv,wrapped:wrapped.data,iv:body.iv,data:body.data},extra||{});
  try{const rec=(typeof getRecWrap==='function')?getRecWrap():null; if(rec)env.rec=rec;}catch(e){}
  return env;
}
async function decryptEnvelope(env,pass){
  const kek=await deriveKEK(pass,b64d(env.kdf.salt),env.kdf.iter);
  const mkRaw=await aesDec(kek,env.wrapIv,env.wrapped);
  const mkKey=await crypto.subtle.importKey('raw',mkRaw,{name:'AES-GCM'},false,['encrypt','decrypt']);
  const pt=await aesDec(mkKey,env.iv,env.data);
  return {plain:JSON.parse(td.decode(pt)),mkRaw:mkRaw};
}
/* حفظ الخزنة المحلية (متصفح) مشفرة — البيانات بس، الملفات في IndexedDB مشفرة بالمفتاح الرئيسي */
let persistTimer=0,persistChain=Promise.resolve(),persistErrShown=false;
function schedulePersist(){if(!VUNLOCKED)return;clearTimeout(persistTimer);persistTimer=setTimeout(()=>{flushPersist();},250);}
function flushPersist(){
  if(!VUNLOCKED)return Promise.resolve();
  persistChain=persistChain.then(async()=>{
    try{
      /* مزامنة Drive: ختم السجلات (uuid/version/tombstone) قبل التشفير */
      try{if(window.__syncStamp)window.__syncStamp(MEM);}catch(e){}
      const env=await encryptEnvelope({ls:MEM},VPASS,MK,{});
      NSLS.setItem('vault_v2',JSON.stringify(env));
    }catch(e){
      if(!persistErrShown){persistErrShown=true;
        alert('تعذّر الحفظ المحلي المشفر على الجهاز (مساحة التخزين ممتلئة غالباً).\nاعمل «نسخة احتياطية» فوراً من شاشة بيانات العملاء.');}
    }
  });
  return persistChain;
}
function normalizeCities(){
  const map={'القاهره':'القاهرة','القليوبيه':'القليوبية','الإسكندرية':'اسكندرية','الاسكندرية':'اسكندرية'};
  [DB_KEY,TRASH_KEY].forEach(k=>{(MEM[k]||[]).forEach(r=>{if(r&&map[r.city])r.city=map[r.city];});});
}
async function afterUnlock(source){
  VUNLOCKED=true;
  if(MEM[AUTH_KEY]){const a=Object.assign({},MEM[AUTH_KEY]);delete a.pass;MEM[AUTH_KEY]=a;}
  normalizeCities();
  /* إعدادات الواتس جوه الخزنة، وشيل أي نسخة قديمة مكشوفة */
  try{window.waCfg=MEM[WA_KEY]||null;localStorage.removeItem('waCfg');}catch(e){}
  await flushPersist();
  /* شيل أي بيانات قديمة مكشوفة من التخزين المحلي بعد ترحيلها */
  ['cust_db_v1','cust_auth_v4','cust_trash_v1','ad_bar_v1','site_links_v1'].forEach(k=>{try{NSLS.removeItem(k);}catch(e){}});
  try{setupAd();}catch(e){}
  reencryptLegacyFiles().catch(()=>{});
  backupReminder();
  if(!getRecWrap()) setTimeout(recoveryPrompt,800);
  else if(VPASS.length<8) setTimeout(weakPassWarn,700);
}
function weakPassWarn(){
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(480px,92vw);text-align:center">'
   +'<b style="font-size:18px;color:#b00020">كلمة السر الحالية قصيرة</b>'
   +'<div style="margin:10px 0;color:#345;font-size:15px;line-height:1.9">البيانات دلوقتي مشفرة بكلمة السر دي، وهي قصيرة فسهلة التخمين.<br>الأفضل تغيّرها لكلمة سر <b>8 حروف أو أرقام على الأقل</b>.</div>'
   +'<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap"><button class="btn b-green" style="width:auto;font-size:16px;padding:8px 22px" onclick="closeModal();changeLogin()">تغيير كلمة السر الآن</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 22px" onclick="closeModal()">لاحقاً</button></div></div></div>';
}
function backupReminder(){
  const m=MEM[META_KEY]||{}, last=m.lastBackup||0;
  if(!last||Date.now()-last>7*864e5)
    setTimeout(()=>{try{msg('تذكير: '+(last?'آخر نسخة احتياطية من أكثر من أسبوع.':'لسه معملتش نسخة احتياطية.')+' اعمل «نسخة احتياطية» من شاشة بيانات العملاء واحفظها في مكان تاني.','err');}catch(e){}},400);
}
/* الترتيب الأبجدي العربي التلقائي للأسماء */
const COLL=(()=>{try{return new Intl.Collator('ar',{sensitivity:'base',numeric:true});}catch(e){return {compare:(a,b)=>a<b?-1:a>b?1:0};}})();
const nameKey=s=>(s||'').toString().trim().replace(/[\u064B-\u0652\u0640]/g,'').replace(/[أإآٱ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه').replace(/\s+/g,' ');
const byName=(a,b)=>{const x=nameKey(a.name),y=nameKey(b.name);if(!x&&y)return 1;if(x&&!y)return -1;return COLL.compare(x,y)||(a.id-b.id);};
const getDB=()=>(load(DB_KEY)||[]).sort(byName);
const GRV='تظلمات'; /* legacy ad value, still routes to sheet 3 */
const NAMES={5:SOCIAL7,1:SOCIAL9,3:GRIEV,2:RENT,6:ALT,8:MIDDLE,7:MASKAN6,4:MASKAN};
const SHEET_ORDER=[5,1,3,2,6,8,7,4]; /* Ahmed's exact visual order, RTL first = rightmost */
const EXPORT_FILES={5:'eskan-7-2025',1:'eskan-9-2027',3:'tazallomat-9-2027',2:'rent-to-own-2026',6:'alt-housing-2025',8:'middle-income-2025',7:'maskan-6-2025',4:'maskan-7-2026'};
/* Automatic routing by نوع الإعلان (Ahmed, 2026-12-25, eight sheets):
   each exact sheet name routes to its sheet; legacy values keep working
   (تظلمات -> 3, إيجار منتهي بالتملك -> 2, تسليم 3 سنين / جاهزة التسليم /
   blank / anything else -> 1 = إسكان اجتماعي 9 (2027), the renamed
   social sheet; legacy ad='استرداد' deliberately stays in sheet 1).
   Existing ids are kept (1 social, 3 grievances, 2 rent, 4 maskan 7)
   so no record moves on rename; new sheets are 5, 6, 7, 8 and start empty.
   Classification is derived from data.ad only, so sync stays
   backward-compatible: every sheet except grievances syncs as
   sheet='main' with ad preserved (see sync/migrate.mjs sheetOfData);
   an old device shows new-sheet clients under its social sheet
   temporarily instead of rejecting the vault, and an updated device
   reclassifies them here automatically. */
const isRent=r=>[nk(RENT),nk(RENT_OLD)].includes(nk(r&&r.ad));
const isMaskan=r=>nk(r&&r.ad)===nk(MASKAN);
const social9SubOf=ad=>{const a=nk(ad);
  if(a===nk(SUB_READY)||a===nk(SOCIAL9_READY))return SUB_READY;
  if(a===nk(SUB_THREE)||a===nk(SOCIAL9_THREE))return SUB_THREE;
  return '';};
const isSocial9Ad=ad=>nk(ad)===nk(SOCIAL9)||!!social9SubOf(ad);
const sheetOf=r=>{
  const a=nk(r&&r.ad);
  if(a===nk(SOCIAL7))return 5;
  if(isSocial9Ad(r&&r.ad))return 1;
  if(a===nk(GRIEV)||a.includes('تظلمات'))return 3;
  if(isRent(r))return 2;
  if(a===nk(ALT))return 6;
  if(a===nk(MIDDLE))return 8;
  if(a===nk(MASKAN6))return 7;
  if(isMaskan(r))return 4;
  return 1;
};
const dataList=()=>getDB().filter(r=>sheetOf(r)===curSheet);
/* All eight sheets share the social-housing columns exactly; email and
   reason stay preserved inside the record but are not shown as columns. */
const cols=()=>TABLE_ORDER.filter(f=>f!=='email');
const sheetName=()=>NAMES[curSheet]||NAMES[1];
const norm=s=>(s||'').toString().trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).toLowerCase();
const esc=s=>(s||'').toString().replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
/* تاريخ المتابعة: بيتخزن ISO (yyyy-mm-dd) وبيتعرض DD/MM/YYYY */
const fmtDate=v=>{const m=String(v||'').trim().match(/^(\d{4})-(\d{2})-(\d{2})/);return m?m[3]+'/'+m[2]+'/'+m[1]:String(v||'');};
const parseDate=v=>{
  let t=String(v==null?'':v).trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  if(!t) return '';
  let m=t.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/);
  if(m) return m[1]+'-'+m[2].padStart(2,'0')+'-'+m[3].padStart(2,'0');
  m=t.match(/^(\d{1,2})[\/\-.](\d{1,2})[\/\-.](\d{4})$/);
  if(m) return m[3]+'-'+m[2].padStart(2,'0')+'-'+m[1].padStart(2,'0');
  if(/^\d+(\.\d+)?$/.test(t)){const n=parseFloat(t);
    if(n>20000&&n<80000){const d=new Date(Date.UTC(1899,11,30)+Math.round(n)*864e5);
      return d.toISOString().slice(0,10);}}
  return t;
};
const cellVal=(r,f)=>f==='follow'?fmtDate(r[f]):r[f];
/* خانة تاريخ المتابعة نصية بصيغة DD/MM/YYYY دايماً (المتصفح العربي كان بيعكس حروف خانة التاريخ الأصلية) */
const followDigits=v=>String(v||'').replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\D/g,'').slice(0,8);
function followMask(v){const d=followDigits(v);if(d.length<=2)return d;if(d.length<=4)return d.slice(0,2)+'/'+d.slice(2);return d.slice(0,2)+'/'+d.slice(2,4)+'/'+d.slice(4);}
function followToISO(v){
  const t=String(v||'').trim(); if(!t) return '';
  const m=t.match(/^(\d{2})\/(\d{2})\/(\d{4})$/); if(!m) return null;
  const dd=+m[1],mm=+m[2],yy=+m[3];
  if(yy<1900||yy>2100||mm<1||mm>12||dd<1||dd>31) return null;
  const d=new Date(Date.UTC(yy,mm-1,dd));
  if(d.getUTCFullYear()!==yy||d.getUTCMonth()!==mm-1||d.getUTCDate()!==dd) return null;
  return m[3]+'-'+m[2]+'-'+m[1];
}
function syncFollowNative(){const n=document.getElementById('f_follow_native'),t=document.getElementById('f_follow');if(n&&t){const iso=followToISO(t.value);n.value=iso||'';}}
function openFollowPicker(){const n=document.getElementById('f_follow_native');if(!n)return;syncFollowNative();try{if(n.showPicker){n.showPicker();return;}}catch(e){}try{n.click();}catch(e){}}
function initFollowField(){
  const t=document.getElementById('f_follow'),n=document.getElementById('f_follow_native');
  if(!t||t.dataset.init)return; t.dataset.init='1';
  t.addEventListener('input',()=>{t.value=followMask(t.value);t.classList.toggle('invalid',!!t.value&&followToISO(t.value)===null&&t.value.length===10);syncFollowNative();});
  t.addEventListener('paste',e=>{
    const txt=((e.clipboardData||window.clipboardData)||{}).getData?((e.clipboardData||window.clipboardData).getData('text')||''):'';
    const m=txt.trim().match(/^(\d{1,2})[\/\-.](\d{1,2})[\/\-.](\d{4})$/)||txt.trim().match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
    if(m){e.preventDefault();const iso=txt.trim().match(/^\d{4}-/)?m[1]+'-'+m[2].padStart(2,'0')+'-'+m[3].padStart(2,'0'):m[3]+'-'+m[2].padStart(2,'0')+'-'+m[1].padStart(2,'0');t.value=fmtDate(iso);t.classList.remove('invalid');syncFollowNative();}
  });
  t.addEventListener('blur',()=>{t.classList.toggle('invalid',!!t.value&&followToISO(t.value)===null);});
  if(n)n.addEventListener('change',()=>{if(n.value){t.value=fmtDate(n.value);t.classList.remove('invalid');}});
}


/* ---------- الدخول ---------- */
const normPass=v=>String(v||'').replace(/[٠-٩]/g,d=>d.charCodeAt(0)-1632).replace(/[۰-۹]/g,d=>d.charCodeAt(0)-1776).replace(/[\s\u200e\u200f]/g,'');
let loginBusy=false;
async function tryUnlock(pass){
  /* 1) الخزنة المحلية المشفرة (الأحدث لو فيه تعديلات لسه ما اتحفظتش في الملف) */
  let vaultEnv=null; try{vaultEnv=JSON.parse(NSLS.getItem('vault_v2')||'null');}catch(e){}
  if(vaultEnv&&vaultEnv.enc){
    try{
      const r=await decryptEnvelope(vaultEnv,pass);
      MEM=(r.plain&&r.plain.ls)||{}; MK=r.mkRaw;
      MKKEY=await crypto.subtle.importKey('raw',MK,{name:'AES-GCM'},false,['encrypt','decrypt']);
      return 'vault';
    }catch(e){/* كلمة سر مختلفة أو خزنة قديمة — جرّب اللي جوه الملف */}
  }
  /* 2) البيانات المشفرة جوه ملف البرنامج */
  const emb=window.__EMB;
  if(emb&&emb.enc){
    const r=await decryptEnvelope(emb,pass); /* بترمي لو كلمة السر غلط */
    if(vaultEnv&&!window.__allowEmbedded){
      window.__pendingEmbedded={plain:r.plain,mkRaw:r.mkRaw,pass:pass};
      throw new Error('vault-newer');
    }
    window.__allowEmbedded=false;
    MEM=(r.plain&&r.plain.ls)||{}; MK=r.mkRaw;
    MKKEY=await crypto.subtle.importKey('raw',MK,{name:'AES-GCM'},false,['encrypt','decrypt']);
    await importPlainFiles((r.plain&&r.plain.files)||[]);
    PORT.dirty();
    return 'embedded';
  }
  /* خزنة محلية موجودة وكلمة السر ما فتحتهاش: دي كلمة سر غلط —
     ممنوع نكمل لإنشاء خزنة جديدة فوق البيانات الموجودة */
  if(vaultEnv&&vaultEnv.enc) throw new Error('badpass');
  /* 3) نسخة قديمة مكشوفة (ترحيل تلقائي للتشفير) */
  const legacy=legacyPlainData();
  if(legacy){
    const a=legacy.ls[AUTH_KEY];
    if(!a||normPass(a.pass)!==pass) throw new Error('badpass');
    MEM=legacy.ls; MK=crypto.getRandomValues(new Uint8Array(32));
    MKKEY=await crypto.subtle.importKey('raw',MK,{name:'AES-GCM'},false,['encrypt','decrypt']);
    if(legacy.files) await importPlainFiles(legacy.files);
    PORT.dirty();
    setTimeout(()=>alert('تم ترحيل بياناتك للنسخة المشفرة ✔\nالبيانات محفوظة مشفرة على الجهاز ده. اعمل «نسخة احتياطية» واحفظها في مكان تاني.'),600);
    return 'legacy';
  }
  /* 4) مفيش بيانات أصلاً: كلمة السر اللي هتكتبها هي الجديدة */
  if(pass.length<8) throw new Error('newpass');
  MEM={}; MEM[DB_KEY]=[]; MK=crypto.getRandomValues(new Uint8Array(32));
  MKKEY=await crypto.subtle.importKey('raw',MK,{name:'AES-GCM'},false,['encrypt','decrypt']);
  PORT.dirty();
  return 'fresh';
}
function legacyPlainData(){
  const keys=['cust_db_v1','cust_auth_v4','cust_trash_v1','ad_bar_v1','site_links_v1'];
  const ls={}; let found=false;
  keys.forEach(k=>{try{const v=NSLS.getItem(k);if(v!==null){ls[k]=JSON.parse(v);found=true;}}catch(e){}});
  const emb=window.__EMB;
  if(emb&&!emb.enc&&emb.ls){
    Object.keys(emb.ls).forEach(k=>{if(!(k in ls)){try{ls[k]=JSON.parse(emb.ls[k]);found=true;}catch(e){}}});
    const files=(emb.files||[]).map(x=>({id:x.id,list:(x.list||[]).map(y=>({name:y.name,path:y.path,type:y.type,data:y.data}))}));
    if(found) return {ls:ls,files:files};
  }
  return found?{ls:ls,files:null}:null;
}
async function login(){
  /* biometric.js sets this only right before calling login() after a
     real fingerprint unlock; consume it even on the busy path so a
     manual password login can never inherit it. */
  const viaBio=!!window.__bioPendingUnlock; window.__bioPendingUnlock=false;
  if(loginBusy||VUNLOCKED)return;
  const pass=normPass($('lPass').value);
  if(!pass){$('lMsg').textContent='اكتب كلمة السر';return;}
  if(!cryptoOK()){$('lMsg').textContent='المتصفح ده مش بيدعم التشفير هنا — افتح الملف مباشرة في كروم أو إيدج أو فايرفوكس محدّث';return;}
  loginBusy=true; $('lMsg').textContent='جاري فك التشفير…';
  try{
    await PORT.ready;
    const source=await tryUnlock(pass);
    VPASS=pass; SESSION_BIO=viaBio;
    await afterUnlock(source);
    $('lMsg').textContent=''; $('lPass').value='';
    $('loginScreen').classList.add('hidden');
    showEntry(); musicStart(); armAutoLock(); try{if(window.__bioAfterLogin)window.__bioAfterLogin();}catch(e){}
  }catch(e){
    SESSION_BIO=false;
    if(e&&e.message==='newpass') $('lMsg').textContent='دي أول مرة: اختار كلمة سر 8 حروف أو أرقام على الأقل واكتبها للدخول';
    else if(e&&e.message==='vault-newer'){
      $('lMsg').innerHTML='كلمة السر دي فتحت نسخة الملف القديمة، بس على الجهاز بيانات أحدث بكلمة سر مختلفة.<br>'
       +'<button type="button" class="link" onclick="loginEmbeddedAnyway()">كمّل ببيانات الملف القديمة (التعديلات الأحدث هتضيع)</button>';
    }
    else $('lMsg').textContent='كلمة السر غير صحيحة';
  }finally{loginBusy=false;}
}
async function loginEmbeddedAnyway(){
  const p=window.__pendingEmbedded; if(!p)return;
  window.__pendingEmbedded=null; window.__allowEmbedded=true;
  $('lPass').value=p.pass; await login();
}
function lockNow(){
  MEM={}; MK=null; MKKEY=null; VPASS=''; VUNLOCKED=false; SESSION_BIO=false;
  window.__bioPendingUnlock=false;
  try{window.waCfg=null;}catch(e){}
  fileList=[]; currentId=null;
  ['entryScreen','dataScreen'].forEach(i=>$(i).classList.add('hidden'));
  $('loginScreen').classList.remove('hidden');
  $('lPass').value=''; $('lPass').focus();
}
function logout(){if(PORT.isDirty()){PORT.askExit(logout0);return;}logout0();}
async function logout0(){musicStop();await flushPersist();lockNow();}
let lockTimer=0;
function armAutoLock(){
  const reset=()=>{clearTimeout(lockTimer);if(VUNLOCKED)lockTimer=setTimeout(async()=>{
    await flushPersist(); musicStop(); lockNow();
    $('lMsg').textContent='تم القفل تلقائياً بعد 15 دقيقة بدون استخدام — اكتب كلمة السر للمتابعة';
  },15*60*1000);};
  ['pointerdown','keydown','touchstart'].forEach(n=>document.addEventListener(n,reset,{passive:true}));
  reset();
}
/* app18 (Ahmed forgot the password, opens by fingerprint): a session
   that was really unlocked by fingerprint on the phone may change the
   password without typing the current one, after a fresh fingerprint
   confirmation at change time. Password sessions and browser/computer
   keep the exact old dialog (current password required). The current
   password is never shown or logged anywhere. */
const bioChangeMode=()=>SESSION_BIO
  && typeof window.__bioConfirmForPasswordChange==='function';
function changeLogin(){
  const bio=bioChangeMode();
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(440px,92vw)">'
   +'<b style="font-size:18px;color:var(--navy)">تغيير كلمة السر</b>'
   +(bio
     ? '<div style="color:#456;font-size:13.5px;line-height:1.8;margin:8px 0">انت فاتح البرنامج بالبصمة، فمش محتاج تكتب كلمة السر الحالية. اكتب كلمة سر جديدة مرتين، وهيطلب بصمتك للتأكيد قبل التغيير ومرة كمان لحفظ الجديدة خلف البصمة. <b>لو نسيت الجديدة البيانات مش هتتفتح</b>، فاكتبها في مكان آمن.</div>'
     : '<div style="color:#456;font-size:13.5px;line-height:1.8;margin:8px 0">كلمة السر الجديدة هي اللي هتشفّر البيانات. <b>لو نسيتها البيانات مش هتتفتح</b>، فاكتبها في مكان آمن.</div>'
       +'<label>كلمة السر الحالية</label><input id="chOld" type="password" autocomplete="current-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">')
   +'<label>كلمة السر الجديدة (8 على الأقل)</label><input id="chNew" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<label>تأكيد كلمة السر الجديدة</label><input id="chNew2" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<div id="chMsg" style="color:#c20000;font-weight:700;min-height:22px"></div>'
   +'<div style="display:flex;gap:8px;justify-content:center"><button class="btn b-green" id="chOk" style="width:auto;font-size:16px;padding:8px 24px" onclick="doChangeLogin()">'+(bio?'تغيير بالبصمة':'تغيير')+'</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 24px" onclick="closeModal()">إلغاء</button></div></div></div>';
  $(bio?'chNew':'chOld').focus();
}
/* The Drive vault is still encrypted with the OLD password after a
   change. Keep that old password only as ciphertext under the master
   key inside the local vault (itself encrypted with the new password)
   until a sync re-encrypts the Drive vault with the new one; then it
   is deleted. Anyone who can unlock this vault already has the data,
   so this adds no new exposure. Never logged, never shown. */
async function stashPendingRotation(oldPass){
  const m=Object.assign({},MEM[META_KEY]||{});
  if(m.pendingDriveRotation)return; /* keep the original Drive password */
  m.pendingDriveRotation=await aesEnc(MKKEY,te.encode(oldPass));
  MEM[META_KEY]=m;
}
let changeBusy=false;
async function applyPasswordChange(n1,bioMode){
  try{await stashPendingRotation(VPASS);}catch(e){}
  VPASS=n1; await flushPersist(); PORT.dirty(); closeModal();
  let bioOk=null;
  try{if(window.__bioAfterPasswordChange)bioOk=await window.__bioAfterPasswordChange();}catch(e){}
  let syncRes=null;
  try{if(window.__syncAfterPasswordChange)syncRes=await window.__syncAfterPasswordChange();}catch(e){}
  if(!bioMode){
    msg('تم تغيير كلمة السر ✔ — البيانات اتشفّرت بالكلمة الجديدة على الجهاز','ok');
    return;
  }
  let text='تم تغيير كلمة السر ✔\nافتح بعد كده بكلمة السر الجديدة'
    +(bioOk===false
      ? '. الفتح بالبصمة ما اتحفظش بالجديدة فاتلغى للأمان — فعّله تاني من «تفعيل الفتح بالبصمة» وانت فاتح بالجديدة.'
      : '، والبصمة هتفتح بيها برضه.')
    +'\nالكمبيوتر هيطلب «كلمة سر خزنة Drive» الجديدة مرة واحدة عند أول مزامنة.';
  const outcome=syncRes&&syncRes.outcome;
  if(['synced','created','conflict'].includes(outcome))
    text+='\nوالمزامنة تمت دلوقتي وخزنة Drive بقت مشفرة بالجديدة ✔';
  else if(outcome==='wrong-password')
    text+='\nبس المزامنة ما كملتش: خزنة Drive مش بتتفتح لا بالجديدة ولا باللي كانت على الفون، فبيانات الفون زي ما هي والمزامنة واقفة لحد ما خزنة Drive تتفتح. ابعت صورة الشاشة لسند.';
  else
    text+='\nالتغيير تم على الفون، والمزامنة هتتم عند عودة النت أو تسجيل دخول Drive، وساعتها خزنة Drive هتتشفر بالجديدة.';
  alert(text);
}
async function doChangeLogin(){
  if(changeBusy)return;
  const bio=bioChangeMode();
  const n1=normPass($('chNew').value), n2=normPass($('chNew2').value);
  if(!bio&&normPass($('chOld').value)!==VPASS){$('chMsg').textContent='كلمة السر الحالية غير صحيحة';return;}
  if(n1.length<8){$('chMsg').textContent='كلمة السر الجديدة لازم 8 حروف أو أرقام على الأقل';return;}
  if(n1!==n2){$('chMsg').textContent='التأكيد مش مطابق لكلمة السر الجديدة';return;}
  changeBusy=true;
  try{
    if(bio){
      $('chMsg').style.color='#345';
      $('chMsg').textContent='حط صباعك على البصمة للتأكيد…';
      const ok=await window.__bioConfirmForPasswordChange().catch(()=>false);
      if(!ok){
        $('chMsg').style.color='#c20000';
        $('chMsg').textContent='البصمة ما اتأكدتش — كلمة السر ما اتغيرتش خالص. حاول تاني.';
        return;
      }
    }
    await applyPasswordChange(n1,bio);
  }finally{changeBusy=false;}
}
/* app20 (Ahmed: «محتاج خانه تكون علامه الترس خارجيه ع مربع البصمه
   ادوس عليها اغير الباسورد بتاع البرنامج و باسورد drive»): change
   the unified password from the mobile login screen gear, without
   entering the program. Security: the current password must actually
   decrypt the local vault first — wrong current changes nothing.
   On success the new password is saved behind the fingerprint (so
   fingerprint unlock works again), one silent sync rotates the
   Drive vault if it opens with current/previous, and the app locks
   back to the login screen. A Drive vault under a different
   password is NEVER auto-replaced from here: Ahmed enters with the
   new password and the app19 replacement dialog appears after login. */
function changeLoginFromGear(){
  if(VUNLOCKED)return;
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(440px,92vw)">'
   +'<b style="font-size:18px;color:var(--navy)">تغيير كلمة السر</b>'
   +'<div style="color:#456;font-size:13.5px;line-height:1.8;margin:8px 0">كلمة السر واحدة وموحدة للبرنامج وخزنة Drive بتاعة المزامنة. اكتب كلمة السر الحالية الأول للتأكد، وبعدها الجديدة مرتين. بعد التغيير هيطلب بصمتك لحفظ الجديدة خلف البصمة عشان الفتح بالبصمة يرجع يشتغل. <b>لو نسيت الجديدة البيانات مش هتتفتح</b>، فاكتبها في مكان آمن.</div>'
   +'<label>كلمة السر الحالية</label><input id="grOld" type="password" autocomplete="current-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<label>كلمة السر الجديدة (8 على الأقل)</label><input id="grNew" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<label>تأكيد كلمة السر الجديدة</label><input id="grNew2" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<div id="grMsg" style="color:#c20000;font-weight:700;min-height:22px"></div>'
   +'<div style="display:flex;gap:8px;justify-content:center"><button class="btn b-green" id="grOk" style="width:auto;font-size:16px;padding:8px 24px" onclick="doGearChangeLogin()">تغيير كلمة السر</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 24px" onclick="closeModal()">إلغاء</button></div></div></div>';
  $('grOld').focus();
}
let gearBusy=false;
async function doGearChangeLogin(){
  if(gearBusy||VUNLOCKED)return;
  const oldP=normPass($('grOld').value);
  const n1=normPass($('grNew').value), n2=normPass($('grNew2').value);
  const fail=t=>{$('grMsg').style.color='#c20000';$('grMsg').textContent=t;};
  if(!oldP){fail('اكتب كلمة السر الحالية الأول');return;}
  if(n1.length<8){fail('كلمة السر الجديدة لازم 8 حروف أو أرقام على الأقل');return;}
  if(n1!==n2){fail('التأكيد مش مطابق لكلمة السر الجديدة');return;}
  /* Never let tryUnlock create a fresh empty vault from the gear:
     there must be an existing vault/embedded/legacy data to prove
     the current password against. */
  let hasVault=false;
  try{const v=JSON.parse(NSLS.getItem('vault_v2')||'null');hasVault=!!(v&&v.enc);}catch(e){}
  if(!hasVault&&!(window.__EMB&&window.__EMB.enc)&&!legacyPlainData()){
    fail('مفيش خزنة بيانات على الجهاز ده لسه — ادخل بكلمة سر جديدة من شاشة الفتح الأول');return;
  }
  gearBusy=true;
  try{
    $('grMsg').style.color='#345';
    $('grMsg').textContent='جاري التأكد من كلمة السر الحالية…';
    let source;
    try{
      source=await tryUnlock(oldP); /* actually decrypts the vault */
    }catch(e){
      MEM={};MK=null;MKKEY=null;
      fail('كلمة السر الحالية غير صحيحة — كلمة السر ما اتغيرتش خالص');
      return;
    }
    if(source==='fresh'){
      MEM={};MK=null;MKKEY=null;
      fail('مفيش خزنة بيانات على الجهاز ده لسه — ادخل بكلمة سر جديدة من شاشة الفتح الأول');
      return;
    }
    VPASS=oldP; SESSION_BIO=false; VUNLOCKED=true;
    try{await stashPendingRotation(oldP);}catch(e){}
    VPASS=n1; await flushPersist(); PORT.dirty();
    closeModal();
    /* Save the new password behind the fingerprint right away so
       fingerprint unlock works again (the app18 re-save cancel is
       what killed it). Cancel = explicit message + stale wrapped
       copy cleared, new password itself stays valid. */
    let bioOk=null;
    try{
      if(window.__bioEnableWithCurrentPassword)
        bioOk=await window.__bioEnableWithCurrentPassword();
    }catch(e){bioOk=false;}
    if(bioOk===false&&window.__bioDisableNow){
      try{await window.__bioDisableNow();}catch(e){}
    }
    let syncRes=null;
    try{
      if(window.__syncAfterPasswordChange){
        window.__gearPasswordChangeSync=true;
        syncRes=await window.__syncAfterPasswordChange();
      }
    }catch(e){}finally{window.__gearPasswordChangeSync=false;}
    const outcome=syncRes&&syncRes.outcome;
    lockNow(); /* back to the login screen; he enters with the new one */
    try{if(window.__bioRefreshStatus)window.__bioRefreshStatus();}catch(e){}
    let text='تم تغيير كلمة السر ✔\nكلمة السر بقت موحدة للبرنامج وخزنة Drive، وافتح بعد كده بالجديدة';
    text+=(bioOk===true)
      ? '، والبصمة اتحفظت بالجديدة فالفتح بالبصمة رجع يشتغل ✔'
      : '. بس حفظ الجديدة خلف البصمة ما كملش، فالفتح بالبصمة لسه مش مفعّل — ادخل بكلمة السر الجديدة وفعّله من «تفعيل الفتح بالبصمة» جوه البرنامج.';
    if(['synced','created','conflict'].includes(outcome))
      text+='\nوالمزامنة تمت دلوقتي وخزنة Drive بقت مشفرة بالجديدة ✔';
    else if(outcome==='wrong-password')
      text+='\nبس خزنة Drive القديمة مشفرة بكلمة سر مختلفة، فالمزامنة لسه واقفة. ادخل بكلمة السر الجديدة ودوس «مزامنة الآن» وهيظهر لك حوار استبدال خزنة Drive ببيانات الفون.';
    else
      text+='\nالمزامنة هتتم عند عودة النت أو تسجيل دخول Drive، وساعتها خزنة Drive هتتشفر بالجديدة. الكمبيوتر هيطلب «كلمة سر خزنة Drive» الجديدة مرة واحدة عند أول مزامنة.';
    alert(text);
  }finally{gearBusy=false;}
}
window.changeLoginFromGear=changeLoginFromGear;
window.doGearChangeLogin=doGearChangeLogin;
document.addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.target.closest('#cpBox,#cpLink')&&!$('loginScreen').classList.contains('hidden'))login();});

/* ---------- أدوات ---------- */
function $(id){return document.getElementById(id)}
function msg(t,c){const m=$('eMsg');m.textContent=t;m.className='msg '+(c||'');}
let social9Sub='';
function renderSocial9Sub(){const w=$('social9SubWrap');if(!w)return;
  w.style.display=($('f_ad').value===SOCIAL9)?'flex':'none';
  w.querySelectorAll('[data-sub]').forEach(b=>{const on=b.dataset.sub===social9Sub;
    b.classList.toggle('on',on);b.setAttribute('aria-pressed',on?'true':'false');});}
function pickSocial9Sub(v){social9Sub=(v===SUB_READY||v===SUB_THREE)?v:'';renderSocial9Sub();}
function onAdChange(){toggleEmail();if($('f_ad').value!==SOCIAL9)social9Sub='';renderSocial9Sub();}
function getForm(){const o={};FIELDS.forEach(f=>o[f]=$('f_'+f).value.trim());
  if(o.ad===SOCIAL9&&social9Sub)o.ad=SOCIAL9+' — '+social9Sub;
  const iso=followToISO(o.follow);o.follow=(iso===null?'__INVALID__':iso);return o;}
function setForm(r){
  ['f_ad','f_city'].forEach(fid=>{
    const sel=$(fid), key=fid.slice(2);
    sel.querySelectorAll('option[data-tmp]').forEach(o=>o.remove());
    if(r&&r[key]&&!(key==='ad'&&isSocial9Ad(r[key]))&&![...sel.options].some(o=>o.value===r[key])){const o=document.createElement('option');o.value=o.textContent=r[key];o.dataset.tmp=1;sel.appendChild(o);}
  });
  FIELDS.forEach(f=>$('f_'+f).value=r?r[f]||'':'');
  /* composite/legacy social9 values open as SOCIAL9 + the matching sub-box */
  social9Sub=social9SubOf(r?r.ad:'');
  if(r&&isSocial9Ad(r.ad))$('f_ad').value=SOCIAL9;
  $('f_follow').value=r?fmtDate(r.follow||''):'';$('f_follow').classList.remove('invalid');syncFollowNative();
  toggleEmail();renderSocial9Sub();
}
function toggleEmail(){$('fEmailWrap').style.display='none';$('fReasonWrap').style.display='none';} /* unified fields: email/reason preserved in record, not shown */
function resetForm(){setForm(null);currentId=null;fileList=[];updateFileBox();}

/* ---------- الشاشات ---------- */
toggleEmail();initFollowField();
function showEntry(){$('dataScreen').classList.add('hidden');$('entryScreen').classList.remove('hidden');}
function showData(){$('entryScreen').classList.add('hidden');$('dataScreen').classList.remove('hidden');$('dFilter').value='';renderTable();}

/* ---------- تحقق وبحث (نسخة محسّنة) ---------- */
const normPhone=v=>String(v||'').replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g,d=>'۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/[\s\-()]/g,'').replace(/^\+?20(?=1[0125]\d{8}$)/,'0');
const validEGPhone=v=>/^01[0125]\d{8}$/.test(normPhone(v));
const IDENT_FIELDS=[['name','اسم العميل'],['phone','رقم الهاتف'],['wa','رقم الواتس'],['reg','رقم التسجيل'],['email','الايميل']];
function dupPhoneKey(v){
  let p=normPhone(v).replace(/\D/g,'');
  if(p.indexOf('0020')===0) p=p.slice(2);
  if(/^20(1[0125]\d{8})$/.test(p)) p='0'+p.slice(2);
  if(/^1[0125]\d{8}$/.test(p)) p='0'+p;
  return p;
}
function dupFieldKey(field,v){
  if(!String(v||'').trim()) return '';
  if(field==='phone'||field==='wa') return dupPhoneKey(v);
  if(field==='email') return String(v).trim().toLowerCase();
  return searchKey(v);
}
function findDuplicateFields(r,selfId){
  const targetSheet=sheetOf(r);
  const db=getDB().filter(x=>x.id!==selfId&&sheetOf(x)===targetSheet);
  const out=[];
  IDENT_FIELDS.forEach(([field,label])=>{
    const key=dupFieldKey(field,r[field]);
    if(!key) return;
    const records=db.filter(x=>(field==='phone'||field==='wa')
      ? [x.phone,x.wa].some(v=>dupFieldKey(field,v)===key)
      : dupFieldKey(field,x[field])===key);
    if(records.length) out.push({field:field,label:label,value:String(r[field]).trim(),records:records});
  });
  return out;
}
function duplicateWarningText(dups){
  const lines=dups.map(d=>{
    const names=[...new Set(d.records.map(x=>String(x.name||x.phone||'عميل بدون اسم').trim()))].join('، ');
    return '• '+d.label+' «'+d.value+'» مكرر ومكتوب قبل كده عند العميل: '+names;
  });
  return '⚠️ تنبيه: فيه بيانات مكررة ومكتوبة قبل كده:\n'+lines.join('\n');
}
function initDuplicateWarnings(){
  IDENT_FIELDS.forEach(([field])=>{
    const el=$('f_'+field); if(!el) return;
    el.addEventListener('input',()=>el.classList.remove('invalid'));
    el.addEventListener('blur',()=>{
      if(!String(el.value||'').trim()){el.classList.remove('invalid');return;}
      let r; try{r=getForm();}catch(e){return;}
      const d=findDuplicateFields(r,currentId).find(x=>x.field===field);
      el.classList.toggle('invalid',!!d);
      if(d) msg(duplicateWarningText([d]).replace(/\n/g,' — '),'err');
    });
  });
}
initDuplicateWarnings();
function validateRecord(r,selfId){
  if(r.ad===SOCIAL9) return 'اختار «جاهزة التسليم» أو «تسليم 3 سنين» لإسكان اجتماعي 9 (2027) قبل الحفظ';
  if(r.follow==='__INVALID__') return 'تاريخ المتابعة مش صحيح — اكتبه بصيغة DD/MM/YYYY زي 22/12/2026 أو سيبه فاضي';
  r.phone=normPhone(r.phone); r.wa=normPhone(r.wa);
  if(!r.name&&!r.phone) return 'اكتب اسم العميل أو رقم الهاتف على الأقل';
  const bad=[];
  if(r.phone&&!validEGPhone(r.phone)) bad.push('رقم الهاتف ('+r.phone+') مش رقم موبايل مصري صحيح (11 رقم يبدأ بـ 01)');
  if(r.wa&&!validEGPhone(r.wa)) bad.push('رقم الواتس ('+r.wa+') مش رقم موبايل مصري صحيح');
  if(r.email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(r.email)) bad.push('الإيميل شكله مش صحيح');
  if(bad.length&&!confirm(bad.join('\n')+'\n\nتحفظ برضه؟')) return 'cancel';
  const dups=findDuplicateFields(r,selfId);
  if(dups.length){
    const warn=duplicateWarningText(dups);
    msg(warn.replace(/\n/g,' — '),'err');
    if(!confirm(warn+'\n\nتحفظ رغم التكرار؟')) return 'cancel';
  }
  return '';
}
const searchKey=s=>String(s||'').replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).toLowerCase()
  .replace(/[أإآٱ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه').replace(/[ً-ٰٟ]/g,'').replace(/[\s\-()]/g,'');
function matchRecord(r,q){
  if(!q) return true;
  const k=searchKey(q);
  return [r.name,r.phone,r.wa,r.reg,r.city,r.ad,fmtDate(r.follow)].some(v=>searchKey(v).includes(k));
}
function passCell(r){
  if(!r.pass) return '';
  return '<span class="pwcell" id="pw'+r.id+'">••••••</span>'
    +'<button type="button" class="pweye" title="إظهار / إخفاء" onclick="event.stopPropagation();togglePass('+r.id+',this)">👁</button>'
    +'<button type="button" class="pweye" title="نسخ الباسورد" onclick="event.stopPropagation();copyPass('+r.id+')">⧉</button>';
}
function togglePass(id,btn){
  const r=getDB().find(x=>x.id===id), el=$('pw'+id);
  if(!r||!el) return;
  const show=el.textContent.indexOf('•')>=0;
  el.textContent=show?r.pass:'••••••';
  if(show) setTimeout(()=>{if(el.isConnected)el.textContent='••••••';},15000);
}
function copyPass(id){
  const r=getDB().find(x=>x.id===id); if(!r||!r.pass) return;
  const done=()=>msg('تم نسخ الباسورد ✔','ok');
  if(navigator.clipboard&&navigator.clipboard.writeText)
    navigator.clipboard.writeText(r.pass).then(done).catch(()=>copyFallback(r.pass,done));
  else copyFallback(r.pass,done);
}
function copyFallback(t,done){
  const ta=document.createElement('textarea'); ta.value=t; ta.style.position='fixed'; ta.style.opacity='0';
  document.body.appendChild(ta); ta.select();
  try{document.execCommand('copy');done();}catch(e){alert('تعذّر النسخ التلقائي');}
  ta.remove();
}

/* ---------- إضافة ---------- */
async function addCustomer(){
  const r=getForm();
  const verr=validateRecord(r,null);
  if(verr){if(verr!=='cancel')msg(verr,'err');return;}
  const db=getDB();
  r.id=Date.now(); r.fcount=fileList.length; db.push(r); save(DB_KEY,db);
  let note='';
  if(fileList.length){try{await putFiles(r.id,fileList);}catch(e){setCount(r.id,0);note=' (تعذّر حفظ الملفات)';}}
  const mv=' — تم إضافته في شيت '+NAMES[sheetOf(r)];
  resetForm(); msg('تمت إضافة العميل بنجاح ✔'+mv+note,'ok');
}

/* ---------- بحث ---------- */
function searchCustomer(){
  const n=$('f_name').value.trim(), p=$('f_phone').value.trim();
  if(!n&&!p){msg('اكتب اسم العميل أو رقم الهاتف ثم اضغط بحث','err');return;}
  const res=getDB().filter(x=>(n&&searchKey(x.name).includes(searchKey(n)))||(p&&(searchKey(x.phone).includes(searchKey(p))||searchKey(x.wa).includes(searchKey(p))||searchKey(x.reg).includes(searchKey(p)))));
  if(!res.length){currentId=null;msg('لا توجد نتائج','err');return;}
  if(res.length===1){loadRecord(res[0]);return;}
  pickDialog(res);
}
function loadRecord(r){currentId=r.id;setForm(r);fileList=[];updateFileBox();const rid=r.id;getFiles(rid).then(l=>{if(currentId===rid){fileList=l||[];updateFileBox();}}).catch(()=>{});msg('تم العثور على العميل — يمكنك التعديل أو التفريغ','ok');}
function pickDialog(list){
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box"><b>اختر العميل ('+list.length+' نتيجة)</b>'+
   list.map(r=>'<button class="pick" onclick="pickById('+r.id+')">'+esc(r.name)+' — '+esc(r.phone)+' — '+esc(r.city)+'</button>').join('')+'</div></div>';
}
function pickById(id){closeModal();const r=getDB().find(x=>x.id===id);if(r)loadRecord(r);}
function closeModal(){$('modalHost').innerHTML='';}

/* ---------- تعديل ---------- */
function editCustomer(){
  if(currentId===null){msg('ابحث عن العميل الأول (بالاسم أو الهاتف) ثم عدّل البيانات واضغط تعديل','err');return;}
  const db=getDB(), i=db.findIndex(x=>x.id===currentId);
  if(i<0){msg('العميل غير موجود','err');return;}
  const rec=getForm(), verr=validateRecord(rec,currentId);
  if(verr){if(verr!=='cancel')msg(verr,'err');return;}
  db[i]={...rec,id:currentId,fcount:fileList.length}; save(DB_KEY,db);
  putFiles(currentId,fileList).catch(()=>{});
  const mv=' — العميل الآن في شيت '+NAMES[sheetOf(db[i])];
  resetForm(); msg('تم تعديل البيانات بنجاح ✔'+mv,'ok');
}

/* ---------- تفريغ (مسح بيانات العميل) ---------- */
function clearCustomer(){
  let target=null;
  if(currentId!==null) target=getDB().find(x=>x.id===currentId);
  if(!target){
    const n=norm($('f_name').value), p=norm($('f_phone').value);
    if(!n&&!p){msg('اكتب اسم العميل أو رقم الهاتف لمسح بياناته','err');return;}
    const res=getDB().filter(x=>(n&&norm(x.name)===n)||(p&&norm(x.phone)===p));
    if(!res.length){msg('لا يوجد عميل بهذا الاسم أو الرقم','err');return;}
    if(res.length>1){msg('يوجد أكثر من عميل — اضغط بحث واختار العميل المطلوب أولاً','err');return;}
    target=res[0];
  }
  if(!confirm('هل تريد مسح بيانات العميل "'+target.name+'"؟\nتقدر ترجعه من زر "استرداد الحذف" في شاشة بيانات العملاء.')) return;
  trashRows([target]);
  save(DB_KEY,getDB().filter(x=>x.id!==target.id));
  resetForm(); msg('تم مسح بيانات العميل','ok');
}

/* ---------- جدول الشيتات الثمانية ---------- */
function paidNum(v){
  const t=(v||'').toString().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[٬،,]/g,'').replace('٫','.');
  const m=t.match(/\d+(\.\d+)?/);
  return m?parseFloat(m[0]):0;
}
function setSheet(n){curSheet=n;$('dFilter').value='';renderTable();}
function renderTable(){
  const q=norm($('dFilter').value);
  const all=getDB(), cnt={}; SHEET_ORDER.forEach(i=>cnt[i]=0); all.forEach(r=>cnt[sheetOf(r)]++);
  SHEET_ORDER.forEach(i=>{const el=$('tab'+i); if(!el)return; el.textContent=NAMES[i]+' ('+cnt[i]+')'; el.classList.toggle('on',curSheet===i);});
  const activeTab=$('tab'+curSheet); if(activeTab&&activeTab.scrollIntoView)activeTab.scrollIntoView({block:'nearest',inline:'nearest'});
  const cs=cols(), fileCol=true;
  $('theadRow').innerHTML='<th>م</th>'+cs.map(f=>'<th>'+COL_LBL[f]+'</th>').join('')+(fileCol?'<th>الملف</th>':'');
  const list=dataList().filter(r=>matchRecord(r,$('dFilter').value));
  $('tbody').innerHTML=list.map((r,i)=>'<tr onclick="openFromTable('+r.id+')"><td>'+(i+1)+'</td><td class=\"nm\">'+esc(r.name)+'</td>'+
    cs.slice(1).map(f=>'<td'+((f==='email'||f==='follow')?' class="em"':f==='reason'?' class="rs"':'')+'>'+((f==='wa'&&r[f])?'<a class="wa-link" href="#" data-wa="'+esc(r[f])+'" onclick="event.stopPropagation();openWA(this.dataset.wa);return false" title="فتح محادثة واتساب">'+esc(r[f])+'</a>':(f==='pass'?passCell(r):esc(cellVal(r,f))))+'</td>').join('')+(fileCol?'<td class="fc'+(r.fcount?' has':'')+'" onclick="event.stopPropagation();openRowFiles('+r.id+')" title="فتح ملفات العميل">'+(r.fcount?'📎 الملف ('+r.fcount+')':'الملف')+'</td>':'')+'</tr>').join('');
  const total=list.reduce((a,r)=>a+paidNum(r.paid),0);
  const totTxt=total.toLocaleString('en-US',{maximumFractionDigits:2});
  const certTotal=list.reduce((a,r)=>a+paidNum(r.cert),0);
  const certTxt=certTotal.toLocaleString('en-US',{maximumFractionDigits:2});
  const pi=cs.indexOf('paid'), ci=cs.indexOf('cert'); let rest=cs.length-pi-1-(ci>=0?1:0)+(fileCol?1:0);
  $('tfoot').innerHTML='<tr><td colspan="'+(1+pi)+'">الإجمالي</td><td>'+totTxt+'</td>'+(ci>=0?'<td>'+certTxt+'</td>':'')+(rest>0?'<td colspan="'+rest+'"></td>':'')+'</tr>';
  const tc=getTrash().length, rb=$('btnRestore');
  rb.textContent=tc?'استرداد الحذف ('+tc+')':'استرداد الحذف'; rb.style.opacity=tc?1:.55;
  $('bookBar').style.display=''; refreshBookBox();
  refreshSiteBox();
  $('dCount').textContent=sheetName()+' — عدد العملاء: '+list.length+'  —  إجمالي الدفع: '+totTxt+'  —  إجمالي الشهادة: '+certTxt;
}
function openFromTable(id){const r=getDB().find(x=>x.id===id);showEntry();if(r)loadRecord(r);}

/* ---------- سلة المحذوفات (حذف الجميع / استرداد الحذف) ---------- */
const TRASH_KEY='cust_trash_v1';
const getTrash=()=>load(TRASH_KEY)||[];
function trashRows(rows){
  if(!rows.length) return;
  const t=getTrash(), have=new Set(t.map(x=>x.id));
  rows.forEach(r=>{if(!have.has(r.id)) t.push(r);});
  save(TRASH_KEY,t);
}
function deleteAll(){
  const db=dataList();
  if(!db.length){alert('لا توجد بيانات للحذف');return;}
  if(!confirm('هل تريد حذف جميع العملاء في شيت "'+sheetName()+'" ('+db.length+')؟\nتقدر ترجعهم بزر "استرداد الحذف".')) return;
  trashRows(db); save(DB_KEY,getDB().filter(r=>sheetOf(r)!==curSheet)); currentId=null; renderTable();
}
function restoreDeleted(){
  const t=getTrash();
  if(!t.length){alert('لا يوجد شيء لاسترداده');return;}
  const th='<th style="padding:7px">استرداد</th><th style="padding:7px">م</th>'+cols().map(f=>'<th style="padding:7px;white-space:nowrap">'+COL_LBL[f]+'</th>').join('');
  const body=t.map((r,i)=>'<tr style="cursor:pointer" onclick="rsRow(event,this)"><td><input type="checkbox" class="rscb" value="'+r.id+'" onchange="rsCount()" style="width:20px;height:20px;cursor:pointer"></td><td>'+(i+1)+'</td>'+
    cols().map(f=>'<td style="white-space:nowrap'+(f==='name'?';text-align:right;padding-right:14px;font-weight:700':'')+'">'+(f==='pass'?(r[f]?'••••••':''):esc(cellVal(r,f)))+'</td>').join('')+'</tr>').join('');
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(940px,95vw)">'+
    '<b style="font-size:18px">استرداد المحذوفات ('+t.length+')</b>'+
    '<div style="margin:6px 0;color:#456;font-size:14px">علّم على العملاء اللي عايز ترجعهم بس (أو اضغط على الصف).</div>'+
    '<div style="margin-bottom:8px"><button class="link" style="margin:0 0 0 14px" onclick="rsAll()">تحديد الكل</button><button class="link" style="margin:0" onclick="rsNone()">إلغاء التحديد</button></div>'+
    '<div style="overflow:auto;max-height:52vh;border:1px solid #8aa"><table style="font-size:14px"><thead><tr>'+th+'</tr></thead><tbody>'+body+'</tbody></table></div>'+
    '<div style="display:flex;gap:10px;justify-content:center;margin-top:14px"><button id="rsOk" class="btn b-green" style="width:auto;padding:8px 26px;font-size:17px;opacity:.5" disabled onclick="confirmRestore()">استرداد المحدد</button>'+
    '<button id="rsDel" class="btn b-red" style="width:auto;padding:8px 26px;font-size:17px;opacity:.5" disabled onclick="purgeSelected()">حذف نهائي</button>'+
    '<button class="btn b-black" style="width:auto;padding:8px 26px;font-size:17px" onclick="closeModal()">إلغاء</button></div></div></div>';
}
function rsCount(){const n=document.querySelectorAll('.rscb:checked').length,b=$('rsOk'),d=$('rsDel');b.disabled=!n;b.style.opacity=n?1:.5;b.textContent=n?'استرداد المحدد ('+n+')':'استرداد المحدد';d.disabled=!n;d.style.opacity=n?1:.5;d.textContent=n?'حذف نهائي ('+n+')':'حذف نهائي';}
function rsRow(e,tr){if(e.target.tagName==='INPUT')return;const cb=tr.querySelector('.rscb');cb.checked=!cb.checked;rsCount();}
function rsAll(){document.querySelectorAll('.rscb').forEach(c=>c.checked=true);rsCount();}
function rsNone(){document.querySelectorAll('.rscb').forEach(c=>c.checked=false);rsCount();}
function purgeSelected(){
  const sel=new Set([...document.querySelectorAll('.rscb:checked')].map(c=>+c.value));
  if(!sel.size) return;
  if(!confirm('هل تريد الحذف النهائي لـ '+sel.size+' عميل؟\nلا يمكن الرجوع عن هذا الإجراء، وسيتم حذف ملفات العملاء أيضًا.')) return;
  const left=getTrash().filter(r=>!sel.has(r.id));
  if(left.length) save(TRASH_KEY,left); else delKey(TRASH_KEY);
  [...sel].forEach(id=>{delFiles(id).catch(()=>{});});
  renderTable();
  if(left.length) restoreDeleted(); else closeModal();
}
function confirmRestore(){
  const sel=new Set([...document.querySelectorAll('.rscb:checked')].map(c=>+c.value));
  if(!sel.size) return;
  const t=getTrash(), db=getDB(), have=new Set(db.map(x=>x.id));
  t.filter(r=>sel.has(r.id)).forEach(r=>{if(!have.has(r.id)) db.push(r);});
  db.sort(byName);
  save(DB_KEY,db);
  const left=t.filter(r=>!sel.has(r.id));
  if(left.length) save(TRASH_KEY,left); else delKey(TRASH_KEY);
  closeModal(); renderTable();
  Promise.all([...sel].map(id=>getFiles(id).then(l=>[id,l?l.length:0]).catch(()=>null))).then(res=>{
    const d=getDB(), m=new Map(d.map(r=>[r.id,r]));
    res.forEach(x=>{if(!x)return; const r=m.get(x[0]); if(r) r.fcount=x[1];});
    save(DB_KEY,d); renderTable();
  });
}

/* ---------- الطباعة (تحديد الصفوف والأعمدة) ---------- */
function viewList(){return dataList().filter(r=>matchRecord(r,$('dFilter').value));}
function openPrint(){
  const list=viewList();
  if(!list.length){alert('لا توجد بيانات للطباعة');return;}
  const cs=cols().filter(f=>f!=='paid'&&f!=='cert');
  const colChecks=cs.map(f=>'<label class="pchip"><input type="checkbox" class="pc-col" value="'+f+'"'+(f==='pass'?'':' checked')+' onchange="printCount()">'+COL_LBL[f]+'</label>').join('');
  const body=list.map((r,i)=>'<tr class="pr-tr" onpointerdown="prDown(event,this)" onpointerover="prOver(event,this)"><td><input type="checkbox" class="pc-row" value="'+r.id+'" onchange="printCount()" style="width:17px;height:17px;cursor:pointer"></td><td>'+(i+1)+'</td><td style="text-align:right;padding-right:12px">'+esc(r.name)+'</td><td>'+esc(r.phone)+'</td><td>'+esc(r.city)+'</td></tr>').join('');
  const filt=$('dFilter').value.trim()?' (حسب البحث الحالي)':'';
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(760px,95vw);max-height:90vh">'+
    '<b style="font-size:19px;color:var(--navy)">🖨️ طباعة — '+esc(sheetName())+'</b>'+
    '<div class="psec">1) الصفوف اللي هتتطبع'+filt+'</div>'+
    '<div style="margin-bottom:6px;font-size:14px;color:#345">اضغط على الصف أو اسحب بالماوس على الصفوف اللي عايز تطبعها بس — مفيش حاجة متحددة من الأول. <button class="link" style="margin:0 10px" onclick="prAll(true)">تحديد الكل</button><button class="link" style="margin:0" onclick="prAll(false)">إلغاء التحديد</button></div>'+
    '<div style="overflow:auto;max-height:28vh;border:1px solid var(--line)"><table id="prTable" style="font-size:14px"><thead><tr><th style="padding:6px"></th><th style="padding:6px">م</th><th style="padding:6px">اسم العميل</th><th style="padding:6px">رقم الهاتف</th><th style="padding:6px">المحافظة</th></tr></thead><tbody>'+body+'</tbody></table></div>'+
    '<div class="psec">2) الأعمدة اللي هتتطبع</div><div>'+colChecks+'</div>'+
    '<div class="psec">3) الصفحة</div><div style="font-size:15px;color:#345">الطباعة <b>طولي A4</b> فقط، وهتظهر لك <b>معاينة</b> للي هيتطبع قبل ما تطبع.</div>'+
    '<div id="pcSum" class="msg" style="margin-top:10px"></div>'+
    '<div style="display:flex;gap:10px;justify-content:center;margin-top:8px"><button id="pcOk" class="btn b-blue" style="width:auto;padding:8px 28px;font-size:17px" onclick="doPrint()">👁️ معاينة الطباعة</button>'+
    '<button class="btn b-black" style="width:auto;padding:8px 28px;font-size:17px" onclick="closeModal()">إلغاء</button></div></div></div>';
  printCount();
}
let prDrag=null;
document.addEventListener('pointerup',()=>{prDrag=null;});
document.addEventListener('pointercancel',()=>{prDrag=null;});
function prSet(tr,v){const cb=tr.querySelector('.pc-row');if(cb.checked!==v){cb.checked=v;}tr.classList.toggle('pr-sel',cb.checked);}
function prDown(e,tr){
  if(e.target.tagName==='INPUT')return;
  if(e.pointerType==='mouse'&&e.button!==0)return;
  const cb=tr.querySelector('.pc-row'), v=!cb.checked;
  prDrag={value:v}; prSet(tr,v); printCount();
  e.preventDefault();
}
function prOver(e,tr){
  if(!prDrag)return;
  if(e.pointerType==='mouse'&&!(e.buttons&1)){prDrag=null;return;}
  prSet(tr,prDrag.value); printCount();
}
function prRow(e,tr){if(e.target.tagName==='INPUT')return;const cb=tr.querySelector('.pc-row');prSet(tr,!cb.checked);printCount();}
function prAll(v){document.querySelectorAll('.pc-row').forEach(c=>{c.checked=v;const tr=c.closest('tr');if(tr)tr.classList.toggle('pr-sel',v);});printCount();}
function printCount(){
  document.querySelectorAll('.pc-row').forEach(c=>{const tr=c.closest('tr');if(tr)tr.classList.toggle('pr-sel',c.checked);});
  const r=document.querySelectorAll('.pc-row:checked').length, c=document.querySelectorAll('.pc-col:checked').length, b=$('pcOk');
  if($('pcSum'))$('pcSum').textContent=r?('تم تحديد '+r+' عميل للطباعة × '+c+' عمود'):'لسه ما حددتش أي عميل — حدد بالماوس الصفوف اللي عايز تطبعها';
  if(b){b.disabled=!(r&&c); b.style.opacity=(r&&c)?1:.5;}
}
function doPrint(){
  const ids=new Set([...document.querySelectorAll('.pc-row:checked')].map(c=>+c.value));
  const fs=[...document.querySelectorAll('.pc-col:checked')].map(c=>c.value);
  if(!ids.size){alert('حدد الأول بالماوس الصفوف اللي عايز تطبعها');return;}
  if(!fs.length){alert('حدد عمود واحد على الأقل للطباعة');return;}
  const rows=viewList().filter(r=>ids.has(r.id));
  const num=false, head=true, tot=false;
  const land=false; /* الطباعة طولي فقط */
  closeModal();
  const fmt=v=>v.toLocaleString('en-US',{maximumFractionDigits:2});
  const th=(num?'<th>م</th>':'')+fs.map(f=>'<th>'+COL_LBL[f]+'</th>').join('');
  const tb=rows.map((r,i)=>'<tr>'+(num?'<td>'+(i+1)+'</td>':'')+fs.map(f=>'<td'+(f==='name'?' class="pn"':(f==='email'||f==='follow')?' class="pe"':'')+'>'+esc(cellVal(r,f))+'</td>').join('')+'</tr>').join('');
  let foot='';
  if(tot&&(fs.includes('paid')||fs.includes('cert'))){
    const tp=rows.reduce((a,r)=>a+paidNum(r.paid),0), tc=rows.reduce((a,r)=>a+paidNum(r.cert),0);
    const labelAt=fs.findIndex(f=>f!=='paid'&&f!=='cert');
    foot='<tfoot><tr>'+(num?'<td></td>':'')+fs.map((f,i)=>'<td>'+(f==='paid'?fmt(tp):f==='cert'?fmt(tc):(i===labelAt?'الإجمالي':''))+'</td>').join('')+'</tr></tfoot>';
  }
  const now=new Date(), dt=now.toLocaleDateString('en-GB')+'  —  '+(()=>{let h=now.getHours(),m=String(now.getMinutes()).padStart(2,'0'),ap=h>=12?'م':'ص';h=h%12||12;return h+':'+m+' '+ap;})();
  const hdr='<div class="ph" style="justify-content:space-between;align-items:flex-start;border-bottom:3px solid #f6b80f;padding-bottom:8px"><div style="display:flex;flex-direction:column;align-items:center;width:200px"><div class="logo ph-logo" style="width:200px"></div><div style="font-size:18px;font-weight:800;color:#0b1a52;direction:ltr;letter-spacing:1px;margin-top:2px">01063665180</div></div><div style="flex:1;text-align:center;padding-top:34px"><div style="font-size:24px;font-weight:800;color:#0b1a52">بيانات العملاء</div><div style="font-size:16px;font-weight:700;color:#444;margin-top:4px">'+esc(sheetName())+'</div></div><div style="width:200px;align-self:stretch;display:flex;flex-direction:column;align-items:flex-end;justify-content:space-between"><div style="display:flex;flex-direction:column;align-items:center;width:80px"><div class="logo" style="width:80px"></div><div style="font-size:11px;font-weight:800;color:#0b1a52;direction:ltr;letter-spacing:.5px;margin-top:2px;white-space:nowrap">01063665180</div></div><div style="font-size:18px;font-weight:800;color:#0b1a52;direction:rtl;text-align:left;white-space:nowrap;line-height:normal;margin-top:2px">'+dt+'</div></div></div>';
  $('printArea').innerHTML=hdr+'<table><thead><tr>'+th+'</tr></thead><tbody>'+tb+'</tbody>'+foot+'</table>';
  const css=document.querySelector('style').textContent.match(/@media print\{[\s\S]*?\n  \}\n/)[0];
  const doc='<!doctype html><html dir="rtl" lang="ar"><head><meta charset="utf-8"><title>طباعة</title></head><body><div class="logo wm"></div><div id="printArea" style="display:block">'+$('printArea').innerHTML+'</div></body></html>';
  $('printArea').innerHTML='';
  window.__pdoc=doc; window.__pland=false;
  const pv=document.createElement('div'); pv.className='prev'; pv.id='prevBox';
  pv.innerHTML='<div class="pbar"><button class="btn b-gold" onclick="runPrint()">🖨️ طباعة</button><span>معاينة قبل الطباعة (طولي A4) — '+rows.length+' عميل × '+fs.length+' عمود</span><button class="btn b-black" onclick="closePrev()">إلغاء / رجوع</button></div><div class="pscroll"><iframe id="prevFrame" title="معاينة الطباعة" style="width:794px;height:1123px"></iframe></div>';
  document.body.appendChild(pv);
  $('prevFrame').srcdoc=doc;
}
function closePrev(){const x=$('prevBox');if(x)x.remove();}
function runPrint(){
  const doc=window.__pdoc;
  const auto=doc.replace('</body>','<script>window.onload=function(){setTimeout(function(){window.focus();window.print();},500)};<\/script></body>');
  let w=null; try{w=window.open('','_blank');}catch(e){}
  if(w){ w.document.open(); w.document.write(auto); w.document.close(); return; }
  try{ const f=$('prevFrame'); f.contentWindow.focus(); f.contentWindow.print(); return; }catch(e){}
  const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([auto],{type:'text/html'})); a.download='print.html'; document.body.appendChild(a); a.click(); a.remove();
  alert('المتصفح منع الطباعة المباشرة. تم تنزيل ملف print.html — افتحه وهيطبع تلقائي (أو اضغط Ctrl+P).');
}
document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&(e.key==='p'||e.key==='P')){
    e.preventDefault();
    if(!$('dataScreen').classList.contains('hidden')) openPrint();
  }
});

/* ---------- تصدير ---------- */
function exportAsk(kind){
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(460px,92vw);text-align:center">'
   +'<b style="font-size:18px;color:var(--navy)">تصدير '+(kind==='csv'?'Excel':'Word')+' — '+esc(sheetName())+'</b>'
   +'<div style="margin:10px 0;color:#345;font-size:15px;line-height:1.9">الملف المصدَّر <b>مش مشفر</b>. الأفضل تصدّره من غير باسوردات العملاء، خصوصاً لو هتبعته لحد.</div>'
   +'<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap">'
   +'<button class="btn b-green" style="width:auto;font-size:16px;padding:8px 20px" onclick="closeModal();'+(kind==='csv'?'exportCSV(false)':'exportWord(false)')+'">تصدير من غير الباسورد</button>'
   +'<button class="btn b-red" style="width:auto;font-size:16px;padding:8px 20px" onclick="if(confirm(\'الملف هيحتوي باسوردات العملاء مكشوفة. متأكد؟\')){closeModal();'+(kind==='csv'?'exportCSV(true)':'exportWord(true)')+'}">مع الباسورد</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 20px" onclick="closeModal()">إلغاء</button></div></div></div>';
}
const exportCols=withPass=>cols().filter(f=>withPass||f!=='pass');
function exportCSV(withPass){
  const cs=exportCols(withPass);
  const head=cs.map(f=>COL_LBL[f]);
  const rows=dataList().map(r=>cs.map(f=>{let v=String(cellVal(r,f)||'');if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';}).join(','));
  const blob=new Blob(['\ufeff'+head.join(',')+'\n'+rows.join('\n')],{type:'text/csv;charset=utf-8'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=(EXPORT_FILES[curSheet]||'customers')+'.csv';a.click();
}

/* ---------- تصدير Word ---------- */
function exportWord(withPass){
  const cs=exportCols(withPass), list=dataList();
  const th='<th>م</th>'+cs.map(f=>'<th>'+COL_LBL[f]+'</th>').join('');
  const body=list.map((r,i)=>'<tr><td>'+(i+1)+'</td>'+cs.map(f=>'<td'+(f==='name'?' class="pn"':'')+'>'+esc(cellVal(r,f))+'</td>').join('')+'</tr>').join('');
  const sum=f=>list.reduce((a,r)=>a+paidNum(r[f]),0).toLocaleString('en-US',{maximumFractionDigits:2});
  const foot='<tr class="tot"><td></td>'+cs.map((f,i)=>'<td>'+(i===0?'الإجمالي':(f==='paid'||f==='cert')?sum(f):'')+'</td>').join('')+'</tr>';
  const html='<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word" xmlns="http://www.w3.org/TR/REC-html40"><head><meta charset="utf-8"><title>'+esc(sheetName())+'</title>'+
    '</head>'+
    '<body dir="rtl"><h2 style="text-align:center;color:#0b1a52">المهندس لخدمات الاسكان — '+esc(sheetName())+'</h2>'+
    '<p style="text-align:center">عدد العملاء: '+list.length+'</p>'+
    '<table><thead><tr>'+th+'</tr></thead><tbody>'+body+foot+'</tbody></table></body></html>';
  const blob=new Blob(['\ufeff'+html],{type:'application/msword;charset=utf-8'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download=(EXPORT_FILES[curSheet]||'customers')+'.doc';a.click();
}

/* ---------- عناوين الأعمدة ---------- */
const COL_LBL={name:'اسم العميل',ad:'نوع الإعلان',city:'المحافظة',follow:'تاريخ المتابعة',paid:'الدفع',cert:'الشهادة',phone:'رقم الهاتف',wa:'رقم الواتس',reg:'رقم التسجيل',pass:'الباسورد',email:'الايميل',reason:'السبب'};

/* ---------- استيراد من Excel / CSV ---------- */
const IMPORT_SYN={
  name:['اسم العميل','الاسم','اسم'],
  ad:['نوع الإعلان','نوع الاعلان'],
  city:['المحافظة','المدينة / المحافظة','المدينة'],
  paid:['الدفع','المدفوع / الشهادة','المدفوع'],
  cert:['الشهادة'],
  phone:['رقم الهاتف','الهاتف','رقم التليفون','التليفون','الموبايل'],
  wa:['رقم الواتس','الواتس','واتس','رقم الواتساب','الواتساب'],
  reg:['رقم التسجيل','التسجيل'],
  pass:['الباسورد','كلمة السر','باسورد'],
  email:['الايميل','الإيميل','البريد الالكتروني','email','e-mail'],
  reason:['السبب','سبب'],
  follow:['تاريخ المتابعة','المتابعة']
};
const nk=s=>(s==null?'':String(s)).trim().toLowerCase().replace(/[\s‏‎]/g,'').replace(/[أإآ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه').replace(/[ً-ْ]/g,'');
function decodeBuf(buf){
  try{return new TextDecoder('utf-8',{fatal:true}).decode(buf);}
  catch(e){return new TextDecoder('windows-1256').decode(buf);}
}
function parseCSV(text){
  text=text.replace(/^﻿/,'');
  const first=text.split(/\r?\n/)[0]||'';
  const delim=[',',';','\t'].map(d=>[d,first.split(d).length]).sort((a,b)=>b[1]-a[1])[0][0];
  const rows=[];let row=[],cur='',q=false;
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(q){ if(c==='"'){ if(text[i+1]==='"'){cur+='"';i++;} else q=false; } else cur+=c; }
    else if(c==='"') q=true;
    else if(c===delim){row.push(cur);cur='';}
    else if(c==='\n'||c==='\r'){ if(c==='\r'&&text[i+1]==='\n') i++; row.push(cur);cur='';rows.push(row);row=[]; }
    else cur+=c;
  }
  if(cur!==''||row.length){row.push(cur);rows.push(row);}
  return rows;
}

/* ---- قراءة ملفات xlsx مباشرة (بدون إنترنت) ---- */
async function inflateRaw(bytes){
  const ds=new DecompressionStream('deflate-raw');
  const w=ds.writable.getWriter(); w.write(bytes); w.close();
  return new Uint8Array(await new Response(ds.readable).arrayBuffer());
}
async function unzip(buf){
  const dv=new DataView(buf), u8=new Uint8Array(buf), files={}, dec=new TextDecoder();
  let e=u8.length-22; while(e>=0&&dv.getUint32(e,true)!==0x06054b50) e--;
  if(e<0) throw new Error('zip');
  const n=dv.getUint16(e+10,true); let p=dv.getUint32(e+16,true);
  for(let i=0;i<n;i++){
    if(dv.getUint32(p,true)!==0x02014b50) break;
    const method=dv.getUint16(p+10,true), csize=dv.getUint32(p+20,true);
    const nl=dv.getUint16(p+28,true), el=dv.getUint16(p+30,true), cl=dv.getUint16(p+32,true), lo=dv.getUint32(p+42,true);
    files[dec.decode(u8.subarray(p+46,p+46+nl))]={method,csize,lo};
    p+=46+nl+el+cl;
  }
  return {async read(name){
    const f=files[name]; if(!f) return null;
    const ln=dv.getUint16(f.lo+26,true), le=dv.getUint16(f.lo+28,true);
    const s=f.lo+30+ln+le, data=u8.subarray(s,s+f.csize);
    return dec.decode(f.method===0?data:await inflateRaw(data));
  }};
}
async function readXlsx(buf){
  const z=await unzip(buf);
  const xml=async n=>{const t=await z.read(n);return t?new DOMParser().parseFromString(t,'application/xml'):null;};
  const shared=[], ss=await xml('xl/sharedStrings.xml');
  if(ss) for(const si of ss.getElementsByTagName('si')){
    let t=''; for(const x of si.getElementsByTagName('t')) if(x.parentNode.nodeName!=='rPh') t+=x.textContent;
    shared.push(t);
  }
  let path='xl/worksheets/sheet1.xml';
  try{
    const wb=await xml('xl/workbook.xml'), rel=await xml('xl/_rels/workbook.xml.rels');
    const sh=wb.getElementsByTagName('sheet')[0];
    const rid=sh.getAttributeNS('http://schemas.openxmlformats.org/officeDocument/2006/relationships','id')||sh.getAttribute('r:id');
    for(const r of rel.getElementsByTagName('Relationship')) if(r.getAttribute('Id')===rid){
      const t=r.getAttribute('Target').replace(/^\//,''); path=t.startsWith('xl/')?t:'xl/'+t;
    }
  }catch(e){}
  const sx=await xml(path); if(!sx) throw new Error('sheet');
  const rows=[];
  for(const row of sx.getElementsByTagName('row')){
    const arr=[]; let ci=0;
    for(const c of row.getElementsByTagName('c')){
      const ref=c.getAttribute('r'), m=ref&&ref.match(/^([A-Z]+)/);
      if(m){ let n=0; for(const ch of m[1]) n=n*26+ch.charCodeAt(0)-64; ci=n-1; }
      const t=c.getAttribute('t'), v=c.getElementsByTagName('v')[0]; let val='';
      if(t==='inlineStr'){ for(const x of c.getElementsByTagName('t')) val+=x.textContent; }
      else if(v){
        val=v.textContent;
        if(t==='s') val=shared[+val]||'';
        else if(t==='b') val=val==='1'?'TRUE':'FALSE';
        else if((!t||t==='n')&&/e/i.test(val)&&isFinite(val)) val=Number(val).toLocaleString('en-US',{useGrouping:false,maximumFractionDigits:6});
      }
      arr[ci]=val; ci++;
    }
    rows.push(Array.from(arr,x=>x==null?'':x));
  }
  return rows;
}
async function importFile(e){
  const f=e.target.files[0]; e.target.value=''; if(!f) return;
  let rows;
  try{
    const buf=await f.arrayBuffer();
    if(/\.(xlsx|xlsm)$/i.test(f.name)){
      try{rows=await readXlsx(buf);}
      catch(err){alert('تعذّر قراءة ملف Excel.\nافتحه في Excel واحفظه بصيغة xlsx أو CSV ثم استورده.');return;}
    } else if(/\.xls$/i.test(f.name)){
      alert('صيغة xls القديمة غير مدعومة.\nافتح الملف في Excel واحفظه بصيغة xlsx أو CSV ثم استورده.');return;
    } else rows=parseCSV(decodeBuf(buf));
  }catch(err){alert('تعذّر قراءة الملف');return;}
  importRows(rows);
}
function importRows(rows){
  rows=rows.filter(r=>r.some(c=>String(c==null?'':c).trim()!==''));
  if(!rows.length){alert('الملف فاضي');return;}

  // ربط الأعمدة بأسماء العناوين (مطابقة تامة ثم جزئية)
  const h0=rows[0].map(nk), map={}, used=new Set();
  FIELDS.forEach(k=>{
    const syn=(IMPORT_SYN[k]||[]).map(nk);
    const i=h0.findIndex((h,idx)=>h&&!used.has(idx)&&syn.includes(h));
    if(i>=0){map[k]=i;used.add(i);}
  });
  FIELDS.forEach(k=>{
    if(map[k]!==undefined) return;
    const syn=(IMPORT_SYN[k]||[]).map(nk);
    const i=h0.findIndex((h,idx)=>h&&!used.has(idx)&&syn.some(s=>s.length>=4&&h.includes(s)));
    if(i>=0){map[k]=i;used.add(i);}
  });
  let data;
  if(Object.keys(map).length>=2) data=rows.slice(1);
  else {
    // مفيش عناوين مفهومة: نفس ترتيب الشيت، ويُتجاهل عمود الترقيم (#) لو موجود
    const off=(['#','م','مسلسل'].includes(h0[0])||(/^\d{1,4}$/.test(h0[0])&&rows[0].length>cols().length))?1:0;
    cols().forEach((k,i)=>map[k]=i+off);   /* نفس ترتيب أعمدة الشيت المفتوح */
    const hasHeader=!rows[0].some(c=>/\d{6,}/.test(String(c)));
    data=hasHeader?rows.slice(1):rows;
  }

  const db=getDB(); const base=Date.now(); let added=0, skipped=0;
  /* Duplicate-skip is scoped per target sheet, like the duplicate
     warning: the same phone/reg may exist in a different sheet. */
  const seenBySheet={};
  const seenFor=sh=>{
    if(!seenBySheet[sh]){
      const rows=db.filter(x=>sheetOf(x)===sh);
      seenBySheet[sh]={
        phone:new Set(rows.map(x=>normPhone(x.phone)).filter(Boolean)),
        reg:new Set(rows.map(x=>String(x.reg||'').trim()).filter(Boolean)),
      };
    }
    return seenBySheet[sh];
  };
  const prepared=[];
  data.forEach(r=>{
    const o={};
    FIELDS.forEach(k=>{const i=map[k]; o[k]=i===undefined?'':String(r[i]==null?'':r[i]).trim();});
    ['phone','wa'].forEach(k=>{ o[k]=normPhone(o[k]); });
    o.follow=parseDate(o.follow);
    /* التوجيه التلقائي حسب نوع الإعلان: قيمة مصنّفة صريحة (أي اسم من
       أسماء الشيتات الثمانية أو قيمة قديمة معروفة) تروح شيتها مهما كان
       الشيت المفتوح، والفاضي أو غير المصنّف ياخد نوع إعلان الشيت
       المفتوح دلوقتي. الإيميل والسبب بيتحفظوا في السجل دايماً ولو
       مش ظاهرين كأعمدة. */
    const adNorm=nk(o.ad);
    const classified=[SOCIAL7,SOCIAL9,GRIEV,RENT,RENT_OLD,ALT,MIDDLE,MASKAN6,MASKAN,GRV]
      .some(v=>nk(v)===adNorm)||adNorm.includes('تظلمات')||!!social9SubOf(o.ad);
    if(classified){
      const target=sheetOf(o);
      if(target===2) o.ad=RENT;       /* normalize legacy rent label */
      else if(target===3) o.ad=GRIEV; /* normalize legacy grievance label */
      else if(target!==1) o.ad=NAMES[target];
      /* sheet 1 keeps legacy + composite social9 values as-is */
    } else {
      o.ad=NAMES[curSheet];
    }
    if(!o.name&&!o.phone){skipped++;return;}
    const seen=seenFor(sheetOf(o));
    if((o.phone&&seen.phone.has(o.phone))||(o.reg&&seen.reg.has(o.reg.trim()))){skipped++;return;}
    if(o.phone)seen.phone.add(o.phone); if(o.reg)seen.reg.add(o.reg.trim());
    prepared.push(o);
  });
  if(!prepared.length){alert('مفيش صفوف جديدة للاستيراد'+(skipped?' — تم تخطي '+skipped+' صف مكرر أو فاضي':''));return;}
  if(!confirm('سيتم إضافة '+prepared.length+' عميل جديد، وكل عميل هيروح الشيت بتاع نوع الإعلان بتاعه تلقائياً (واللي من غير نوع إعلان مصنّف هيروح شيت "'+sheetName()+'" المفتوح)'+(skipped?'\nوتم تخطي '+skipped+' صف مكرر أو فاضي':'')+'.\nالبيانات الموجودة مش هتتأثر. متابعة؟')) return;
  prepared.forEach(o=>{o.id=base+added; o.fcount=0; db.push(o); added++;});
  save(DB_KEY,db); renderTable();
  alert('تم استيراد '+added+' عميل، واتوزعوا تلقائياً على الشيتات حسب نوع الإعلان'+(skipped?'\nوتم تخطي '+skipped+' صف مكرر أو فاضي':''));
}

/* ---------- استرداد Word (استيراد جدول من ملف Word) ---------- */
async function readWordRows(buf){
  const u8=new Uint8Array(buf);
  let rows;
  if(u8[0]===0x50&&u8[1]===0x4B){
    const z=await unzip(buf), x=await z.read('word/document.xml');
    if(!x) throw new Error('docx');
    const W='http://schemas.openxmlformats.org/wordprocessingml/2006/main';
    const doc=new DOMParser().parseFromString(x,'application/xml');
    const tbl=doc.getElementsByTagNameNS(W,'tbl')[0];
    if(!tbl) throw new Error('notable');
    rows=[...tbl.getElementsByTagNameNS(W,'tr')].map(tr=>[...tr.getElementsByTagNameNS(W,'tc')].map(tc=>
      [...tc.getElementsByTagNameNS(W,'p')].map(p=>[...p.getElementsByTagNameNS(W,'t')].map(n=>n.textContent).join('')).join(' ').trim()));
  } else {
    const d=new DOMParser().parseFromString(decodeBuf(buf),'text/html');
    const tb=d.querySelector('table');
    if(!tb) throw new Error('notable');
    rows=[...tb.querySelectorAll('tr')].map(tr=>[...tr.children].filter(c=>/^t[dh]$/i.test(c.tagName)).map(c=>c.textContent.replace(/\s+/g,' ').trim()));
  }
  return rows.filter(r=>!r.some(c=>nk(c)==='الاجمالي'));
}
async function importWord(e){
  const f=e.target.files[0]; e.target.value=''; if(!f) return;
  let rows;
  try{ rows=await readWordRows(await f.arrayBuffer()); }
  catch(err){ alert('تعذّر قراءة ملف Word.\nلازم الملف يكون فيه جدول بيانات (زي اللي بيطلع من زر تصدير Word).'); return; }
  importRows(rows);
}

/* ---------- ملفات العميل (IndexedDB) ---------- */
let idbP;
function idb(){return PORT.ready.then(idb0);}
function idb0(){
  if(!idbP) idbP=new Promise((res,rej)=>{
    const q=indexedDB.open(DBN,1);
    q.onupgradeneeded=()=>q.result.createObjectStore('f');
    q.onsuccess=()=>res(q.result); q.onerror=()=>rej(q.error);
  });
  return idbP;
}
/* ملفات مشفرة بالمفتاح الرئيسي داخل IndexedDB */
async function encFileItem(f){
  const buf=new Uint8Array(await f.blob.arrayBuffer());
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},MKKEY,buf);
  return {name:f.name,path:f.path||f.name,type:f.blob.type||'',enc:1,iv:b64e(iv),data:ct};
}
async function decFileItem(it){
  if(it&&it.enc){
    const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(it.iv)},MKKEY,it.data);
    return {name:it.name,path:it.path||it.name,blob:new Blob([pt],{type:it.type||''})};
  }
  return it; /* ملف قديم مكشوف — هيتشفر عند أول حفظ */
}
async function rawAllFiles(){
  const d=await idb();
  return new Promise((res,rej)=>{
    const out=[],q=d.transaction('f').objectStore('f').openCursor();
    q.onsuccess=()=>{const c=q.result;if(c){out.push({key:c.key,value:c.value});c.continue();}else res(out);};
    q.onerror=()=>rej(q.error);
  });
}
async function importPlainFiles(files){
  /* files: [{id,list:[{name,path,type,data(b64)}]}] — استبدال كامل مشفر */
  const d=await idb();
  await new Promise((res,rej)=>{const t=d.transaction('f','readwrite');t.objectStore('f').clear();
    t.oncomplete=res;t.onerror=()=>rej(t.error);t.onabort=()=>rej(t.error);});
  for(const rec of files||[]){
    const list=[];
    for(const y of rec.list||[]){
      const blob=new Blob([b64d(y.data)],{type:y.type||''});
      list.push(await encFileItem({name:y.name,path:y.path,blob:blob}));
    }
    await new Promise((res,rej)=>{const t=d.transaction('f','readwrite');t.objectStore('f').put(list,rec.id);
      t.oncomplete=res;t.onerror=()=>rej(t.error);t.onabort=()=>rej(t.error);});
  }
}
async function reencryptLegacyFiles(){
  const all=await rawAllFiles();
  for(const rec of all){
    const list=rec.value||[];
    if(list.some(it=>it&&!it.enc&&it.blob)){
      const enc=[];
      for(const it of list) enc.push(it&&it.enc?it:await encFileItem(it));
      const d=await idb();
      await new Promise((res,rej)=>{const t=d.transaction('f','readwrite');t.objectStore('f').put(enc,rec.key);
        t.oncomplete=res;t.onerror=()=>rej(t.error);});
    }
  }
}
/* لقطة كاملة مكشوفة في الذاكرة بس — بتتشفر قبل ما تخرج لأي ملف */
async function snapshotData(){
  await flushPersist();
  const all=await rawAllFiles(), files=[];
  for(const rec of all){
    const out=[];
    for(const it of rec.value||[]){
      const f=await decFileItem(it);
      if(!f||!f.blob) continue;
      out.push({name:f.name,path:f.path||f.name,type:f.blob.type||'',
                data:b64e(new Uint8Array(await f.blob.arrayBuffer()))});
    }
    files.push({id:rec.key,list:out});
  }
  return {ls:MEM,files:files};
}
/* ================= الاسم السري لاسترداد كلمة السر =================
   المفتاح الرئيسي متشفر نسختين: واحدة بكلمة السر، وواحدة بالاسم السري.
   اللي يعرف الاسم السري يقدر يفتح البيانات ويعمل كلمة سر جديدة،
   فاختاره عبارة صعب تتخمن ومش اسمك ولا اسم الشركة. */
const normSecret=v=>String(v||'').trim().toLowerCase()
  .replace(/[أإآٱ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه')
  .replace(/[ً-ٰٟ]/g,'').replace(/\s+/g,' ');
function getRecWrap(){
  try{const r=JSON.parse(NSLS.getItem('rec_wrap_v1')||'null');if(r&&r.wrapped)return r;}catch(e){}
  try{const v=JSON.parse(NSLS.getItem('vault_v2')||'null');if(v&&v.rec)return v.rec;}catch(e){}
  if(window.__EMB&&window.__EMB.rec)return window.__EMB.rec;
  return null;
}
async function makeRecWrap(secret){
  const salt=crypto.getRandomValues(new Uint8Array(16)), iter=210000;
  const kek=await deriveKEK(normSecret(secret),salt,iter);
  const wrapped=await aesEnc(kek,MK);
  return {kdf:{salt:b64e(salt),iter:iter},wrapIv:wrapped.iv,wrapped:wrapped.data};
}
async function unwrapWithSecret(rec,secret){
  const kek=await deriveKEK(normSecret(secret),b64d(rec.kdf.salt),rec.kdf.iter);
  return aesDec(kek,rec.wrapIv,rec.wrapped); /* بترمي لو الاسم السري غلط */
}
function setupRecovery(){
  const has=!!getRecWrap();
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(480px,92vw)">'
   +'<b style="font-size:18px;color:var(--navy)">'+(has?'تغيير الاسم السري':'إنشاء اسم سري لاسترداد كلمة السر')+'</b>'
   +'<div style="color:#345;font-size:14px;line-height:1.9;margin:8px 0">لو نسيت كلمة السر، هتكتب الاسم السري ده في شاشة الدخول وهيفتح لك تعمل كلمة سر جديدة والبيانات زي ما هي.<br>'
   +'<b style="color:#b00020">أي حد يعرف الاسم السري يقدر يفتح البيانات</b>، فاختاره عبارة سرية صعب تتخمن (مش اسمك ولا اسم الشركة ولا رقم تليفونك)، ويفضل 3 كلمات أو أكثر. البرنامج بيتجاهل الهمزات والتاء المربوطة وانت بتكتبه بعدين.</div>'
   +'<label>كلمة السر الحالية</label><input id="rcOld" type="password" autocomplete="current-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<label>الاسم السري (عبارة سرية)</label><input id="rcSec" autocomplete="off" placeholder="مثال: عبارة من 3 كلمات محدش يعرفها غيرك" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<label>تأكيد الاسم السري</label><input id="rcSec2" autocomplete="off" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<div id="rcMsg" style="color:#c20000;font-weight:700;min-height:22px"></div>'
   +'<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap"><button class="btn b-green" style="width:auto;font-size:16px;padding:8px 22px" onclick="doSetupRecovery()">حفظ الاسم السري</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 22px" onclick="closeModal()">إلغاء</button></div></div></div>';
  $('rcOld').focus();
}
async function doSetupRecovery(){
  if(normPass($('rcOld').value)!==VPASS){$('rcMsg').textContent='كلمة السر الحالية غير صحيحة';return;}
  const s1=$('rcSec').value, s2=$('rcSec2').value;
  if(normSecret(s1).length<10){$('rcMsg').textContent='الاسم السري قصير — خليه عبارة أطول (10 حروف على الأقل، ويفضل 3 كلمات)';return;}
  if(normSecret(s1)!==normSecret(s2)){$('rcMsg').textContent='التأكيد مش مطابق للاسم السري';return;}
  try{
    const rec=await makeRecWrap(s1);
    NSLS.setItem('rec_wrap_v1',JSON.stringify(rec));
    const m=Object.assign({},MEM[META_KEY]||{},{hasRecovery:true,recoverySetAt:Date.now()});
    save(META_KEY,m);
    await flushPersist(); PORT.dirty(); closeModal();
    msg('تم حفظ الاسم السري على الجهاز ✔','ok');
  }catch(e){$('rcMsg').textContent='تعذّر حفظ الاسم السري: '+((e&&e.message)||e);}
}
function recoveryPrompt(){
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(480px,92vw);text-align:center">'
   +'<b style="font-size:18px;color:var(--navy)">اعمل اسم سري لاسترداد كلمة السر</b>'
   +'<div style="margin:10px 0;color:#345;font-size:15px;line-height:1.9">البيانات مشفرة بكلمة السر. لو عملت <b>اسم سري</b> دلوقتي، تقدر لو نسيت كلمة السر تكتبه وتعمل كلمة سر جديدة والبيانات تفضل زي ما هي.'
   +(VPASS.length<8?'<br><b style="color:#b00020">وكلمة سرك الحالية قصيرة</b>، فالأفضل كمان تغيّرها لواحدة 8 على الأقل من زر «تغيير كلمة السر».':'')
   +'</div>'
   +'<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap"><button class="btn b-green" style="width:auto;font-size:16px;padding:8px 22px" onclick="setupRecovery()">إنشاء الاسم السري الآن</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 22px" onclick="closeModal()">لاحقاً</button></div></div></div>';
}
/* ----- الاسترداد من شاشة الدخول ----- */
let pendingRecovery=null;
function recoveryOpen(){
  if(VUNLOCKED)return;
  if(!cryptoOK()){$('lMsg').textContent='المتصفح ده مش بيدعم التشفير هنا — افتح الملف مباشرة في كروم أو إيدج أو فايرفوكس محدّث';return;}
  if(!getRecWrap()){
    $('lMsg').textContent='لسه معملتش اسم سري في النسخة دي. سجّل دخول بكلمة السر واعمله من زر «الاسم السري لاسترداد كلمة السر».';
    return;
  }
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(460px,92vw)">'
   +'<b style="font-size:18px;color:var(--navy)">استرداد كلمة السر بالاسم السري</b>'
   +'<div style="color:#456;font-size:14px;line-height:1.8;margin:8px 0">اكتب الاسم السري اللي عملته، ولو صح هيفتح لك تعمل كلمة سر جديدة والبيانات زي ما هي.</div>'
   +'<label>الاسم السري</label><input id="rvSec" autocomplete="off" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<div id="rvStep2" style="display:none">'
   +'<label>كلمة السر الجديدة (8 على الأقل)</label><input id="rvNew" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
   +'<label>تأكيد كلمة السر الجديدة</label><input id="rvNew2" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit"></div>'
   +'<div id="rvMsg" style="color:#c20000;font-weight:700;min-height:22px"></div>'
   +'<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap"><button class="btn b-green" id="rvOk" style="width:auto;font-size:16px;padding:8px 22px" onclick="doRecovery()">تحقق من الاسم السري</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 22px" onclick="pendingRecovery=null;closeModal()">إلغاء</button></div></div></div>';
  $('rvSec').focus();
}
async function decryptBodyWithMK(env,mkRaw){
  const mkKey=await crypto.subtle.importKey('raw',mkRaw,{name:'AES-GCM'},false,['encrypt','decrypt']);
  const pt=await aesDec(mkKey,env.iv,env.data);
  return JSON.parse(td.decode(pt));
}
async function doRecovery(){
  if(!pendingRecovery){
    const secret=$('rvSec').value;
    if(!normSecret(secret)){$('rvMsg').textContent='اكتب الاسم السري';return;}
    $('rvMsg').textContent='جاري التحقق…';
    try{
      await PORT.ready;
      let vaultEnv=null; try{vaultEnv=JSON.parse(NSLS.getItem('vault_v2')||'null');}catch(e){}
      const emb=window.__EMB;
      const sources=[];
      if(vaultEnv&&vaultEnv.enc) sources.push({env:vaultEnv,from:'vault'});
      if(emb&&emb.enc) sources.push({env:emb,from:'embedded'});
      let found=null;
      for(const src of sources){
        const rec=src.env.rec||getRecWrap();
        if(!rec) continue;
        try{
          const mkRaw=await unwrapWithSecret(rec,secret);
          const plain=await decryptBodyWithMK(src.env,mkRaw);
          found={plain:plain,mkRaw:mkRaw,from:src.from,rec:rec};
          break;
        }catch(e){/* جرّب المصدر اللي بعده */}
      }
      if(!found){$('rvMsg').textContent='الاسم السري غير صحيح';return;}
      pendingRecovery=found;
      $('rvSec').disabled=true;
      $('rvStep2').style.display='';
      $('rvOk').textContent='حفظ كلمة السر الجديدة والدخول';
      $('rvMsg').style.color='#0a7a2a';
      $('rvMsg').textContent='الاسم السري صح ✔ — اعمل كلمة سر جديدة';
      $('rvNew').focus();
    }catch(e){$('rvMsg').textContent='تعذّر التحقق: '+((e&&e.message)||e);}
    return;
  }
  const n1=normPass($('rvNew').value), n2=normPass($('rvNew2').value);
  if(n1.length<8){$('rvMsg').style.color='#c20000';$('rvMsg').textContent='كلمة السر الجديدة لازم 8 حروف أو أرقام على الأقل';return;}
  if(n1!==n2){$('rvMsg').style.color='#c20000';$('rvMsg').textContent='التأكيد مش مطابق لكلمة السر الجديدة';return;}
  try{
    const p=pendingRecovery; pendingRecovery=null;
    MEM=(p.plain&&p.plain.ls)||{}; MK=p.mkRaw;
    MKKEY=await crypto.subtle.importKey('raw',MK,{name:'AES-GCM'},false,['encrypt','decrypt']);
    if(p.from==='embedded') await importPlainFiles((p.plain&&p.plain.files)||[]);
    if(p.rec) NSLS.setItem('rec_wrap_v1',JSON.stringify(p.rec));
    VPASS=n1; SESSION_BIO=false;
    closeModal();
    await afterUnlock('recovery');
    PORT.dirty();
    $('lMsg').textContent=''; $('lPass').value='';
    $('loginScreen').classList.add('hidden');
    showEntry(); musicStart(); armAutoLock(); try{if(window.__bioAfterLogin)window.__bioAfterLogin();}catch(e){}
    alert('تم عمل كلمة سر جديدة ✔ والبيانات اتشفّرت بيها على الجهاز.');
  }catch(e){$('rvMsg').textContent='تعذّر إتمام الاسترداد: '+((e&&e.message)||e);}
}
window.recoveryOpen=recoveryOpen;
window.__waCfgSave=cfg=>{if(cfg)save(WA_KEY,cfg);else delKey(WA_KEY);};
window.__vault={
  isUnlocked:()=>VUNLOCKED,
  snapshotData:snapshotData,
  encryptEnvelope:(plain,extra)=>encryptEnvelope(plain,VPASS,MK,extra),
  decryptEnvelope:decryptEnvelope,
  flush:flushPersist,
  /* جسر المزامنة (ui/sync-ui.js): كلمة السر والمفتاح الرئيسي ما بيطلعوش
     بره الدالة دي — المحرك بيتبني هنا من جوه. */
  mem:()=>MEM,
  applySyncLists:(db,trash)=>{
    MEM[DB_KEY]=db; MEM[TRASH_KEY]=trash;
    normalizeCities(); schedulePersist(); PORT.dirty();
    try{if(!$('dataScreen').classList.contains('hidden'))renderTable();}catch(e){}
    try{if(currentId!==null&&!db.some(r=>r.id===currentId))resetForm();}catch(e){}
  },
  createSyncEngine:async(drive,opts)=>{
    const {SyncEngine}=await import(new URL('sync/engine.mjs',document.baseURI).href);
    let rec=null;
    try{const v=JSON.parse(NSLS.getItem('vault_v2')||'null');if(v&&v.rec)rec=v.rec;}catch(e){}
    if(!rec){try{rec=JSON.parse(NSLS.getItem('rec_wrap_v1')||'null');}catch(e){}}
    const cleanOpts=Object.assign({},opts);const override=cleanOpts.passwordOverride;delete cleanOpts.passwordOverride;
    const previous=cleanOpts.previousPassword;delete cleanOpts.previousPassword;
    return new SyncEngine(Object.assign({},cleanOpts,{
      drive:drive,password:override||VPASS,masterKeyRaw:MK,
      previousPassword:previous||undefined,
      envelopeExtra:rec?{rec:rec}:undefined
    }));
  },
  /* بعد ما كلمة سر خزنة Drive تتأكد بنجاح فك التشفير والمزامنة،
     وحّد كلمة سر الجهاز عليها عشان المزامنة الجاية تشتغل على طول.
     البيانات المحلية والمفتاح الرئيسي المحلي ما بيتغيروش. */
  adoptDrivePassword:async(pass)=>{
    if(!pass||pass===VPASS)return false;
    VPASS=pass;await flushPersist();PORT.dirty();return true;
  },
  /* app18 password rotation: old Drive-vault password, ciphertext
     under the master key, only until the Drive vault is re-encrypted
     with the current password (see stashPendingRotation). */
  hasPendingRotation:()=>!!(MEM[META_KEY]||{}).pendingDriveRotation,
  pendingRotationPassword:async()=>{
    const p=(MEM[META_KEY]||{}).pendingDriveRotation;
    if(!p||!MKKEY)return null;
    try{return td.decode(await aesDec(MKKEY,p.iv,p.data));}catch(e){return null;}
  },
  clearPendingRotation:async()=>{
    const m=Object.assign({},MEM[META_KEY]||{});
    if(!m.pendingDriveRotation)return false;
    delete m.pendingDriveRotation; MEM[META_KEY]=m;
    await flushPersist(); return true;
  }
};
/* استيراد من ملف البرنامج القديم / نسخة احتياطية (storage/importer.js):
   plain={ls,files} بعد فك التشفير بكلمة سر كتبها المستخدم، والمفتاح
   الرئيسي المستورد يفضل زي ما هو عشان الاسم السري يفضل شغال. */
window.__appImport=async function(plain,mkRaw,pass,rec){
  MEM=(plain&&plain.ls)||{}; MK=mkRaw;
  MKKEY=await crypto.subtle.importKey('raw',MK,{name:'AES-GCM'},false,['encrypt','decrypt']);
  VPASS=pass; SESSION_BIO=false;
  if(rec) NSLS.setItem('rec_wrap_v1',JSON.stringify(rec));
  try{await importPlainFiles((plain&&plain.files)||[]);}
  catch(e){alert('اتستوردت البيانات، بس ملفات العملاء ما اتحفظتش على الجهاز ده (IndexedDB مش متاح).');}
  closeModal();
  await afterUnlock('import');
  $('lMsg').textContent=''; $('lPass').value='';
  $('loginScreen').classList.add('hidden');
  showEntry(); musicStart(); armAutoLock(); try{if(window.__bioAfterLogin)window.__bioAfterLogin();}catch(e){}
};
/* ---------- نسخة احتياطية مشفرة ---------- */
async function exportBackup(){
  try{
    const plain=await snapshotData();
    const now=new Date(), stamp=now.toISOString().slice(0,10);
    const env=await encryptEnvelope(plain,VPASS,MK,{kind:'backup',savedAt:now.toISOString(),
      stamp:Date.now().toString(36)+Math.random().toString(36).slice(2,7)});
    const blob=new Blob([JSON.stringify(env)],{type:'application/json'});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob);
    a.download='نسخة-احتياطية-'+stamp+'.json'; document.body.appendChild(a); a.click();
    setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},60000);
    const m=Object.assign({},MEM[META_KEY]||{},{lastBackup:Date.now()});
    save(META_KEY,m);
    alert('تم تنزيل نسخة احتياطية مشفرة ✔\nاحفظها في مكان تاني غير مكان البرنامج (فلاشة أو هارد تاني).\nفتحها بيحتاج نفس كلمة سر البرنامج.');
  }catch(e){alert('تعذّر عمل النسخة الاحتياطية: '+((e&&e.message)||e));}
}
let pendingBackup=null;
async function restoreBackup(e){
  const f=e.target.files[0]; e.target.value=''; if(!f) return;
  let env; try{env=JSON.parse(await f.text());}catch(err){alert('الملف ده مش نسخة احتياطية صحيحة');return;}
  if(!env||(!env.enc&&!env.ls)){alert('الملف ده مش نسخة احتياطية من البرنامج');return;}
  pendingBackup=env;
  $('modalHost').innerHTML='<div class="modal"><div class="box" style="min-width:min(460px,92vw)">'
   +'<b style="font-size:18px;color:var(--navy)">استرجاع نسخة احتياطية</b>'
   +'<div style="color:#456;font-size:14px;line-height:1.8;margin:8px 0">النسخة بتاريخ '+(env.savedAt?new Date(env.savedAt).toLocaleString('ar-EG'):'غير معروف')
   +'.<br><b style="color:#b00020">الاسترجاع هيستبدل كل البيانات والملفات الحالية.</b></div>'
   +(env.enc?'<label>كلمة سر النسخة الاحتياطية</label><input id="bkPass" type="password" autocomplete="current-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">':'')
   +'<div id="bkMsg" style="color:#c20000;font-weight:700;min-height:22px"></div>'
   +'<div style="display:flex;gap:8px;justify-content:center"><button class="btn b-red" style="width:auto;font-size:16px;padding:8px 22px" onclick="doRestoreBackup()">استرجاع واستبدال</button>'
   +'<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 22px" onclick="pendingBackup=null;closeModal()">إلغاء</button></div></div></div>';
  const bp=$('bkPass'); if(bp)bp.focus();
}
async function doRestoreBackup(){
  const env=pendingBackup; if(!env)return;
  try{
    let plain;
    if(env.enc){
      const pass=normPass($('bkPass').value);
      if(!pass){$('bkMsg').textContent='اكتب كلمة سر النسخة الاحتياطية';return;}
      plain=(await decryptEnvelope(env,pass)).plain;
      /* المفتاح الرئيسي يفضل زي ما هو — ملفات النسخة هتتشفر بيه من جديد */
    }else{
      const ls={}; Object.keys(env.ls||{}).forEach(k=>{try{ls[k]=JSON.parse(env.ls[k]);}catch(e){}});
      plain={ls:ls,files:(env.files||[]).map(x=>({id:x.id,list:x.list||[]}))};
    }
    const count=((plain.ls||{})[DB_KEY]||[]).length;
    if(!confirm('النسخة فيها '+count+' عميل. متأكد إنك عايز تستبدل البيانات الحالية كلها بيها؟'))return;
    MEM=plain.ls||{};
    if(MEM[AUTH_KEY]){const a=Object.assign({},MEM[AUTH_KEY]);delete a.pass;MEM[AUTH_KEY]=a;}
    normalizeCities();
    await importPlainFiles(plain.files||[]);
    try{window.waCfg=MEM[WA_KEY]||null;}catch(e){}
    await flushPersist(); PORT.dirty();
    pendingBackup=null; closeModal(); resetForm(); showData();
    alert('تم استرجاع النسخة الاحتياطية ✔ ('+count+' عميل)\nالبيانات محفوظة مشفرة على الجهاز.');
  }catch(e){$('bkMsg').textContent='كلمة السر غير صحيحة أو النسخة تالفة';}
}
async function putFiles(id,list){PORT.dirty();const enc=[];for(const f of list)enc.push(await encFileItem(f));const d=await idb();return new Promise((res,rej)=>{const t=d.transaction('f','readwrite');t.objectStore('f').put(enc,id);t.oncomplete=res;t.onerror=()=>rej(t.error);t.onabort=()=>rej(t.error);});}
async function getFiles(id){const d=await idb();const raw=await new Promise((res,rej)=>{const q=d.transaction('f').objectStore('f').get(id);q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error);});if(!raw)return raw;const out=[];for(const it of raw)out.push(await decFileItem(it));return out;}
async function delFiles(id){PORT.dirty();const d=await idb();return new Promise((res,rej)=>{const t=d.transaction('f','readwrite');t.objectStore('f').delete(id);t.oncomplete=res;t.onerror=()=>rej(t.error);});}
function setCount(id,n){const db=getDB();const r=db.find(x=>x.id===id);if(r){r.fcount=n;save(DB_KEY,db);}}

function updateFileBox(){
  $('f_file').textContent=fileList.length?'📎 '+fileList.length+' ملف — اضغط للعرض أو الإضافة':'اضغط هنا لإضافة ملف العميل';
}
function pickF(){$('inFiles').click();}
function pickD(){$('inDir').click();}
function openFiles(){renderFileDialog();}
function renderFileDialog(){
  const rows=fileList.map((f,i)=>'<div style="display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid #ddd"><span style="flex:1;word-break:break-all;font-size:14px">'+fileIcon(f)+' '+esc(f.path||f.name)+' <small style="color:#678">('+Math.max(1,Math.round(f.blob.size/1024))+' KB)</small></span><button class="pick" style="width:auto;margin:0" onclick="openFile('+i+')">فتح</button><button class="pick" style="width:auto;margin:0;color:#c20000" onclick="removeFile('+i+')">حذف</button></div>').join('');
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(520px,92vw)">'+
    '<b style="font-size:18px">ملفات العميل</b>'+
    '<div style="color:#456;font-size:13px;margin-top:4px">الصيغ المسموحة: PDF • Word • كل أنواع الصور فقط</div>'+
    '<div style="display:flex;gap:8px;margin:12px 0"><button class="btn b-green" style="font-size:15px" onclick="pickF()">➕ إضافة ملفات</button><button class="btn b-blue" style="font-size:15px" onclick="pickD()">📁 إضافة فولدر كامل</button></div>'+
    (rows||'<div style="color:#678;padding:8px 0">لا توجد ملفات بعد</div>')+
    '<div style="text-align:center;margin-top:12px"><button class="btn b-black" style="width:auto;font-size:16px;padding:6px 22px" onclick="closeModal()">إغلاق</button></div></div></div>';
}
function addPicked(e){
  const all=[...e.target.files]; e.target.value='';
  const files=sizeGuard(all.filter(custOk)), bad=all.length-all.filter(custOk).length;
  files.forEach(f=>fileList.push({name:f.name,path:f.webkitRelativePath||f.name,blob:f}));
  updateFileBox(); renderFileDialog();
  if(files.length) persistFiles();
  if(bad) alert(CUST_BAD(bad));
}
function persistFiles(){
  if(currentId===null){msg('تمت إضافة الملفات — سيتم حفظها مع العميل عند الضغط على إضافة','ok');return;}
  const id=currentId;
  putFiles(id,fileList).then(()=>{setCount(id,fileList.length);msg('تم حفظ ملفات العميل ✔','ok');}).catch(()=>msg('تعذّر حفظ الملفات','err'));
}
function removeFile(i){
  if(!confirm('حذف هذا الملف من ملفات العميل؟')) return;
  fileList.splice(i,1); updateFileBox(); renderFileDialog(); persistFiles();
}
function openFile(i){openBlobFile(fileList[i]);}

/* ---------- أدوات الملفات (كل الصيغ) ---------- */
const MIME_BY_EXT={pdf:'application/pdf',jpg:'image/jpeg',jpeg:'image/jpeg',jpe:'image/jpeg',jfif:'image/jpeg',png:'image/png',gif:'image/gif',webp:'image/webp',bmp:'image/bmp',svg:'image/svg+xml',avif:'image/avif',tif:'image/tiff',tiff:'image/tiff',heic:'image/heic',heif:'image/heif',ico:'image/x-icon',txt:'text/plain'};
const INLINE_MIME=['application/pdf','image/jpeg','image/png','image/gif','image/webp','image/bmp','image/svg+xml','image/avif','text/plain'];
const fileExt=n=>{const m=/\.([^.\/\\]+)$/.exec(n||'');return m?m[1].toLowerCase():'';};
const fmtSize=n=>n>=1048576?(n/1048576).toFixed(1)+' MB':Math.max(1,Math.round(n/1024))+' KB';
function fileIcon(f){
  const e=fileExt(f.name), t=((f.blob&&f.blob.type)||'').toLowerCase();
  if(e==='pdf'||t==='application/pdf') return '📕';
  if(t.startsWith('image/')||(MIME_BY_EXT[e]||'').startsWith('image/')) return '🖼️';
  if(/^(doc|docx|docm|dot|dotx|rtf|odt)$/.test(e)) return '📘';
  if(/^(xls|xlsx|xlsm|xlsb|csv|ods)$/.test(e)) return '📗';
  if(/^(ppt|pptx|odp)$/.test(e)) return '📙';
  if(/^(zip|rar|7z)$/.test(e)) return '🗜️';
  return '📄';
}
function openBlobFile(f){
  if(!f||!f.blob) return;
  const ext=fileExt(f.name); let b=f.blob; const t=(b.type||MIME_BY_EXT[ext]||'').toLowerCase();
  if(!b.type&&t) b=new Blob([b],{type:t});
  const u=URL.createObjectURL(b);
  if(INLINE_MIME.includes(t)) window.open(u,'_blank');
  else { const a=document.createElement('a'); a.href=u; a.download=f.name||'file'; document.body.appendChild(a); a.click(); a.remove(); }
  setTimeout(()=>URL.revokeObjectURL(u),60000);
}

/* ---------- الكراسة: خانة واحدة لكل شيت (مش لكل عميل) ---------- */
const BOOK_EXT=['pdf','jpg','jpeg','jpe','jfif','png','gif','webp','bmp','dib','tif','tiff','heic','heif','svg','avif','ico','raw','cr2','nef','arw','dng'];
const bookOk=f=>{const t=(f.type||'').toLowerCase();return t==='application/pdf'||t.startsWith('image/')||BOOK_EXT.includes(fileExt(f.name));};
const WORD_EXT=['doc','docx','docm','dot','dotx','rtf'];
const custOk=f=>{const t=(f.type||'').toLowerCase(),e=fileExt(f.name);return t==='application/pdf'||e==='pdf'||t.startsWith('image/')||BOOK_EXT.includes(e)||WORD_EXT.includes(e);};
const CUST_BAD=n=>'تم تجاهل '+n+' ملف — المسموح PDF أو Word أو الصور فقط';
const MAX_FILE=25*1048576;
function sizeGuard(files){const big=files.filter(f=>f.size>MAX_FILE);if(big.length)alert('تم تجاهل '+big.length+' ملف أكبر من 25 ميجا — الملفات الكبيرة بتخلي الحفظ يفشل وتكبّر حجم البرنامج جداً.\nصغّر حجم الصورة أو قسّم الـ PDF وحاول تاني.');return files.filter(f=>f.size<=MAX_FILE);}
const bookKey=n=>'book_s'+n;
const BOOK_EMPTY='اضغط هنا لإضافة الكراسة (PDF أو صور)';
let bookList=[], bookSheet=1;
function refreshBookBox(){
  const n=curSheet, b=$('bookBox'); if(!b) return;
  getFiles(bookKey(n)).then(l=>{ if(curSheet===n) b.textContent=(l&&l.length)?'📖 '+l.length+' ملف — اضغط للعرض أو الإضافة':BOOK_EMPTY; }).catch(()=>{});
}
function pickB(){$('inBook').click();}
async function openSheetBook(){
  const n=curSheet;
  try{ bookList=(await getFiles(bookKey(n)))||[]; }catch(e){ alert('تعذّر فتح الكراسة، جرّب تاني'); return; }
  bookSheet=n; renderBookDialog();
}
function renderBookDialog(note){
  const rows=bookList.map((f,i)=>`<div style="display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid #ddd"><span style="flex:1;word-break:break-all;font-size:14px">${fileIcon(f)} ${esc(f.name)} <small style="color:#678">(${fmtSize(f.blob.size)})</small></span><button class="pick" style="width:auto;margin:0" onclick="openBook(${i})">فتح</button><button class="pick" style="width:auto;margin:0;color:#c20000" onclick="removeBook(${i})">حذف</button></div>`).join('');
  $('modalHost').innerHTML=`<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(520px,92vw)">`+
    `<b style="font-size:18px">📖 كراسة شيت ${esc(NAMES[bookSheet])}</b>`+
    `<div style="color:#456;font-size:13px;margin-top:4px">ملفات PDF وكل أنواع الصور — خانة واحدة للشيت كله، مش مرتبطة بأي عميل</div>`+
    (note?`<div style="color:#c20000;font-weight:700;font-size:14px;margin-top:8px">${esc(note)}</div>`:'')+
    `<div style="display:flex;gap:8px;margin:12px 0"><button class="btn b-green" style="font-size:15px" onclick="pickB()">➕ إضافة ملفات للكراسة</button></div>`+
    (rows||'<div style="color:#678;padding:8px 0">لا توجد ملفات في الكراسة بعد</div>')+
    `<div style="text-align:center;margin-top:12px"><button class="btn b-black" style="width:auto;font-size:16px;padding:6px 22px" onclick="closeModal()">إغلاق</button></div></div></div>`;
}
function addBookPicked(e){
  const files=[...e.target.files]; e.target.value='';
  const ok=sizeGuard(files.filter(bookOk)), bad=files.length-files.filter(bookOk).length;
  ok.forEach(f=>bookList.push({name:f.name,path:f.name,blob:f}));
  renderBookDialog(bad?'تم تجاهل '+bad+' ملف لأن الكراسة تقبل PDF والصور فقط':'');
  if(ok.length) persistBook();
}
function persistBook(){
  putFiles(bookKey(bookSheet),bookList).then(()=>refreshBookBox()).catch(()=>renderBookDialog('تعذّر حفظ الكراسة'));
}
function removeBook(i){
  if(!confirm('حذف هذا الملف من الكراسة؟')) return;
  bookList.splice(i,1); renderBookDialog(); persistBook();
}
function openBook(i){openBlobFile(bookList[i]);}

/* ---------- ملفات العميل من جوه الشيت (كلمة "الملف" في الجدول) ---------- */
let rowList=[], rowId=null;
async function openRowFiles(id){
  try{ rowList=(await getFiles(id))||[]; }catch(e){ alert('تعذّر فتح ملفات العميل، جرّب تاني'); return; }
  rowId=id; renderRowDialog();
}
function renderRowDialog(note){
  const r=getDB().find(x=>x.id===rowId);
  const rows=rowList.map((f,i)=>`<div style="display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid #ddd"><span style="flex:1;word-break:break-all;font-size:14px">${fileIcon(f)} ${esc(f.path||f.name)} <small style="color:#678">(${fmtSize(f.blob.size)})</small></span><button class="pick" style="width:auto;margin:0" onclick="openRowFile(${i})">فتح</button><button class="pick" style="width:auto;margin:0;color:#c20000" onclick="removeRowFile(${i})">حذف</button></div>`).join('');
  $('modalHost').innerHTML=`<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(520px,92vw)">`+
    `<b style="font-size:18px">📎 ملفات العميل${r?' — '+esc(r.name):''}</b>`+
    `<div style="color:#456;font-size:13px;margin-top:4px">الصيغ المسموحة: PDF • Word • كل أنواع الصور فقط</div>`+
    (note?`<div style="color:#c20000;font-weight:700;font-size:14px;margin-top:8px">${esc(note)}</div>`:'')+
    `<div style="display:flex;gap:8px;margin:12px 0"><button class="btn b-green" style="font-size:15px" onclick="pickRow()">➕ إضافة ملفات</button><button class="btn b-blue" style="font-size:15px" onclick="pickRowDir()">📁 إضافة فولدر كامل</button></div>`+
    (rows||'<div style="color:#678;padding:8px 0">لا توجد ملفات بعد</div>')+
    `<div style="text-align:center;margin-top:12px"><button class="btn b-black" style="width:auto;font-size:16px;padding:6px 22px" onclick="closeModal()">إغلاق</button></div></div></div>`;
}
function pickRow(){$('inRow').click();}
function pickRowDir(){$('inRowDir').click();}
function addRowPicked(e){
  const all=[...e.target.files]; e.target.value='';
  if(!all.length) return;
  const files=sizeGuard(all.filter(custOk)), bad=all.length-all.filter(custOk).length;
  files.forEach(f=>rowList.push({name:f.name,path:f.webkitRelativePath||f.name,blob:f}));
  renderRowDialog(bad?CUST_BAD(bad):'');
  if(files.length) persistRow();
}
function persistRow(){
  const id=rowId, n=rowList.length;
  putFiles(id,rowList).then(()=>{
    setCount(id,n);
    if(currentId===id){fileList=rowList.slice();updateFileBox();}
    renderTable();
  }).catch(()=>renderRowDialog('تعذّر حفظ الملفات'));
}
function removeRowFile(i){
  if(!confirm('حذف هذا الملف من ملفات العميل؟')) return;
  rowList.splice(i,1); renderRowDialog(); persistRow();
}
function openRowFile(i){openBlobFile(rowList[i]);}

/* ---------- الموقع: لينك واحد لكل شيت — الضغط عليه يفتح الموقع على طول ---------- */
const SITE_KEY='site_links_v1';
const siteMap=()=>load(SITE_KEY)||{};
const siteUrl=()=>siteMap()[curSheet]||'';
function normUrl(u){u=(u||'').trim();if(!u)return '';if(!/^[a-z][a-z0-9+.\-]*:/i.test(u))u='https://'+u.replace(/^\/+/,'');return u;}
function refreshSiteBox(){
  const b=$('siteBox'), eb=$('siteEditBtn'); if(!b) return;
  const u=siteUrl();
  if(u){ let h=u; try{h=new URL(u).hostname.replace(/^www\./,'');}catch(e){} b.textContent='🌐 '+h+' — اضغط لفتح الموقع'; b.title=u; eb.style.display=''; }
  else { b.textContent='اضغط هنا لإضافة لينك الموقع'; b.title=''; eb.style.display='none'; }
}
function openSite(){
  const u=siteUrl(); if(!u){editSite();return;}
  window.open(u,'_blank','noopener');
}
function editSite(){
  $('modalHost').innerHTML=`<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(520px,92vw)">`+
    `<b style="font-size:18px">🌐 لينك موقع ${esc(NAMES[curSheet])}</b>`+
    `<input id="siteIn" dir="ltr" placeholder="https://example.com" onkeydown="if(event.key==='Enter')saveSite()" style="width:100%;height:42px;margin-top:12px;border:1px solid var(--line);background:#f3f6fd;border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">`+
    `<div id="siteErr" style="color:#c20000;font-weight:700;font-size:14px;min-height:20px;margin-top:6px"></div>`+
    `<div style="display:flex;gap:8px;margin-top:8px;justify-content:center;flex-wrap:wrap"><button class="btn b-green" style="width:auto;font-size:16px;padding:6px 24px" onclick="saveSite()">حفظ</button>`+
    (siteUrl()?`<button class="btn b-red" style="width:auto;font-size:16px;padding:6px 24px" onclick="clearSite()">مسح اللينك</button>`:'')+
    `<button class="btn b-black" style="width:auto;font-size:16px;padding:6px 24px" onclick="closeModal()">إلغاء</button></div></div></div>`;
  $('siteIn').value=siteUrl(); $('siteIn').focus();
}
function saveSite(){
  const v=normUrl($('siteIn').value);
  if(!v){clearSite();return;}
  try{ const p=new URL(v); if(!/^https?:$/.test(p.protocol)||!p.hostname) throw 0; }
  catch(e){ $('siteErr').textContent='اللينك مش صحيح — اكتبه زي: https://example.com'; return; }
  const m=siteMap(); m[curSheet]=v; save(SITE_KEY,m); closeModal(); refreshSiteBox();
}
function clearSite(){
  const m=siteMap(); delete m[curSheet]; save(SITE_KEY,m); closeModal(); refreshSiteBox();
}



/* ---------- التحقق من التحديثات (Ahmed, 2026-12-25) ----------
   Manual check only: never auto-downloads or auto-installs. The
   manifest is fetched no-store from the official GitHub Pages path;
   an apkUrl anywhere else is rejected. On Android the download opens
   the browser and Android itself asks for install confirmation; on
   web/PWA a newer version is picked up by reloading the page. */
const APP_VERSION_CODE=20;
const APP_VERSION_NAME='2.1';
const UPDATE_MANIFEST_URL='https://okashaa304-hub.github.io/housing-app/app/version.json';
const UPDATE_APK_PREFIX='https://okashaa304-hub.github.io/housing-app/app/downloads/';
function validateUpdateManifest(m){
  if(!m||typeof m!=='object'||Array.isArray(m)) return null;
  if(!Number.isInteger(m.versionCode)||m.versionCode<=0) return null;
  if(typeof m.versionName!=='string'||!m.versionName.trim()||m.versionName.length>32) return null;
  if(typeof m.apkUrl!=='string'||!m.apkUrl.startsWith(UPDATE_APK_PREFIX)
     ||!m.apkUrl.endsWith('.apk')||m.apkUrl.includes('..')
     ||/[\s"'<>]/.test(m.apkUrl)) return null;
  const notes=(typeof m.notes==='string')?m.notes.slice(0,500):'';
  return {versionCode:m.versionCode,versionName:m.versionName.trim(),apkUrl:m.apkUrl,notes};
}
function updateStateFor(manifest,currentCode){
  const v=validateUpdateManifest(manifest);
  if(!v) return {state:'invalid'};
  const cur=(currentCode===undefined)?APP_VERSION_CODE:currentCode;
  if(v.versionCode>cur) return {state:'newer',manifest:v};
  if(v.versionCode<cur) return {state:'older',manifest:v};
  return {state:'latest',manifest:v};
}
async function fetchUpdateManifest(fetchImpl,timeoutMs){
  const f=fetchImpl||((u,o)=>fetch(u,o));
  const ctl=(typeof AbortController!=='undefined')?new AbortController():null;
  const timer=ctl?setTimeout(()=>ctl.abort(),timeoutMs||10000):null;
  try{
    const res=await f(UPDATE_MANIFEST_URL,{cache:'no-store',signal:ctl?ctl.signal:undefined});
    if(!res||!res.ok) throw new Error('HTTP '+((res&&res.status)||'?'));
    return await res.json();
  }finally{ if(timer) clearTimeout(timer); }
}
const isNativeApp=()=>!!(window.AndroidDrive||window.AndroidBio
  ||(window.Capacitor&&window.Capacitor.isNativePlatform&&window.Capacitor.isNativePlatform()));
function updateModal(html){
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(460px,92vw);text-align:center">'+html+'</div></div>';
}
async function checkForUpdates(){
  updateModal('<b style="font-size:18px;color:var(--navy)">التحقق من التحديثات</b>'
    +'<div style="margin:12px 0;font-size:15px;color:#345">جارٍ التحقق…<br>نسختك الحالية: '+esc(APP_VERSION_NAME)+' ('+APP_VERSION_CODE+')</div>');
  let manifest;
  try{ manifest=await fetchUpdateManifest(); }
  catch(e){
    const reason=(e&&e.name==='AbortError')?'انتهت مهلة الاتصال'
      :(!navigator.onLine?'مفيش اتصال بالإنترنت':('تعذّر الوصول لملف التحديثات: '+((e&&e.message)||e)));
    updateModal('<b style="font-size:18px;color:#b00020">تعذّر التحقق من التحديثات</b>'
      +'<div style="margin:12px 0;font-size:15px;color:#345;line-height:1.9">'+esc(reason)+'<br>اتأكد من النت وجرّب تاني.</div>'
      +'<button class="btn b-black" style="width:auto;padding:8px 26px;font-size:16px" onclick="closeModal()">إغلاق</button>');
    return;
  }
  const r=updateStateFor(manifest);
  if(r.state==='invalid'){
    updateModal('<b style="font-size:18px;color:#b00020">ملف التحديثات غير صالح</b>'
      +'<div style="margin:12px 0;font-size:15px;color:#345">البيانات اللي وصلت مش سليمة، فمش هننزّل أي حاجة.</div>'
      +'<button class="btn b-black" style="width:auto;padding:8px 26px;font-size:16px" onclick="closeModal()">إغلاق</button>');
    return;
  }
  if(r.state!=='newer'){
    updateModal('<b style="font-size:18px;color:#0a6b3a">انت على أحدث نسخة ✔</b>'
      +'<div style="margin:12px 0;font-size:15px;color:#345">نسختك الحالية: '+esc(APP_VERSION_NAME)+' ('+APP_VERSION_CODE+')</div>'
      +'<button class="btn b-black" style="width:auto;padding:8px 26px;font-size:16px" onclick="closeModal()">إغلاق</button>');
    return;
  }
  const v=r.manifest;
  const action=isNativeApp()
    ? '<button class="btn b-green" style="width:auto;padding:8px 22px;font-size:16px" onclick="downloadUpdate()">تنزيل وتثبيت التحديث</button>'
    : '<button class="btn b-green" style="width:auto;padding:8px 22px;font-size:16px" onclick="location.reload()">تحديث الصفحة الآن</button>';
  window.__pendingUpdate=v;
  updateModal('<b style="font-size:18px;color:var(--navy)">فيه نسخة جديدة متاحة</b>'
    +'<div style="margin:12px 0;font-size:15px;color:#345;line-height:1.9">النسخة الجديدة: <b>'+esc(v.versionName)+' ('+v.versionCode+')</b>'
    +(v.notes?'<br>'+esc(v.notes):'')
    +'<br>نسختك الحالية: '+esc(APP_VERSION_NAME)+' ('+APP_VERSION_CODE+')</div>'
    +'<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap">'+action
    +'<button class="btn b-black" style="width:auto;padding:8px 22px;font-size:16px" onclick="closeModal()">لاحقاً</button></div>');
}
function downloadUpdate(){
  const v=window.__pendingUpdate;
  if(!v||!validateUpdateManifest(v)) return; /* re-validate before leaving */
  window.location.href=v.apkUrl; /* browser downloads; Android confirms install */
}

/* ---------- الشريط الإعلاني (الكلام رايح جاي) ---------- */
const AD_KEY='ad_bar_v1', AD_DEF='المهندس لخدمات الاسكان • خبرة • مصداقية • إنجاز';
const AD_SPEED={slow:40,mid:80,fast:140};
const adCfg=()=>Object.assign({text:AD_DEF,speed:'mid'},load(AD_KEY)||{});
let adAnim=null;
function setupAd(){
  const view=$('adView'),tr=$('adTrack'); if(!view||!tr) return;
  const c=adCfg(); $('adText').textContent=c.text||AD_DEF;
  if(adAnim){adAnim.cancel();adAnim=null;}
  const cw=view.clientWidth,tw=tr.offsetWidth; if(!cw) return;
  const to=cw-tw, sp=AD_SPEED[c.speed]||80;
  if(!tr.animate) return;
  adAnim=tr.animate([{transform:'translateX(0px)'},{transform:'translateX('+to+'px)'}],{duration:Math.max(2500,Math.abs(to)/sp*1000),direction:'alternate',iterations:Infinity,easing:'linear',endDelay:600});
}
function editAd(){
  const c=adCfg();
  $('modalHost').innerHTML='<div class="modal" onclick="if(event.target===this)closeModal()"><div class="box" style="min-width:min(520px,92vw)">'+
    '<b style="font-size:18px">الشريط الإعلاني</b>'+
    '<textarea id="adIn" class="adtxt" rows="3" placeholder="اكتب هنا الكلام اللي عاوزه يظهر في الشريط"></textarea>'+
    '<div class="mvol"><span>السرعة</span><select id="adSp" style="flex:1;height:36px;border:1px solid var(--line);border-radius:8px;font-family:inherit;font-size:15px;padding:0 8px"><option value="slow">بطيء</option><option value="mid">متوسط</option><option value="fast">سريع</option></select></div>'+
    '<div style="display:flex;gap:8px;margin-top:12px;justify-content:center"><button class="btn b-green" style="width:auto;font-size:16px;padding:6px 26px" onclick="saveAd()">حفظ</button><button class="btn b-black" style="width:auto;font-size:16px;padding:6px 26px" onclick="closeModal()">إلغاء</button></div></div></div>';
  $('adIn').value=c.text; $('adSp').value=c.speed; $('adIn').focus();
}
function saveAd(){
  const t=$('adIn').value.replace(/\s*\n\s*/g,' ').trim();
  save(AD_KEY,{text:t||AD_DEF,speed:$('adSp').value});
  closeModal(); setupAd();
}
if(window.ResizeObserver){let _rt;new ResizeObserver(()=>{clearTimeout(_rt);_rt=setTimeout(setupAd,60);}).observe($('adView'));}
setupAd();

/* ---------- مقطع صوتي يشتغل عند بداية كتابة كلمة السر ---------- */
const RECIT={start:function(){},stop:function(){}};   /* تم إلغاء الصوت القرآني */
function musicStart(){}
function musicStop(){RECIT.stop();}
(function(){
  const p=document.getElementById('lPass'); if(!p) return;
  const take=()=>{ try{ if(window.__loginVideoSilence) window.__loginVideoSilence(); }catch(_){} RECIT.start(); };
  ['pointerdown','touchstart','click'].forEach(n=>p.addEventListener(n,take));   /* أول ضغطة على خانة الباسورد */
  p.addEventListener('keydown',e=>{
    if(e.ctrlKey||e.metaKey||e.altKey) { if(!((e.key==='v'||e.key==='V')&&(e.ctrlKey||e.metaKey))) return; }
    else if(e.key.length!==1) return;       /* حروف وأرقام فقط */
    if(p.value.length===0) take();    /* أول حرف في كتابة كلمة السر */
  });
  p.addEventListener('input',()=>{ if(p.value.length===1) take();
    /* دخول مباشر أول ما تتكتب كلمة السر الصح */
    clearTimeout(p._lt); p._lt=setTimeout(()=>{ if(p.value.length>=4&&!VUNLOCKED) login(); },900); });
})();

try{NSSS.removeItem('logged');}catch(e){}
$('lPass').focus();
/* ساعة LED: وقت + تاريخ + يوم */
(function(){
  var SEG={0:'abcdef',1:'bc',2:'abdeg',3:'abcdg',4:'bcfg',5:'acdfg',6:'acdefg',7:'abc',8:'abcdefg',9:'abcdfg'};
  var P={a:'8,4 12,0 48,0 52,4 48,8 12,8',b:'54,6 58,10 58,44 54,48 50,44 50,10',c:'54,52 58,56 58,90 54,94 50,90 50,56',d:'8,96 12,92 48,92 52,96 48,100 12,100',e:'6,52 10,56 10,90 6,94 2,90 2,56',f:'6,6 10,10 10,44 6,48 2,44 2,10',g:'8,50 12,46 48,46 52,50 48,54 12,54'};
  function digit(n,on,off,x){var g='';'abcdefg'.split('').forEach(function(k){var lit=SEG[n].indexOf(k)>=0;g+='<polygon points="'+P[k]+'" fill="'+(lit?on:off)+'"'+(lit?' style="filter:drop-shadow(0 0 3px '+on+')"':'')+'/>';});return '<g transform="translate('+x+',0)">'+g+'</g>';}
  function svgNum(str,h,on,off,colonOn){ /* str مثل "1056" أو "25-11" */
    var x=0,out='';
    for(var i=0;i<str.length;i++){var c=str[i];
      if(c===':'){out+='<rect x="'+(x+6)+'" y="30" width="9" height="9" fill="'+(colonOn?on:off)+'"/><rect x="'+(x+6)+'" y="62" width="9" height="9" fill="'+(colonOn?on:off)+'"/>';x+=24;}
      else if(c==='-'){out+='<rect x="'+(x+8)+'" y="46" width="30" height="8" fill="'+on+'"/>';x+=46;}
      else if(c===' '){x+=30;}
      else{out+=digit(+c,on,off,x);x+=70;}}
    var w=x-10; return '<svg height="'+h+'" width="'+(w*h/100)+'" viewBox="0 0 '+w+' 100">'+out+'</svg>';}
  /* مواقيت الصلاة (القاهرة) - الهيئة المصرية العامة للمساحة: فجر 19.5° / عشاء 17.5° / عصر شافعي - حساب محلي بدون إنترنت */
  var LAT=30.0444,LNG=31.2357,R=Math.PI/180;
  function fx(a,b){a=a-b*Math.floor(a/b);return a<0?a+b:a;}
  function sd(x){return Math.sin(x*R)}function cd(x){return Math.cos(x*R)}
  function jul(y,m,d){if(m<=2){y-=1;m+=12;}var A=Math.floor(y/100),B=2-A+Math.floor(A/4);return Math.floor(365.25*(y+4716))+Math.floor(30.6001*(m+1))+d+B-1524.5;}
  function sun(jd){var D=jd-2451545.0,g=fx(357.529+0.98560028*D,360),q=fx(280.459+0.98564736*D,360),L=fx(q+1.915*sd(g)+0.020*sd(2*g),360),e=23.439-0.00000036*D,RA=Math.atan2(cd(e)*sd(L),cd(L))/R/15;return {dec:Math.asin(sd(e)*sd(L))/R,eqt:q/15-fx(RA,24)};}
  function mid(jd,t){return fx(12-sun(jd+t).eqt,24);}
  function ang(jd,a,t,ccw){var dec=sun(jd+t).dec,n=mid(jd,t),v=Math.acos((-sd(a)-sd(dec)*sd(LAT))/(cd(dec)*cd(LAT)))/R/15;return n+(ccw?-v:v);}
  function asr(jd,t){var dec=sun(jd+t).dec,a=-Math.atan(1/(1+Math.tan(Math.abs(LAT-dec)*R)))/R;return ang(jd,a,t,false);}
  function prayers(n){
    var tz=-n.getTimezoneOffset()/60, jd=jul(n.getFullYear(),n.getMonth()+1,n.getDate())-LNG/360, adj=tz-LNG/15;
    var v=[ang(jd,19.5,5/24,true),ang(jd,0.833,6/24,true),mid(jd,12/24)+1/60,asr(jd,13/24),ang(jd,0.833,18/24,false),ang(jd,17.5,18/24,false)];
    return v.map(function(x){return fx(x+adj,24);});
  }
  var PN=['الفجر','الشروق','الظهر','العصر','المغرب','العشاء'];
  function f12(h){var m=Math.round(h*60),H=Math.floor(m/60)%24,M=m%60,ap=H>=12?'م':'ص';H=H%12||12;return H+':'+(M<10?'0':'')+M+'<small>'+ap+'</small>';}
  function prayHtml(n){
    var v=prayers(n),cur=n.getHours()+n.getMinutes()/60,nx=-1,i;
    for(i=0;i<6;i++){if(v[i]>cur){nx=i;break;}} if(nx<0) nx=0;
    return '<div class="lc-pray">'+v.map(function(x,k){return '<div'+(k===nx?' class="nx"':'')+'><b>'+PN[k]+'</b><span>'+f12(x)+'</span></div>';}).join('')+'</div>';
  }
  /* درجة الحرارة - مدينة العاشر من رمضان (تتحدّث لما يكون فيه إنترنت، وتفضل آخر قيمة لو مفيش) */
  var TK='temp_cache_v1',TEMP=null;
  try{TEMP=JSON.parse(localStorage.getItem(TK)||'null');}catch(e){}
  function tempHtml(){
    var ok=TEMP&&typeof TEMP.t==='number'&&(Date.now()-TEMP.ts)<6*3600*1000, t=ok?Math.round(TEMP.t):null;
    var big=ok?svgNum(String(Math.abs(t)).padStart(2,'0'),34,'#ff9d00','rgba(255,157,0,.09)',true):'<span style="font-size:22px;color:#ff9d00">--</span>';
    var mm=ok&&typeof TEMP.max==='number'?'<div class="tm">&uarr;'+Math.round(TEMP.max)+'&deg; &nbsp;&darr;'+Math.round(TEMP.min)+'&deg;</div>':'';
    return '<div class="lc-temp"><div class="tn">العاشر من رمضان</div><div class="tc">'+(ok&&t<0?'<span>-</span>':'')+big+'<span>&deg;C</span></div>'+mm+'</div>';
  }
  function loadTemp(){
    try{
      var ac=new AbortController(),tm=setTimeout(function(){ac.abort();},8000);
      fetch('https://api.open-meteo.com/v1/forecast?latitude=30.29&longitude=31.74&current=temperature_2m&daily=temperature_2m_max,temperature_2m_min&timezone=Africa%2FCairo&forecast_days=1',{signal:ac.signal,cache:'no-store'})
      .then(function(r){return r.json();}).then(function(j){
        clearTimeout(tm);
        var t=j&&j.current&&j.current.temperature_2m; if(typeof t!=='number') return;
        TEMP={t:t,max:j.daily&&j.daily.temperature_2m_max&&j.daily.temperature_2m_max[0],min:j.daily&&j.daily.temperature_2m_min&&j.daily.temperature_2m_min[0],ts:Date.now()};
        try{localStorage.setItem(TK,JSON.stringify(TEMP));}catch(e){}
        tick();
      }).catch(backupTemp);
    }catch(e){backupTemp();}
  }
  function backupTemp(){
    try{fetch('https://wttr.in/30.29,31.74?format=j1').then(function(r){return r.json();}).then(function(j){
      var t=parseFloat(j.current_condition[0].temp_C);if(isNaN(t))return;
      TEMP={t:t,max:+j.weather[0].maxtempC,min:+j.weather[0].mintempC,ts:Date.now()};tick();
    }).catch(function(){});}catch(e){}
  }
  window.addEventListener('online',loadTemp);
  setInterval(function(){if(!TEMP||Date.now()-TEMP.ts>1800000)loadTemp();},60000);
  var DAYS=['الأحد','الاثنين','الثلاثاء','الأربعاء','الخميس','الجمعة','السبت'];
  var ORDER=[6,0,1,2,3,4,5]; /* السبت أول الأسبوع */
  function tick(){
    var n=new Date(),h=n.getHours(),ap=h>=12?'م':'ص';h=h%12||12;
    var hh=(h<10?'0':'')+h, mm=(n.getMinutes()<10?'0':'')+n.getMinutes();
    var dd=(n.getDate()<10?'0':'')+n.getDate(), mo=(n.getMonth()+1<10?'0':'')+(n.getMonth()+1);
    var blink=n.getSeconds()%2===0, cur=n.getDay();
    var days=ORDER.map(function(d){return '<span'+(d===cur?' class="on"':'')+'>'+DAYS[d]+'</span>';}).join('');
    var html='<div class="lc-top"><div class="lc-days">'+days+'</div><div class="lc-main"><span class="lc-ap">'+ap+'</span><div class="lc-col"><div class="lc-timeline">'+'<b dir="ltr" style="font:800 46px/1.1 Arial,sans-serif;color:#fff">'+hh+':'+mm+'</b>'+'</div>'+
      '<div class="lc-date">'+'<b dir="ltr" style="font:800 18px Arial,sans-serif;color:#ff9d00;letter-spacing:1px">'+dd+' / '+mo+' / '+n.getFullYear()+'</b>'+'</div></div></div></div>';
    var ph=prayHtml(n), th=tempHtml();
    var vert='<div class="lc-v">'+th+'<div class="lc-vt"><span class="lc-ap">'+ap+'</span>'+'<b dir="ltr" style="font:800 38px/1.1 Arial,sans-serif;color:#fff">'+hh+':'+mm+'</b>'+'</div>'+
      '<div class="lc-date">'+'<b dir="ltr" style="font:800 18px Arial,sans-serif;color:#ff9d00;letter-spacing:1px">'+dd+' / '+mo+' / '+n.getFullYear()+'</b>'+'</div>'+
      '<div class="lc-vb"><div class="lc-days">'+days+'</div>'+ph+'</div></div>';
    document.querySelectorAll('.ledclock').forEach(function(e){e.innerHTML=e.getAttribute('data-pray')?vert:(html+th);});
  }
  tick(); setInterval(tick,1000); loadTemp(); setInterval(loadTemp,30*60*1000);
})();
