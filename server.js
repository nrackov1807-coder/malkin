const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
try{for(const l of fs.readFileSync(path.join(__dirname,'.env'),'utf8').split('\n')){const m=l.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/);if(m&&!process.env[m[1]])process.env[m[1]]=m[2]}}catch{}
const E=process.env,PORT=E.PORT||3000,BASE=(E.BASE_URL||`http://localhost:${PORT}`).replace(/\/$/,'');
const SECRET=E.SESSION_SECRET||crypto.randomBytes(32).toString('hex');
const USERS=path.join(__dirname,'users.json');
let users={};try{users=JSON.parse(fs.readFileSync(USERS))}catch(e){if(e.code!=='ENOENT')throw e}
const b64=b=>Buffer.from(b).toString('base64url');
const mac=s=>crypto.createHmac('sha256',SECRET).update(s).digest('base64url');
const sign=o=>{const p=b64(JSON.stringify(o));return p+'.'+mac(p)};
function verify(t=''){const[p,s]=t.split('.');if(!p||!s)return null;const a=Buffer.from(s),b=Buffer.from(mac(p));
 if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return null;const o=JSON.parse(Buffer.from(p,'base64url'));return o.exp>Date.now()?o:null}
const cookies=r=>Object.fromEntries((r.headers.cookie||'').split(';').map(c=>c.trim().split('=')));
const cookie=(n,v,age)=>`${n}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${BASE.startsWith('https')?'; Secure':''}`;
const send=(res,code,body,type='application/json',head={})=>{res.writeHead(code,{'Content-Type':type+'; charset=utf-8',...head});res.end(type==='application/json'?JSON.stringify(body):body)};
const go=(res,url,c)=>{res.writeHead(302,{Location:url,...(c&&{'Set-Cookie':c})});res.end()};
async function post(url,data){const r=await fetch(url,{method:'POST',body:new URLSearchParams(data)});const j=await r.json();if(!r.ok||j.error)throw new Error(url+' '+JSON.stringify(j));return j}

const providers={
 google:{ready:()=>E.GOOGLE_CLIENT_ID&&E.GOOGLE_CLIENT_SECRET,
  url:(state,challenge,redirect)=>'https://accounts.google.com/o/oauth2/v2/auth?'+new URLSearchParams({response_type:'code',client_id:E.GOOGLE_CLIENT_ID,redirect_uri:redirect,scope:'openid email profile',state,code_challenge:challenge,code_challenge_method:'S256'}),
  async user(q,verifier,redirect){const t=await post('https://oauth2.googleapis.com/token',{grant_type:'authorization_code',code:q.code,client_id:E.GOOGLE_CLIENT_ID,client_secret:E.GOOGLE_CLIENT_SECRET,redirect_uri:redirect,code_verifier:verifier});
   const u=JSON.parse(Buffer.from(t.id_token.split('.')[1],'base64url'));return{id:'google:'+u.sub,name:u.name||u.email,email:u.email}}},
 vk:{ready:()=>E.VK_CLIENT_ID,
  url:(state,challenge,redirect)=>'https://id.vk.ru/authorize?'+new URLSearchParams({response_type:'code',client_id:E.VK_CLIENT_ID,redirect_uri:redirect,scope:'email',state,code_challenge:challenge,code_challenge_method:'S256'}),
  async user(q,verifier,redirect){const t=await post('https://id.vk.ru/oauth2/auth',{grant_type:'authorization_code',code:q.code,code_verifier:verifier,client_id:E.VK_CLIENT_ID,device_id:q.device_id,redirect_uri:redirect,state:q.state});
   const{user:u}=await post('https://id.vk.ru/oauth2/user_info',{client_id:E.VK_CLIENT_ID,access_token:t.access_token});
   return{id:'vk:'+u.user_id,name:`${u.first_name} ${u.last_name}`.trim(),email:u.email}}}};

const hits={};
const limited=id=>{const now=Date.now();hits[id]=(hits[id]||[]).filter(t=>now-t<3600e3);if(hits[id].length>=Number(E.HOURLY_LIMIT||30))return true;hits[id].push(now);return false};

http.createServer(async(req,res)=>{try{
 const url=new URL(req.url,BASE),p=url.pathname,c=cookies(req);
 const me=verify(c.session),user=me&&users[me.id];
 if(req.method==='GET'&&p==='/')return send(res,200,fs.readFileSync(path.join(__dirname,'index.html')),'text/html');
 if(p==='/api/me')return send(res,200,{user:user?{name:user.name}:null,google:!!providers.google.ready(),vk:!!providers.vk.ready()});
 const m=p.match(/^\/auth\/(google|vk)(\/callback)?$/);
 if(m){const pr=providers[m[1]],redirect=`${BASE}/auth/${m[1]}/callback`;
  if(!pr.ready())return send(res,503,'Вход не настроен: заполните .env','text/plain');
  if(!m[2]){const state=crypto.randomBytes(24).toString('base64url'),verifier=crypto.randomBytes(48).toString('base64url');
   return go(res,pr.url(state,crypto.createHash('sha256').update(verifier).digest('base64url'),redirect),cookie('oauth',sign({state,verifier,exp:Date.now()+600e3}),600))}
  const q=Object.fromEntries(url.searchParams),o=verify(c.oauth);
  if(!o||!q.code||q.state!==o.state)return go(res,'/?error=1');
  let u;try{u=await pr.user(q,o.verifier,redirect)}catch(e){console.error(e.message);return go(res,'/?error=1')}
  users[u.id]={...u,created:users[u.id]?.created||new Date().toISOString()};fs.writeFileSync(USERS,JSON.stringify(users,null,1));
  return go(res,'/',[cookie('session',sign({id:u.id,exp:Date.now()+30*864e5}),30*86400),cookie('oauth','',0)])}
 if(req.method==='POST'&&p==='/logout')return send(res,200,{},undefined,{'Set-Cookie':cookie('session','',0)});
 if(req.method==='POST'&&p==='/api/chat'){
  if(!user)return send(res,401,{error:'Сначала зарегистрируйтесь'});
  if(req.headers.origin&&req.headers.origin!==new URL(BASE).origin)return send(res,403,{error:'Запрещено'});
  let body='';for await(const d of req){body+=d;if(body.length>50000)return send(res,413,{error:'Слишком длинный чат, начните новый'})}
  const messages=JSON.parse(body).messages.slice(-20).map(x=>({role:x.role==='assistant'?'assistant':'user',content:String(x.content)}));
  while(messages[0]&&messages[0].role!=='user')messages.shift();
  if(limited(user.id))return send(res,429,{error:'Лимит сообщений на этот час исчерпан'});
  const r=await fetch('https://api.anthropic.com/v1/messages',{method:'POST',headers:{'x-api-key':E.ANTHROPIC_API_KEY,'anthropic-version':'2023-06-01','content-type':'application/json'},
   body:JSON.stringify({model:E.MODEL||'claude-haiku-5-5',max_tokens:1024,messages,system:'Ты Малкин, дружелюбный ИИ-помощник. Отвечай кратко, без markdown. Если спросят, честно говори, что ты ИИ на модели Claude.'})});
  const j=await r.json();if(!r.ok){console.error(j);return send(res,502,{error:'ИИ сейчас не отвечает'})}
  return send(res,200,{text:j.content.filter(b=>b.type==='text').map(b=>b.text).join('')})}
 send(res,404,{error:'Не найдено'});
}catch(e){console.error(e);if(!res.headersSent)send(res,500,{error:'Ошибка сервера'})}}).listen(PORT,()=>console.log('Малкин: '+BASE));
