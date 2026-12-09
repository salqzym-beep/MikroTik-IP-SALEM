const {list,get}=require('@vercel/blob');
const crypto=require('crypto');
const TOKEN=process.env.BLOB_READ_WRITE_TOKEN, COOKIE='mokh_session';
const key=()=>crypto.createHash('sha256').update(TOKEN).digest();
function getSession(req){
 const c=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='));
 if(!c)return null;try{const [x,s]=decodeURIComponent(c.slice(COOKIE.length+1)).split('.');const v=crypto.createHmac('sha256',key()).update(x).digest('base64url');if(v!==s)return null;const p=JSON.parse(Buffer.from(x,'base64url'));return p.exp>Date.now()?p:null}catch{return null}
}
async function readConfig(){const a=await list({prefix:'mokh/config.json',limit:1,token:TOKEN});if(!a.blobs.length)throw Error('لا توجد إعدادات محفوظة');const b=await get(a.blobs[0].url,{access:'private',token:TOKEN}),chunks=[];for await(const x of b.stream)chunks.push(x);return JSON.parse(Buffer.concat(chunks).toString())}
const dec=v=>{if(!v)return '';const [i,t,d]=v.split('.'),c=crypto.createDecipheriv('aes-256-gcm',key(),Buffer.from(i,'base64'));c.setAuthTag(Buffer.from(t,'base64'));return Buffer.concat([c.update(Buffer.from(d,'base64')),c.final()]).toString()};
module.exports=async(req,res)=>{
 try{
  if(!TOKEN)return res.status(500).json({error:'BLOB_READ_WRITE_TOKEN غير مضبوط'});
  if(req.method!=='POST')return res.status(405).json({error:'Method not allowed'});
  const s=getSession(req);if(!s||s.role!=='client')return res.status(401).json({error:'انتهت الجلسة، سجل الدخول من جديد'});
  const b=req.body||{},cfg=await readConfig(),client=cfg.clients.find(x=>x.id===s.id);
  if(!client)return res.status(401).json({error:'حساب العميل غير موجود'});
  const network=cfg.networks.find(x=>x.id===b.networkId&&client.networkIds.includes(x.id));
  if(!network)return res.status(403).json({error:'هذه الشبكة غير مخصصة لحسابك'});
  const endpoint=String(b.endpoint||'').replace(/^\\/+|\\/+$/g,'');
  if(!endpoint||endpoint.includes('..')||!/^([a-zA-Z0-9_-]+\\/?)+$/.test(endpoint))return res.status(400).json({error:'مسار API غير صالح'});
  const method=String(b.method||'GET').toUpperCase();if(!['GET','DELETE','PATCH'].includes(method))return res.status(405).json({error:'طريقة غير مسموحة'});
  const p=client.permissions||[];
  if(endpoint==='system/identity'&&!p.length){} 
  else if(endpoint==='ip/hotspot/active'&&method==='GET'&&!p.includes('active'))return res.status(403).json({error:'ليس لديك صلاحية مشاهدة المتصلين'});
  else if(endpoint.startsWith('ip/hotspot/active/')&&method==='DELETE'&&!p.includes('kick'))return res.status(403).json({error:'ليس لديك صلاحية فصل المتصلين'});
  else if(endpoint==='tool/netwatch'&&!p.includes('neighbors'))return res.status(403).json({error:'ليس لديك صلاحية مشاهدة قائمة القطع'});
  else if(endpoint==='interface'&&!p.includes('interfaces'))return res.status(403).json({error:'ليس لديك صلاحية مشاهدة المنافذ'});
  else if(endpoint.startsWith('interface/')&&method==='PATCH'&&!p.includes('toggleInterface'))return res.status(403).json({error:'ليس لديك صلاحية تعديل المنافذ'});
  else if(!['system/identity','ip/hotspot/active','tool/netwatch','interface'].includes(endpoint)&&!endpoint.startsWith('ip/hotspot/active/')&&!endpoint.startsWith('interface/')){if(!p.includes('custom'))return res.status(403).json({error:'ليس لديك صلاحية المسار المخصص'});}
  let host=String(network.host||'').trim().replace(/\\/$/,'');if(!/^https?:\\/\\//i.test(host))host='http://'+host;
  const url=host+'/rest/'+endpoint;
  const headers={'Authorization':'Basic '+Buffer.from(network.routerUsername+':'+dec(network.routerPassword)).toString('base64'),'Accept':'application/json'};
  if(b.body!==undefined)headers['Content-Type']='application/json';
  const upstream=await fetch(url,{method,headers,body:['PATCH'].includes(method)?JSON.stringify(b.body||{}):undefined,signal:AbortSignal.timeout(12000)});
  const raw=await upstream.text();let data;try{data=raw?JSON.parse(raw):{ok:true}}catch{data={message:raw}}
  if(!upstream.ok)return res.status(upstream.status).json({error:data.message||data.error||('Router HTTP '+upstream.status),routerStatus:upstream.status});
  return res.status(200).json(data);
 }catch(e){console.error(e);return res.status(502).json({error:e.name==='TimeoutError'?'انتهت مهلة الاتصال بالراوتر من خادم Vercel':e.message||'تعذر الاتصال بالراوتر من خادم Vercel'})}
};