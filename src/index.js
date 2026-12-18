import http from "node:http";
import crypto from "node:crypto";
import pg from "pg";
const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL?.includes("railway") ? { rejectUnauthorized: false } : undefined, max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
const PORT = Number(process.env.PORT || 8080), FIRST_DEFAULT_MS = 2400000, GRACE_MS = 45000, STALE_MS = 60000, ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
const POLICY_URL = "https://raw.githubusercontent.com/KianNet3/KianNet-Panel-2.4.6/main/policy-2.4.6.json";
const CORS = { "access-control-allow-origin":"*", "access-control-allow-methods":"GET,POST,OPTIONS", "access-control-allow-headers":"content-type,authorization,x-device-id,x-device-secret", "cache-control":"no-store" };
const defaults = { enabled:true, freeQuotaEnabled:true, freeQuotaTotalMinutes:100, freeQuotaFirstSessionMinutes:50, freeConfigRefreshMinutes:30, adEnabled:false, adText:"", adImageUrl:"", adDurationSeconds:8 };
let policy = { ...defaults }, policyLoadedAt = 0, policyReady = false;
const quotaNumber = (value, fallback) => Number.isFinite(Number(value)) ? Math.trunc(Number(value)) : fallback;
const totalMinutes = () => Math.max(0, Math.min(150000000000, quotaNumber(policy.freeQuotaTotalMinutes, 100)));
const firstMinutes = () => Math.max(0, Math.min(totalMinutes(), quotaNumber(policy.freeQuotaFirstSessionMinutes, 50)));
const totalMs = () => totalMinutes() * 60000;
const firstMs = () => firstMinutes() * 60000;
const MAX_DEVICE_QUOTA_MINUTES = 150000000000;
function deviceQuota(d, now = Date.now()) {
 const expires = d?.custom_quota_expires_at ? new Date(d.custom_quota_expires_at).getTime() : 0;
 const custom = d?.custom_quota_minutes != null && expires > now;
 const total = custom ? Math.max(1, Math.min(MAX_DEVICE_QUOTA_MINUTES, quotaNumber(d.custom_quota_minutes, totalMinutes()))) * 60000 : totalMs();
 return { totalMs: total, firstMs: Math.min(total, firstMs()), custom, expiresAt: custom ? new Date(expires).toISOString() : null, expiresAtMs: custom ? expires : 0 };
}
function send(res,status,data){res.writeHead(status,{...CORS,"content-type":"application/json; charset=utf-8"});res.end(JSON.stringify(data));}
function dayKey(){const p=new Intl.DateTimeFormat("en-US",{timeZone:"Asia/Tehran",year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(new Date());const v=Object.fromEntries(p.map(x=>[x.type,x.value]));return v.year+"-"+v.month+"-"+v.day;}
function hash(v){return crypto.createHash("sha256").update(v).digest("hex");}
function publicDeviceCode(id){const raw=String(id||"").replace(/[^a-f0-9]/gi,"").toUpperCase();return "KN-"+raw.slice(-12);}
function equal(a,b){const x=Buffer.from(String(a||"")),y=Buffer.from(String(b||""));return x.length===y.length&&crypto.timingSafeEqual(x,y);}
async function body(req){let raw="";for await(const c of req){raw+=c;if(raw.length>16384)throw Error("body_too_large");}return raw?JSON.parse(raw):{};}
async function refreshPolicy(){
 try {
  const r=await fetch(POLICY_URL,{headers:{"cache-control":"no-cache"},signal:AbortSignal.timeout(8000)});
  if(!r.ok)throw Error("policy_http_"+r.status);
  const p=await r.json();
  if(p.targetVersionName!=="2.4.6"||Number(p.targetVersionCode)!==769)throw Error("policy_version_mismatch");
  const rawTotal=Number(p.freeQuotaTotalMinutes),rawFirst=Number(p.freeQuotaFirstSessionMinutes);
  const total=Math.max(0,Math.min(150000000000,Number.isFinite(rawTotal)?Math.trunc(rawTotal):100));
  const first=Math.max(0,Math.min(total,Number.isFinite(rawFirst)?Math.trunc(rawFirst):Math.min(50,total)));
  const nextPolicy={...defaults,...p,freeQuotaTotalMinutes:total,freeQuotaFirstSessionMinutes:first};
  await pool.query("INSERT INTO kn_policy_cache(id,policy_json,updated_at) VALUES(1,$1::jsonb,now()) ON CONFLICT(id) DO UPDATE SET policy_json=EXCLUDED.policy_json,updated_at=EXCLUDED.updated_at",[JSON.stringify(nextPolicy)]);
  policy=nextPolicy;
  policyLoadedAt=Date.now();
  policyReady=true;
 } catch(e){console.error("Policy refresh failed; retaining last good policy:",e.message);}
}
async function init(){
 if(!process.env.DATABASE_URL)throw Error("DATABASE_URL is required");
 await pool.query(`
 CREATE TABLE IF NOT EXISTS kn_devices(device_id VARCHAR(80) PRIMARY KEY,secret_hash CHAR(64) NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),last_seen_at TIMESTAMPTZ,disabled BOOLEAN NOT NULL DEFAULT false,quota_day DATE NOT NULL DEFAULT (timezone('Asia/Tehran',now())::date),used_ms BIGINT NOT NULL DEFAULT 0,session_count SMALLINT NOT NULL DEFAULT 0);
 ALTER TABLE kn_devices ADD COLUMN IF NOT EXISTS custom_quota_minutes BIGINT;
 ALTER TABLE kn_devices ADD COLUMN IF NOT EXISTS custom_quota_expires_at TIMESTAMPTZ;
 CREATE TABLE IF NOT EXISTS kn_sessions(session_id UUID PRIMARY KEY,device_id VARCHAR(80) NOT NULL REFERENCES kn_devices(device_id) ON DELETE CASCADE,started_at TIMESTAMPTZ NOT NULL DEFAULT now(),heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),ended_at TIMESTAMPTZ,charged_ms BIGINT NOT NULL DEFAULT 0,session_number SMALLINT NOT NULL,limit_ms BIGINT NOT NULL DEFAULT 2400000,status VARCHAR(16) NOT NULL DEFAULT 'active');
 ALTER TABLE kn_sessions ADD COLUMN IF NOT EXISTS limit_ms BIGINT NOT NULL DEFAULT 2400000;
 CREATE UNIQUE INDEX IF NOT EXISTS kn_one_active_session_per_device ON kn_sessions(device_id) WHERE status='active';
 CREATE INDEX IF NOT EXISTS kn_sessions_device_day ON kn_sessions(device_id,started_at DESC);
 CREATE TABLE IF NOT EXISTS kn_admin_logs(id BIGSERIAL PRIMARY KEY,action VARCHAR(80) NOT NULL,detail JSONB NOT NULL DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE INDEX IF NOT EXISTS kn_admin_logs_created_at ON kn_admin_logs(created_at DESC);
 CREATE TABLE IF NOT EXISTS kn_policy_cache(id SMALLINT PRIMARY KEY CHECK(id=1),policy_json JSONB NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now());`);
 const cached=await pool.query("SELECT policy_json,updated_at FROM kn_policy_cache WHERE id=1");
 if(cached.rowCount){policy={...defaults,...cached.rows[0].policy_json};policyLoadedAt=new Date(cached.rows[0].updated_at).getTime();policyReady=true;}
}
async function auth(req,c,allowEnroll=false){
 const id=req.headers["x-device-id"],secret=req.headers["x-device-secret"];
 if(typeof id!=="string"||id.length<8||id.length>80||typeof secret!=="string"||secret.length<32||secret.length>200)return null;
 let q=await c.query("SELECT * FROM kn_devices WHERE device_id=$1 FOR UPDATE",[id]);
 let d=q.rows[0];
 if(!d && allowEnroll){
  if(!/^[A-Za-z0-9_-]{8,80}$/.test(id))return null;
  await c.query("INSERT INTO kn_devices(device_id,secret_hash) VALUES($1,$2) ON CONFLICT(device_id) DO NOTHING",[id,hash(secret)]);
  q=await c.query("SELECT * FROM kn_devices WHERE device_id=$1 FOR UPDATE",[id]);
  d=q.rows[0];
 }
 if(!d||d.disabled||!equal(d.secret_hash,hash(secret)))return null;
 const reset=await c.query("UPDATE kn_devices SET quota_day=$2::date,used_ms=0,session_count=0 WHERE device_id=$1 AND quota_day<>$2::date RETURNING *",[id,dayKey()]);
 if(reset.rowCount)await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE device_id=$1 AND status='active'",[id]);
 await c.query("UPDATE kn_devices SET last_seen_at=now() WHERE device_id=$1",[id]);
 return reset.rows[0]||d;
}
async function withDevice(req,res,fn,allowEnroll=false){
 const c=await pool.connect();try{await c.query("BEGIN");const d=await auth(req,c,allowEnroll);if(!d){await c.query("ROLLBACK");return send(res,401,{error:"device_auth_failed"});}const out=await fn(c,d);await c.query("COMMIT");send(res,200,out);}
 catch(e){await c.query("ROLLBACK").catch(()=>{});console.error(e);send(res,500,{error:"server_error"});}finally{c.release();}
}
async function refreshSessionLimit(c,s,deviceTotalMs=totalMs(),deviceFirstMs=firstMs()){
 if(!s)return s;
 const row=(await c.query("SELECT used_ms FROM kn_devices WHERE device_id=$1",[s.device_id])).rows[0];
 if(!row)return s;
 const used=Number(row.used_ms),charged=Number(s.charged_ms),baseUsed=Math.max(0,used-charged);
 const boundary=Number(s.session_number)===1?deviceFirstMs:deviceTotalMs;
 const nextLimit=Math.max(0,boundary-baseUsed);
 if(nextLimit!==Number(s.limit_ms)){
  const updated=await c.query("UPDATE kn_sessions SET limit_ms=$2 WHERE session_id=$1 RETURNING *",[s.session_id,nextLimit]);
  return updated.rows[0]||{...s,limit_ms:nextLimit};
 }
 return s;
}
async function charge(c,s,deviceTotalMs=totalMs()){
 if(!s)return 0;
 const remaining=Math.max(0,Number(s.limit_ms)-Number(s.charged_ms));
 const delta=Math.max(0,Math.min(Date.now()-new Date(s.heartbeat_at).getTime(),GRACE_MS,remaining));
 if(delta){await c.query("UPDATE kn_devices SET used_ms=LEAST($2,used_ms+$3) WHERE device_id=$1",[s.device_id,deviceTotalMs,delta]);await c.query("UPDATE kn_sessions SET heartbeat_at=now(),charged_ms=charged_ms+$2 WHERE session_id=$1",[s.session_id,delta]);}
 return delta;
}
async function adminAuthorized(req){
 const authHeader=String(req.headers.authorization||"");
 if(ADMIN_TOKEN&&equal(authHeader,"Bearer "+ADMIN_TOKEN))return true;
 const token=authHeader.replace(/^Bearer\s+/i,"");
 if(!token||token.length<20||token.length>500)return false;
 try{
  const r=await fetch("https://api.github.com/repos/KianNet3/KianNet-Panel-2.4.6",{headers:{authorization:"Bearer "+token,accept:"application/vnd.github+json","x-github-api-version":"2022-11-28"},signal:AbortSignal.timeout(7000)});
  return r.ok;
 }catch{return false;}
}
const server=http.createServer(async(req,res)=>{
 if(req.method==="OPTIONS"){res.writeHead(204,CORS);return res.end();}
 const url=new URL(req.url,"http://localhost");
 try{
  // Device quota requests use the last validated in-memory panel policy.
  // Policy synchronization runs in the background; never wait for GitHub on the connect path.
  if(url.pathname.startsWith("/v1/")){
   const appVersion=Number(req.headers["x-kiannet-version-code"]),minimum=Number(policy.minVersionCode||0);
   if(!Number.isInteger(appVersion)||appVersion<minimum)return send(res,426,{error:"app_update_required",minVersionCode:minimum,latestVersionName:policy.latestVersionName||"2.4.5",updateUrl:policy.updateUrl||"https://t.me/kian_Net1",message:policy.message||"لطفاً کیان‌نت را به آخرین نسخه به‌روزرسانی کنید."});
  }
  if(req.method==="GET"&&url.pathname==="/")return send(res,200,{ok:true,service:"kiannet-control-api",version:"2.4.6",health:"/health",policy:"/v1/policy",adminRefresh:"/admin/refresh-policy"});
  if(req.method==="GET"&&url.pathname==="/health")return send(res,200,{ok:true,service:"kiannet-stage6",policyLoadedAt:policyLoadedAt?new Date(policyLoadedAt).toISOString():null,quota:{enabled:!!policy.freeQuotaEnabled,totalMinutes:Math.floor(totalMs()/60000),firstSessionMinutes:Math.floor(firstMs()/60000),secondSessionMinutes:Math.floor((totalMs()-firstMs())/60000)},features:{perDeviceQuota:true,quotaExpiryDays:30}});
  if(req.method==="GET"&&url.pathname==="/v1/policy")return send(res,200,{...policy,policyLoadedAt:policyLoadedAt?new Date(policyLoadedAt).toISOString():null});
  if(req.method==="POST"&&url.pathname==="/v1/register"){
   const b=await body(req),id=String(b.deviceId||""),secret=String(b.deviceSecret||"");
   if(!/^[A-Za-z0-9_-]{8,80}$/.test(id)||secret.length<32||secret.length>200)return send(res,400,{error:"invalid_device_credentials"});
   const old=await pool.query("SELECT secret_hash,disabled,custom_quota_minutes,custom_quota_expires_at FROM kn_devices WHERE device_id=$1",[id]);
   if(old.rowCount){if(old.rows[0].disabled)return send(res,403,{error:"device_disabled"});if(!equal(old.rows[0].secret_hash,hash(secret)))return send(res,409,{error:"device_identity_conflict"});}
   else await pool.query("INSERT INTO kn_devices(device_id,secret_hash) VALUES($1,$2)",[id,hash(secret)]);
   const device=(await pool.query("SELECT custom_quota_minutes,custom_quota_expires_at FROM kn_devices WHERE device_id=$1",[id])).rows[0];
   const quota=deviceQuota(device);
   return send(res,200,{registered:true,deviceCode:publicDeviceCode(id),policy:{enabled:!!policy.freeQuotaEnabled,totalMinutes:Math.floor(quota.totalMs/60000),firstSessionMinutes:Math.floor(quota.firstMs/60000),secondSessionMinutes:Math.floor((quota.totalMs-quota.firstMs)/60000),custom:quota.custom,expiresAt:quota.expiresAt,expiresAtMs:quota.expiresAtMs,resetTime:"00:00",timeZone:"Asia/Tehran"}});
  }
  if(req.method==="GET"&&url.pathname==="/v1/status")return withDevice(req,res,async(c,d)=>{
   const quota=deviceQuota(d);
   const a=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);
   let active=false;
   if(a.rowCount){
    const s=await refreshSessionLimit(c,a.rows[0],quota.totalMs,quota.firstMs);
    const stale=Date.now()-new Date(s.heartbeat_at).getTime()>STALE_MS;
    // Status polling is also a server-side heartbeat: charge elapsed time on every poll.
    await charge(c,s,quota.totalMs);
    const latest=(await c.query("SELECT charged_ms,limit_ms FROM kn_sessions WHERE session_id=$1",[s.session_id])).rows[0];
    const reached=Number(latest.charged_ms)>=Number(latest.limit_ms);
    if(stale||reached){
     await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);
    }else{
     active=true;
    }
   }
   const q=(await c.query("SELECT used_ms,session_count FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0],used=Number(q.used_ms),total=quota.totalMs,first=quota.firstMs;
   return{deviceCode:publicDeviceCode(d.device_id),enabled:!!policy.freeQuotaEnabled,totalMs:total,firstSessionMs:first,usedMs:used,remainingMs:Math.max(0,total-used),sessionCount:q.session_count,active,nextSessionMinutes:Math.floor((used<first?first-used:total-used)/60000),customQuota:quota.custom,quotaExpiresAt:quota.expiresAt,day:dayKey()};
  });
  if(req.method==="POST"&&url.pathname==="/v1/start"){
   if(!policyReady)return send(res,503,{error:"panel_policy_unavailable",message:"پنل در حال آماده‌سازی است؛ چند لحظه دیگر دوباره تلاش کنید."});
   return withDevice(req,res,async(c,d)=>{
   const quota=deviceQuota(d);
   if(!policy.freeQuotaEnabled)return{started:true,unlimited:true,sessionLimitMs:0,remainingMs:quota.totalMs};
   const a=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);
   if(a.rowCount){
    const s=a.rows[0];
    if(Date.now()-new Date(s.heartbeat_at).getTime()<=STALE_MS){
     const q=(await c.query("SELECT used_ms FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0];
     return{started:true,resumed:true,recovered:true,sessionId:s.session_id,sessionNumber:s.session_number,sessionLimitMs:s.limit_ms,totalMs:quota.totalMs,usedMs:Number(q.used_ms),remainingMs:Math.max(0,quota.totalMs-Number(q.used_ms)),heartbeatSeconds:20};
    }
    await charge(c,s,quota.totalMs);
    await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);
   }
   const q=(await c.query("SELECT * FROM kn_devices WHERE device_id=$1 FOR UPDATE",[d.device_id])).rows[0],used=Number(q.used_ms),total=quota.totalMs,first=quota.firstMs;
   if(used>=total)return{started:false,error:"daily_quota_exhausted",remainingMs:0};
   const number=used<first?1:2,segment=number===1?first-used:total-used,limit=Math.min(segment,total-used),id=crypto.randomUUID();
   await c.query("INSERT INTO kn_sessions(session_id,device_id,session_number,limit_ms) VALUES($1,$2,$3,$4)",[id,d.device_id,number,limit]);
   await c.query("UPDATE kn_devices SET session_count=$2 WHERE device_id=$1",[d.device_id,number]);
   return{started:true,sessionId:id,sessionNumber:number,sessionLimitMs:limit,totalMs:total,usedMs:used,remainingMs:total-used,heartbeatSeconds:20};
  },true);
  }
  if(req.method==="POST"&&url.pathname==="/v1/heartbeat")return withDevice(req,res,async(c,d)=>{
   const q=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);if(!q.rowCount)return{active:false,error:"no_active_session"};
   const quota=deviceQuota(d);const s=await refreshSessionLimit(c,q.rows[0],quota.totalMs,quota.firstMs);await charge(c,s,quota.totalMs);
   const latest=(await c.query("SELECT charged_ms,limit_ms FROM kn_sessions WHERE session_id=$1",[s.session_id])).rows[0];
   const used=Number((await c.query("SELECT used_ms FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0].used_ms),total=quota.totalMs;
   const reached=Number(latest.charged_ms)>=Number(latest.limit_ms)||used>=total;
   if(reached){await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);return{active:false,limitReached:true,totalMs:total,remainingMs:Math.max(0,total-used),usedMs:used};}
   return{active:true,limitReached:false,totalMs:total,remainingMs:total-used,usedMs:used};
  });
  if(req.method==="POST"&&url.pathname==="/v1/stop")return withDevice(req,res,async(c,d)=>{
   const q=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);if(!q.rowCount)return{stopped:true};
   const quota=deviceQuota(d);const s=await refreshSessionLimit(c,q.rows[0],quota.totalMs,quota.firstMs);await charge(c,s,quota.totalMs);await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);
   const used=Number((await c.query("SELECT used_ms FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0].used_ms);return{stopped:true,totalMs:quota.totalMs,usedMs:used,remainingMs:Math.max(0,quota.totalMs-used)};
  });
  if(url.pathname.startsWith("/admin/")){
   if(!await adminAuthorized(req))return send(res,401,{error:"admin_unauthorized"});
   if(req.method==="POST"&&url.pathname==="/admin/refresh-policy"){
    await refreshPolicy();
    const total=Math.floor(totalMs()/60000),first=Math.floor(firstMs()/60000);
    return send(res,200,{ok:true,policyLoadedAt:policyLoadedAt?new Date(policyLoadedAt).toISOString():null,quota:{enabled:!!policy.freeQuotaEnabled,totalMinutes:total,firstSessionMinutes:first,secondSessionMinutes:total-first}});
   }
   if(req.method==="POST"&&url.pathname==="/admin/audit"){
    const b=await body(req),action=String(b.action||"").slice(0,80),detail=b.detail&&typeof b.detail==="object"?b.detail:{};
    if(!action)return send(res,400,{error:"invalid_request"});
    await pool.query("INSERT INTO kn_admin_logs(action,detail) VALUES($1,$2::jsonb)",[action,JSON.stringify(detail)]);
    return send(res,200,{ok:true});
   }
   if(req.method==="GET"&&url.pathname==="/admin/logs"){
    const q=await pool.query("SELECT id,action,detail,created_at FROM kn_admin_logs ORDER BY id DESC LIMIT 200");
    return send(res,200,{logs:q.rows});
   }
   if(req.method==="GET"&&url.pathname==="/admin/devices"){
    const q=await pool.query("SELECT d.device_id,d.created_at,d.last_seen_at,d.disabled,d.quota_day,d.used_ms,d.session_count,d.custom_quota_minutes,d.custom_quota_expires_at,s.session_number,s.started_at,s.heartbeat_at,CASE WHEN d.last_seen_at>now()-interval '30 seconds' THEN true ELSE false END AS active FROM kn_devices d LEFT JOIN LATERAL (SELECT * FROM kn_sessions x WHERE x.device_id=d.device_id AND x.status='active' ORDER BY x.started_at DESC LIMIT 1) s ON true ORDER BY d.last_seen_at DESC NULLS LAST LIMIT 1000");
    return send(res,200,{devices:q.rows.map(d=>{const quota=deviceQuota(d);return {...d,device_code:publicDeviceCode(d.device_id),used_ms:Number(d.used_ms),effective_quota_minutes:Math.floor(quota.totalMs/60000),remaining_ms:Math.max(0,quota.totalMs-Number(d.used_ms)),custom_quota_active:quota.custom,custom_quota_expires_at:quota.expiresAt};}),policy:{totalMinutes:Math.floor(totalMs()/60000),firstSessionMinutes:Math.floor(firstMs()/60000),secondSessionMinutes:Math.floor((totalMs()-firstMs())/60000)}});
   }
   if(req.method==="POST"&&url.pathname==="/admin/device"){
    const b=await body(req);
    if(typeof b.deviceId!=="string")return send(res,400,{error:"invalid_request"});
    const hasQuota=Object.prototype.hasOwnProperty.call(b,"dailyQuotaMinutes");
    if(hasQuota&&b.dailyQuotaMinutes!==null&&(!Number.isSafeInteger(b.dailyQuotaMinutes)||b.dailyQuotaMinutes<1||b.dailyQuotaMinutes>MAX_DEVICE_QUOTA_MINUTES))return send(res,400,{error:"invalid_daily_quota"});
    let q;
    if(hasQuota){
     q=await pool.query("UPDATE kn_devices SET disabled=COALESCE($2,disabled),custom_quota_minutes=$3,custom_quota_expires_at=CASE WHEN $3::bigint IS NULL THEN NULL ELSE now()+interval '30 days' END WHERE device_id=$1 RETURNING device_id,disabled,custom_quota_minutes,custom_quota_expires_at",[b.deviceId,typeof b.disabled==="boolean"?b.disabled:null,b.dailyQuotaMinutes]);
     if(q.rowCount)await pool.query("INSERT INTO kn_admin_logs(action,detail) VALUES($1,$2::jsonb)",[b.dailyQuotaMinutes===null?"device_quota_reset":"device_quota_set",JSON.stringify({deviceId:b.deviceId,dailyQuotaMinutes:b.dailyQuotaMinutes,expiresAt:q.rows[0].custom_quota_expires_at})]);
    }else{
     if(typeof b.disabled!=="boolean")return send(res,400,{error:"invalid_request"});
     q=await pool.query("UPDATE kn_devices SET disabled=$2 WHERE device_id=$1 RETURNING device_id,disabled",[b.deviceId,b.disabled]);
     if(q.rowCount)await pool.query("INSERT INTO kn_admin_logs(action,detail) VALUES($1,$2::jsonb)",[b.disabled?"device_blocked":"device_unblocked",JSON.stringify({deviceId:b.deviceId})]);
    }
    return send(res,q.rowCount?200:404,q.rowCount?q.rows[0]:{error:"device_not_found"});
   }
  }
  return send(res,404,{error:"not_found"});
 }catch(e){console.error(e);return send(res,400,{error:"bad_request"});}
});
await init();
server.listen(PORT,"0.0.0.0",()=>console.log("KianNet Control API listening on "+PORT));
// Serve immediately from the last validated DB-cached policy; refresh GitHub policy off-path.
void refreshPolicy();
setInterval(refreshPolicy,15000).unref();
