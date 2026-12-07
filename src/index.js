import http from "node:http";
import crypto from "node:crypto";
import pg from "pg";
const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL?.includes("railway") ? { rejectUnauthorized: false } : undefined, max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
const PORT = Number(process.env.PORT || 8080), TOTAL_MS = 4200000, FIRST_MS = 2400000, SECOND_MS = 1800000, GRACE_MS = 45000, STALE_MS = 60000, ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
const CORS = { "access-control-allow-origin":"*", "access-control-allow-methods":"GET,POST,OPTIONS", "access-control-allow-headers":"content-type,authorization,x-device-id,x-device-secret", "cache-control":"no-store" };
function send(res,status,data){res.writeHead(status,{...CORS,"content-type":"application/json; charset=utf-8"});res.end(JSON.stringify(data));}
function dayKey(){const p=new Intl.DateTimeFormat("en-US",{timeZone:"Asia/Tehran",year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(new Date());const v=Object.fromEntries(p.map(x=>[x.type,x.value]));return v.year+"-"+v.month+"-"+v.day;}
function hash(v){return crypto.createHash("sha256").update(v).digest("hex");}
function equal(a,b){const x=Buffer.from(String(a||"")),y=Buffer.from(String(b||""));return x.length===y.length&&crypto.timingSafeEqual(x,y);}
async function body(req){let raw="";for await(const c of req){raw+=c;if(raw.length>16384)throw Error("body_too_large");}return raw?JSON.parse(raw):{};}
async function init(){
 if(!process.env.DATABASE_URL)throw Error("DATABASE_URL is required");
 await pool.query(`
 CREATE TABLE IF NOT EXISTS kn_devices(device_id VARCHAR(80) PRIMARY KEY,secret_hash CHAR(64) NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),last_seen_at TIMESTAMPTZ,disabled BOOLEAN NOT NULL DEFAULT false,quota_day DATE NOT NULL DEFAULT (timezone('Asia/Tehran',now())::date),used_ms BIGINT NOT NULL DEFAULT 0,session_count SMALLINT NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS kn_sessions(session_id UUID PRIMARY KEY,device_id VARCHAR(80) NOT NULL REFERENCES kn_devices(device_id) ON DELETE CASCADE,started_at TIMESTAMPTZ NOT NULL DEFAULT now(),heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),ended_at TIMESTAMPTZ,charged_ms BIGINT NOT NULL DEFAULT 0,session_number SMALLINT NOT NULL,limit_ms BIGINT NOT NULL DEFAULT 2400000,status VARCHAR(16) NOT NULL DEFAULT 'active');
 ALTER TABLE kn_sessions ADD COLUMN IF NOT EXISTS limit_ms BIGINT NOT NULL DEFAULT 2400000;
 CREATE UNIQUE INDEX IF NOT EXISTS kn_one_active_session_per_device ON kn_sessions(device_id) WHERE status='active';
 CREATE INDEX IF NOT EXISTS kn_sessions_device_day ON kn_sessions(device_id,started_at DESC);`);
}
async function auth(req,c){
 const id=req.headers["x-device-id"],secret=req.headers["x-device-secret"];
 if(typeof id!=="string"||id.length<8||id.length>80||typeof secret!=="string"||secret.length<32||secret.length>200)return null;
 const q=await c.query("SELECT * FROM kn_devices WHERE device_id=$1 FOR UPDATE",[id]),d=q.rows[0];
 if(!d||d.disabled||!equal(d.secret_hash,hash(secret)))return null;
 const reset=await c.query("UPDATE kn_devices SET quota_day=$2::date,used_ms=0,session_count=0 WHERE device_id=$1 AND quota_day<>$2::date RETURNING *",[id,dayKey()]);
 if(reset.rowCount)await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE device_id=$1 AND status='active'",[id]);
 await c.query("UPDATE kn_devices SET last_seen_at=now() WHERE device_id=$1",[id]);
 return reset.rows[0]||d;
}
async function withDevice(req,res,fn){
 const c=await pool.connect();try{await c.query("BEGIN");const d=await auth(req,c);if(!d){await c.query("ROLLBACK");return send(res,401,{error:"device_auth_failed"});}const out=await fn(c,d);await c.query("COMMIT");send(res,200,out);}
 catch(e){await c.query("ROLLBACK").catch(()=>{});console.error(e);send(res,500,{error:"server_error"});}finally{c.release();}
}
async function charge(c,s){
 if(!s)return 0;
 const remaining=Math.max(0,Number(s.limit_ms)-Number(s.charged_ms));
 const delta=Math.max(0,Math.min(Date.now()-new Date(s.heartbeat_at).getTime(),GRACE_MS,remaining));
 if(delta){await c.query("UPDATE kn_devices SET used_ms=LEAST($2,used_ms+$3) WHERE device_id=$1",[s.device_id,TOTAL_MS,delta]);await c.query("UPDATE kn_sessions SET heartbeat_at=now(),charged_ms=charged_ms+$2 WHERE session_id=$1",[s.session_id,delta]);}
 return delta;
}
const server=http.createServer(async(req,res)=>{
 if(req.method==="OPTIONS"){res.writeHead(204,CORS);return res.end();}
 const url=new URL(req.url,"http://localhost");
 try{
  if(req.method==="GET"&&url.pathname==="/health")return send(res,200,{ok:true,service:"kiannet-stage5",time:new Date().toISOString()});
  if(req.method==="POST"&&url.pathname==="/v1/register"){
   const b=await body(req),id=String(b.deviceId||""),secret=String(b.deviceSecret||"");
   if(!/^[A-Za-z0-9_-]{8,80}$/.test(id)||secret.length<32||secret.length>200)return send(res,400,{error:"invalid_device_credentials"});
   const old=await pool.query("SELECT secret_hash,disabled FROM kn_devices WHERE device_id=$1",[id]);
   if(old.rowCount){if(old.rows[0].disabled)return send(res,403,{error:"device_disabled"});if(!equal(old.rows[0].secret_hash,hash(secret)))return send(res,409,{error:"device_identity_conflict"});}
   else await pool.query("INSERT INTO kn_devices(device_id,secret_hash) VALUES($1,$2)",[id,hash(secret)]);
   return send(res,200,{registered:true,policy:{totalMinutes:70,firstSessionMinutes:40,secondSessionMinutes:30,resetTime:"00:00",timeZone:"Asia/Tehran"}});
  }
  if(req.method==="GET"&&url.pathname==="/v1/status")return withDevice(req,res,async(c,d)=>{
   const a=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);
   if(a.rowCount){const s=a.rows[0];if(Date.now()-new Date(s.heartbeat_at).getTime()>STALE_MS){await charge(c,s);await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);}}
   const q=(await c.query("SELECT used_ms,session_count FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0],used=Number(q.used_ms);
   return{enabled:true,totalMs:TOTAL_MS,usedMs:used,remainingMs:Math.max(0,TOTAL_MS-used),sessionCount:q.session_count,nextSessionMinutes:q.session_count===0?40:q.session_count===1?30:0,day:dayKey()};
  });
  if(req.method==="POST"&&url.pathname==="/v1/start")return withDevice(req,res,async(c,d)=>{
   const a=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);
   if(a.rowCount){const s=a.rows[0];if(Date.now()-new Date(s.heartbeat_at).getTime()<=STALE_MS)return{started:false,error:"already_connected"};await charge(c,s);await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);}
   const q=(await c.query("SELECT * FROM kn_devices WHERE device_id=$1 FOR UPDATE",[d.device_id])).rows[0],used=Number(q.used_ms),count=Number(q.session_count);
   if(used>=TOTAL_MS||count>=2)return{started:false,error:"daily_quota_exhausted",remainingMs:Math.max(0,TOTAL_MS-used)};
   const number=count+1,segment=number===1?FIRST_MS:SECOND_MS,limit=Math.min(segment,TOTAL_MS-used),id=crypto.randomUUID();
   await c.query("INSERT INTO kn_sessions(session_id,device_id,session_number,limit_ms) VALUES($1,$2,$3,$4)",[id,d.device_id,number,limit]);
   await c.query("UPDATE kn_devices SET session_count=$2 WHERE device_id=$1",[d.device_id,number]);
   return{started:true,sessionId:id,sessionNumber:number,sessionLimitMs:limit,remainingMs:TOTAL_MS-used,heartbeatSeconds:20};
  });
  if(req.method==="POST"&&url.pathname==="/v1/heartbeat")return withDevice(req,res,async(c,d)=>{
   const q=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);if(!q.rowCount)return{active:false,error:"no_active_session"};
   const s=q.rows[0];await charge(c,s);
   const latest=(await c.query("SELECT charged_ms,limit_ms FROM kn_sessions WHERE session_id=$1",[s.session_id])).rows[0];
   const used=Number((await c.query("SELECT used_ms FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0].used_ms);
   const reached=Number(latest.charged_ms)>=Number(latest.limit_ms)||used>=TOTAL_MS;
   if(reached){await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);return{active:false,limitReached:true,remainingMs:Math.max(0,TOTAL_MS-used),usedMs:used};}
   return{active:true,limitReached:false,remainingMs:TOTAL_MS-used,usedMs:used};
  });
  if(req.method==="POST"&&url.pathname==="/v1/stop")return withDevice(req,res,async(c,d)=>{
   const q=await c.query("SELECT * FROM kn_sessions WHERE device_id=$1 AND status='active' FOR UPDATE",[d.device_id]);if(!q.rowCount)return{stopped:true};
   const s=q.rows[0];await charge(c,s);await c.query("UPDATE kn_sessions SET status='ended',ended_at=now() WHERE session_id=$1",[s.session_id]);
   const used=Number((await c.query("SELECT used_ms FROM kn_devices WHERE device_id=$1",[d.device_id])).rows[0].used_ms);return{stopped:true,usedMs:used,remainingMs:Math.max(0,TOTAL_MS-used)};
  });
  if(url.pathname.startsWith("/admin/")){
   if(!ADMIN_TOKEN||!equal(req.headers.authorization,"Bearer "+ADMIN_TOKEN))return send(res,401,{error:"admin_unauthorized"});
   if(req.method==="GET"&&url.pathname==="/admin/devices"){const q=await pool.query("SELECT device_id,created_at,last_seen_at,disabled,quota_day,used_ms,session_count FROM kn_devices ORDER BY last_seen_at DESC NULLS LAST LIMIT 1000");return send(res,200,{devices:q.rows});}
   if(req.method==="POST"&&url.pathname==="/admin/device"){const b=await body(req);if(typeof b.deviceId!=="string"||typeof b.disabled!=="boolean")return send(res,400,{error:"invalid_request"});const q=await pool.query("UPDATE kn_devices SET disabled=$2 WHERE device_id=$1 RETURNING device_id,disabled",[b.deviceId,b.disabled]);return send(res,q.rowCount?200:404,q.rowCount?q.rows[0]:{error:"device_not_found"});}
  }
  return send(res,404,{error:"not_found"});
 }catch(e){console.error(e);return send(res,400,{error:"bad_request"});}
});
await init();server.listen(PORT,"0.0.0.0",()=>console.log("KianNet Stage 5 API listening on "+PORT));
