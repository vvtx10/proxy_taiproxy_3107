import express from 'express';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import { rateLimit } from 'express-rate-limit';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { Pool } = pg;
const app = express();
const here = path.dirname(fileURLToPath(import.meta.url));
const port = process.env.PORT || 3000;
const jwtSecret = process.env.JWT_SECRET;
const adminUser = process.env.ADMIN_USERNAME;
const adminHash = process.env.ADMIN_PASSWORD_HASH;
if (!process.env.DATABASE_URL || !jwtSecret || !adminUser || !adminHash) {
  console.error('Missing required env: DATABASE_URL, JWT_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD_HASH');
  process.exit(1);
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'disable' ? false : { rejectUnauthorized: false } });
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(express.static(here));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 100, standardHeaders: true, legacyHeaders: false });
app.use('/api', apiLimiter);
await pool.query(`CREATE TABLE IF NOT EXISTS managed_keys (
  id UUID PRIMARY KEY, key_value TEXT UNIQUE NOT NULL, label TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','locked','revoked')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), expires_at TIMESTAMPTZ,
  note TEXT NOT NULL DEFAULT ''
)`);
function auth(req,res,next){
  const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
  try { const payload=jwt.verify(token,jwtSecret); if(payload.sub!==adminUser) throw Error(); req.admin=true; next(); }
  catch { res.status(401).json({error:'Unauthorized'}); }
}
app.post('/api/login',authLimiter,async(req,res)=>{
  const {username,password}=req.body||{};
  if(username!==adminUser || typeof password!=='string' || !await bcrypt.compare(password,adminHash)) return res.status(401).json({error:'Sai tài khoản hoặc mật khẩu'});
  const token=jwt.sign({sub:adminUser},jwtSecret,{expiresIn:'6h'});
  res.json({token,expiresIn:21600});
});
app.get('/api/keys',auth,async(req,res)=>{const {rows}=await pool.query('SELECT id,key_value,label,status,created_at,expires_at,note FROM managed_keys ORDER BY created_at DESC');res.json(rows);});
app.post('/api/keys',auth,async(req,res)=>{
  const {label='',expiresInDays=null,note=''}=req.body||{};
  if(typeof label!=='string'||label.length>80||typeof note!=='string'||note.length>300) return res.status(400).json({error:'Invalid label/note'});
  if(expiresInDays!==null && (!Number.isInteger(expiresInDays)||expiresInDays<1||expiresInDays>3650)) return res.status(400).json({error:'Expiration days must be 1..3650 or null'});
  const key='VTX-'+crypto.randomBytes(24).toString('hex').toUpperCase();
  const expiry=expiresInDays===null?null:new Date(Date.now()+expiresInDays*86400000);
  const {rows}=await pool.query('INSERT INTO managed_keys(id,key_value,label,expires_at,note) VALUES($1,$2,$3,$4,$5) RETURNING id,key_value,label,status,created_at,expires_at,note',[crypto.randomUUID(),key,label,expiry,note]);res.status(201).json(rows[0]);
});
app.patch('/api/keys/:id/status',auth,async(req,res)=>{const {status}=req.body||{};if(!['active','locked','revoked'].includes(status))return res.status(400).json({error:'Invalid status'});const {rows}=await pool.query('UPDATE managed_keys SET status=$1 WHERE id=$2 RETURNING id,key_value,label,status,created_at,expires_at,note',[status,req.params.id]);if(!rows.length)return res.status(404).json({error:'Key not found'});res.json(rows[0]);});
app.delete('/api/keys/:id',auth,async(req,res)=>{const {rowCount}=await pool.query('DELETE FROM managed_keys WHERE id=$1', [req.params.id]);if(!rowCount)return res.status(404).json({error:'Key not found'});res.json({ok:true});});
app.post('/api/validate-key',async(req,res)=>{const {key}=req.body||{};if(typeof key!=='string'||key.length>100)return res.status(400).json({valid:false});const {rows}=await pool.query("SELECT status,expires_at FROM managed_keys WHERE key_value=$1",[key]);const k=rows[0];res.json({valid:!!k&&k.status==='active'&&(!k.expires_at||new Date(k.expires_at)>new Date())});});
app.get('/health',(_,res)=>res.json({ok:true,service:'VTX Proxy Manager API'}));
app.get('*',(req,res)=>res.sendFile(path.join(here,'index.html')));
app.listen(port,'0.0.0.0',()=>console.log(`VTX Proxy Manager running on ${port}`));
