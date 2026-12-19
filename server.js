const express=require('express');
const crypto=require('crypto');
const fs=require('fs');
const path=require('path');
const {DatabaseSync}=require('node:sqlite');
const app=express();
const PORT=process.env.PORT||3000;
const SECRET=process.env.JWT_SECRET||'dev-secret-change-me';
const DATA_DIR=process.env.DATA_DIR||path.join(__dirname,'data');
fs.mkdirSync(DATA_DIR,{recursive:true});
const db=new DatabaseSync(path.join(DATA_DIR,'clinic.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,username TEXT UNIQUE,password TEXT,role TEXT);
CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT,collection TEXT,data TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
app.use(express.json({limit:'2mb'}));
app.use(express.static(path.join(__dirname,'public')));
const hash=p=>{const s=crypto.randomBytes(16).toString('hex');return s+':'+crypto.scryptSync(p,s,64).toString('hex')};
const verify=(p,h)=>{const[s,x]=h.split(':');return crypto.timingSafeEqual(Buffer.from(x,'hex'),crypto.scryptSync(p,s,64))};
const sign=u=>{const b=Buffer.from(JSON.stringify({id:u.id,name:u.name,role:u.role,exp:Date.now()+7*864e5})).toString('base64url');return b+'.'+crypto.createHmac('sha256',SECRET).update(b).digest('base64url')};
function auth(req,res,next){const t=(req.headers.authorization||'').replace('Bearer ','');try{const[b,s]=t.split('.');if(s!==crypto.createHmac('sha256',SECRET).update(b).digest('base64url'))throw 0;req.user=JSON.parse(Buffer.from(b,'base64url'));if(req.user.exp<Date.now())throw 0;next()}catch{res.status(401).json({error:'سجل الدخول أولاً'})}}
const COLS=['clients','pets','appointments','medical_records','medications','inventory','employees','transactions'];
app.get('/api/health',(req,res)=>res.json({ok:true}));
app.get('/api/setup-status',(req,res)=>res.json({needsSetup:db.prepare('SELECT COUNT(*) c FROM users').get().c===0}));
app.post('/api/register',(req,res)=>{const{name,username,password,role}=req.body||{};const count=db.prepare('SELECT COUNT(*) c FROM users').get().c;
 if(count>0){ // only admin can add users
   const t=(req.headers.authorization||'').replace('Bearer ','');let u;try{const[b,s]=t.split('.');if(s!==crypto.createHmac('sha256',SECRET).update(b).digest('base64url'))throw 0;u=JSON.parse(Buffer.from(b,'base64url'))}catch{return res.status(401).json({error:'غير مصرح'})}
   if(u.role!=='admin')return res.status(403).json({error:'المدير فقط ينشئ حسابات'});
 }
 if(!name||!username||!password)return res.status(400).json({error:'بيانات ناقصة'});
 try{const r=count===0?'admin':(['admin','vet','reception'].includes(role)?role:'reception');
 const info=db.prepare('INSERT INTO users(name,username,password,role) VALUES(?,?,?,?)').run(name,username,hash(password),r);
 const user={id:Number(info.lastInsertRowid),name,role:r};res.json({token:sign(user),user})}catch(e){res.status(400).json({error:'اسم المستخدم موجود'})}});
app.post('/api/login',(req,res)=>{const{username,password}=req.body||{};const u=db.prepare('SELECT * FROM users WHERE username=?').get(username);
 if(!u||!verify(password||'',u.password))return res.status(401).json({error:'بيانات الدخول غير صحيحة'});
 const user={id:u.id,name:u.name,role:u.role};res.json({token:sign(user),user})});
app.get('/api/users',auth,(req,res)=>{if(req.user.role!=='admin')return res.status(403).json({error:'للمدير فقط'});res.json(db.prepare('SELECT id,name,username,role FROM users').all())});
app.delete('/api/users/:id',auth,(req,res)=>{if(req.user.role!=='admin')return res.status(403).json({error:'للمدير فقط'});db.prepare('DELETE FROM users WHERE id=? AND id!=?').run(req.params.id,req.user.id);res.json({ok:true})});
function guard(req,res){if(!COLS.includes(req.params.col)){res.status(404).json({error:'قسم غير موجود'});return false}
 if(req.user.role==='reception'&&['employees','transactions'].includes(req.params.col)){res.status(403).json({error:'غير متاح لموظف الاستقبال'});return false}return true}
app.get('/api/:col',auth,(req,res)=>{if(!guard(req,res))return;res.json(db.prepare('SELECT id,data FROM items WHERE collection=? ORDER BY id DESC').all(req.params.col).map(r=>({id:r.id,...JSON.parse(r.data)})))});
app.post('/api/:col',auth,(req,res)=>{if(!guard(req,res))return;const info=db.prepare('INSERT INTO items(collection,data) VALUES(?,?)').run(req.params.col,JSON.stringify(req.body||{}));res.json({id:Number(info.lastInsertRowid),...req.body})});
app.put('/api/:col/:id',auth,(req,res)=>{if(!guard(req,res))return;db.prepare('UPDATE items SET data=? WHERE id=? AND collection=?').run(JSON.stringify(req.body||{}),req.params.id,req.params.col);res.json({id:+req.params.id,...req.body})});
app.delete('/api/:col/:id',auth,(req,res)=>{if(!guard(req,res))return;db.prepare('DELETE FROM items WHERE id=? AND collection=?').run(req.params.id,req.params.col);res.json({ok:true})});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log('Vet clinic server on',PORT));
