import time, threading, os, sqlite3, secrets, hashlib, hmac, json, re
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from http.cookies import SimpleCookie
BASE=Path(__file__).parent
DB=os.environ.get('DATABASE_PATH',str(BASE/'portal.db'))
SERVICES=['Account recovery','Content reporting','Verification assistance']
STATUSES=['Submitted','In review','Guidance ready','Closed']
attempts={}; lock=threading.Lock()
def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def digest(p,s): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def init():
 with db() as c:
  c.executescript('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, salt TEXT, hash TEXT, admin INTEGER DEFAULT 0); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER, expires INTEGER); CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, uid INTEGER, service TEXT, details TEXT, status TEXT DEFAULT "Submitted", reply TEXT DEFAULT "", created TEXT DEFAULT CURRENT_TIMESTAMP);')
  e=os.environ.get('ADMIN_EMAIL'); p=os.environ.get('ADMIN_PASSWORD')
  if e and p and len(p)>=12:
   s=secrets.token_hex(16); c.execute('INSERT INTO users(email,salt,hash,admin) VALUES(?,?,?,1) ON CONFLICT(email) DO UPDATE SET salt=excluded.salt,hash=excluded.hash,admin=1',(e.lower(),s,digest(p,s)))
class Handler(BaseHTTPRequestHandler):
 def sendj(self,obj,status=200,cookie=None):
  self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff');
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers(); self.wfile.write(json.dumps(obj).encode())
 def user(self,c):
  jar=SimpleCookie(self.headers.get('Cookie','')); t=jar.get('xc'); return c.execute('SELECT users.* FROM sessions JOIN users ON uid=users.id WHERE token=? AND expires>unixepoch()', (t.value,)).fetchone() if t else None
 def do_GET(self):
  if self.path=='/':
   self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.end_headers(); self.wfile.write((BASE/'index.html').read_bytes()); return
  with db() as c:
   u=self.user(c)
   if self.path=='/api/me': return self.sendj({'email':u['email'],'admin':bool(u['admin'])} if u else None)
   if self.path=='/api/tickets' and u:
    rows=c.execute('SELECT tickets.*, users.email FROM tickets JOIN users ON uid=users.id ORDER BY tickets.id DESC' if u['admin'] else 'SELECT tickets.*, users.email FROM tickets JOIN users ON uid=users.id WHERE uid=? ORDER BY tickets.id DESC',() if u['admin'] else (u['id'],)); return self.sendj([dict(r) for r in rows])
  self.sendj({'error':'Not available'},404)
 def do_POST(self):
  if self.headers.get('Origin') and self.headers.get('Origin') != os.environ.get('PUBLIC_ORIGIN','http://localhost:8000'): return self.sendj({'error':'Origin not allowed'},403)
  if self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.sendj({'error':'JSON required'},415)
  try:
   n=int(self.headers.get('Content-Length',0)); assert 0<n<16000; a=json.loads(self.rfile.read(n)); assert isinstance(a,dict)
   with db() as c:
    u=self.user(c)
    if self.path in ['/api/signup','/api/login']:
     with lock:
      now=time.monotonic(); key=self.client_address[0]; recent=[v for v in attempts.get(key,[]) if now-v<60]; attempts[key]=recent
      if len(recent)>=10:return self.sendj({'error':'Try again in a minute'},429)
      recent.append(now)
     e=str(a.get('email','')).strip().lower(); p=str(a.get('password',''))
     if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',e) or len(e)>254 or not 12<=len(p)<=128: return self.sendj({'error':'Valid email and 12–128 character password required'},400)
     if self.path.endswith('signup'):
      s=secrets.token_hex(16); c.execute('INSERT INTO users(email,salt,hash) VALUES(?,?,?)',(e,s,digest(p,s)))
     u=c.execute('SELECT * FROM users WHERE email=?',(e,)).fetchone()
     if not u or not hmac.compare_digest(u['hash'],digest(p,u['salt'])): return self.sendj({'error':'Invalid credentials'},401)
     t=secrets.token_hex(32); c.execute('INSERT INTO sessions VALUES(?,?,unixepoch()+86400)',(t,u['id'])); c.commit(); return self.sendj({'ok':True},cookie='xc='+t+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400'+('; Secure' if os.environ.get('HTTPS')=='1' else ''))
    if not u:return self.sendj({'error':'Sign in first'},401)
    if self.path=='/api/logout':
     t=SimpleCookie(self.headers.get('Cookie',''))['xc'].value; c.execute('DELETE FROM sessions WHERE token=?',(t,)); c.commit(); return self.sendj({'ok':True},cookie='xc=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict')
    if self.path=='/api/tickets':
     s=a.get('service'); d=str(a.get('details','')).strip(); assert s in SERVICES and 5<=len(d)<=500; c.execute('INSERT INTO tickets(uid,service,details) VALUES(?,?,?)',(u['id'],s,d))
    elif self.path=='/api/update' and u['admin']:
     assert a.get('status') in STATUSES; reply=str(a.get('reply','')); assert len(reply)<=1000; c.execute('UPDATE tickets SET status=?,reply=? WHERE id=?',(a['status'],reply,int(a['id'])))
    else:return self.sendj({'error':'Forbidden'},403)
    c.commit(); return self.sendj({'ok':True})
  except (ValueError,AssertionError,TypeError,sqlite3.IntegrityError): self.sendj({'error':'Invalid request or account already exists'},400)
if __name__=='__main__':
 init(); ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT',8000))),Handler).serve_forever()
