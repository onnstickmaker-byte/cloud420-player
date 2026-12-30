"""Cloud420 account-control QA service (GPL-3.0). No content is included.
Install Flask and run with a production WSGI server over HTTPS. Configure
CLOUD420_SECRET, CLOUD420_ADMIN_HASH and CLOUD420_DB as environment variables.
Admin hash: python -c 'from werkzeug.security import generate_password_hash; import getpass; print(generate_password_hash(getpass.getpass()))'
Use individual, authorized HTTPS feed URLs only; do not share provider logins.
This service limits app sessions, not simultaneous streams at a content provider.
"""
import os, sqlite3, secrets, time, hashlib, hmac
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import urlsplit
from flask import Flask, request, session, redirect, jsonify, render_template_string, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ['CLOUD420_SECRET']
ADMIN_HASH = os.environ['CLOUD420_ADMIN_HASH']
if len(app.secret_key) < 32: raise RuntimeError('Use a random secret of at least 32 characters')
DB = os.environ.get('CLOUD420_DB', 'cloud420-private.sqlite3')
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE='Strict', MAX_CONTENT_LENGTH=65536)
LEASE = 120

def now(): return int(time.time())
def digest(x): return hashlib.sha256(x.encode()).hexdigest()

@contextmanager
def database():
    with sqlite3.connect(DB, timeout=10) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        yield db

def init():
    with database() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS accounts (
            username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            feed TEXT NOT NULL, expires INTEGER NOT NULL, max_devices INTEGER NOT NULL,
            active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS leases (token_hash TEXT PRIMARY KEY,
              username TEXT NOT NULL REFERENCES accounts(username) ON DELETE CASCADE,
              device TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE(username,device));
            CREATE TABLE IF NOT EXISTS attempts (key TEXT PRIMARY KEY, count INTEGER NOT NULL, until INTEGER NOT NULL);''')
    os.chmod(DB, 0o600)
init()

def blocked(db,key):
    row=db.execute('SELECT count,until FROM attempts WHERE key=?',(key,)).fetchone()
    return bool(row and row['until']>now() and row['count']>=8)
def fail(db,key):
    db.execute('INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN until<=? THEN 1 ELSE count+1 END, until=CASE WHEN until<=? THEN excluded.until ELSE until END',(key,now()+300,now(),now()))
def clear(db,key): db.execute('DELETE FROM attempts WHERE key=?',(key,))
def csrf():
    if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(32)
    return session['csrf']
def check_csrf():
    if not hmac.compare_digest(request.form.get('csrf',''),session.get('csrf','!')): abort(403)
def owner():
    if session.get('owner_until',0)<=now(): abort(401)

def json_error(message,status): return jsonify(error=message),status

def valid_feed(value):
    try:
        u=urlsplit(value)
        return u.scheme=='https' and bool(u.hostname) and not u.username and not u.password
    except ValueError: return False

@app.after_request
def secure(response):
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Content-Security-Policy']="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return response

@app.get('/')
def dashboard():
    if session.get('owner_until',0)<=now():
        return render_template_string('''<title>Cloud420 Owner</title><h1>Cloud420 Owner</h1><form method="post" action="/admin/login"><input name="csrf" type="hidden" value="{{csrf}}"><label>Owner password <input type="password" name="password" required></label><button>Sign in</button></form>''',csrf=csrf())
    with database() as db:
        rows=db.execute('SELECT username,expires,max_devices,active,(SELECT count(*) FROM leases WHERE leases.username=accounts.username AND leases.expires>?) sessions FROM accounts ORDER BY username',(now(),)).fetchall()
    return render_template_string('''<!doctype html><title>Cloud420 Owner</title><style>body{font:16px system-ui;margin:2rem;background:#101916;color:#e6f2e9}input,button{padding:.55rem;margin:.2rem}table{border-collapse:collapse;width:100%}td,th{padding:.7rem;border-bottom:1px solid #476053;text-align:left}form{margin:1rem 0}label{display:block}small{color:#aebeb3}</style><h1>Cloud420 | Account management</h1><form method="post" action="/admin/logout"><input type="hidden" name="csrf" value="{{csrf}}"><button>Sign out</button></form><h2>Create account</h2><form method="post" action="/admin/create"><input type="hidden" name="csrf" value="{{csrf}}"><label>Username <input name="username" required maxlength="64"></label><label>Temporary password <input name="password" type="password" required minlength="12"></label><label>Individual authorized HTTPS playlist URL <input name="feed" type="url" required></label><label>Days active <input name="days" type="number" value="30" min="1" max="3650"></label><label>App device sessions <input name="max_devices" type="number" value="1" min="1" max="20"></label><button>Create account</button></form><h2>Customers</h2><table><tr><th>Username</th><th>Status</th><th>Expires (UTC)</th><th>Sessions</th><th>Manage</th></tr>{% for r in rows %}<tr><td>{{r.username}}</td><td>{{'Active' if r.active and r.expires>current else 'Inactive'}}</td><td>{{date(r.expires)}}</td><td>{{r.sessions}} / {{r.max_devices}}</td><td><form method="post" action="/admin/change"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="username" value="{{r.username}}"><input name="days" type="number" min="1" max="3650" value="30"><button name="action" value="renew">Renew</button><button name="action" value="suspend">Suspend</button><button name="action" value="activate">Activate</button><button name="action" value="revoke">Revoke sessions</button></form></td></tr>{% endfor %}</table><small>App sessions are not provider stream limits. No content is included.</small>''',rows=rows,csrf=csrf(),current=now(),date=lambda t:time.strftime('%Y-%m-%d',time.gmtime(t)))

@app.post('/admin/login')
def admin_login():
    check_csrf()
    key='owner:'+str(request.remote_addr)
    with database() as db:
        if blocked(db,key): abort(429)
        if not check_password_hash(ADMIN_HASH,request.form.get('password','')[:1024]):
            fail(db,key); db.commit(); abort(401)
        clear(db,key)
    session.clear(); session['owner_until']=now()+3600; csrf()
    return redirect('/')

@app.post('/admin/logout')
def logout(): check_csrf(); session.clear(); return redirect('/')

@app.post('/admin/create')
def create():
    owner(); check_csrf()
    username=request.form.get('username','').strip().lower(); password=request.form.get('password',''); feed=request.form.get('feed','').strip()
    try: days=int(request.form['days']); maximum=int(request.form['max_devices'])
    except (ValueError,KeyError): abort(400)
    if not username or len(username)>64 or not 12<=len(password)<=128 or not valid_feed(feed) or not 1<=days<=3650 or not 1<=maximum<=20: abort(400)
    try:
        with database() as db: db.execute('INSERT INTO accounts VALUES(?,?,?,?,?,1)',(username,generate_password_hash(password),feed,now()+days*86400,maximum))
    except sqlite3.IntegrityError: abort(409)
    return redirect('/')

@app.post('/admin/change')
def change():
    owner(); check_csrf(); username=request.form.get('username',''); action=request.form.get('action','')
    with database() as db:
        if action=='renew':
            try: days=int(request.form['days'])
            except (ValueError,KeyError): abort(400)
            if not 1<=days<=3650: abort(400)
            db.execute('UPDATE accounts SET expires=max(expires,?)+?,active=1 WHERE username=?',(now(),days*86400,username))
        elif action in ('suspend','activate'):
            db.execute('UPDATE accounts SET active=? WHERE username=?',(int(action=='activate'),username))
            if action=='suspend': db.execute('DELETE FROM leases WHERE username=?',(username,))
        elif action=='revoke': db.execute('DELETE FROM leases WHERE username=?',(username,))
        else: abort(400)
    return redirect('/')

@app.post('/api/login')
def customer_login():
    data=request.get_json(silent=True) or {}
    if not isinstance(data,dict) or not all(isinstance(data.get(x),str) for x in ('username','password','device_id')): return json_error('Invalid request',400)
    username=data['username'].strip().lower(); password=data['password']; device=data['device_id']
    if not 1<=len(username)<=64 or not 1<=len(password)<=128 or not 16<=len(device)<=128: return json_error('Invalid request',400)
    key='customer:'+str(request.remote_addr)+':'+username
    with database() as db:
        if blocked(db,key): return json_error('Try again later',429)
        a=db.execute('SELECT * FROM accounts WHERE username=?',(username,)).fetchone()
        if not a or not check_password_hash(a['password_hash'],password):
            fail(db,key); return json_error('Invalid credentials',401)
        clear(db,key)
        if not a['active'] or a['expires']<=now(): return json_error('Account inactive',403)
        db.execute('DELETE FROM leases WHERE expires<=?',(now(),))
        db.execute('DELETE FROM leases WHERE username=? AND device=?',(username,device))
        if db.execute('SELECT count(*) FROM leases WHERE username=?',(username,)).fetchone()[0]>=a['max_devices']: return json_error('Device session limit reached',409)
        token=secrets.token_urlsafe(32)
        db.execute('INSERT INTO leases VALUES(?,?,?,?)',(digest(token),username,device,min(now()+LEASE,a['expires'])))
        return jsonify(session_token=token,playlist_url=a['feed'],expires_at=a['expires'],heartbeat_seconds=30,max_devices=a['max_devices'])

@app.post('/api/heartbeat')
def heartbeat():
    token=request.headers.get('Authorization','').removeprefix('Bearer ')
    if not token: return json_error('Session required',401)
    with database() as db:
        r=db.execute('SELECT leases.expires AS lease_expires,accounts.expires,active FROM leases JOIN accounts USING(username) WHERE token_hash=?',(digest(token),)).fetchone()
        if not r or not r['active'] or min(r['expires'],r['lease_expires'])<=now(): return json_error('Session expired',401)
        db.execute('UPDATE leases SET expires=? WHERE token_hash=?',(min(now()+LEASE,r['expires']),digest(token)))
        return jsonify(ok=True)

@app.post('/api/logout')
def customer_logout():
    token=request.headers.get('Authorization','').removeprefix('Bearer ')
    if token:
        with database() as db: db.execute('DELETE FROM leases WHERE token_hash=?',(digest(token),))
    return jsonify(ok=True)

@app.get('/health')
def health(): return jsonify(status='ok',version='qa-1')
