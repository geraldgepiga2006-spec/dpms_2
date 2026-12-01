import os, io, re, time, html, base64, decimal, sqlite3, hmac, hashlib, struct, secrets, json, datetime as dt
from flask import Flask, request, session, jsonify, g, send_from_directory, Response
try: import segno
except Exception: segno = None
from werkzeug.security import generate_password_hash as gh, check_password_hash as ch

app = Flask(__name__, static_folder='static')
app.secret_key = os.environ['SECRET_KEY']
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict', PERMANENT_SESSION_LIFETIME=1800, SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE') == '1')
if os.environ.get('BEHIND_PROXY') == '1':
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
MYSQL = bool(os.environ.get('DB_HOST'))
SQLITE = os.environ.get('SQLITE_PATH') or os.environ.get('DB_PATH', '/data/dpm.db')
if MYSQL:
    import pymysql, pymysql.cursors
    IntegrityErr = (sqlite3.IntegrityError, pymysql.err.IntegrityError)
else:
    IntegrityErr = sqlite3.IntegrityError
UPSERT = 'REPLACE INTO' if MYSQL else 'INSERT OR REPLACE INTO'
REF = "CONCAT('DBT-',LPAD(d.id,5,'0'))" if MYSQL else "'DBT-'||substr('00000'||d.id,-5)"
SCHEMA_LITE = ["CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,name TEXT,role TEXT,pw TEXT)",
 "CREATE TABLE IF NOT EXISTS borrowers(id INTEGER PRIMARY KEY,name TEXT,phone TEXT,email TEXT,status TEXT DEFAULT 'Active')",
 "CREATE TABLE IF NOT EXISTS debts(id INTEGER PRIMARY KEY,borrower_id INT,principal REAL,rate REAL DEFAULT 0,fees REAL DEFAULT 0,debt_date TEXT,due_date TEXT,notes TEXT)",
 "CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY,debt_id INT,amount REAL,method TEXT,notes TEXT,date TEXT,by_user TEXT)",
 "CREATE TABLE IF NOT EXISTS attempts(k TEXT PRIMARY KEY,n INT,t REAL)",
 "CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts TEXT,actor TEXT,what TEXT,detail TEXT,ip TEXT)"]
SCHEMA_MY = ["CREATE TABLE IF NOT EXISTS users(id INT AUTO_INCREMENT PRIMARY KEY,username VARCHAR(190) UNIQUE,name VARCHAR(190),role VARCHAR(20),pw VARCHAR(255))",
 "CREATE TABLE IF NOT EXISTS borrowers(id INT AUTO_INCREMENT PRIMARY KEY,name VARCHAR(190),phone VARCHAR(50),email VARCHAR(190),status VARCHAR(20) DEFAULT 'Active')",
 "CREATE TABLE IF NOT EXISTS debts(id INT AUTO_INCREMENT PRIMARY KEY,borrower_id INT,principal DECIMAL(14,2),rate DECIMAL(7,2) DEFAULT 0,fees DECIMAL(14,2) DEFAULT 0,debt_date VARCHAR(32),due_date VARCHAR(32),notes TEXT)",
 "CREATE TABLE IF NOT EXISTS payments(id INT AUTO_INCREMENT PRIMARY KEY,debt_id INT,amount DECIMAL(14,2),method VARCHAR(40),notes TEXT,date VARCHAR(32),by_user VARCHAR(190))",
 "CREATE TABLE IF NOT EXISTS attempts(k VARCHAR(255) PRIMARY KEY,n INT,t DOUBLE)",
 "CREATE TABLE IF NOT EXISTS audit(id INT AUTO_INCREMENT PRIMARY KEY,ts VARCHAR(32),actor VARCHAR(190),what VARCHAR(40),detail TEXT,ip VARCHAR(64))"]

def connect():
    if not MYSQL:
        os.makedirs(os.path.dirname(SQLITE), exist_ok=True)
        c = sqlite3.connect(SQLITE); c.row_factory = sqlite3.Row; return c
    for _ in range(30):
        try:
            return pymysql.connect(host=os.environ['DB_HOST'], user=os.environ['DB_USER'], password=os.environ['DB_PASSWORD'],
                                   database=os.environ.get('DB_NAME', 'dpm'), charset='utf8mb4', cursorclass=pymysql.cursors.DictCursor, autocommit=True)
        except pymysql.err.OperationalError: time.sleep(2)
    raise SystemExit('Cannot reach the MySQL database')
def db():
    if 'db' not in g: g.db = connect()
    return g.db
@app.teardown_appcontext
def close(e):
    d = g.pop('db', None)
    if d: d.close()
def run(con, sql, a=()):
    if MYSQL:
        cur = con.cursor(); cur.execute(sql.replace('?', '%s'), tuple(a)); return cur
    cur = con.execute(sql, tuple(a)); con.commit(); return cur
def q(sql, a=()):
    cur = run(db(), sql, a)
    rows = cur.fetchall() if cur.description else []
    return [{k: float(v) if isinstance(v, decimal.Decimal) else v for k, v in dict(r).items()} for r in rows]
def ins(t, d): return run(db(), f"INSERT INTO {t}({','.join(d)}) VALUES({','.join('?'*len(d))})", list(d.values())).lastrowid
def upd(t, i, d): run(db(), f"UPDATE {t} SET {','.join(k+'=?' for k in d)} WHERE id=?", list(d.values())+[i])
def pick(f):
    j = request.get_json(force=True, silent=True) or {}
    return {k: (html.escape(j[k].strip()) if isinstance(j[k], str) else j[k]) for k in f if k in j}


def NOW(): return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)+dt.timedelta(hours=int(os.environ.get('TZ_OFFSET', '8')))
def today_(): return NOW().date()
def log(what, detail='', actor=None):
    try:
        who = actor or (q("SELECT username FROM users WHERE id=?", (session.get('uid'),)) or [{}])[0].get('username', '-')
        ins('audit', dict(ts=NOW().strftime('%Y-%m-%d %H:%M:%S'), actor=html.escape(str(who))[:190], what=what, detail=html.escape(str(detail))[:500], ip=str(request.remote_addr)[:64]))
    except Exception: pass
def b32(): return base64.b32encode(secrets.token_bytes(10)).decode().rstrip('=')
def totp(secret, t=None, step=30):
    key = base64.b32decode(secret + '='*(-len(secret) % 8)); h = hmac.new(key, struct.pack('>Q', int((t if t is not None else time.time())//step)), hashlib.sha1).digest(); o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 1000000)
def totp_ok(secret, code):
    code = re.sub(r'\D', '', str(code or ''))
    return len(code) == 6 and any(hmac.compare_digest(totp(secret, time.time()+d*30), code) for d in (-1, 0, 1))
def rc_hash(c): return hmac.new(app.secret_key.encode(), c.encode(), hashlib.sha256).hexdigest()
def use_recovery(u, code):
    c = re.sub(r'[^0-9a-f]', '', str(code or '').lower()); hs = json.loads(u.get('recovery') or '[]'); h = rc_hash(c)
    if len(c) != 10 or h not in hs: return False
    hs.remove(h); upd('users', u['id'], dict(recovery=json.dumps(hs))); return True

EMAIL = re.compile(r'^[^@\s<>&\'"]+@[^@\s<>&\'"]+$')
def strong(p): return len(p) >= 12 and all(re.search(x, p) for x in ('[a-z]', '[A-Z]', r'\d', r'[^\w\s]'))
def locked(k):
    r = q("SELECT n,t FROM attempts WHERE k=?", (k,))
    if not r or r[0]['n'] < 5: return 0
    w = 60-(time.time()-r[0]['t'])
    return int(w)+1 if w > 0 else 0
def fail(k):
    r = q("SELECT n,t FROM attempts WHERE k=?", (k,)); n = (r[0]['n'] if r and time.time()-r[0]['t'] < 60 else 0)+1
    q(UPSERT+" attempts(k,n,t) VALUES(?,?,?)", (k, n, time.time()))
@app.after_request
def sec(r):
    for k, v in {'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
                 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; object-src 'none'; base-uri 'self'", 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'}.items(): r.headers[k] = v
    if request.is_secure: r.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return r

def migrate():
    # first start on MySQL: copy everything from the old SQLite file, keeping ids
    if not MYSQL or q("SELECT 1 FROM users LIMIT 1") or not os.path.exists(SQLITE): return
    s = sqlite3.connect(f'file:{SQLITE}?mode=ro', uri=True); s.row_factory = sqlite3.Row
    for t in ('users', 'borrowers', 'debts', 'payments'):
        try: rows = [dict(r) for r in s.execute(f'SELECT * FROM {t}')]
        except sqlite3.Error: continue
        for r in rows: ins(t, r)
    s.close()

with app.app_context():
    for s in (SCHEMA_MY if MYSQL else SCHEMA_LITE): run(db(), s)
    for t_, c_, ty_ in (('users', 'avatar', 'MEDIUMTEXT' if MYSQL else 'TEXT'), ('users', 'totp_secret', 'VARCHAR(64)'), ('users', 'totp_on', 'INT DEFAULT 0'), ('users', 'recovery', 'TEXT'),
                        ('debts', 'archived', 'INT DEFAULT 0'), ('borrowers', 'consent_at', 'VARCHAR(32)')):
        try: run(db(), f"ALTER TABLE {t_} ADD COLUMN {c_} {ty_}")
        except Exception: pass
    migrate()
    au = os.environ.get('ADMIN_USER', '').strip().lower()
    ap = base64.b64decode(os.environ.get('ADMIN_PASSWORD_B64', '')).decode()
    if au and ap:
        if not EMAIL.match(au) or not strong(ap): raise SystemExit('ADMIN_USER needs an @ and ADMIN_PASSWORD must be strong')
        cur = q("SELECT id FROM users WHERE username=?", (au,)) or q("SELECT id FROM users WHERE username='admin'")
        if cur: upd('users', cur[0]['id'], dict(username=au, pw=gh(ap), role='Admin'))
        else: ins('users', dict(username=au, name='Administrator', role='Admin', pw=gh(ap)))
    elif not q("SELECT 1 FROM users"): raise SystemExit('No users exist. Run secure-setup.ps1 first.')

def debts(where='', a=()):
    today = today_(); out = []
    for x in q("SELECT d.*,b.name borrower,b.phone,COALESCE((SELECT SUM(amount) FROM payments WHERE debt_id=d.id),0) paid FROM debts d JOIN borrowers b ON b.id=d.borrower_id "+where+" ORDER BY d.id DESC", a):
        x['ref'] = 'DBT-%05d' % x['id']
        x['total'] = round(x['principal']*(1+x['rate']/100)+x['fees'], 2)
        x['outstanding'] = round(x['total']-x['paid'], 2)
        due = dt.date.fromisoformat(x['due_date']) if x['due_date'] else None
        x['status'] = 'Paid' if x['outstanding'] <= 0 else 'Overdue' if due and due < today else 'Active'
        x['days'] = (today-due).days if x['status'] == 'Overdue' else 0
        out.append(x)
    return out

@app.before_request
def guard():
    if request.path.startswith('/api/') and request.path != '/api/login':
        u = q("SELECT role,pw FROM users WHERE id=?", (session.get('uid'),))
        if not u or session.get('v') != u[0]['pw'][-12:]: session.clear(); return jsonify(error='Please log in'), 401
        if u[0]['role'] != 'Admin' and (request.path.startswith(('/api/users', '/api/audit', '/api/backup')) or request.method == 'DELETE' or request.path.endswith(('/archive', '/restore', '/anonymize'))):
            return jsonify(error='Only an Admin can do this.'), 403
@app.route('/')
def index(): return send_from_directory('static', 'index.html')
@app.post('/api/login')
def login():
    j = request.get_json(force=True, silent=True) or {}
    name = str(j.get('username') or '').strip().lower(); k = name + '|' + str(request.remote_addr)
    w = locked(k)
    if w: return jsonify(error='Too many failed attempts. Please try again in 1 minute.'), 429
    u = q("SELECT * FROM users WHERE username=?", (name,))
    if not u or not ch(u[0]['pw'], str(j.get('password') or '')):
        fail(k); log('login_failed', name, actor=name); time.sleep(0.5); return jsonify(error='Invalid username or password'), 400
    u = u[0]
    if u.get('totp_on'):
        code = str(j.get('code') or '').strip()
        if not code: return jsonify(twofa=True)
        if not (totp_ok(u['totp_secret'] or 'AAAAAAAA', code) or use_recovery(u, code)):
            fail(k); log('2fa_failed', name, actor=name); time.sleep(0.5); return jsonify(error='Invalid verification code'), 400
    q("DELETE FROM attempts WHERE k=?", (k,)); session.clear(); session.permanent = True; session['uid'] = u['id']; session['v'] = u['pw'][-12:]; log('login', actor=u['username']); return jsonify(ok=1)
@app.post('/api/logout')
def logout(): log('logout'); session.clear(); return jsonify(ok=1)
@app.get('/api/me')
def me(): return jsonify(q("SELECT id,username,name,role,avatar,totp_on FROM users WHERE id=?", (session['uid'],))[0])
@app.post('/api/me/avatar')
def avatar_set():
    img = (request.get_json(silent=True) or {}).get('image') or ''
    if img:
        try:
            if not re.match(r'^data:image/(jpeg|png|webp);base64,', img) or len(img) > 400000: raise ValueError
            base64.b64decode(img.split(',', 1)[1], validate=True)
        except Exception: return jsonify(error='Please choose a valid image (JPG, PNG or WebP).'), 400
    upd('users', session['uid'], dict(avatar=img or None)); return jsonify(ok=1)

from PIL import Image, ImageOps
try:
    import pillow_heif; pillow_heif.register_heif_opener()
except Exception: pass
Image.MAX_IMAGE_PIXELS = 60000000
@app.post('/api/me/avatar-file')
def avatar_file():
    if (request.content_length or 0) > 15000000: return jsonify(error='Image is too large (max 15 MB).'), 413
    try:
        im = ImageOps.exif_transpose(Image.open(io.BytesIO(request.get_data(cache=False))))
        if im.mode in ('RGBA', 'LA', 'P'):
            im = im.convert('RGBA'); bg = Image.new('RGB', im.size, 'white'); bg.paste(im, mask=im.split()[3]); im = bg
        else: im = im.convert('RGB')
        buf = io.BytesIO(); ImageOps.fit(im, (256, 256)).save(buf, 'JPEG', quality=85)
    except Exception: return jsonify(error='This file could not be read as a picture. Please try another photo.'), 400
    img = 'data:image/jpeg;base64,' + base64.b64encode(buf.getvalue()).decode()
    upd('users', session['uid'], dict(avatar=img)); return jsonify(image=img)

@app.get('/api/borrowers')
def b_list(): return jsonify(q("SELECT * FROM borrowers ORDER BY id"))
@app.post('/api/borrowers')
def b_add():
    d = pick(['name', 'phone', 'email', 'status'])
    if not d.get('name'): return jsonify(error='Name is required'), 400
    if not (request.get_json(silent=True) or {}).get('consent'): return jsonify(error='Please confirm the borrower agreed to the use of their personal data.'), 400
    d['consent_at'] = today_().isoformat(); i = ins('borrowers', d); log('borrower_add', d['name']); return jsonify(id=i)
@app.put('/api/borrowers/<int:i>')
def b_upd(i): upd('borrowers', i, pick(['name', 'phone', 'email', 'status'])); log('borrower_edit', i); return jsonify(ok=1)
@app.delete('/api/borrowers/<int:i>')
def b_del(i):
    if q("SELECT 1 FROM debts WHERE borrower_id=?", (i,)): return jsonify(error='Borrower has debts and cannot be deleted'), 400
    q("DELETE FROM borrowers WHERE id=?", (i,)); log('borrower_delete', i); return jsonify(ok=1)

@app.get('/api/debts')
def d_list(): w = request.args.get('archived') == '1'; return jsonify([x for x in debts() if bool(x['archived']) == w])
@app.post('/api/debts')
def d_add():
    d = pick(['borrower_id', 'principal', 'rate', 'fees', 'debt_date', 'due_date', 'notes'])
    try:
        for k in ('principal', 'rate', 'fees'): d[k] = float(d.get(k) or 0)
    except (TypeError, ValueError): return jsonify(error='Amounts must be numbers'), 400
    if not d.get('borrower_id') or d['principal'] <= 0 or min(d['rate'], d['fees']) < 0 or not d.get('due_date'):
        return jsonify(error='Borrower, principal and due date are required'), 400
    i = ins('debts', d); log('debt_add', 'DBT-%05d  %s' % (i, d['principal'])); return jsonify(id=i)
@app.delete('/api/debts/<int:i>')
def d_del(i):
    x = debts("WHERE d.id=?", (i,))
    if not x: return jsonify(error='Debt not found'), 404
    if x[0]['outstanding'] > 0: return jsonify(error='This debt is not fully paid yet, so it cannot be archived.'), 400
    upd('debts', i, dict(archived=1)); log('debt_archive', x[0]['ref']); return jsonify(ok=1)
@app.post('/api/debts/<int:i>/restore')
def d_restore(i): upd('debts', i, dict(archived=0)); log('debt_restore', 'DBT-%05d' % i); return jsonify(ok=1)

@app.get('/api/payments')
def p_list():
    return jsonify(q(f"SELECT p.*,{REF} ref,b.name borrower FROM payments p JOIN debts d ON d.id=p.debt_id JOIN borrowers b ON b.id=d.borrower_id ORDER BY p.id DESC"))
@app.post('/api/payments')
def p_add():
    d = pick(['debt_id', 'amount', 'method', 'notes'])
    try: d['amount'] = float(d.get('amount') or 0)
    except (TypeError, ValueError): return jsonify(error='Amount must be a number'), 400
    x = debts("WHERE d.id=?", (d.get('debt_id'),))
    if not x: return jsonify(error='Select a debt'), 400
    if d['amount'] <= 0 or d['amount'] > x[0]['outstanding']+0.001: return jsonify(error='Amount must be more than 0 and not above the outstanding balance'), 400
    d['date'] = today_().isoformat(); d['by_user'] = q("SELECT name FROM users WHERE id=?", (session['uid'],))[0]['name']
    i = ins('payments', d); log('payment', '%s  %s' % (x[0]['ref'], d['amount'])); return jsonify(id=i)

@app.post('/api/me/name')
def name_set():
    n = html.escape(str((request.get_json(silent=True) or {}).get('name') or '').strip())
    if len(n) < 2 or len(n) > 60: return jsonify(error='Please enter your name (2 to 60 characters).'), 400
    upd('users', session['uid'], dict(name=n)); log('profile_edit', n); return jsonify(name=n)
@app.post('/api/me/password')
def pw_change():
    j = request.get_json(silent=True) or {}
    u = q("SELECT pw FROM users WHERE id=?", (session['uid'],))[0]
    if not ch(u['pw'], str(j.get('current') or '')): time.sleep(0.5); return jsonify(error='Current password is incorrect'), 400
    if not strong(str(j.get('password') or '')): return jsonify(error='Password needs 12+ characters with upper, lower, number and symbol'), 400
    h = gh(j['password']); upd('users', session['uid'], dict(pw=h)); session['v'] = h[-12:]; log('password_change'); return jsonify(ok=1)

@app.get('/api/users')
def u_list(): return jsonify(q("SELECT id,username,name,role,totp_on FROM users"))
@app.post('/api/users')
def u_add():
    d = pick(['username', 'name', 'role']); pw = (request.get_json() or {}).get('password', '')
    d['username'] = (d.get('username') or '').lower(); d['role'] = d.get('role') if d.get('role') in ('Admin', 'Staff') else 'Staff'
    if not EMAIL.match(d['username']): return jsonify(error='Username must contain @ (example: name@gmail.com)'), 400
    if not strong(pw): return jsonify(error='Password needs 12+ characters with upper, lower, number and symbol'), 400
    try: i = ins('users', dict(d, pw=gh(pw))); log('user_add', d['username']); return jsonify(id=i)
    except IntegrityErr: return jsonify(error='Username already exists'), 400
@app.delete('/api/users/<int:i>')
def u_del(i):
    if i == session['uid']: return jsonify(error='You cannot delete your own account'), 400
    t = q("SELECT username FROM users WHERE id=?", (i,)); q("DELETE FROM users WHERE id=?", (i,)); log('user_delete', t[0]['username'] if t else i); return jsonify(ok=1)

@app.get('/api/audit')
def audit_list(): return jsonify(q("SELECT * FROM audit ORDER BY id DESC LIMIT 300"))
@app.get('/api/backup')
def backup():
    data = {t: q(f"SELECT * FROM {t}") for t in ('borrowers', 'debts', 'payments', 'audit')}; data['exported_at'] = NOW().isoformat(); log('data_export')
    r = Response(json.dumps(data, indent=1, default=str), mimetype='application/json'); r.headers['Content-Disposition'] = 'attachment; filename=dpm-data-%s.json' % today_(); return r
@app.post('/api/borrowers/<int:i>/anonymize')
def b_anon(i):
    if any(x['outstanding'] > 0 for x in debts("WHERE d.borrower_id=?", (i,))): return jsonify(error='This borrower still has an unpaid balance.'), 400
    upd('borrowers', i, dict(name='Removed borrower #%d' % i, phone='', email='', status='Inactive')); log('borrower_anonymize', i); return jsonify(ok=1)
@app.post('/api/users/<int:i>/reset')
def u_reset(i):
    j = request.get_json(silent=True) or {}; pw = str(j.get('password') or '')
    if not strong(pw): return jsonify(error='Password needs 12+ characters with upper, lower, number and symbol'), 400
    t = q("SELECT username FROM users WHERE id=?", (i,))
    if not t: return jsonify(error='User not found'), 404
    d = dict(pw=gh(pw))
    if j.get('reset2fa'): d.update(totp_on=0, totp_secret=None, recovery=None)
    upd('users', i, d)
    if i == session['uid']: session['v'] = d['pw'][-12:]
    log('password_reset', t[0]['username'] + (' (2-step turned off)' if j.get('reset2fa') else '')); return jsonify(ok=1)
@app.post('/api/me/2fa/setup')
def tfa_setup():
    s = b32(); session['pending_totp'] = s; who = q("SELECT username FROM users WHERE id=?", (session['uid'],))[0]['username']
    uri = f"otpauth://totp/DPM%20System:{who}?secret={s}&issuer=DPM%20System"
    return jsonify(secret=s, qr=segno.make(uri, error='m').svg_inline(scale=5, dark='#0f1b4c', border=2) if segno else None)
@app.post('/api/me/2fa/enable')
def tfa_enable():
    s = session.get('pending_totp')
    if not s or not totp_ok(s, (request.get_json(silent=True) or {}).get('code')): return jsonify(error='That code is not correct. Check the time on your phone and try again.'), 400
    codes = [secrets.token_hex(5) for _ in range(8)]
    upd('users', session['uid'], dict(totp_secret=s, totp_on=1, recovery=json.dumps([rc_hash(c) for c in codes]))); session.pop('pending_totp', None); log('2fa_enabled')
    return jsonify(codes=[c[:5]+'-'+c[5:] for c in codes])
@app.post('/api/me/2fa/disable')
def tfa_disable():
    j = request.get_json(silent=True) or {}; u = q("SELECT * FROM users WHERE id=?", (session['uid'],))[0]
    if not ch(u['pw'], str(j.get('password') or '')) or not (totp_ok(u['totp_secret'] or 'AAAAAAAA', j.get('code')) or use_recovery(u, j.get('code'))):
        time.sleep(0.5); return jsonify(error='Password or code is incorrect.'), 400
    upd('users', session['uid'], dict(totp_on=0, totp_secret=None, recovery=None)); log('2fa_disabled'); return jsonify(ok=1)

@app.get('/api/summary')
def summary():
    ds = debts(); pays = q("SELECT date,amount FROM payments")
    mon = {}
    for d in ds: m = (d['debt_date'] or '')[:7]; mon.setdefault(m, [0, 0])[1] += d['total']
    for p in pays: mon.setdefault(p['date'][:7], [0, 0])[0] += p['amount']
    return jsonify(borrowers=q("SELECT COUNT(*) c FROM borrowers WHERE status='Active'")[0]['c'], debts=len(ds),
        principal=sum(d['principal'] for d in ds), collected=sum(p['amount'] for p in pays), outstanding=sum(d['outstanding'] for d in ds),
        active=sum(d['status'] == 'Active' for d in ds), overdue=sum(d['status'] == 'Overdue' for d in ds), paid=sum(d['status'] == 'Paid' for d in ds),
        months=[dict(m=k, paid=v[0], debt=v[1]) for k, v in sorted(mon.items()) if k])

@app.get('/receipt/<int:i>')
def receipt(i):
    if 'uid' not in session: return 'Please log in', 401
    r = q("SELECT p.*,d.id did,d.principal,d.rate,d.fees,b.name,b.phone FROM payments p JOIN debts d ON d.id=p.debt_id JOIN borrowers b ON b.id=d.borrower_id WHERE p.id=?", (i,))
    if not r: return 'Not found', 404
    p = r[0]; x = debts("WHERE d.id=?", (p['did'],))[0]; f = lambda n: '₱{:,.2f}'.format(n)
    row = lambda a, b: f'<tr><td>{a}</td><td style="text-align:right">{b}</td></tr>'
    return f"""<!doctype html><meta charset=utf-8><title>Receipt RCT-{i:05d}</title><style>
body{{font-family:Inter,Arial,sans-serif;max-width:380px;margin:24px auto;color:#0f1b4c}}h2,p{{text-align:center;margin:4px}}
table{{width:100%;border-collapse:collapse;margin:14px 0}}td{{padding:6px 0;border-bottom:1px dashed #b9c4ee;font-size:14px}}
.t td{{font-weight:700;font-size:16px;border:0}}button{{display:block;margin:auto;padding:10px 24px;border:0;border-radius:10px;background:#2563eb;color:#fff;font-size:15px;cursor:pointer}}
@media print{{button{{display:none}}}}</style>
<h2>DPM System</h2><p>Payment Receipt</p><p><b>RCT-{i:05d}</b></p>
<table>{row('Date',p['date'])}{row('Borrower',p['name'])}{row('Debt Ref',x['ref'])}{row('Method',p['method'])}{row('Received by',p['by_user'])}{row('Total debt',f(x['total']))}
{row('Total paid to date',f(x['paid']))}{row('Balance',f(x['outstanding']))}<tr class=t><td>Amount Paid</td><td style="text-align:right">{f(p['amount'])}</td></tr></table>
<p style="font-size:12px">Thank you for your payment.</p><br><button onclick="print()">Print receipt</button><script>onload=()=>print()</script>"""
