"""CMDI-OJT portal server.  Run:  python server.py   then open http://localhost:5000
Stores all data in XAMPP MySQL (database cmdi_ojt_portal, created automatically).
If MySQL is not running it falls back to a local SQLite file so the app still works.
Passwords are hashed, login is checked on the server, and data is filtered by role."""
import csv, hashlib, hmac, io, json, math, os, re, secrets, shutil, sqlite3, threading, time
from datetime import datetime, timedelta, timezone
from flask import Flask, Response, request, jsonify, send_from_directory, session
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get('RAILWAY_VOLUME_MOUNT_PATH') or os.environ.get('DATA_DIR') or BASE
MYSQL = dict(
    host=os.environ.get('MYSQLHOST', 'localhost'),
    port=int(os.environ.get('MYSQLPORT', 3306)),
    user=os.environ.get('MYSQLUSER', 'root'),
    password=os.environ.get('MYSQLPASSWORD', ''),
    connect_timeout=5,
)
DB_NAME = os.environ.get('MYSQLDATABASE', 'cmdi_ojt_portal')
ADMIN_CODE = os.environ.get('ADMIN_CODE', 'CMDI-ADMIN-2026')   # <- CHANGE THIS. Needed to create an admin account.
PORTAL_MODE = os.environ.get('PORTAL_MODE', 'both').strip().lower()  # 'both' | 'student' | 'admin'
EMAIL_DOMAIN = '@cmdi.edu.ph'
MODE = 'sqlite'
LOCK = threading.RLock()
FAILS = {}   # ip -> times of recent failed attempts
QR_TTL_SECONDS = 30
MANILA_TZ = timezone(timedelta(hours=8))
USED_QR_NONCES = {}   # nonce -> exp_unix
ISSUED_QR_META = {}   # nonce -> {'dist': int|None, 'exp': int}
LISTS = ('users', 'admins', 'tokens', 'attendanceLogs', 'excuses')
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                  PERMANENT_SESSION_LIFETIME=12 * 3600)


def ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.abspath(DATA_DIR) != os.path.abspath(BASE):
        for fname in ('cmdi_ojt.db', 'secret.key'):
            src = os.path.join(BASE, fname)
            dst = os.path.join(DATA_DIR, fname)
            if os.path.exists(src) and not os.path.exists(dst):
                shutil.copy2(src, dst)


def secret_key():
    env_key = os.environ.get('SECRET_KEY')
    if env_key:
        return env_key.strip()
    path = os.path.join(DATA_DIR, 'secret.key')
    if not os.path.exists(path):
        with open(path, 'w') as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


def conn():
    if MODE == 'mysql':
        import pymysql
        return pymysql.connect(**MYSQL, database=DB_NAME, autocommit=True)
    return sqlite3.connect(os.path.join(DATA_DIR, 'cmdi_ojt.db'))


def seed_mysql_from_sqlite(mysql_conn):
    """If Railway MySQL starts empty, copy existing state from SQLite once."""
    cur = mysql_conn.cursor()
    cur.execute("SELECT 1 FROM app_state WHERE id=1")
    if cur.fetchone():
        return
    for candidate in (os.path.join(DATA_DIR, 'cmdi_ojt.db'), os.path.join(BASE, 'cmdi_ojt.db')):
        if not os.path.exists(candidate):
            continue
        sc = sqlite3.connect(candidate)
        try:
            row = sc.execute("SELECT data FROM app_state WHERE id=1").fetchone()
        except sqlite3.Error:
            row = None
        finally:
            sc.close()
        if row and row[0]:
            cur.execute("REPLACE INTO app_state(id,data) VALUES(1,%s)", (row[0],))
            print('Seeded MySQL app_state from:', candidate)
            return


def _to_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _to_float(val, default=0.0):
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _str(item, key):
    val = item.get(key)
    return '' if val is None else str(val)


TABLE_SPECS = (
    (
        'users', 'users',
        ('id', 'student_id', 'full_name', 'email', 'course', 'department',
         'supervisor', 'required_hours', 'bound_device_id', 'bound_device_name'),
        """(
            id {pk}, student_id VARCHAR(64), full_name VARCHAR(255),
            email VARCHAR(255), course VARCHAR(255), department VARCHAR(255),
            supervisor VARCHAR(255), required_hours INT,
            bound_device_id VARCHAR(255), bound_device_name VARCHAR(255)
        )""",
        lambda u: (_to_int(u.get('id')), _str(u, 'studentId'), _str(u, 'fullName'),
                   _str(u, 'email'), _str(u, 'course'), _str(u, 'department'),
                   _str(u, 'supervisor'), _to_int(u.get('requiredHours'), 486),
                   _str(u, 'boundDeviceId'), _str(u, 'boundDeviceName')),
    ),
    (
        'admins', 'admins',
        ('id', 'full_name', 'email'),
        "(id {pk}, full_name VARCHAR(255), email VARCHAR(255))",
        lambda a: (_to_int(a.get('id')), _str(a, 'fullName'), _str(a, 'email')),
    ),
    (
        'attendance_logs', 'attendanceLogs',
        ('id', 'user_id', 'log_date', 'time_in', 'time_out',
         'hours_rendered', 'status', 'verified_device_id', 'notes'),
        """(
            id {pk}, user_id BIGINT, log_date VARCHAR(64),
            time_in VARCHAR(64), time_out VARCHAR(64), hours_rendered DOUBLE,
            status VARCHAR(64), verified_device_id VARCHAR(255), notes TEXT
        )""",
        lambda r: (_to_int(r.get('id')), _to_int(r.get('userId')), _str(r, 'logDate'),
                   _str(r, 'timeIn'), _str(r, 'timeOut'), _to_float(r.get('hoursRendered')),
                   _str(r, 'status'), _str(r, 'verifiedDeviceId'), _str(r, 'notes')),
    ),
    (
        'excuses', 'excuses',
        ('id', 'user_id', 'excuse_date', 'reason_type', 'details', 'status'),
        """(
            id {pk}, user_id BIGINT, excuse_date VARCHAR(64),
            reason_type VARCHAR(255), details TEXT, status VARCHAR(64)
        )""",
        lambda e: (_to_int(e.get('id')), _to_int(e.get('userId')), _str(e, 'excuseDate'),
                   _str(e, 'reasonType'), _str(e, 'details'), _str(e, 'status')),
    ),
)


def ensure_tables(cur):
    pk = 'BIGINT PRIMARY KEY' if MODE == 'mysql' else 'INTEGER PRIMARY KEY'
    cur.execute("DROP TABLE IF EXISTS device_transfers")
    for table, _, _, ddl, _ in TABLE_SPECS:
        cur.execute(f"CREATE TABLE IF NOT EXISTS {table} {ddl.format(pk=pk)}")


def sync_tables(cur, data):
    """Mirror JSON state into separate relational tables for easy browsing/querying."""
    ph = '%s' if MODE == 'mysql' else '?'
    verb = 'REPLACE INTO' if MODE == 'mysql' else 'INSERT OR REPLACE INTO'
    ensure_tables(cur)
    for table, key, cols, _, extract in TABLE_SPECS:
        items = [i for i in (data.get(key) or []) if isinstance(i, dict) and i.get('id') is not None]
        rows = [extract(i) for i in items]
        if rows:
            col_list = ', '.join(cols)
            placeholders = ', '.join([ph] * len(cols))
            cur.executemany(f"{verb} {table} ({col_list}) VALUES ({placeholders})", rows)
            ids_placeholders = ', '.join([ph] * len(rows))
            cur.execute(f"DELETE FROM {table} WHERE id NOT IN ({ids_placeholders})", [r[0] for r in rows])
        else:
            cur.execute(f"DELETE FROM {table}")


def init_store():
    global MODE
    ensure_data_dir()
    try:
        import pymysql
        try:
            c = pymysql.connect(**MYSQL, autocommit=True)
            c.cursor().execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4")
            c.select_db(DB_NAME)
        except Exception:
            c = pymysql.connect(**MYSQL, database=DB_NAME, autocommit=True)
        c.cursor().execute("CREATE TABLE IF NOT EXISTS app_state (id INT PRIMARY KEY, data LONGTEXT NOT NULL)")
        seed_mysql_from_sqlite(c)
        c.close()
        MODE = 'mysql'
    except Exception as e:
        print('!! MySQL not available:', e, '\n!! Using local SQLite file instead.')
        c = conn()
        c.execute("CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        c.commit(); c.close()
    print('Storage mode:', MODE.upper())
    app.secret_key = secret_key()
    migrate()
    c = conn(); cur = c.cursor()
    sync_tables(cur, load())
    if MODE != 'mysql':
        c.commit()
    c.close()


def load():
    c = conn(); cur = c.cursor()
    cur.execute("SELECT data FROM app_state WHERE id=1")
    row = cur.fetchone(); c.close()
    data = (json.loads(row[0]) if row else None) or {}
    data.pop('deviceTransfers', None)
    for key in LISTS:
        data[key] = data.get(key) or []
    return data


def save(data):
    c = conn(); cur = c.cursor(); text = json.dumps(data)
    if MODE == 'mysql':
        cur.execute("REPLACE INTO app_state(id,data) VALUES(1,%s)", (text,))
    else:
        cur.execute("INSERT OR REPLACE INTO app_state(id,data) VALUES(1,?)", (text,))
    sync_tables(cur, data)
    if MODE != 'mysql':
        c.commit()
    c.close()


def clean(value):
    """Remove characters that could inject HTML/JavaScript into the pages."""
    if isinstance(value, str):
        return value.translate({ord(ch): None for ch in '<>"`'})[:500]
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


def migrate():
    """Convert old plain-text passwords to hashes (backup is made first)."""
    data = load()
    accounts = data['users'] + data['admins']
    if not any('password' in a for a in accounts):
        return
    backup = os.path.join(DATA_DIR, f'backup-before-hashing-{int(time.time())}.json')
    with open(backup, 'w', encoding='utf-8') as f:
        json.dump(data, f)
    for a in accounts:
        if 'password' in a:
            a['passwordHash'] = generate_password_hash(a.pop('password'))
    for key in LISTS:
        for item in data[key]:
            for k, v in item.items():
                if k != 'passwordHash':
                    item[k] = clean(v)
    save(data)
    print('Old passwords are now hashed. Backup (contains OLD plain passwords):', backup)


def public(account):
    return {k: v for k, v in account.items() if k not in ('password', 'passwordHash')}


def _session_key(role):
    return 'admin_uid' if role == 'admin' else 'student_uid'


def _group_key(role):
    return 'admins' if role == 'admin' else 'users'


def _portal_enabled(role):
    return PORTAL_MODE in ('both', role)


def current_for(data, role):
    """Return the authenticated account for the requested portal role, or None."""
    if not _portal_enabled(role):
        return None
    uid = session.get(_session_key(role))
    if uid is None:
        return None
    return next((a for a in data[_group_key(role)] if a['id'] == uid), None)


def body():
    data = request.get_json(silent=True)   # requires Content-Type: application/json
    return data if isinstance(data, dict) else {}


def fail(message, status=400):
    return jsonify(ok=False, error=message), status


def blocked():
    now = time.time()
    recent = [t for t in FAILS.get(request.remote_addr, []) if now - t < 300]
    FAILS[request.remote_addr] = recent
    return len(recent) >= 10


def start_session(role, account):
    session.permanent = True
    session[_session_key(role)] = account['id']
    return jsonify(ok=True, role=role, account=public(account))


def new_id(items):
    n = int(time.time() * 1000)
    used = {i.get('id') for i in items}
    while n in used:
        n += 1
    return n


def check_password_strength(password):
    if len(password) < 6:
        return 'Password must be at least 6 characters.'
    if not (re.search(r'[A-Z]', password) and re.search(r'[a-z]', password)
            and re.search(r'[0-9]', password) and re.search(r'[^A-Za-z0-9]', password)):
        return 'Password must include uppercase, lowercase, number, and symbol.'
    return None


def clean_proof_image(value):
    if not isinstance(value, str):
        return ''
    val = value.strip()
    if not re.match(r'^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$', val):
        return ''
    return val[:600000]


def check_new_account(email, password, name):
    if not name:
        return 'Please enter your full name.'
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        return 'Please enter a valid email address.'
    return check_password_strength(password)


def _serve_page(filename):
    if os.path.exists(os.path.join(BASE, filename)):
        resp = send_from_directory(BASE, filename)
        resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        return resp
    return f'{filename} not found next to server.py', 404


@app.route('/')
def home():
    if PORTAL_MODE == 'admin':
        return _serve_page('admin.html')
    return _serve_page('index.html')


@app.route('/student')
@app.route('/student/')
def student_portal():
    if not _portal_enabled('student'):
        return 'Student portal is disabled on this service.', 404
    return _serve_page('index.html')


@app.route('/admin')
@app.route('/admin/')
def admin_portal():
    if not _portal_enabled('admin'):
        return 'Admin portal is disabled on this service.', 404
    return _serve_page('admin.html')


def _handle_session(role):
    if not _portal_enabled(role):
        return fail('Portal is disabled on this service.', 404)
    with LOCK:
        data = load()
    me = current_for(data, role)
    if not me:
        return fail('Not signed in.', 401)
    return jsonify(ok=True, role=role, account=public(me))


def _handle_login(role):
    if not _portal_enabled(role):
        return fail('Portal is disabled on this service.', 404)
    if blocked():
        return fail('Too many failed attempts. Try again in 5 minutes.', 429)
    b = body()
    email = str(b.get('email', '')).strip().lower()
    password = str(b.get('password', ''))
    with LOCK:
        data = load()
    for a in data[_group_key(role)]:
        if a['email'].lower() == email and check_password_hash(a.get('passwordHash', ''), password):
            return start_session(role, a)
    FAILS.setdefault(request.remote_addr, []).append(time.time())
    return fail('Invalid email or password.', 401)


def _handle_register(role):
    if not _portal_enabled(role):
        return fail('Portal is disabled on this service.', 404)
    if blocked():
        return fail('Too many failed attempts. Try again in 5 minutes.', 429)
    b = body()
    name = clean(str(b.get('fullName', '')).strip())
    email = clean(str(b.get('email', '')).strip().lower())
    password = str(b.get('password', ''))
    error = check_new_account(email, password, name)
    if error:
        return fail(error)
    if role == 'admin' and not secrets.compare_digest(str(b.get('code', '')).encode(), ADMIN_CODE.encode()):
        FAILS.setdefault(request.remote_addr, []).append(time.time())
        return fail('Wrong Admin Registration Code.', 403)
    with LOCK:
        data = load()
        group = data[_group_key(role)]
        if any(a['email'].lower() == email for a in group):
            return fail('That email is already registered.')
        account = dict(id=new_id(group), fullName=name, email=email,
                       passwordHash=generate_password_hash(password))
        if role == 'student':
            sid = clean(str(b.get('studentId', '')).strip())
            if not sid or any(u['studentId'].lower() == sid.lower() for u in group):
                return fail('Student ID is missing or already registered.')
            course = clean(str(b.get('course', '')).strip())
            if not course:
                return fail('Please enter your Course & Section.')
            account.update(studentId=sid, course=course,
                           department=clean(str(b.get('department', '')).strip()),
                           supervisor='To be assigned', requiredHours=486,
                           boundDeviceId=clean(str(b.get('deviceId', ''))),
                           boundDeviceName=clean(str(b.get('deviceName', ''))))
        group.append(account)
        save(data)
    return start_session(role, account)


def _handle_logout(role):
    session.pop(_session_key(role), None)
    return jsonify(ok=True)


def _handle_change_password(role):
    if not _portal_enabled(role):
        return fail('Portal is disabled on this service.', 404)
    if blocked():
        return fail('Too many failed attempts. Try again in 5 minutes.', 429)
    b = body()
    with LOCK:
        data = load()
        me = current_for(data, role)
        if not me:
            return fail('Please sign in again.', 401)
        if not check_password_hash(me.get('passwordHash', ''), str(b.get('currentPassword', ''))):
            FAILS.setdefault(request.remote_addr, []).append(time.time())
            return fail('Current password is incorrect.')
        new_password = str(b.get('newPassword', ''))
        pw_error = check_password_strength(new_password)
        if pw_error:
            return fail(pw_error)
        me['passwordHash'] = generate_password_hash(new_password)
        save(data)
    return jsonify(ok=True)


def _handle_get_db(role):
    if not _portal_enabled(role):
        return fail('Portal is disabled on this service.', 404)
    with LOCK:
        data = load()
    me = current_for(data, role)
    if not me:
        return fail('Please sign in.', 401)
    if role == 'admin':
        out = dict(data, users=[public(u) for u in data['users']], admins=[public(a) for a in data['admins']],
                   geoSettings=get_geo_settings(data))
    else:
        mine = lambda key: [i for i in data[key] if i.get('userId') == me['id']]
        out = dict(users=[public(me)], admins=[], tokens=[],
                   attendanceLogs=mine('attendanceLogs'), excuses=mine('excuses'),
                   geoSettings=get_geo_settings(data))
    return jsonify(out)


@app.get('/api/student/session')
def student_session():
    return _handle_session('student')


@app.post('/api/student/login')
def student_login():
    return _handle_login('student')


@app.post('/api/student/register')
def student_register():
    return _handle_register('student')


@app.post('/api/student/logout')
def student_logout():
    return _handle_logout('student')


@app.post('/api/student/change-password')
def student_change_password():
    return _handle_change_password('student')


@app.get('/api/student/db')
def student_get_db():
    return _handle_get_db('student')


@app.get('/api/admin/session')
def admin_session():
    return _handle_session('admin')


@app.post('/api/admin/login')
def admin_login():
    return _handle_login('admin')


@app.post('/api/admin/register')
def admin_register():
    return _handle_register('admin')


@app.post('/api/admin/logout')
def admin_logout():
    return _handle_logout('admin')


@app.post('/api/admin/change-password')
def admin_change_password():
    return _handle_change_password('admin')


@app.get('/api/admin/db')
def admin_get_db():
    return _handle_get_db('admin')


def admin_update(data, new):
    """Add/update records sent by an admin. Accounts and passwords cannot be replaced."""
    for key in ('users', 'attendanceLogs', 'excuses'):
        raw_items = [i for i in new.get(key, []) if isinstance(i, dict) and type(i.get('id')) is int]
        old = {i['id']: i for i in data[key]}
        incoming = []
        for raw_item in raw_items:
            cleaned = clean(raw_item)
            if key == 'excuses':
                proof = clean_proof_image(raw_item.get('proofImage')) or (old.get(cleaned['id'], {}).get('proofImage') or '')
                if proof:
                    cleaned['proofImage'] = proof
            incoming.append(cleaned)
        if key == 'users':
            for u in incoming:
                if u['id'] in old:
                    old[u['id']].update(public(u))
            continue
        ids = {i['id'] for i in incoming}
        rest = [i for i in data[key] if i['id'] not in ids]
        data[key] = incoming + rest if key == 'attendanceLogs' else rest + incoming
        if key != 'attendanceLogs':
            data[key].sort(key=lambda i: i['id'], reverse=True)
        else:
            data[key].sort(key=lambda i: i['id'])


def student_update(data, me, new):
    """Students may only edit their profile and file excuses."""
    sent = next((u for u in new.get('users', []) if isinstance(u, dict) and u.get('id') == me['id']), None)
    if sent:
        sid = clean(str(sent.get('studentId', me['studentId'])).strip())
        if not sid or any(u['id'] != me['id'] and u['studentId'].lower() == sid.lower() for u in data['users']):
            return 'Student ID is missing or already used.'
        me['studentId'] = sid
        for k in ('fullName', 'course', 'department', 'supervisor'):
            if k in sent:
                me[k] = clean(str(sent[k]).strip()) or ('' if k != 'fullName' else me[k])
        if not me.get('boundDeviceId'):
            me['boundDeviceId'] = clean(str(sent.get('boundDeviceId') or ''))
            me['boundDeviceName'] = clean(str(sent.get('boundDeviceName') or ''))
    for key, fields, status in (
            ('excuses', ('excuseDate', 'reasonType', 'details'), 'Pending Review'),):
        known = {i['id'] for i in data[key]}
        for item in new.get(key, []):
            if not isinstance(item, dict) or item.get('userId') != me['id'] or item.get('id') in known:
                continue
            record = {f: clean(str(item.get(f, ''))) for f in fields}
            proof = clean_proof_image(item.get('proofImage'))
            if proof:
                record['proofImage'] = proof
            record.update(id=new_id(data[key]), userId=me['id'], status=status)
            data[key].insert(0, record)


def _handle_post_db(role):
    if not _portal_enabled(role):
        return fail('Portal is disabled on this service.', 404)
    new = body()
    if not all(isinstance(new.get(k, []), list) for k in LISTS):
        return fail('Invalid data.')
    with LOCK:
        data = load()
        me = current_for(data, role)
        if not me:
            return fail('Please sign in.', 401)
        error = admin_update(data, new) if role == 'admin' else student_update(data, me, new)
        if error:
            return fail(error)
        save(data)
    return jsonify(ok=True)


@app.post('/api/student/db')
def student_post_db():
    return _handle_post_db('student')


@app.post('/api/admin/db')
def admin_post_db():
    return _handle_post_db('admin')


def default_geo_settings():
    return {
        'enabled': True,
        'siteName': 'CMDI OJT Site',
        'latitude': None,
        'longitude': None,
        'radiusMeters': 150,
    }


def get_geo_settings(data):
    saved = data.get('geoSettings')
    base = default_geo_settings()
    if isinstance(saved, dict):
        base['enabled'] = bool(saved.get('enabled', True))
        base['siteName'] = clean(str(saved.get('siteName') or 'CMDI OJT Site'))[:100]
        base['latitude'] = saved.get('latitude') if isinstance(saved.get('latitude'), (int, float)) else None
        base['longitude'] = saved.get('longitude') if isinstance(saved.get('longitude'), (int, float)) else None
        base['radiusMeters'] = max(10, min(50000, _to_int(saved.get('radiusMeters'), 150)))
    return base


def haversine_meters(lat1, lon1, lat2, lon2):
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def check_student_geofence(geo, lat, lng):
    if not geo.get('enabled'):
        return True, None, 'Geolocation check disabled', True
    site_lat, site_lng = geo.get('latitude'), geo.get('longitude')
    has_coords = isinstance(lat, (int, float)) and isinstance(lng, (int, float)) and -90 <= lat <= 90 and -180 <= lng <= 180
    if site_lat is None or site_lng is None:
        return True, None, 'Geolocation active (site coordinates not yet configured by admin)', False
    if not has_coords:
        return False, None, 'Location access is required to generate your Dynamic QR.', True
    dist = round(haversine_meters(float(lat), float(lng), float(site_lat), float(site_lng)))
    radius = max(10, _to_int(geo.get('radiusMeters'), 150))
    if dist > radius:
        return False, dist, f'Outside OJT geofence ({dist}m away; max {radius}m allowed).', True
    return True, dist, f'Within OJT geofence ({dist}m away)', True


def _prune_qr_caches(now_ts):
    for cache in (USED_QR_NONCES, ISSUED_QR_META):
        stale = [k for k, v in cache.items() if (v.get('exp') if isinstance(v, dict) else v) < now_ts - 60]
        for k in stale:
            cache.pop(k, None)


def _sign_dynamic_qr(student_id, device_id, exp_unix, nonce, loc_tag='NOGPS'):
    msg = f'{student_id.upper()}|{device_id.upper()}|{exp_unix}|{nonce}|{loc_tag.upper()}'
    key = (app.secret_key or '').encode('utf-8')
    return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).hexdigest()[:12].upper()


def _manila_now():
    return datetime.now(MANILA_TZ)


def _record_attendance(data, student, mode, geo_dist=None, geo_lat=None, geo_lng=None, source='Dynamic QR'):
    now = _manila_now()
    today = now.strftime('%Y-%m-%d')
    now_time_str = now.strftime('%I:%M:%S %p')
    now_ms = int(time.time() * 1000)

    today_logs = [l for l in data['attendanceLogs'] if l.get('userId') == student['id'] and l.get('logDate') == today]
    open_shift = next((l for l in reversed(today_logs) if l.get('timeIn') and not l.get('timeOut')), None)
    last_today = today_logs[-1] if today_logs else None
    geo_note = f' • {geo_dist}m from site' if geo_dist is not None else ''

    if mode == 'TIME_IN':
        if open_shift:
            return None, f"{student['fullName']} is already timed in at {open_shift['timeIn']}. Switch Kiosk to \"Time-Out QR Scanner\" to log out first."
        entry = {
            'id': new_id(data['attendanceLogs']),
            'userId': student['id'],
            'logDate': today,
            'timeIn': now_time_str,
            'timeOut': None,
            'hoursRendered': 0,
            'verifiedDeviceId': student.get('boundDeviceId', ''),
            'status': 'Auto-Verified (QR)',
            'notes': f'PC Kiosk Time-In Verified ({source}{geo_note})',
            'geoLat': geo_lat,
            'geoLng': geo_lng,
            'geoDist': geo_dist,
            '_timeInMs': now_ms,
        }
        data['attendanceLogs'].append(entry)
        return entry, None

    if not open_shift:
        if last_today and last_today.get('timeOut'):
            return None, f"{student['fullName']} already timed out at {last_today['timeOut']}. Switch Kiosk to \"Time-In QR Scanner\" to clock back in."
        return None, f"{student['fullName']} must scan on \"Time-In QR Scanner\" first before timing out."

    time_in_ms = open_shift.get('_timeInMs')
    if not time_in_ms:
        return None, 'Time-In record incomplete. Cannot compute hours.'

    start_dt = datetime.fromtimestamp(time_in_ms / 1000.0, MANILA_TZ)
    end_dt = datetime.fromtimestamp(now_ms / 1000.0, MANILA_TZ)
    lunch_start = start_dt.replace(hour=12, minute=0, second=0, microsecond=0)
    lunch_end = start_dt.replace(hour=13, minute=0, second=0, microsecond=0)
    overlap_start = max(start_dt, lunch_start)
    overlap_end = min(end_dt, lunch_end)
    lunch_seconds = max(0.0, (overlap_end - overlap_start).total_seconds())
    net_seconds = max(0.0, (end_dt - start_dt).total_seconds() - lunch_seconds)
    diff_hours = round(net_seconds / 3600.0, 4)
    lunch_note = ' • 12–1PM excluded' if lunch_seconds > 0 else ''
    open_shift['timeOut'] = now_time_str
    open_shift['hoursRendered'] = diff_hours
    open_shift['notes'] = f'PC Kiosk Shift Completed ({source}{geo_note}{lunch_note})'
    if geo_lat is not None and geo_lng is not None:
        open_shift['geoLat'] = geo_lat
        open_shift['geoLng'] = geo_lng
        open_shift['geoDist'] = geo_dist
    return open_shift, None


@app.post('/api/student/qr-token')
def student_qr_token():
    if not _portal_enabled('student'):
        return fail('Portal is disabled on this service.', 404)
    b = body()
    lat = b.get('lat')
    lng = b.get('lng')
    has_coords = isinstance(lat, (int, float)) and isinstance(lng, (int, float)) and -90 <= float(lat) <= 90 and -180 <= float(lng) <= 180
    with LOCK:
        data = load()
        me = current_for(data, 'student')
        if not me:
            return fail('Please sign in.', 401)
        if me.get('locationBlocked'):
            reason = me.get('locationBlockedReason') or 'Location/GPS was turned off while Timed In.'
            return jsonify(ok=False, blocked=True, error=f'ACCOUNT BLOCKED: {reason} Contact your OJT Admin to unblock.'), 403
        geo = get_geo_settings(data)
        allowed, dist, geo_msg, configured = check_student_geofence(geo, lat, lng)

        if has_coords:
            site_lat, site_lng = geo.get('latitude'), geo.get('longitude')
            dist_any = round(haversine_meters(float(lat), float(lng), float(site_lat), float(site_lng))) if (site_lat is not None and site_lng is not None) else None
            radius = max(10, _to_int(geo.get('radiusMeters'), 150))
            me['lastLocation'] = {
                'lat': round(float(lat), 6),
                'lng': round(float(lng), 6),
                'accuracy': _to_int(b.get('accuracy'), 0),
                'distanceMeters': dist_any,
                'withinGeofence': (dist_any <= radius) if dist_any is not None else None,
                'deviceId': clean(str(me.get('boundDeviceId') or '')),
                'updatedAt': _manila_now().strftime('%I:%M:%S %p'),
                'updatedAtMs': int(time.time() * 1000),
            }
            save(data)

        if not allowed:
            return jsonify(ok=False, error=geo_msg, geo={
                'enabled': geo['enabled'], 'configured': configured,
                'allowed': False, 'distanceMeters': dist, 'radiusMeters': geo['radiusMeters'],
                'siteName': geo['siteName'], 'message': geo_msg,
            }), 403
        now_ts = int(time.time())
        _prune_qr_caches(now_ts)
        exp_unix = now_ts + QR_TTL_SECONDS
        nonce = secrets.token_hex(4).upper()
        device_id = (me.get('boundDeviceId') or 'DEV-UNKNOWN').upper()
        student_id = (me.get('studentId') or '').upper()
        loc_tag = f'{round(float(lat), 5)},{round(float(lng), 5)}' if has_coords else 'NOGPS'
        sig = _sign_dynamic_qr(student_id, device_id, exp_unix, nonce, loc_tag)
        payload = f'CMDI-DYN|{student_id}|{device_id}|{exp_unix}|{nonce}|{loc_tag}|{sig}'
        ISSUED_QR_META[nonce] = {'dist': dist, 'lat': round(float(lat), 6) if has_coords else None, 'lng': round(float(lng), 6) if has_coords else None, 'exp': exp_unix}
        return jsonify(ok=True, payload=payload, expiresAt=exp_unix, ttlSeconds=QR_TTL_SECONDS, geo={
            'enabled': geo['enabled'], 'configured': configured,
            'allowed': True, 'distanceMeters': dist, 'radiusMeters': geo['radiusMeters'],
            'siteName': geo['siteName'], 'message': geo_msg,
        })


@app.post('/api/student/location-ping')
def student_location_ping():
    if not _portal_enabled('student'):
        return fail('Portal is disabled on this service.', 404)
    b = body()
    gps_ok = bool(b.get('gpsOk', False))
    lat = b.get('lat')
    lng = b.get('lng')
    reason = clean(str(b.get('reason') or 'Location/GPS was turned off while Timed In.')).strip()
    has_coords = gps_ok and isinstance(lat, (int, float)) and isinstance(lng, (int, float)) and -90 <= float(lat) <= 90 and -180 <= float(lng) <= 180

    with LOCK:
        data = load()
        me = current_for(data, 'student')
        if not me:
            return fail('Please sign in.', 401)
        geo = get_geo_settings(data)
        today = _manila_now().strftime('%Y-%m-%d')
        has_open_shift = any(
            l.get('userId') == me['id'] and l.get('logDate') == today and l.get('timeIn') and not l.get('timeOut')
            for l in data['attendanceLogs']
        )

        if has_coords:
            site_lat, site_lng = geo.get('latitude'), geo.get('longitude')
            dist_any = round(haversine_meters(float(lat), float(lng), float(site_lat), float(site_lng))) if (site_lat is not None and site_lng is not None) else None
            radius = max(10, _to_int(geo.get('radiusMeters'), 150))
            me['lastLocation'] = {
                'lat': round(float(lat), 6),
                'lng': round(float(lng), 6),
                'accuracy': _to_int(b.get('accuracy'), 0),
                'distanceMeters': dist_any,
                'withinGeofence': (dist_any <= radius) if dist_any is not None else None,
                'deviceId': clean(str(me.get('boundDeviceId') or '')),
                'updatedAt': _manila_now().strftime('%I:%M:%S %p'),
                'updatedAtMs': int(time.time() * 1000),
            }
            save(data)
        elif geo.get('enabled') and has_open_shift and not me.get('locationBlocked'):
            me['locationBlocked'] = True
            me['locationBlockedReason'] = reason
            me['locationBlockedAt'] = _manila_now().strftime('%I:%M:%S %p')
            save(data)

    return jsonify(ok=True, locationBlocked=bool(me.get('locationBlocked')), reason=me.get('locationBlockedReason', ''))


@app.get('/api/admin/export-mining-csv')
def admin_export_mining_csv():
    if not _portal_enabled('admin'):
        return fail('Portal is disabled on this service.', 404)
    with LOCK:
        data = load()
        me = current_for(data, 'admin')
        if not me:
            return fail('Please sign in.', 401)
        users_by_id = {u.get('id'): u for u in data.get('users', [])}
        excuses_by_uid = {}
        for ex in data.get('excuses', []):
            uid = ex.get('userId')
            ex_date = str(ex.get('logDate') or ex.get('date') or '')
            excuses_by_uid.setdefault(uid, []).append(ex_date)

        logs = sorted(
            data.get('attendanceLogs', []),
            key=lambda l: (str(l.get('logDate') or l.get('date') or ''), str(l.get('timeIn') or ''), int(l.get('id') or 0))
        )

        cum_mins_by_uid = {}
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter='\t', lineterminator='\n')
        # Orange3 native .tab 3-row header: auto-configures types, target class, and meta columns
        writer.writerow([
            'Course', 'Department', 'Day_of_Week', 'Shift_Start_Hour',
            'Required_Hours', 'Cumulative_Hours_Prior', 'Prior_Excuse_Count',
            'Location_Tracking_Active', 'Attendance_Compliance_Class',
            'Log_ID', 'Student_ID', 'Date', 'Hours_Rendered'
        ])
        writer.writerow([
            'd', 'd', 'd', 'c',
            'c', 'c', 'c',
            'd', 'd',
            's', 's', 's', 'c'
        ])
        writer.writerow([
            '', '', '', '',
            '', '', '',
            '', 'class',
            'meta', 'meta', 'meta', 'meta'
        ])

        for log in logs:
            uid = log.get('userId')
            u = users_by_id.get(uid, {})
            date_str = str(log.get('logDate') or log.get('date') or '').strip()
            try:
                day_name = datetime.strptime(date_str, '%Y-%m-%d').strftime('%A')
            except Exception:
                day_name = 'Unknown'

            time_in_str = str(log.get('timeIn') or '').strip()
            shift_hour = 0.0
            if time_in_str and time_in_str not in ('--', 'EXCUSED'):
                for fmt in ('%I:%M:%S %p', '%I:%M %p', '%H:%M:%S', '%H:%M'):
                    try:
                        dt_in = datetime.strptime(time_in_str, fmt)
                        shift_hour = round(dt_in.hour + dt_in.minute / 60.0, 2)
                        break
                    except Exception:
                        pass

            prior_mins = cum_mins_by_uid.get(uid, 0)
            cum_hours_prior = round(prior_mins / 60.0, 2)
            prior_excuses = sum(1 for d in excuses_by_uid.get(uid, []) if d and date_str and d <= date_str)

            mins_rendered = _to_int(log.get('minutesRendered'), 0)
            if mins_rendered == 0 and log.get('hoursRendered'):
                mins_rendered = int(round(float(log.get('hoursRendered') or 0) * 60))
            cum_mins_by_uid[uid] = prior_mins + mins_rendered

            status_str = str(log.get('status') or '')
            notes_str = str(log.get('notes') or '')
            time_out_str = str(log.get('timeOut') or '').strip()
            loc_active = 'No' if (u.get('locationBlocked') or 'location off' in notes_str.lower()) else 'Yes'

            if 'excused' in status_str.lower() or loc_active == 'No':
                target_cls = 'Excused_or_Location_Flagged'
            elif not time_out_str or time_out_str == '--' or mins_rendered < 240:
                target_cls = 'Irregular_or_Short_Shift'
            else:
                target_cls = 'Compliant_Full_Shift'

            course_val = re.sub(r'\s+', ' ', str(u.get('course') or 'Unknown')).strip()
            dept_val = re.sub(r'\s+', ' ', str(u.get('department') or 'Unknown')).strip()

            writer.writerow([
                course_val,
                dept_val,
                day_name,
                shift_hour,
                _to_int(u.get('requiredHours'), 486),
                cum_hours_prior,
                prior_excuses,
                loc_active,
                target_cls,
                str(log.get('id') or ''),
                str(u.get('studentId') or log.get('studentId') or ''),
                date_str,
                round(mins_rendered / 60.0, 2),
            ])

    return Response(
        buf.getvalue(),
        mimetype='text/tab-separated-values',
        headers={
            'Content-Disposition': 'attachment; filename="cmdi_ojt_mining_dataset.tab"',
            'Cache-Control': 'no-store',
        },
    )


@app.post('/api/admin/unblock-location')
def admin_unblock_location():
    if not _portal_enabled('admin'):
        return fail('Portal is disabled on this service.', 404)
    b = body()
    uid = _to_int(b.get('userId'), 0)
    with LOCK:
        data = load()
        me = current_for(data, 'admin')
        if not me:
            return fail('Please sign in.', 401)
        student = next((u for u in data['users'] if u.get('id') == uid), None)
        if not student:
            return fail('Student not found.', 404)
        student['locationBlocked'] = False
        student.pop('locationBlockedReason', None)
        student.pop('locationBlockedAt', None)
        save(data)
    return jsonify(ok=True, student=public(student))


@app.get('/api/admin/geo-settings')
def admin_get_geo_settings():
    if not _portal_enabled('admin'):
        return fail('Portal is disabled on this service.', 404)
    with LOCK:
        data = load()
    me = current_for(data, 'admin')
    if not me:
        return fail('Please sign in.', 401)
    return jsonify(ok=True, geoSettings=get_geo_settings(data))


@app.post('/api/admin/geo-settings')
def admin_save_geo_settings():
    if not _portal_enabled('admin'):
        return fail('Portal is disabled on this service.', 404)
    b = body()
    with LOCK:
        data = load()
        me = current_for(data, 'admin')
        if not me:
            return fail('Please sign in.', 401)
        cur_geo = get_geo_settings(data)
        if 'enabled' in b:
            cur_geo['enabled'] = bool(b['enabled'])
        if 'siteName' in b:
            cur_geo['siteName'] = clean(str(b['siteName']).strip())[:100] or 'CMDI OJT Site'
        if 'radiusMeters' in b:
            cur_geo['radiusMeters'] = max(10, min(50000, _to_int(b['radiusMeters'], 150)))
        lat = b.get('latitude')
        lng = b.get('longitude')
        if lat is None or lat == '':
            cur_geo['latitude'] = None
        elif isinstance(lat, (int, float)) and -90 <= float(lat) <= 90:
            cur_geo['latitude'] = round(float(lat), 6)
        if lng is None or lng == '':
            cur_geo['longitude'] = None
        elif isinstance(lng, (int, float)) and -180 <= float(lng) <= 180:
            cur_geo['longitude'] = round(float(lng), 6)
        data['geoSettings'] = cur_geo
        save(data)
    return jsonify(ok=True, geoSettings=cur_geo)


@app.post('/api/admin/verify-qr')
def admin_verify_qr():
    if not _portal_enabled('admin'):
        return fail('Portal is disabled on this service.', 404)
    b = body()
    raw = clean(str(b.get('payload') or '')).strip().upper()
    req_mode = str(b.get('mode') or 'AUTO').upper()
    if req_mode not in ('AUTO', 'TIME_IN', 'TIME_OUT'):
        req_mode = 'AUTO'
    if not raw:
        return fail('Empty QR payload.')

    parts = raw.split('|')
    if parts[0] in ('CMDI-PASS', 'CMDI-IN', 'CMDI-OUT'):
        return fail('Static QR codes are disabled. Student must present a live Dynamic QR.', 400)
    if len(parts) != 7 or parts[0] != 'CMDI-DYN':
        return fail('Invalid QR format. Expected live Dynamic QR (CMDI-DYN|...).', 400)

    _, scanned_sid, scanned_dev, exp_str, nonce, loc_tag, sig = parts
    try:
        exp_unix = int(exp_str)
    except ValueError:
        return fail('Invalid Dynamic QR timestamp.', 400)

    expected_sig = _sign_dynamic_qr(scanned_sid, scanned_dev, exp_unix, nonce, loc_tag)
    if not secrets.compare_digest(sig, expected_sig):
        return fail('Invalid or forged Dynamic QR signature.', 403)

    now_ts = int(time.time())
    if exp_unix < now_ts:
        return fail('Dynamic QR expired. Ask student to wait for the next rotating QR.', 400)

    qr_lat, qr_lng = None, None
    if loc_tag != 'NOGPS' and ',' in loc_tag:
        try:
            p_lat, p_lng = loc_tag.split(',', 1)
            qr_lat, qr_lng = float(p_lat), float(p_lng)
        except ValueError:
            qr_lat, qr_lng = None, None

    with LOCK:
        _prune_qr_caches(now_ts)
        if nonce in USED_QR_NONCES:
            return fail('Dynamic QR already used. Wait for the next rotating QR.', 400)

        data = load()
        me = current_for(data, 'admin')
        if not me:
            return fail('Please sign in.', 401)

        student = next((u for u in data['users'] if (u.get('studentId') or '').upper() == scanned_sid), None)
        if not student:
            return fail(f'No registered CMDI intern matches Student ID "{scanned_sid}".', 404)

        if student.get('locationBlocked'):
            reason = student.get('locationBlockedReason') or 'Location/GPS was turned off while Timed In.'
            return fail(f'BLOCKED: {student.get("fullName")} is blocked ({reason}). Unblock in Intern Roster first.', 403)

        bound_dev = (student.get('boundDeviceId') or '').upper()
        if bound_dev != scanned_dev:
            return fail(f'Buddy-punching blocked: account is locked to {student.get("boundDeviceId")}, not {scanned_dev}.', 403)

        manila_now = _manila_now()
        today = manila_now.strftime('%Y-%m-%d')
        open_shift = next(
            (l for l in reversed(data['attendanceLogs'])
             if l.get('userId') == student['id'] and l.get('logDate') == today and l.get('timeIn') and not l.get('timeOut')),
            None
        )
        mode = req_mode
        if mode == 'AUTO':
            if open_shift:
                elapsed_ms = int(time.time() * 1000) - (open_shift.get('_timeInMs') or 0)
                if manila_now.hour < 16 and elapsed_ms < 15000:
                    return fail('Already Timed In just now. Wait 15 seconds before Timing Out.', 400)
                mode = 'TIME_OUT'
            else:
                mode = 'TIME_IN'

        meta = ISSUED_QR_META.get(nonce) or {}
        geo_dist = meta.get('dist')
        if geo_dist is None and qr_lat is not None and qr_lng is not None:
            geo = get_geo_settings(data)
            if geo.get('latitude') is not None and geo.get('longitude') is not None:
                geo_dist = round(haversine_meters(qr_lat, qr_lng, float(geo['latitude']), float(geo['longitude'])))

        entry, err = _record_attendance(
            data, student, mode,
            geo_dist=geo_dist,
            geo_lat=meta.get('lat', qr_lat),
            geo_lng=meta.get('lng', qr_lng),
            source='Dynamic QR'
        )
        if err:
            return fail(err, 400)

        USED_QR_NONCES[nonce] = exp_unix
        save(data)

    return jsonify(ok=True, mode=mode, student=public(student), log=entry, geoDist=geo_dist, geoLat=qr_lat, geoLng=qr_lng)


@app.post('/api/admin/quick-verify')
def admin_quick_verify():
    if not _portal_enabled('admin'):
        return fail('Portal is disabled on this service.', 404)
    b = body()
    mode = 'TIME_OUT' if str(b.get('mode') or '').upper() == 'TIME_OUT' else 'TIME_IN'
    with LOCK:
        data = load()
        me = current_for(data, 'admin')
        if not me:
            return fail('Please sign in.', 401)
        today = _manila_now().strftime('%Y-%m-%d')
        candidate = None
        for u in data['users']:
            if not u.get('boundDeviceId'):
                continue
            today_logs = [l for l in data['attendanceLogs'] if l.get('userId') == u['id'] and l.get('logDate') == today]
            has_open = any(l.get('timeIn') and not l.get('timeOut') for l in today_logs)
            if (mode == 'TIME_IN' and not has_open) or (mode == 'TIME_OUT' and has_open):
                candidate = u
                break
        if not candidate:
            msg = 'No intern currently timed in and awaiting Time-Out' if mode == 'TIME_OUT' else 'No intern available to Time-In right now'
            return fail(msg, 400)
        entry, err = _record_attendance(data, candidate, mode, source='Admin Quick-Verify')
        if err:
            return fail(err, 400)
        save(data)
    return jsonify(ok=True, mode=mode, student=public(candidate), log=entry)


init_store()


@app.get('/health')
def health():
    return jsonify(ok=True, mode=MODE, portalMode=PORTAL_MODE)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)
