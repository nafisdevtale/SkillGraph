import hashlib, hmac, json, os, secrets, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB = Path(os.environ.get('SKILLGRAPH_DB', str(Path(__file__).resolve().parents[1] / 'skillgraph.db')))

def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

@contextmanager
def connection():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def pw_hash(password: str):
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 310000)
    return f'{salt.hex()}${key.hex()}'

def pw_check(password: str, stored: str):
    try:
        salt, expected = stored.split('$')
        actual = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 310000)
        return hmac.compare_digest(actual, bytes.fromhex(expected))
    except (ValueError, TypeError):
        return False

def as_dict(row):
    return dict(row) if row else None

def log_event(c, tenant_id: int, actor_id: int, action: str, data: dict):
    prior = c.execute('SELECT digest FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 1', (tenant_id,)).fetchone()
    prev = prior['digest'] if prior else 'GENESIS'
    stamp = utc_now()
    payload = json.dumps({'tenant_id':tenant_id,'actor_id':actor_id,'action':action,'data':data,'stamp':stamp,'prev':prev},sort_keys=True,separators=(',',':'))
    digest = hashlib.sha256(payload.encode()).hexdigest()
    c.execute('INSERT INTO audit_events (tenant_id,actor_id,action,payload,created_at,prev_digest,digest) VALUES (?,?,?,?,?,?,?)',
              (tenant_id,actor_id,action,json.dumps(data,sort_keys=True),stamp,prev,digest))

def init_db():
    with connection() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','officer','recruiter')), branch TEXT, cgpa REAL DEFAULT 0, backlogs INTEGER DEFAULT 0, github_consent INTEGER NOT NULL DEFAULT 0, share_with_recruiters INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS claims (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, skill TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(tenant_id,user_id,skill));
        CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, skill TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, source_url TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'submitted', created_at TEXT NOT NULL, verified_at TEXT, expires_at TEXT, verified_by INTEGER, review_note TEXT NOT NULL DEFAULT '', verification_method TEXT NOT NULL DEFAULT '', rubric_json TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, company TEXT NOT NULL, title TEXT NOT NULL, role_type TEXT NOT NULL, min_cgpa REAL NOT NULL, max_backlogs INTEGER NOT NULL, required_skills TEXT NOT NULL, date_text TEXT NOT NULL, rule_version INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL DEFAULT 'upcoming');
        CREATE TABLE IF NOT EXISTS applications (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, job_id INTEGER NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', rule_snapshot TEXT NOT NULL, applied_at TEXT NOT NULL, reviewed_by INTEGER, UNIQUE(tenant_id,user_id,job_id));
        CREATE TABLE IF NOT EXISTS appeals (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, job_id INTEGER NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL, reviewed_by INTEGER, review_note TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS mocks (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, role TEXT NOT NULL, aptitude_score INTEGER NOT NULL, coding_score INTEGER NOT NULL, interview_status TEXT NOT NULL, weak_topics TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, actor_id INTEGER NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL, prev_digest TEXT NOT NULL, digest TEXT NOT NULL);
        ''')
        if c.execute('SELECT COUNT(*) AS n FROM tenants').fetchone()['n']: return
        c.executemany('INSERT INTO tenants(id,name) VALUES (?,?)', [(1,'Northstar Engineering College'),(2,'Harbor Institute of Technology')])
        pass_hash = pw_hash('DemoPass123!')
        users = [
           (1,1,'Rahul Sharma','rahul@northstar.demo',pass_hash,'student','Computer Engineering',8.2,0,0),
           (2,1,'Priya Kulkarni','priya@northstar.demo',pass_hash,'student','Electronics Engineering',7.6,1,0),
           (3,1,'Dr. Meera Rao','officer@northstar.demo',pass_hash,'officer','Placement Office',0,0,0),
           (4,1,'Samir Iyer','recruiter@northstar.demo',pass_hash,'recruiter','Recruitment',0,0,0),
           (5,2,'Aarav Desai','aarav@harbor.demo',pass_hash,'student','Computer Engineering',9.1,0,0),
           (6,2,'Dr. Leena Nair','officer@harbor.demo',pass_hash,'officer','Placement Office',0,0,0),
        ]
        c.executemany('INSERT INTO users(id,tenant_id,name,email,password_hash,role,branch,cgpa,backlogs,github_consent) VALUES (?,?,?,?,?,?,?,?,?,?)',users)
        for tenant,user,skills in [(1,1,['Python','SQL','REST APIs','Git']),(1,2,['C++','PCB Design','Embedded Systems']),(2,5,['Python','SQL'])]:
            for skill in skills:
                c.execute('INSERT INTO claims(tenant_id,user_id,skill,created_at) VALUES (?,?,?,?)',(tenant,user,skill,utc_now()))
        # Seed as DEMO evidence, explicitly not verified. No simulated student is falsely certified.
        c.executemany('INSERT INTO evidence(tenant_id,user_id,skill,kind,title,source_url,details,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)', [
            (1,1,'Python','project','Demo: API project source record','','Synthetic seed evidence, not externally validated','submitted',utc_now()),
            (1,1,'REST APIs','project','Demo: REST endpoint design','','Synthetic seed evidence, not externally validated','submitted',utc_now()),
            (1,2,'PCB Design','lab','Demo: PCB design lab record','','Synthetic seed evidence, not externally validated','submitted',utc_now()),
            (2,5,'Python','project','Demo: Python assignment','','Synthetic seed evidence, not externally validated','submitted',utc_now()),
        ])
        c.executemany('INSERT INTO jobs(id,tenant_id,company,title,role_type,min_cgpa,max_backlogs,required_skills,date_text,rule_version) VALUES (?,?,?,?,?,?,?,?,?,?)',[
            (1,1,'Nimbus Systems','Backend Developer','backend',7.0,0,json.dumps(['Python','SQL','REST APIs']),'2027-01-12',1),
            (2,1,'Aster Robotics','Embedded Systems Engineer','embedded',7.0,1,json.dumps(['C++','Embedded Systems','PCB Design']),'2027-01-17',1),
            (3,1,'Bluebird Labs','Full Stack Engineer','fullstack',7.5,0,json.dumps(['JavaScript','SQL','Git']),'2027-01-20',1),
            (4,2,'Harbor Tech','Backend Engineer','backend',7.5,0,json.dumps(['Python','SQL']),'2027-01-22',1),
        ])
        log_event(c,1,3,'demo.seed',{'note':'synthetic data only; no skills verified'})
        log_event(c,2,6,'demo.seed',{'note':'synthetic data only; no skills verified'})
