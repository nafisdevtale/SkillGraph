"""SkillGraph QUASAR PS03 demonstrator.

This is intentionally a traceable, human-in-the-loop MVP, not a production
recruitment decision system. All seeded personas and evidence are synthetic.
"""
import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .store import as_dict, connection, init_db, log_event, pw_check, utc_now

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield

app = FastAPI(title='SkillGraph QUASAR Prototype',version='0.1.0',description='Human-reviewed, tenant-scoped proof-to-placement demonstrator', lifespan=lifespan)
SECRET = os.environ.get('SKILLGRAPH_SIGNING_KEY') or secrets.token_urlsafe(48)
WEB = Path(__file__).resolve().parents[1] / 'web'
app.mount('/assets', StaticFiles(directory=WEB), name='assets')

@app.get('/', include_in_schema=False)
def home():
    return FileResponse(WEB / 'index.html')

def issue_token(uid):
    payload = base64.urlsafe_b64encode(json.dumps({'uid':uid,'exp':int(time.time())+3600*8}).encode()).rstrip(b'=').decode()
    sig = hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
    return f'{payload}.{sig}'

def principal(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith('Bearer '):
        raise HTTPException(401,'Please sign in')
    try:
        payload,sig=authorization[7:].split('.',1)
        if not hmac.compare_digest(sig,hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()): raise ValueError()
        data=json.loads(base64.urlsafe_b64decode(payload+'='*(-len(payload)%4)))
        if int(data['exp']) < time.time(): raise ValueError()
        with connection() as c:
            u=c.execute('SELECT id,tenant_id,name,email,role,branch,cgpa,backlogs,github_consent,share_with_recruiters FROM users WHERE id=?',(int(data['uid']),)).fetchone()
        if not u: raise ValueError()
        return as_dict(u)
    except (ValueError,KeyError,TypeError,UnicodeDecodeError):
        raise HTTPException(401,'Invalid or expired session')

def role_check(u, *roles):
    if u['role'] not in roles: raise HTTPException(403,'Not authorized for this role')

def student_scope(u, student_id):
    with connection() as c:
        st=c.execute('SELECT id,tenant_id,name,branch,cgpa,backlogs,share_with_recruiters FROM users WHERE id=? AND tenant_id=? AND role=?',(student_id,u['tenant_id'],'student')).fetchone()
    if not st or (u['role']=='student' and u['id']!=student_id) or u['role']=='recruiter':
        raise HTTPException(404,'Student not found')
    return as_dict(st)

def get_job(c, u, job_id):
    row=c.execute('SELECT * FROM jobs WHERE id=? AND tenant_id=?',(job_id,u['tenant_id'])).fetchone()
    if not row: raise HTTPException(404,'Drive not found')
    d=as_dict(row); d['required_skills']=json.loads(d['required_skills']);return d

def get_profile(c,student_id,tenant_id):
    claims=[as_dict(r) for r in c.execute('SELECT * FROM claims WHERE user_id=? AND tenant_id=? ORDER BY skill',(student_id,tenant_id))]
    evidences=[as_dict(r) for r in c.execute('SELECT * FROM evidence WHERE user_id=? AND tenant_id=? ORDER BY id DESC',(student_id,tenant_id))]
    now=utc_now()
    skills=[]
    for claim in claims:
        related=[e for e in evidences if e['skill'].lower()==claim['skill'].lower()]
        verified=[e for e in related if e['status']=='verified' and e['expires_at'] and e['expires_at']>now]
        expired=any(e['status']=='verified' and e['expires_at'] and e['expires_at']<=now for e in related)
        state='verified' if verified else 'expired' if expired else 'evidence-linked' if any(e['status']=='submitted' for e in related) else 'claimed'
        skills.append({'name':claim['skill'],'state':state,'evidence_ids':[e['id'] for e in related], 'verified_by':verified[0]['verified_by'] if verified else None})
    return skills,evidences

class Login(BaseModel):
    email: str
    password: str
class ClaimInput(BaseModel):
    skill: str = Field(min_length=2,max_length=70)
class EvidenceInput(BaseModel):
    skill: str = Field(min_length=2,max_length=70)
    kind: Literal['project','lab','certificate','github','test','mentor_attestation']
    title: str = Field(min_length=4,max_length=150)
    source_url: str = Field(default='',max_length=400)
    details: str = Field(default='',max_length=1000)
class VerifyInput(BaseModel):
    decision: Literal['verified','rejected']
    method: Literal['practical_challenge','mentor_assessment','lab_assessment']
    note: str = Field(min_length=12,max_length=1000)
    technical_understanding: int = Field(ge=0,le=4)
    independent_execution: int = Field(ge=0,le=4)
    validation: int = Field(ge=0,le=4)

class AppealDecisionInput(BaseModel):
    state: Literal['resolved','rejected']
    note: str = Field(min_length=12,max_length=500)
class ConsentInput(BaseModel):
    github_consent: bool | None = None
    share_with_recruiters: bool | None = None
class GithubInput(BaseModel):
    url: str
class JobInput(BaseModel):
    company: str = Field(min_length=2,max_length=100)
    title: str = Field(min_length=3,max_length=100)
    role_type: str = Field(min_length=2,max_length=40)
    min_cgpa: float = Field(ge=0,le=10)
    max_backlogs: int = Field(ge=0,le=20)
    required_skills: list[str] = Field(min_length=1,max_length=12)
    date_text: str = Field(pattern=r'^\d{4}-\d{2}-\d{2}$')

class RuleInput(BaseModel):
    min_cgpa: float = Field(ge=0,le=10)
    max_backlogs: int = Field(ge=0,le=20)
    required_skills: list[str] = Field(min_length=1,max_length=12)
class ApplyInput(BaseModel):
    pass
class AppealInput(BaseModel):
    reason: str = Field(min_length=12,max_length=500)
class DecisionInput(BaseModel):
    decision: Literal['approved','rejected']
    note: str = Field(min_length=8,max_length=500)
class MockInput(BaseModel):
    role: str = Field(default='backend',max_length=50)
    answers: dict[str,str]
    interview_reflection: str = Field(min_length=12,max_length=1000)

@app.get('/api/health')
def health():
    return {'status':'ok','prototype':True,'ai_model_in_use':False}

@app.get('/api/demo/accounts')
def accounts():
    # Deliberately demo-only: never expose a real accounts directory.
    return {'password':'DemoPass123!','users':[
        {'email':'rahul@northstar.demo','role':'student','tenant':'Northstar'},
        {'email':'priya@northstar.demo','role':'student','tenant':'Northstar'},
        {'email':'officer@northstar.demo','role':'officer','tenant':'Northstar'},
        {'email':'recruiter@northstar.demo','role':'recruiter','tenant':'Northstar'},
        {'email':'aarav@harbor.demo','role':'student','tenant':'Harbor'},
        {'email':'officer@harbor.demo','role':'officer','tenant':'Harbor'}]}

@app.post('/api/auth/login')
def login(body: Login):
    with connection() as c:
        r=c.execute('SELECT * FROM users WHERE email=?',(body.email.strip().lower(),)).fetchone()
    if not r or not pw_check(body.password,r['password_hash']): raise HTTPException(401,'Invalid login')
    return {'token':issue_token(r['id']),'user':{'id':r['id'],'name':r['name'],'role':r['role'],'tenant_id':r['tenant_id']}}

@app.get('/api/me')
def me(u=Depends(principal)):
    with connection() as c:
        t=c.execute('SELECT name FROM tenants WHERE id=?',(u['tenant_id'],)).fetchone()
    return {**u,'tenant_name':t['name']}

@app.get('/api/students')
def students(u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        out=[]
        for row in c.execute('SELECT id,name,branch,cgpa,backlogs FROM users WHERE tenant_id=? AND role=? ORDER BY name',(u['tenant_id'],'student')):
            s=as_dict(row); s['skills'],_=get_profile(c,s['id'],u['tenant_id']);out.append(s)
    return out

@app.get('/api/students/{student_id}/profile')
def student_profile(student_id:int,u=Depends(principal)):
    st=student_scope(u,student_id)
    with connection() as c:
        skills,evidences=get_profile(c,student_id,u['tenant_id'])
    return {'student':st,'skills':skills,'evidence':evidences}

@app.get('/api/me/profile')
def my_profile(u=Depends(principal)):
    role_check(u,'student')
    return student_profile(u['id'],u)

@app.post('/api/skills/claim')
def claim(body: ClaimInput,u=Depends(principal)):
    role_check(u,'student')
    name=body.skill.strip()
    with connection() as c:
        c.execute('INSERT OR IGNORE INTO claims(tenant_id,user_id,skill,created_at) VALUES (?,?,?,?)',(u['tenant_id'],u['id'],name,utc_now()))
        log_event(c,u['tenant_id'],u['id'],'skill.claim',{'skill':name})
    return {'skill':name,'status':'claimed'}

@app.post('/api/evidence')
def add_evidence(body:EvidenceInput,u=Depends(principal)):
    role_check(u,'student')
    if body.kind=='github' and not u['github_consent']: raise HTTPException(400,'Enable GitHub consent first')
    if body.source_url and not body.source_url.startswith('https://'): raise HTTPException(400,'Only HTTPS evidence links are accepted')
    with connection() as c:
        c.execute('INSERT OR IGNORE INTO claims(tenant_id,user_id,skill,created_at) VALUES (?,?,?,?)',(u['tenant_id'],u['id'],body.skill.strip(),utc_now()))
        cur=c.execute('INSERT INTO evidence(tenant_id,user_id,skill,kind,title,source_url,details,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)',
          (u['tenant_id'],u['id'],body.skill.strip(),body.kind,body.title.strip(),body.source_url,body.details,'submitted',utc_now()))
        log_event(c,u['tenant_id'],u['id'],'evidence.submitted',{'evidence_id':cur.lastrowid,'kind':body.kind})
        return {'id':cur.lastrowid,'status':'submitted','message':'Evidence recorded for independent review, not verified'}

@app.post('/api/evidence/{evidence_id}/review')
def review_evidence(evidence_id:int,body:VerifyInput,u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        r=c.execute('SELECT * FROM evidence WHERE id=? AND tenant_id=?',(evidence_id,u['tenant_id'])).fetchone()
        if not r: raise HTTPException(404,'Evidence not found')
        if r['status']!='submitted': raise HTTPException(409,'Evidence has already been reviewed')
        if body.decision=='verified' and min(body.technical_understanding,body.independent_execution,body.validation)<3:
            raise HTTPException(422,'Each practical assessment rubric dimension must score at least 3/4 to verify competence')
        rubric={'technical_understanding':body.technical_understanding,'independent_execution':body.independent_execution,'validation':body.validation}
        expires=(datetime.now(timezone.utc)+timedelta(days=365)).isoformat(timespec='seconds') if body.decision=='verified' else None
        c.execute('UPDATE evidence SET status=?,verified_by=?,verified_at=?,expires_at=?,review_note=?,verification_method=?,rubric_json=? WHERE id=? AND tenant_id=?',
            (body.decision,u['id'],utc_now(),expires,body.note,body.method,json.dumps(rubric),evidence_id,u['tenant_id']))
        log_event(c,u['tenant_id'],u['id'],'evidence.review',{'evidence_id':evidence_id,'decision':body.decision,'method':body.method,'rubric':rubric})
    return {'id':evidence_id,'status':body.decision,'note':'Reviewer-attested competency outcome; original authorship not automatically established'}

@app.post('/api/consent')
def consent(body:ConsentInput,u=Depends(principal)):
    role_check(u,'student')
    with connection() as c:
        if body.github_consent is not None:
            c.execute('UPDATE users SET github_consent=? WHERE id=? AND tenant_id=?',(int(body.github_consent),u['id'],u['tenant_id']))
            if not body.github_consent:
                # Stop collection and delete imported GitHub metadata records, not other project evidence.
                c.execute("DELETE FROM evidence WHERE user_id=? AND tenant_id=? AND kind='github'",(u['id'],u['tenant_id']))
        if body.share_with_recruiters is not None:
            c.execute('UPDATE users SET share_with_recruiters=? WHERE id=? AND tenant_id=?',(int(body.share_with_recruiters),u['id'],u['tenant_id']))
        log_event(c,u['tenant_id'],u['id'],'consent.changed',{'github':body.github_consent,'recruiter_share':body.share_with_recruiters})
    return {'success':True,'github_consent':body.github_consent,'share_with_recruiters':body.share_with_recruiters}

@app.post('/api/github/public-repo')
def github_public_repo(body:GithubInput,u=Depends(principal)):
    role_check(u,'student')
    if not u['github_consent']: raise HTTPException(403,'GitHub read-only consent required')
    match=re.fullmatch(r'https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})(?:/)?',body.url.strip())
    if not match: raise HTTPException(400,'Only a public GitHub repository URL is accepted')
    owner,repo=match.groups()
    req=urllib.request.Request(f'https://api.github.com/repos/{owner}/{repo}',headers={'User-Agent':'SkillGraph-Prototype/0.1','Accept':'application/vnd.github+json'})
    try:
        with urllib.request.urlopen(req,timeout=5) as response:
            info=json.loads(response.read(180000))
    except (urllib.error.URLError,TimeoutError,ValueError) as e:
        raise HTTPException(502,'Could not verify repository metadata through GitHub. Retry later; no evidence was imported.') from e
    if info.get('private') or not info.get('html_url','').startswith('https://github.com/'):
        raise HTTPException(400,'Only public repositories supported in this prototype')
    language=info.get('language') or 'Unclassified repository'
    item=EvidenceInput(skill=language,kind='github',title=info.get('full_name',f'{owner}/{repo}'),source_url=info['html_url'],details=f"Public repository metadata only. Stars: {info.get('stargazers_count',0)}. This is NOT proof of individual authorship or proficiency.")
    return add_evidence(item,u)

@app.get('/api/jobs')
def jobs(u=Depends(principal)):
    with connection() as c:
        return [get_job(c,u,r['id']) for r in c.execute('SELECT id FROM jobs WHERE tenant_id=? ORDER BY date_text',(u['tenant_id'],))]

@app.post('/api/jobs')
def create_job(body:JobInput,u=Depends(principal)):
    role_check(u,'officer')
    try:
        date_val=datetime.strptime(body.date_text,'%Y-%m-%d').date().isoformat()
    except ValueError:
        raise HTTPException(422,'Invalid drive date')
    skills=list(dict.fromkeys(x.strip() for x in body.required_skills if x.strip()))
    if not skills: raise HTTPException(422,'At least one required skill is needed')
    with connection() as c:
        cur=c.execute('INSERT INTO jobs(tenant_id,company,title,role_type,min_cgpa,max_backlogs,required_skills,date_text,rule_version) VALUES (?,?,?,?,?,?,?,?,1)',
            (u['tenant_id'],body.company.strip(),body.title.strip(),body.role_type.strip(),body.min_cgpa,body.max_backlogs,json.dumps(skills),date_val))
        log_event(c,u['tenant_id'],u['id'],'drive.created',{'job_id':cur.lastrowid,'required_skills':skills})
        return {'id':cur.lastrowid,'state':'upcoming','rule_version':1}

TASKS={
'Python':['Build a Python API endpoint with tests','Explain and refactor a project function under review'],
'SQL':['Solve two JOIN and aggregation exercises','Build a database-backed API and document its queries'],
'REST APIs':['Implement and test pagination and error codes','Document a versioned API contract'],
'C++':['Explain memory ownership in a sample firmware routine','Modify a C++ sensor parser and run unit tests'],
'Embedded Systems':['Implement a sensor interface in a simulator','Demonstrate an error-recovery strategy'],
'PCB Design':['Explain a power-path schematic','Validate a board netlist against interface requirements'],
'Git':['Create a reviewed pull request demonstrating a clear change'],
'JavaScript':['Build and test a client-side data form'],
}

def eligibility(c,u,student_id,job):
    student=c.execute('SELECT cgpa,backlogs FROM users WHERE id=? AND tenant_id=? AND role=?',(student_id,u['tenant_id'],'student')).fetchone()
    if not student: raise HTTPException(404,'Student not found')
    skills,_=get_profile(c,student_id,u['tenant_id'])
    verified={x['name'].casefold() for x in skills if x['state']=='verified'}
    missing=[s for s in job['required_skills'] if s.casefold() not in verified]
    reasons=[]
    if student['cgpa']<job['min_cgpa']: reasons.append(f"CGPA {student['cgpa']:.1f} below required {job['min_cgpa']:.1f}")
    if student['backlogs']>job['max_backlogs']: reasons.append(f"{student['backlogs']} backlog(s), maximum {job['max_backlogs']}")
    if missing: reasons.append('Missing verified skills: '+', '.join(missing))
    return {'eligible':not reasons,'reasons':reasons,'missing_skills':missing,'rule_version':job['rule_version'],
            'required_skills':job['required_skills'],'cgpa_rule':job['min_cgpa'],'backlog_rule':job['max_backlogs'],
            'explanation':'Only unexpired, independently reviewed skills count toward eligibility. This check is advisory until officer review.'}

@app.get('/api/jobs/{job_id}/match')
def job_match(job_id:int,u=Depends(principal)):
    role_check(u,'student')
    with connection() as c:
        j=get_job(c,u,job_id);e=eligibility(c,u,u['id'],j)
    return {'job':j,'eligibility':e,'learning_path':[{'skill':s,'tasks':TASKS.get(s,[f'Complete a reviewed practical project demonstrating {s}'])} for s in e['missing_skills']]}

@app.put('/api/jobs/{job_id}/rules')
def update_rules(job_id:int,body:RuleInput,u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        job=get_job(c,u,job_id)
        c.execute('UPDATE jobs SET min_cgpa=?,max_backlogs=?,required_skills=?,rule_version=rule_version+1 WHERE id=? AND tenant_id=?',
                  (body.min_cgpa,body.max_backlogs,json.dumps(body.required_skills),job_id,u['tenant_id']))
        log_event(c,u['tenant_id'],u['id'],'drive.rules_updated',{'job_id':job_id,'previous_rule_version':job['rule_version']})
    return {'success':True,'rule_version':job['rule_version']+1}

@app.post('/api/jobs/{job_id}/apply')
def apply(job_id:int,u=Depends(principal)):
    role_check(u,'student')
    with connection() as c:
        j=get_job(c,u,job_id);e=eligibility(c,u,u['id'],j)
        if not e['eligible']: return {'status':'not_eligible','decision':e,'next_step':'You may submit an eligibility appeal'}
        prior=c.execute('SELECT id,status FROM applications WHERE tenant_id=? AND user_id=? AND job_id=?',(u['tenant_id'],u['id'],job_id)).fetchone()
        if prior: return {'status':prior['status'],'application_id':prior['id']}
        cur=c.execute('INSERT INTO applications(tenant_id,user_id,job_id,status,rule_snapshot,applied_at) VALUES (?,?,?,?,?,?)',
                      (u['tenant_id'],u['id'],job_id,'pending_officer_review',json.dumps(e,sort_keys=True),utc_now()))
        log_event(c,u['tenant_id'],u['id'],'application.created',{'application_id':cur.lastrowid,'job_id':job_id,'rule_version':j['rule_version']})
        return {'status':'pending_officer_review','application_id':cur.lastrowid}

@app.post('/api/jobs/{job_id}/appeal')
def appeal(job_id:int,body:AppealInput,u=Depends(principal)):
    role_check(u,'student')
    with connection() as c:
        j=get_job(c,u,job_id)
        decision=eligibility(c,u,u['id'],j)
        if decision['eligible']: raise HTTPException(400,'You satisfy the current eligibility rules; submit an application instead')
        cur=c.execute('INSERT INTO appeals(tenant_id,user_id,job_id,reason,created_at) VALUES (?,?,?,?,?)',(u['tenant_id'],u['id'],job_id,body.reason,utc_now()))
        log_event(c,u['tenant_id'],u['id'],'eligibility.appealed',{'appeal_id':cur.lastrowid,'job_id':job_id})
    return {'appeal_id':cur.lastrowid,'state':'open'}

@app.get('/api/applications')
def applications(u=Depends(principal)):
    role_check(u,'officer','student')
    with connection() as c:
        q='''SELECT a.*,j.company,j.title,us.name AS student_name FROM applications a JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id JOIN users us ON us.id=a.user_id WHERE a.tenant_id=?'''
        params=[u['tenant_id']]
        if u['role']=='student': q+=' AND a.user_id=?';params.append(u['id'])
        q+=' ORDER BY a.id DESC'
        return [{**as_dict(r),'rule_snapshot':json.loads(r['rule_snapshot'])} for r in c.execute(q,params)]

@app.post('/api/applications/{application_id}/decision')
def app_decision(application_id:int,body:DecisionInput,u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        application=c.execute('SELECT * FROM applications WHERE id=? AND tenant_id=?',(application_id,u['tenant_id'])).fetchone()
        if not application: raise HTTPException(404,'Application not found')
        if application['status']!='pending_officer_review': raise HTTPException(409,'Already reviewed')
        c.execute('UPDATE applications SET status=?,reviewed_by=?,reason=? WHERE id=? AND tenant_id=?',(body.decision,u['id'],body.note,application_id,u['tenant_id']))
        log_event(c,u['tenant_id'],u['id'],'application.review',{'application_id':application_id,'decision':body.decision,'note':body.note})
    return {'status':body.decision}

@app.get('/api/appeals')
def appeals(u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        return [as_dict(r) for r in c.execute('SELECT * FROM appeals WHERE tenant_id=? ORDER BY id DESC',(u['tenant_id'],))]

@app.post('/api/appeals/{appeal_id}/decision')
def appeal_decision(appeal_id:int,body:AppealDecisionInput,u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        appeal=c.execute('SELECT * FROM appeals WHERE id=? AND tenant_id=?',(appeal_id,u['tenant_id'])).fetchone()
        if not appeal: raise HTTPException(404,'Appeal not found')
        if appeal['state']!='open': raise HTTPException(409,'Appeal already reviewed')
        c.execute('UPDATE appeals SET state=?,reviewed_by=?,review_note=? WHERE id=? AND tenant_id=?',
                  (body.state,u['id'],body.note,appeal_id,u['tenant_id']))
        log_event(c,u['tenant_id'],u['id'],'appeal.review',{'appeal_id':appeal_id,'decision':body.state,'note':body.note})
    return {'status':body.state,'notice':'Appeal handling does not automatically override eligibility or approve an application'}

@app.get('/api/recruiter/candidates')
def candidates(u=Depends(principal)):
    role_check(u,'recruiter')
    with connection() as c:
        out=[]
        for r in c.execute('SELECT id,name,branch FROM users WHERE tenant_id=? AND role=? AND share_with_recruiters=1',(u['tenant_id'],'student')):
            skills,evidence=get_profile(c,r['id'],u['tenant_id'])
            verified=[s for s in skills if s['state']=='verified']
            out.append({'id':r['id'],'name':r['name'],'branch':r['branch'],'verified_skills':verified,
              'why_matched':'Only independently reviewed, unexpired skills are presented; no inferred ranking.'})
    return out

@app.get('/api/analytics')
def analytics(u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        all_students=[as_dict(r) for r in c.execute('SELECT id,name,branch FROM users WHERE tenant_id=? AND role=?',(u['tenant_id'],'student'))]
        coverage={};verified_count=0
        for st in all_students:
            s,_=get_profile(c,st['id'],u['tenant_id'])
            for x in s:
                item=coverage.setdefault(x['name'],{'claimed_or_evidenced':0,'verified':0})
                item['claimed_or_evidenced']+=1
                if x['state']=='verified':item['verified']+=1;verified_count+=1
        applications_count=c.execute('SELECT COUNT(*) AS n FROM applications WHERE tenant_id=?',(u['tenant_id'],)).fetchone()['n']
        approvals=c.execute("SELECT COUNT(*) AS n FROM applications WHERE tenant_id=? AND status='approved'",(u['tenant_id'],)).fetchone()['n']
        return {'students':len(all_students),'evidence_verified':verified_count,'applications':applications_count,'approved_applications':approvals,
                'skill_coverage':[{'skill':k,**v} for k,v in sorted(coverage.items())],
                'limitations':['Synthetic demo data','No job market feed','No predictive placement model','No demographic fairness inference without representative data']}

@app.get('/api/market/skill-demand')
def college_skill_demand(u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        jobs_list=[get_job(c,u,j['id']) for j in c.execute('SELECT id FROM jobs WHERE tenant_id=?',(u['tenant_id'],))]
        students_list=[r['id'] for r in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='student'",(u['tenant_id'],))]
        demand={}
        for j in jobs_list:
            for skill in j['required_skills']:
                k=skill.casefold();demand.setdefault(k,{'skill':skill,'drives':0,'verified_students':0})['drives']+=1
        for sid in students_list:
            skills,_=get_profile(c,sid,u['tenant_id'])
            for s in skills:
                if s['state']=='verified' and s['name'].casefold() in demand:
                    demand[s['name'].casefold()]['verified_students']+=1
    return {'source':'Current college drive requirements only; not live labour-market demand',
            'students':len(students_list),'drives':len(jobs_list),'items':sorted(demand.values(),key=lambda x:(-x['drives'],x['skill']))}

@app.get('/api/audit/verify')
def audit_verify(u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        events=c.execute('SELECT * FROM audit_events WHERE tenant_id=? ORDER BY id ASC',(u['tenant_id'],)).fetchall()
    previous='GENESIS';failures=[]
    for e in events:
        data=json.loads(e['payload'])
        payload=json.dumps({'tenant_id':e['tenant_id'],'actor_id':e['actor_id'],'action':e['action'],'data':data,'stamp':e['created_at'],'prev':previous},sort_keys=True,separators=(',',':'))
        digest=hashlib.sha256(payload.encode()).hexdigest()
        if e['prev_digest']!=previous or e['digest']!=digest: failures.append(e['id'])
        previous=e['digest']
    return {'integrity':'chain_matches' if not failures else 'chain_mismatch','events_checked':len(events),'failed_event_ids':failures,
            'limitation':'Database administrators can rewrite all records and recalculate hashes; not externally anchored'}

@app.get('/api/audit')
def audit(u=Depends(principal)):
    role_check(u,'officer')
    with connection() as c:
        return [as_dict(r) for r in c.execute('SELECT id,actor_id,action,payload,created_at,prev_digest,digest FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 40',(u['tenant_id'],))]

# A 30-question aptitude practice set, with deterministic user-specific parameters.
# The questions are scored by answer key, not AI. This is not a psychometrically validated test.
def mock_questions(uid:int):
    rng=random.Random(f'practice-{uid}')
    out=[]
    for i in range(30):
        x=rng.randint(12,65);y=rng.randint(3,15)
        if i%3==0:
            right=x+y;prompt=f'What is {x} + {y}?';topic='Arithmetic'
        elif i%3==1:
            right=x*y;prompt=f'What is {x} × {y}?';topic='Arithmetic'
        else:
            right=x+2*y;prompt=f'Complete the sequence: {x}, {x+y}, {x+2*y}, ...';topic='Sequences'
        choices=[right,right+y,right-y,right+2*y]
        rng.shuffle(choices)
        out.append({'id':f'a{i+1}','question':prompt,'choices':[str(n) for n in choices], 'correct':str(right),'topic':topic})
    out.extend([
      {'id':'c1','question':'Which SQL clause is used to group rows before an aggregate COUNT?','choices':['GROUP BY','ORDER BY','LIMIT','DISTINCT'],'correct':'GROUP BY','topic':'SQL'},
      {'id':'c2','question':'Which HTTP method is conventionally used to replace a resource at a known URI?','choices':['POST','GET','PUT','TRACE'],'correct':'PUT','topic':'REST APIs'},
    ])
    return out

@app.get('/api/mock/questions')
def quiz(u=Depends(principal)):
    role_check(u,'student')
    return {'rounds':['Aptitude (30 × 1)','Coding reasoning (2 × 10)','Interview reflection (unscored)'],
            'questions':[{k:v for k,v in q.items() if k!='correct'} for q in mock_questions(u['id'])],
            'note':'Coding round is a knowledge-check placeholder, not executable code evaluation; interview is self-reflection, not AI grading.'}

@app.post('/api/mock/submit')
def grade_mock(body:MockInput,u=Depends(principal)):
    role_check(u,'student')
    questions=mock_questions(u['id'])
    correct=[q for q in questions if body.answers.get(q['id'])==q['correct']]
    apt=sum(q['id'].startswith('a') for q in correct)
    code=10*sum(q['id'].startswith('c') for q in correct)
    weak=sorted({q['topic'] for q in questions if body.answers.get(q['id'])!=q['correct']})
    with connection() as c:
        cur=c.execute('INSERT INTO mocks(tenant_id,user_id,role,aptitude_score,coding_score,interview_status,weak_topics,created_at) VALUES (?,?,?,?,?,?,?,?)',
             (u['tenant_id'],u['id'],body.role,apt,code,'self-reflection submitted; requires human review',json.dumps(weak),utc_now()))
        log_event(c,u['tenant_id'],u['id'],'mock.completed',{'mock_id':cur.lastrowid,'aptitude':apt,'coding':code})
    return {'id':cur.lastrowid,'aptitude_score':apt,'aptitude_max':30,'coding_score':code,'coding_max':20,
            'interview_status':'Awaiting human evaluation','weak_topics':weak,'learning_recommendations':[TASKS.get(k,[f'Practice {k}']) for k in weak],
            'disclaimer':'Practice result only. Not an independently verified professional competency.'}

@app.get('/api/mock/history')
def mock_history(u=Depends(principal)):
    role_check(u,'student')
    with connection() as c:
        return [{**as_dict(r),'weak_topics':json.loads(r['weak_topics'])} for r in c.execute('SELECT * FROM mocks WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 10',(u['tenant_id'],u['id']))]
