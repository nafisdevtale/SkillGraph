"""Security and end-to-end acceptance tests using only synthetic database records."""
import json
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from app import store
from app.main import app


@pytest.fixture
def client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        monkeypatch.setattr(store, 'DB', Path(folder) / 'test.db')
        store.init_db()
        with TestClient(app) as c:
            yield c


def login(c,email):
    res=c.post('/api/auth/login',json={'email':email,'password':'DemoPass123!'})
    assert res.status_code == 200, res.text
    return {'Authorization':'Bearer '+res.json()['token']}


def test_health_is_truthful(client):
    h=client.get('/api/health').json()
    assert h['prototype'] and h['ai_model_in_use'] is False


def test_auth_required_and_password_rejected(client):
    assert client.get('/api/me/profile').status_code == 401
    assert client.post('/api/auth/login',json={'email':'rahul@northstar.demo','password':'wrong'}).status_code == 401


def test_student_cannot_view_other_student_record(client):
    rahul=login(client,'rahul@northstar.demo')
    assert client.get('/api/students/2/profile',headers=rahul).status_code == 404
    assert client.get('/api/students/5/profile',headers=rahul).status_code == 404


def test_cross_college_tenant_isolation(client):
    north_officer=login(client,'officer@northstar.demo')
    harbor_officer=login(client,'officer@harbor.demo')
    north_ids={s['id'] for s in client.get('/api/students',headers=north_officer).json()}
    harbor_ids={s['id'] for s in client.get('/api/students',headers=harbor_officer).json()}
    assert north_ids == {1,2}
    assert harbor_ids == {5}
    assert client.get('/api/students/5/profile',headers=north_officer).status_code == 404
    assert client.get('/api/jobs/4/match',headers=login(client,'rahul@northstar.demo')).status_code == 404


def test_uploaded_evidence_never_verifies_itself(client):
    rahul=login(client,'rahul@northstar.demo')
    sub=client.post('/api/evidence',headers=rahul,json={'skill':'SQL','kind':'project','title':'SQLite mini database API','details':'Synthetic illustrative evidence'});
    assert sub.status_code==200
    assert sub.json()['status']=='submitted'
    skills=client.get('/api/me/profile',headers=rahul).json()['skills']
    assert next(s for s in skills if s['name']=='SQL')['state']=='evidence-linked'
    assert 'SQL' in client.get('/api/jobs/1/match',headers=rahul).json()['eligibility']['missing_skills']


def test_scored_verification_requires_real_rubric_threshold(client):
    officer=login(client,'officer@northstar.demo')
    low={'decision':'verified','method':'practical_challenge','note':'Student could not independently complete the specified test','technical_understanding':3,'independent_execution':2,'validation':4}
    bad=client.post('/api/evidence/1/review',headers=officer,json=low)
    assert bad.status_code==422
    ok={**low,'independent_execution':3,'note':'Observed independent modification and validated the resulting code change'}
    res=client.post('/api/evidence/1/review',headers=officer,json=ok)
    assert res.status_code==200
    assert client.post('/api/evidence/1/review',headers=officer,json=ok).status_code==409
    rahul=login(client,'rahul@northstar.demo')
    assert next(s for s in client.get('/api/me/profile',headers=rahul).json()['skills'] if s['name']=='Python')['state']=='verified'
    # Cross-college evidence review is invisible even to another officer.
    harbor=login(client,'officer@harbor.demo')
    assert client.post('/api/evidence/1/review',headers=harbor,json=ok).status_code==404


def test_recruiter_requires_consent_and_assessed_proof(client):
    recruiter=login(client,'recruiter@northstar.demo')
    rahul=login(client,'rahul@northstar.demo')
    assert client.get('/api/recruiter/candidates',headers=recruiter).json()==[]
    assert client.post('/api/consent',headers=rahul,json={'share_with_recruiters':True}).status_code==200
    listed=client.get('/api/recruiter/candidates',headers=recruiter).json()
    assert len(listed)==1 and listed[0]['verified_skills']==[]
    off=login(client,'officer@northstar.demo')
    body={'decision':'verified','method':'lab_assessment','note':'Observed independent testing and technical explanation with complete rubric','technical_understanding':3,'independent_execution':3,'validation':4}
    assert client.post('/api/evidence/1/review',headers=off,json=body).status_code==200
    listed=client.get('/api/recruiter/candidates',headers=recruiter).json()
    assert [x['name'] for x in listed[0]['verified_skills']]==['Python']
    assert client.post('/api/consent',headers=rahul,json={'share_with_recruiters':False}).status_code==200
    assert client.get('/api/recruiter/candidates',headers=recruiter).json()==[]


def test_github_import_requires_opt_in_and_valid_host(client):
    rahul=login(client,'rahul@northstar.demo')
    assert client.post('/api/github/public-repo',headers=rahul,json={'url':'https://github.com/example/example'}).status_code==403
    client.post('/api/consent',headers=rahul,json={'github_consent':True})
    assert client.post('/api/github/public-repo',headers=rahul,json={'url':'https://example.org/repository'}).status_code==400
    assert client.post('/api/evidence',headers=rahul,json={'skill':'SQL','kind':'project','title':'Test project','source_url':'http://example.org'}).status_code==400


def test_reversible_consent_removes_github_entries(client):
    rahul=login(client,'rahul@northstar.demo')
    client.post('/api/consent',headers=rahul,json={'github_consent':True})
    created=client.post('/api/evidence',headers=rahul,json={'skill':'Git','kind':'github','title':'GitHub change overview'})
    assert created.status_code==200
    client.post('/api/consent',headers=rahul,json={'github_consent':False})
    assert all(e['kind']!='github' for e in client.get('/api/me/profile',headers=rahul).json()['evidence'])


def test_applications_versioned_rules_and_approval(client):
    officer=login(client,'officer@northstar.demo')
    student=login(client,'rahul@northstar.demo')
    first=client.get('/api/jobs/1/match',headers=student).json()
    assert not first['eligibility']['eligible']
    assert client.post('/api/jobs/1/apply',headers=student).json()['status']=='not_eligible'
    assert client.post('/api/jobs/1/appeal',headers=student,json={'reason':'Please review my current assessment records'}).status_code==200
    # Officer reviews three evidence items, including a newly submitted SQL assessment record.
    sql=client.post('/api/evidence',headers=student,json={'skill':'SQL','kind':'lab','title':'SQL integration assessment'}).json()['id']
    rubric={'decision':'verified','method':'lab_assessment','note':'Observed a supervised task and checked executed solution','technical_understanding':3,'independent_execution':3,'validation':3}
    for eid in (1,2,sql): assert client.post(f'/api/evidence/{eid}/review',headers=officer,json=rubric).status_code==200
    match=client.get('/api/jobs/1/match',headers=student).json()
    assert match['eligibility']['eligible'] is True
    res=client.post('/api/jobs/1/apply',headers=student).json()
    assert res['status']=='pending_officer_review'
    assert client.get('/api/applications',headers=student).json()[0]['rule_snapshot']['rule_version']==1
    updated=client.put('/api/jobs/1/rules',headers=officer,json={'min_cgpa':7.5,'max_backlogs':0,'required_skills':['Python','SQL','REST APIs']})
    assert updated.json()['rule_version']==2
    assert client.get('/api/applications',headers=student).json()[0]['rule_snapshot']['rule_version']==1
    assert client.post('/api/applications/1/decision',headers=officer,json={'decision':'approved','note':'Reviewed the demonstrated evidence and eligibility rules'}).status_code==200
    assert client.post('/api/applications/1/decision',headers=officer,json={'decision':'approved','note':'Second review not permitted'}).status_code==409


def test_appeals_require_officer_review_without_auto_override(client):
    student=login(client,'rahul@northstar.demo');officer=login(client,'officer@northstar.demo')
    a=client.post('/api/jobs/1/appeal',headers=student,json={'reason':'My SQL assessment needs manual review'}).json()
    assert client.post(f"/api/appeals/{a['appeal_id']}/decision",headers=student,json={'state':'resolved','note':'Please approve my appeal'}).status_code==403
    res=client.post(f"/api/appeals/{a['appeal_id']}/decision",headers=officer,json={'state':'resolved','note':'Assessment still pending and must be reviewed separately'})
    assert res.status_code==200
    assert client.get('/api/jobs/1/match',headers=student).json()['eligibility']['eligible'] is False


def test_mock_is_practice_not_verification(client):
    student=login(client,'rahul@northstar.demo')
    qs=client.get('/api/mock/questions',headers=student).json()['questions']
    assert len(qs)==32
    assert all('correct' not in q for q in qs)
    result=client.post('/api/mock/submit',headers=student,json={'role':'backend','answers':{},'interview_reflection':'I would approach the problem by testing expected outputs.'})
    assert result.status_code==200
    assert result.json()['aptitude_score']==0
    assert 'not an independently verified' in result.json()['disclaimer'].lower()
    skills=client.get('/api/me/profile',headers=student).json()['skills']
    assert all(x['state']!='verified' for x in skills)


def test_drive_creation_scoped_and_audit_valid(client):
    off=login(client,'officer@northstar.demo')
    input={'company':'Sunbeam Systems','title':'Junior Data Engineer','role_type':'data','min_cgpa':7.0,'max_backlogs':1,'required_skills':['Python','SQL'],'date_text':'2027-02-05'}
    r=client.post('/api/jobs',headers=off,json=input)
    assert r.status_code==200
    jobs=client.get('/api/jobs',headers=off).json()
    assert len(jobs)==4 and jobs[-1]['company']=='Sunbeam Systems'
    report=client.get('/api/market/skill-demand',headers=off).json()
    assert report['source'].startswith('Current college')
    audit=client.get('/api/audit/verify',headers=off).json()
    assert audit['integrity']=='chain_matches' and audit['events_checked']>1
    harbor=login(client,'officer@harbor.demo')
    assert all(j['company']!='Sunbeam Systems' for j in client.get('/api/jobs',headers=harbor).json())


def test_role_restrictions(client):
    student=login(client,'rahul@northstar.demo')
    recruiter=login(client,'recruiter@northstar.demo')
    assert client.get('/api/analytics',headers=student).status_code==403
    assert client.get('/api/audit',headers=recruiter).status_code==403
    assert client.get('/api/students',headers=recruiter).status_code==403
