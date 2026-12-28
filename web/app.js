/* SkillGraph | Human-reviewed, tenant-scoped proof-to-opportunity frontend. AI agents: disabled/not implemented. */
const root = document.getElementById('root');
const toastBox = document.getElementById('toast');
let csrfToken = '';
let me = null, view = 'overview', authMode = 'login', quizPage = 0, quizAnswers = {}, quizQuestions = [], mockRole = 'backend';
let jobFilters = { opportunity_kind: '', state: '', skill: '', eligibility_status: '' };
let reviewFilters = { status: 'submitted', skill: '' };
let recruiterFilters = { skill: '', branch: '', graduation_year: '' };
let officerAppFilters = { job_id: '', status: '' };
let selectedDossier = null;
let selectedStudentHistory = null;

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeHref = u => {
  try {
    const parsed = new URL(String(u || ''));
    return parsed.protocol === 'https:' ? parsed.href : '';
  } catch { return ''; }
};

const api = async (path, opts = {}) => {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { ...(opts.headers || {}) };
  if (csrfToken && !['GET', 'HEAD', 'OPTIONS'].includes(method)) headers['X-CSRF-Token'] = csrfToken;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch('/api' + path, {
    method,
    credentials: 'same-origin',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (opts.raw) {
    if (!res.ok) {
      const errData = await res.json().catch(() => ({ detail: res.statusText }));
      throw Error(typeof errData.detail === 'string' ? errData.detail : JSON.stringify(errData.detail || errData));
    }
    return res;
  }
  const data = await res.json().catch(() => ({ detail: res.statusText }));
  if (!res.ok) throw Error(typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail || data));
  return data;
};

function notify(msg, bad = false) {
  toastBox.textContent = msg;
  toastBox.style.display = 'block';
  toastBox.style.borderColor = bad ? '#ff9c9c' : '#64d2be';
  clearTimeout(notify.timer);
  notify.timer = setTimeout(() => { toastBox.style.display = 'none'; }, 5000);
}
function clearSession() {
  csrfToken = '';
  me = null;
  quizAnswers = {};
  quizQuestions = [];
  mockRole = 'backend';
  selectedDossier = null;
  jobFilters = { opportunity_kind: '', state: '', skill: '', eligibility_status: '' };
  reviewFilters = { status: 'submitted', skill: '' };
  recruiterFilters = { skill: '', branch: '', graduation_year: '' };
  officerAppFilters = { job_id: '', status: '' };
  selectedStudentHistory = null;
}
function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) { if (v !== '' && v != null) p.set(k, String(v)); }
  const s = p.toString();
  return s ? '?' + s : '';
}
function badge(t) { return `<span class="tag ${esc(String(t).toLowerCase().replace(/_/g, '-'))}">${esc(String(t).replace(/_/g, ' '))}</span>`; }
function metric(title, amount, detail) { return `<div class="metric"><div class="label">${esc(title)}</div><strong>${esc(amount)}</strong><small>${esc(detail)}</small></div>`; }
function panel(title, description, body, extra = '') { return `<section class="panel"><div class="panelhead"><div><h2>${esc(title)}</h2>${description ? `<p>${esc(description)}</p>` : ''}</div>${extra}</div>${body}</section>`; }
function button(label, action, data = '', cls = 'secondary') { return `<button type="button" class="button ${cls}" data-action="${esc(action)}" ${data}>${esc(label)}</button>`; }
function empty(msg) { return `<div class="empty">${esc(msg)}</div>`; }
function percent(num, den) { return den ? Math.round(100 * num / den) : 0; }
function spark(label, yes, total) { return `<div class="listitem"><div class="row spread"><span class="strong">${esc(label)}</span><span class="muted small">${yes}/${total} verified</span></div><div class="skillbar"><span style="width:${percent(yes, total)}%"></span></div></div>`; }

function renderNotificationsPanel(notifs) {
  const items = notifs?.items || [];
  return panel(
    'Action alerts & expiring checks',
    items.length ? `${items.length} item(s) requiring attention` : 'No urgent action alerts right now',
    items.length
      ? items.map(it => `<div class="listitem"><div class="row spread"><div><strong>${esc(it.title)}</strong><p>${esc(it.detail)}</p></div><div class="row">${badge(it.severity)}${it.target_view ? button('Open', 'goto', `data-target="${esc(it.target_view)}"`, 'ghost') : ''}</div></div></div>`).join('')
      : '<div class="alert good">All scheduled acknowledgements, skill expiries, and pending queues are clear.</div>'
  );
}

function navItems() {
  if (me.role === 'student') {
    return [['overview', '◈', 'Overview'], ['profile', '◇', 'Skill passport'], ['gaps', '◎', 'Skill-gap closure'], ['jobs', '⌁', 'Opportunities'], ['placement', '▣', 'Placement hub'], ['mock', '▤', 'Practice rounds'], ['privacy', '◎', 'Consent & privacy'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'reviewer') {
    return [['overview', '◈', 'Overview'], ['reviews', '◇', 'Evidence reviews'], ['mock-reviews', '▤', 'Mock reflections'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'college_admin') {
    return [['overview', '◈', 'Overview'], ['reviews', '◇', 'Evidence reviews'], ['mock-reviews', '▤', 'Mock reflections'], ['drives', '▣', 'Drives & rules'], ['applications', '⌁', 'Applications & appeals'], ['users', '⊞', 'College users'], ['audit', '◎', 'Governance'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'officer') {
    return [['overview', '◈', 'Overview'], ['reviews', '◇', 'Evidence reviews'], ['mock-reviews', '▤', 'Mock reflections'], ['drives', '▣', 'Drives & rules'], ['applications', '⌁', 'Applications & appeals'], ['audit', '◎', 'Governance'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'platform_admin') {
    return [['overview', '◈', 'Platform overview'], ['tenants', '▣', 'College tenants'], ['platform-audit', '◎', 'Platform audit'], ['security', '⛨', 'Account & security']];
  }
  return [['overview', '◈', 'Overview'], ['candidates', '◇', 'Verified candidates'], ['security', '⛨', 'Account & security']];
}

function shell(content) {
  const names = {
    overview: 'Overview', profile: 'Skill passport', gaps: 'Skill-gap closure', jobs: 'Career opportunities', placement: 'Placement hub',
    mock: 'Practice assessment', privacy: 'Privacy controls', security: 'Account & security', reviews: 'Evidence verification',
    'mock-reviews': 'Mock reflection reviews', drives: 'Campus drives',
    applications: 'Applications and appeals', users: 'College user provisioning',
    audit: 'Governance audit', candidates: 'Candidate discovery', tenants: 'College tenants', 'platform-audit': 'Platform audit log',
  };
  return `<div class="layout"><a class="skip-link" href="#main-content">Skip to main content</a><aside class="sidebar"><div class="brand"><div class="logo" aria-hidden="true">S</div><div>SkillGraph<span class="brand-sub">PROOF → OPPORTUNITY</span></div></div><nav class="nav" aria-label="Workspace navigation">${navItems().map(([id, i, t]) => `<button type="button" data-nav="${id}" class="${view === id ? 'active' : ''}" ${view === id ? 'aria-current="page"' : ''}><span aria-hidden="true">${i}</span>${esc(t)}</button>`).join('')}</nav><div class="side-footer"><b>${esc(me.tenant_name)}</b><div>${esc(me.name)} · ${esc(me.role)}</div><div class="muted">Isolated college workspace</div><div class="divider"></div><b>AI Status</b><div class="muted">Agents disabled (not implemented)</div></div></aside><main id="main-content" class="main" tabindex="-1"><header class="topbar"><div><div class="eyebrow">SkillGraph / ${esc(me.role)} workspace</div><h1>${esc(names[view] || 'Overview')}</h1></div><div class="top-actions"><span class="chip green">● Human-reviewed proof</span><span class="chip">${esc(me.tenant_name)}</span>${button('Sign out', 'logout', '', 'ghost')}</div></header><div id="viewContent">${content}</div><div class="footer-note">SkillGraph human-reviewed workflow · No autonomous AI decisions or unverified skill certifications. Paid external AI APIs: none.</div></main></div>`;
}

async function loginPage() {
  let demo = null;
  try { demo = await api('/demo/accounts'); } catch { demo = null; }
  let tenants = [];
  try { tenants = await api('/public/tenants'); } catch { tenants = []; }
  const isReg = authMode === 'register';

  root.innerHTML = `<div class="login"><div class="login-left"><div class="hero-line">SKILLGRAPH · EVIDENCE TO OPPORTUNITY</div><h1>Talent deserves <em>proof.</em><br>Opportunity deserves clarity.</h1><p>From evidence-backed skills to transparent placement readiness. One accountable workflow for students, reviewers, college administrators, recruiters, and platform governance.</p><div class="divider"></div><div class="row"><span class="chip">Evidence-first</span><span class="chip">Human oversight</span><span class="chip">Tenant-isolated</span><span class="chip orange">AI agents disabled</span></div><p class="footer-note">Deterministic rules and independent human assessment only. No mandatory paid AI APIs.</p></div><div class="login-right"><div class="login-card"><div class="eyebrow">${isReg ? 'Student onboarding' : 'Role-based workspace'}</div><h2>${isReg ? 'Create student account' : 'Sign in to SkillGraph'}</h2><p style="margin:9px 0 20px">${isReg ? 'Self-registration always creates a student account with privacy consents off by default.' : 'Use your institutional credentials to enter your isolated workspace.'}</p>
  ${isReg
    ? `<form class="form" data-form="register"><label>Full name<input name="name" required minlength="2"></label><label>Email<input name="email" type="email" autocomplete="username" required></label><label>College workspace<select name="tenant_id" required>${tenants.map(t => `<option value="${Number(t.id)}">${esc(t.name)}</option>`).join('')}</select></label><label>Branch / programme<input name="branch" required value="Computer Engineering"></label><label>Password (10+ chars, upper, lower, digit, symbol)<input name="password" type="password" autocomplete="new-password" required minlength="10"></label><button type="submit" class="button">Register student account →</button></form><div class="divider"></div>${button('Back to sign in', 'auth-mode-login', '', 'ghost')}`
    : `<form class="form" data-form="login"><label>Email<input name="email" type="email" autocomplete="username" required value="${demo ? 'rahul@northstar.demo' : ''}"></label><label>Password<input name="password" type="password" autocomplete="current-password" required value="${demo ? 'DemoPass123!' : ''}"></label><button type="submit" class="button">Enter dashboard →</button></form><div class="row spread" style="margin-top:12px">${button('Register as student', 'auth-mode-register', '', 'ghost')}</div>`
  }
  ${demo && !isReg ? `<div class="divider"></div><div class="row spread"><h3>Switch perspectives</h3><span class="muted small">Local demo accounts</span></div><div class="stack" style="gap:8px;margin-top:13px">${demo.users.map(u => `<button type="button" class="account" data-action="pick-account" data-email="${esc(u.email)}"><span>${esc(u.role)} · ${esc(u.tenant)}</span><small>${esc(u.email)}</small></button>`).join('')}</div><div class="divider"></div><div class="disclaimer">Demo accounts are disabled in production mode. Never enter real student data or production credentials in a local demo.</div>` : `<div class="divider"></div><div class="disclaimer">Protected by session revocation, CSRF validation, rate limiting, and tenant isolation.</div>`}
  </div></div></div>`;
}

async function studentOverview() {
  const [p, jobs, mocks, applications, notifs] = await Promise.all([api('/me/profile'), api('/jobs'), api('/mock/history'), api('/applications'), api('/notifications')]);
  const verified = p.skills.filter(x => x.state === 'verified').length;
  const pending = p.evidence.filter(x => x.status === 'submitted').length;
  let body = `<div class="banner"><div><div class="eyebrow">Your evidence to opportunity journey</div><h2>Build skills that can be independently demonstrated.</h2><p>Claimed skills are not verified automatically. Add evidence, attach supporting files, seek a reviewer's practical assessment, then compare your verified profile against versioned job requirements.</p><div style="margin-top:16px">${button('View skill passport', 'goto', 'data-target="profile"', '')}</div></div><div class="symbol">◈</div></div>`;
  body += `<div class="grid stats">${metric('Skill claims', p.skills.length, 'All declared competencies')}${metric('Verified skills', verified, 'Assessed and unexpired')}${metric('Evidence to review', pending, 'Awaiting authorised evaluator')}${metric('Practice reports', mocks.length, 'Educational practice only')}</div>`;
  body += `<div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div>`;
  body += `<div class="grid cols-2" style="margin-top:18px">${panel('My competency states', 'Evidence does not equal independent verification', p.skills.length ? `<div class="table-wrap"><table><thead><tr><th>Competency</th><th>State</th><th>Evidence</th></tr></thead><tbody>${p.skills.map(s => `<tr><td class="strong">${esc(s.name)}</td><td>${badge(s.state)}</td><td>${s.evidence_ids.length} item(s)</td></tr>`).join('')}</tbody></table></div>` : empty('No skill claims yet'), button('Manage proof', 'goto', 'data-target="profile"'))}${panel('Upcoming opportunities', 'Live rules, explicit reasoning, no secret matching score', jobs.map(j => `<div class="listitem"><strong>${esc(j.title)}</strong><p>${esc(j.company)} · ${esc(j.date_text)} · Rule v${j.rule_version}</p><div class="row" style="margin-top:10px">${j.required_skills.map(s => badge(s)).join('')}</div></div>`).join('') || empty('No drives'), button('Check eligibility', 'goto', 'data-target="jobs"'))}</div>`;
  body += `<div class="grid cols-equal" style="margin-top:18px">${panel('Placement workflow', 'Decisions remain reviewable', `<div class="stack">${applications.length ? applications.slice(0, 4).map(a => `<div class="row spread"><div><b>${esc(a.title)}</b><p>${esc(a.company)}</p></div>${badge(a.status)}</div>`).join('') : empty('No applications yet')}</div>`)}${panel('Recommended next action', 'Proof-first progression', pending ? `<div class="alert">You have ${pending} submitted evidence item(s). A reviewer can assess them using a scored practical rubric before any skill becomes verified.</div>` : verified ? `<div class="alert good">You have verified competency evidence. Compare it against a target job and submit an application if rules are satisfied.</div>` : `<div class="alert">Choose a skill and attach project or lab evidence. A file or repository alone does not establish authorship or competence.</div>`)}</div>`;
  return body;
}

async function studentProfile() {
  const [p, tax] = await Promise.all([api('/me/profile'), api('/skills/taxonomy')]);
  const d = p.profile_details || {};
  const st = p.student || {};
  const domainsList = (tax.domains || []).join(', ');
  const attHtml = e => {
    const atts = e.attachments || [];
    const list = atts.map(a => `<div class="sub">${button(`Download ${a.original_filename}`, 'download-att', `data-eid="${e.id}" data-aid="${a.id}" data-name="${esc(a.original_filename)}"`, 'ghost')} (${Math.ceil(a.size_bytes / 1024)} KB)</div>`).join('');
    const upload = e.status === 'submitted'
      ? `<form class="form" style="margin-top:8px" data-form="upload-attachment" data-id="${e.id}"><input type="file" name="file" aria-label="Attach supporting file for evidence #${e.id}" accept=".pdf,.png,.jpg,.jpeg,.txt,.md,.csv,.json" required><button class="button secondary" type="submit">Attach file</button></form>`
      : '';
    return list + upload;
  };
  const academicBadges = st.academic_verified && st.cgpa != null && st.backlogs != null
    ? `<span class="chip green">CGPA: ${esc(st.cgpa)} (college-verified)</span><span class="chip green">Backlogs: ${esc(st.backlogs)} (college-verified)</span>`
    : `<span class="chip orange">CGPA: Pending college verification (unknown)</span><span class="chip orange">Backlogs: Pending college verification (unknown)</span>`;
  return `<div class="page-intro"><p>This passport distinguishes your assertions from observed artifacts and independently assessed competencies. Academic metrics (CGPA/backlogs) are college-verified and read-only. Verification expires after one year. Allowed attachments: PDF, PNG, JPG, TXT, MD, CSV, JSON (max 5 MB, signature-verified).</p></div>
  <div class="grid stats">${metric('Claimed', p.skills.filter(s => s.state === 'claimed').length, 'No evidence')}${metric('Evidence linked', p.skills.filter(s => s.state === 'evidence-linked').length, 'Not yet independently verified')}${metric('Verified', p.skills.filter(s => s.state === 'verified').length, 'Reviewer scored')}${metric('Evidence items', p.evidence.length, 'Auditable submissions')}</div>
  <div style="margin-top:18px">${panel('Profile & academic standing', 'College-verified CGPA/backlogs are read-only; edit your career profile below', `<div class="row" style="margin-bottom:14px"><span class="chip">Branch: ${esc(st.branch || '—')}</span>${academicBadges}</div><form class="form" data-form="update-profile"><div class="form inline"><label>Roll number<input name="roll_number" maxlength="40" value="${esc(d.roll_number || '')}" placeholder="e.g. CS2027-014"></label><label>Graduation year<input name="graduation_year" type="number" min="2020" max="2040" value="${esc(d.graduation_year ?? '')}" placeholder="e.g. 2027"></label></div><label>Headline<input name="headline" maxlength="140" value="${esc(d.headline || '')}" placeholder="e.g. Backend Engineering Student"></label><label>HTTPS portfolio URL (optional)<input name="portfolio_url" type="url" value="${esc(d.portfolio_url || '')}" placeholder="https://..."></label><label>Target roles (comma separated, up to 6)<input name="target_roles" value="${esc((d.target_roles || []).join(', '))}" placeholder="e.g. Backend Developer, Data Engineer"></label><label>Short bio<textarea name="bio" maxlength="800" placeholder="Describe the technical work you enjoy and are building proof for">${esc(d.bio || '')}</textarea></label><button class="button secondary" type="submit">Save profile</button></form>`)}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Evidence-backed profile', `Domains: ${esc(domainsList || 'General')}`, p.skills.length ? `<div class="table-wrap"><table><thead><tr><th>Skill & Domain</th><th>Status</th><th>Evidence</th></tr></thead><tbody>${p.skills.map(s => `<tr><td><div class="strong">${esc(s.name)}</div><div class="sub">${esc(s.domain || 'General / Custom')}</div></td><td>${badge(s.state)}</td><td>${s.evidence_ids.map(id => '#' + id).join(', ') || '—'}</td></tr>`).join('')}</tbody></table></div>` : empty('No claimed skills'), button('Make printable resume', 'resume-print'))}${panel('Submit additional proof', 'Submission is not certification', `<form class="form" data-form="evidence"><label>Competency<input name="skill" required placeholder="e.g. SQL"></label><label>Evidence type<select name="kind"><option value="project">Engineering project</option><option value="lab">Practical lab</option><option value="test">Assessment result</option><option value="mentor_attestation">Mentor attestation</option><option value="certificate">Certificate</option><option value="github">GitHub link (consent required)</option></select></label><label>Evidence title<input name="title" required minlength="4" placeholder="e.g. API with database tests"></label><label>HTTPS source URL (optional)<input name="source_url" type="url" placeholder="https://..."></label><label>What does this evidence show?<textarea name="details" placeholder="Explain the work and limitations; no automatic authorship inference"></textarea></label><button class="button" type="submit">Submit for review</button></form>`)}</div>
  <div style="margin-top:18px">${panel('Artifact trail', 'Unreviewed submitted evidence may be withdrawn; reviewed records stay immutable', p.evidence.length ? `<div class="table-wrap"><table><thead><tr><th>Evidence</th><th>Skill / Type</th><th>Review state</th><th>Assessor note</th></tr></thead><tbody>${p.evidence.map(e => { const href = safeHref(e.source_url); return `<tr><td><div class="strong">#${e.id} · ${esc(e.title)}</div><div class="sub">${esc(e.details)}</div>${href ? `<a class="sub" target="_blank" rel="noopener noreferrer" href="${esc(href)}">Open source reference</a>` : ''}${attHtml(e)}</td><td>${esc(e.skill)}<div class="sub">${esc(e.kind)}</div></td><td>${badge(e.status)}${e.status === 'submitted' ? `<div style="margin-top:8px">${button('Withdraw', 'withdraw-evidence', `data-id="${e.id}"`, 'ghost')}</div>` : ''}</td><td>${esc(e.review_note || 'No independent review yet')}${e.rubric_json && e.status === 'verified' ? `<div class="sub">Rubric: ${esc(e.rubric_json)}</div>` : ''}</td></tr>`; }).join('')}</tbody></table></div>` : empty('No evidence items'))}</div>`;
}

async function studentGaps() {
  const [gapsData, actionsData, histData] = await Promise.all([
    api('/me/skill-gaps'),
    api('/learning/actions'),
    api('/me/decision-history'),
  ]);
  const s = gapsData.summary || {};
  const opps = gapsData.opportunities || [];
  const actions = actionsData.actions || [];
  const decisions = histData.decisions || [];
  const timeline = histData.timeline || [];

  const allUnverifiedEvBySkill = {};
  for (const opp of opps) {
    for (const gi of opp.gap_items || []) {
      const k = gi.skill.toLowerCase();
      if (!allUnverifiedEvBySkill[k]) allUnverifiedEvBySkill[k] = gi.evidence_items || [];
    }
  }

  return `<div class="page-intro"><p>${esc(gapsData.notice || 'Completing a learning action does NOT verify a competency. Only independent human review verifies skills.')}</p></div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Open skill gaps', s.total_gap_entries ?? 0, 'Across campus drives')}${metric('Open learning actions', s.open_learning_actions ?? 0, 'Preparation tracking only')}${metric('Evidence awaiting review', s.evidence_awaiting_review ?? 0, 'Pending human rubric')}${metric('Expired competencies', s.expired_competencies ?? 0, 'Need re-verification')}</div>
  <div style="margin-bottom:18px">${panel('Create structured learning action', 'Plan preparation against an identified competency gap. Completing an action never verifies a skill automatically.', `<form class="form" data-form="create-learning-action"><div class="form inline"><label>Competency / skill<input name="skill" required minlength="2" maxlength="70" placeholder="e.g. SQL"></label><label>Target opportunity (optional)<select name="job_id"><option value="">General competency gap</option>${opps.map(o => `<option value="${Number(o.job.id)}">${esc(o.job.company)} · ${esc(o.job.title)}</option>`).join('')}</select></label></div><label>Learning objective<input name="objective" required minlength="6" maxlength="200" placeholder="e.g. Master JOIN and GROUP BY queries for placement lab assessment"></label><div class="form inline"><label>Target completion date (optional)<input name="target_date" type="date"></label><label>Initial status<select name="status"><option value="planned">Planned</option><option value="in_progress">In progress</option><option value="completed">Completed (still unverified)</option></select></label></div><label>Description / plan<textarea name="description" maxlength="1000" placeholder="Outline the concrete steps you will take to demonstrate this skill"></textarea></label><button class="button" type="submit">Create learning action</button></form>`, button('Recalculate eligibility', 'recalculate-eligibility', '', 'secondary'))}</div>
  <div class="grid cols-2" style="margin-bottom:18px">${panel('Student Skill-Gap Workspace', 'Verified facts are separated from unverified claims, pending evidence, expired proofs, and missing competencies', opps.map(opp => {
    const j = opp.job, e = opp.eligibility, ld = opp.latest_decision;
    return `<div class="listitem"><div class="row spread"><div><strong>${esc(j.company)} · ${esc(j.title)}</strong><p>Rule v${esc(j.rule_version)} · ${esc(e.status)}</p></div>${badge(e.status)}</div>${ld ? `<div class="sub" style="margin-top:6px">Last decision (${esc(ld.trigger_event)}): ${esc(ld.previous_status || 'initial')} → <b>${esc(ld.new_status)}</b> · ${esc(ld.application_status_note)}</div>` : ''}<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Competency</th><th>State</th><th>Why it affects eligibility</th></tr></thead><tbody>${(opp.gap_items || []).map(gi => `<tr><td class="strong">${esc(gi.skill)}</td><td>${badge(gi.state)}${gi.is_verified ? ' <span class="sub">Fact</span>' : ' <span class="sub">Unverified</span>'}</td><td class="small">${esc(gi.reason)}<div class="sub">Local activity: ${esc(gi.suggested_activity)}</div></td></tr>`).join('')}</tbody></table></div></div>`;
  }).join('') || empty('No opportunities available in this college workspace'))}${panel('Learning Actions Tracker', 'Link existing evidence or submit new evidence directly from each action', actions.length ? actions.map(a => {
    const skillEv = allUnverifiedEvBySkill[a.skill.toLowerCase()] || [];
    const linkedIds = new Set((a.linked_evidence || []).map(le => le.evidence_id));
    const linkableEv = skillEv.filter(ev => !linkedIds.has(ev.id));
    const nowIso = new Date().toISOString();
    const resubmittable = skillEv.filter(ev => ev.status === 'rejected' || (ev.status === 'verified' && ev.expires_at && ev.expires_at <= nowIso));
    return `<div class="listitem"><div class="row spread"><div><strong>#${a.id} · ${esc(a.skill)}</strong><p>${esc(a.objective)}</p></div>${badge(a.status)}</div>${a.target_date ? `<div class="sub">Target date: ${esc(a.target_date)}</div>` : ''}${a.suggested_activity ? `<div class="sub">Suggested activity: ${esc(a.suggested_activity)}</div>` : ''}${(a.reference_resources || []).length ? `<div class="sub">Local references: ${a.reference_resources.map(esc).join(' · ')}</div>` : ''}
    <form class="form" style="margin-top:10px" data-form="update-learning-action" data-id="${a.id}"><div class="form inline"><label>Progress state<select name="status"><option value="planned" ${a.status === 'planned' ? 'selected' : ''}>Planned</option><option value="in_progress" ${a.status === 'in_progress' ? 'selected' : ''}>In progress</option><option value="completed" ${a.status === 'completed' ? 'selected' : ''}>Completed (unverified)</option><option value="evidence_submitted" ${a.status === 'evidence_submitted' ? 'selected' : ''}>Evidence submitted</option></select></label><label>Target date<input name="target_date" type="date" value="${esc(a.target_date || '')}"></label></div><label>Completion notes<input name="completion_notes" maxlength="1000" value="${esc(a.completion_notes || '')}" placeholder="Notes about your preparation"></label><button class="button secondary" type="submit">Update action</button></form>
    ${(a.linked_evidence || []).length ? `<div style="margin-top:10px"><div class="sub strong">Linked evidence:</div>${a.linked_evidence.map(le => `<div class="row spread" style="margin-top:6px"><span class="small">#${le.evidence_id} ${esc(le.title)} ${badge(le.status)}${le.supersedes_evidence_id ? ` (resubmission of #${le.supersedes_evidence_id})` : ''}</span>${le.status === 'submitted' ? button('Withdraw', 'withdraw-evidence', `data-id="${le.evidence_id}"`, 'ghost') : ''}</div>`).join('')}</div>` : ''}
    ${linkableEv.length ? `<form class="form" style="margin-top:10px" data-form="link-action-evidence" data-id="${a.id}"><div class="row"><select name="evidence_id" aria-label="Existing same-skill evidence" style="flex:1">${linkableEv.map(ev => `<option value="${ev.id}">#${ev.id} · ${esc(ev.title)} (${esc(ev.status)})</option>`).join('')}</select><button class="button ghost" type="submit">Link existing</button></div></form>` : ''}
    <form class="form" style="margin-top:10px" data-form="submit-action-evidence" data-id="${a.id}"><div class="sub strong">Submit new evidence for ${esc(a.skill)}</div><div class="form inline"><label>Type<select name="kind"><option value="project">Engineering project</option><option value="lab">Practical lab</option><option value="test">Assessment result</option><option value="mentor_attestation">Mentor attestation</option><option value="certificate">Certificate</option><option value="github">GitHub link (consent required)</option></select></label><label>Title<input name="title" required minlength="4" maxlength="150" placeholder="e.g. SQL Joins Lab Report"></label></div><label>HTTPS source URL (optional)<input name="source_url" type="url" placeholder="https://..."></label><label>What does this evidence demonstrate?<input name="details" maxlength="1000" placeholder="Explain what was built and how it was tested"></label>${resubmittable.length ? `<label>Resubmission superseding prior evidence (optional)<select name="supersedes_evidence_id"><option value="">New standalone submission</option>${resubmittable.map(rv => `<option value="${rv.id}">Supersede #${rv.id} (${esc(rv.status)}): ${esc(rv.title)}</option>`).join('')}</select></label>` : ''}<button class="button secondary" type="submit">Submit & link evidence</button></form></div>`;
  }).join('') : empty('No learning actions created yet. Pick a skill gap and create your first action.'))}</div>
  <div class="grid cols-2">${panel('Eligibility Decision History', 'Immutable record of recalculations, changed criteria, and application impact', decisions.length ? `<div class="table-wrap"><table><thead><tr><th>When / Trigger</th><th>Drive</th><th>Change</th><th>Changed criteria & app status</th></tr></thead><tbody>${decisions.map(d => `<tr><td class="small">${esc(d.created_at)}<div>${badge(d.trigger_event)}</div></td><td>${esc(d.company)} · ${esc(d.job_title)}<div class="sub">Rule v${esc(d.rule_version)}</div></td><td>${esc(d.previous_status || 'initial')} → ${badge(d.new_status)}</td><td class="small">${(d.changed_criteria || []).map(ch => `<div><b>${esc(ch.criterion)}</b>: ${esc(ch.from_status || 'none')} → ${esc(ch.to_status)}</div>`).join('')}<div class="sub">${esc(d.application_status_note)}</div></td></tr>`).join('')}</tbody></table></div>` : empty('No eligibility recalculation events recorded yet'))}${panel('Closure Activity Trail', 'Combined timeline of learning actions, evidence reviews, and eligibility updates', timeline.length ? timeline.slice(0, 20).map(ev => `<div class="listitem"><div class="row spread"><strong>${esc(ev.title)}</strong>${badge(ev.kind)}</div><div class="sub">${esc(ev.timestamp)}</div><p>${esc(ev.detail)}</p></div>`).join('') : empty('No activity recorded yet'))}</div>`;
}

async function studentJobs() {
  const [matchData, apps, appeals, timeline] = await Promise.all([
    api('/me/opportunity-matches' + qs(jobFilters)),
    api('/applications'),
    api('/appeals'),
    api('/me/placement-timeline'),
  ]);
  const matches = matchData.items || [];
  const ms = matchData.summary || { total: 0, eligible: 0, ineligible: 0, unknown_pending_verification: 0, applied: 0 };
  const tlEvents = timeline.events || [];
  const skillPills = sb => {
    if (!sb) return '';
    const groups = [
      ['verified_matched', 'verified'],
      ['evidence_linked_pending', 'evidence-linked'],
      ['claimed_unverified', 'claimed'],
      ['expired_needs_reverification', 'expired'],
      ['missing_unclaimed', 'missing'],
    ];
    return groups.flatMap(([k, label]) => (sb[k] || []).map(s => badge(`${s}: ${label}`))).join('');
  };
  return `<div class="page-intro"><p>Each drive has a recorded rule version. Verified skills, college-verified CGPA, and backlog rules are evaluated deterministically and transparently. Unverified academic records are marked <strong>unknown</strong> and never silently pass. Applying never bypasses officer review.</p></div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Matched drives', ms.total, 'After active filters')}${metric('Eligible', ms.eligible, 'All rules met')}${metric('Ineligible', ms.ineligible, 'Skill or academic gaps')}${metric('Pending academic check', ms.unknown_pending_verification, 'Unknown until verified')}</div>
  <div style="margin-bottom:18px">${panel('Filter opportunities', 'Filter campus jobs and internships by type, status, skill, or eligibility', `<form class="form" data-form="filter-jobs"><div class="form inline"><label>Opportunity type<select name="opportunity_kind"><option value="">All types</option><option value="full_time" ${jobFilters.opportunity_kind === 'full_time' ? 'selected' : ''}>Full time</option><option value="internship" ${jobFilters.opportunity_kind === 'internship' ? 'selected' : ''}>Internship</option></select></label><label>Drive status<select name="state"><option value="">All statuses</option><option value="upcoming" ${jobFilters.state === 'upcoming' ? 'selected' : ''}>Upcoming</option><option value="open" ${jobFilters.state === 'open' ? 'selected' : ''}>Open</option><option value="closed" ${jobFilters.state === 'closed' ? 'selected' : ''}>Closed</option><option value="completed" ${jobFilters.state === 'completed' ? 'selected' : ''}>Completed</option></select></label><label>Eligibility<select name="eligibility_status"><option value="">All outcomes</option><option value="eligible" ${jobFilters.eligibility_status === 'eligible' ? 'selected' : ''}>Eligible</option><option value="ineligible" ${jobFilters.eligibility_status === 'ineligible' ? 'selected' : ''}>Ineligible</option><option value="unknown_pending_verification" ${jobFilters.eligibility_status === 'unknown_pending_verification' ? 'selected' : ''}>Pending academic verification</option></select></label></div><div class="row"><input name="skill" aria-label="Filter by required skill" value="${esc(jobFilters.skill)}" placeholder="Filter by required skill (e.g. SQL)" style="flex:1;min-width:180px;border-radius:9px;border:1px solid #344560;background:#0d1728;padding:10px 12px;color:#ebf4ff"><button class="button secondary" type="submit">Apply filters</button>${button('Reset', 'reset-job-filters', '', 'ghost')}${button('Recalculate eligibility', 'recalculate-eligibility', '', 'ghost')}${button('Close skill gaps', 'goto', 'data-target="gaps"', 'secondary')}</div></form>`)}</div>
  <div class="grid cols-equal">${matches.length ? matches.map(({ job: j, eligibility: e, learning_path: path, application: appObj }) => {
    const isClosed = j.state === 'closed' || j.state === 'completed';
    const statusChip = isClosed
      ? badge(j.state)
      : e.status === 'eligible'
      ? '<span class="chip green">Rules met</span>'
      : e.status === 'unknown_pending_verification'
      ? '<span class="chip orange">Academic verification pending</span>'
      : '<span class="chip orange">Gaps identified</span>';
    const critHtml = (e.criteria || []).length
      ? `<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Criterion</th><th>Status</th><th>Detail</th></tr></thead><tbody>${e.criteria.map(c => `<tr><td class="strong">${esc(c.criterion)}</td><td>${badge(c.status)}</td><td class="small">${esc(c.explanation)}</td></tr>`).join('')}</tbody></table></div>`
      : '';
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(j.company)} · ${esc((j.opportunity_kind || 'full_time').replace('_', ' '))}</div><h2>${esc(j.title)}</h2><p>${esc(j.date_text)}${j.location ? ' · ' + esc(j.location) : ''} · Rule v${j.rule_version} · Min CGPA ${j.min_cgpa} · Max backlogs ${j.max_backlogs}</p></div>${statusChip}</div>${j.description ? `<p style="margin-bottom:10px">${esc(j.description)}</p>` : ''}<div class="row">${skillPills(e.skill_breakdown) || j.required_skills.map(s => badge(s)).join('')}</div><div class="divider"></div>${e.eligible ? `<div class="alert good">Current rule conditions are satisfied. Any candidacy-affecting decision remains subject to T&P review.</div>` : `<div class="alert">${e.reasons.map(esc).join('<br>')}</div>`}${critHtml}${path.length ? `<div style="margin-top:17px"><h3>Proof-generating learning plan</h3>${path.map(g => `<div class="listitem"><strong>${esc(g.skill)}</strong>${g.tasks.map(t => { const title = typeof t === 'string' ? t : t.title; const st = typeof t === 'string' ? 'not_started' : t.status; return `<div class="row spread" style="margin-top:8px"><span class="small">${esc(title)}</span><form data-form="learning-progress" class="row" style="gap:6px"><input type="hidden" name="skill" value="${esc(g.skill)}"><input type="hidden" name="task_title" value="${esc(title)}"><select name="status" aria-label="Task status"><option value="not_started" ${st === 'not_started' ? 'selected' : ''}>Not started</option><option value="in_progress" ${st === 'in_progress' ? 'selected' : ''}>In progress</option><option value="completed" ${st === 'completed' ? 'selected' : ''}>Completed</option></select><button class="button ghost" type="submit">Save</button></form></div>`; }).join('')}</div>`).join('')}</div>` : ''}<div class="row" style="margin-top:17px">${isClosed ? `<span class="chip">Submissions closed</span>` : e.eligible ? (appObj && appObj.status !== 'withdrawn' ? `${badge(appObj.status)}` : button(appObj && appObj.status === 'withdrawn' ? 'Re-apply (officer approval)' : 'Apply (officer approval)', 'apply', `data-id="${j.id}"`, '')) : button('Request eligibility review', 'appeal', `data-id="${j.id}"`, 'secondary')}</div></section>`;
  }).join('') : empty('No opportunities match the current filters')}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('My applications', 'Snapshot of eligibility rules retained at submission', apps.length ? `<div class="table-wrap"><table><thead><tr><th>Drive</th><th>Status</th><th>Rule</th><th>Officer note / Action</th></tr></thead><tbody>${apps.map(a => `<tr><td>${esc(a.company)} · ${esc(a.title)}</td><td>${badge(a.status)}</td><td>v${esc(a.rule_snapshot.rule_version)}</td><td>${esc(a.reason || (a.status === 'withdrawn' ? 'Withdrawn by student' : 'Awaiting human review'))}${a.status === 'pending_officer_review' ? `<div style="margin-top:6px">${button('Withdraw', 'withdraw-app', `data-id="${a.id}"`, 'ghost')}</div>` : ''}</td></tr>`).join('')}</tbody></table></div>` : empty('No applications yet'))}${panel('My appeals', 'Eligibility review requests submitted to the placement office', appeals.length ? `<div class="table-wrap"><table><thead><tr><th>Drive</th><th>Status</th><th>Reason / Officer note</th></tr></thead><tbody>${appeals.map(a => `<tr><td>${esc(a.company)} · ${esc(a.job_title)}</td><td>${badge(a.state)}</td><td>${esc(a.reason)}${a.review_note ? `<div class="sub">Officer: ${esc(a.review_note)}</div>` : ''}</td></tr>`).join('')}</tbody></table></div>` : empty('No appeals submitted yet'))}</div>
  <div style="margin-top:18px">${panel('Placement Activity Timeline', 'Chronological record of your applications and appeals', tlEvents.length ? `<div class="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Drive</th><th>Detail</th></tr></thead><tbody>${tlEvents.map(ev => `<tr><td class="small">${esc(ev.timestamp)}</td><td>${badge(ev.kind)}</td><td>${esc(ev.company)} · ${esc(ev.job_title)}${ev.rule_version ? ` <span class="sub">v${esc(ev.rule_version)}</span>` : ''}</td><td class="small">${esc(ev.detail)}</td></tr>`).join('')}</tbody></table></div>` : empty('No placement activity recorded yet'))}</div>`;
}

async function studentPrivacy() {
  const [consentData, notice] = await Promise.all([api('/me/consent-history'), api('/privacy/notice')]);
  const ch = consentData.history || [];
  return `<div class="page-intro"><p>${esc(notice.summary)} Notice version: <code>${esc(notice.notice_version)}</code> (Legal/minor DPDP sign-off: <strong>${esc(notice.legal_signoff_status)}</strong>).</p></div><div class="grid cols-equal">${panel('Your consent choices', 'Updates are recorded in immutable consent history', `<form class="form" data-form="consent"><label class="checkrow"><input name="github_consent" type="checkbox" ${me.github_consent ? 'checked' : ''}><span>Permit read-only public GitHub metadata import</span></label><label class="checkrow"><input name="share_with_recruiters" type="checkbox" ${me.share_with_recruiters ? 'checked' : ''}><span>Include my verified skill profile in recruiter searches</span></label><div class="alert">Withdrawing GitHub consent deletes imported GitHub evidence records; independently submitted non-GitHub verified evidence is retained.</div><button class="button" type="submit">Save privacy preferences</button></form>`)}${panel('Import a public repository', 'Optional read-only GitHub API metadata call', `<form class="form" data-form="github"><label>Public GitHub repository URL<input name="url" placeholder="https://github.com/owner/repo" required></label><p class="small">Server retrieves repository metadata only. It creates submitted evidence, not verified competency.</p><button class="button secondary" type="submit" ${!me.github_consent ? 'disabled' : ''}>Import metadata as unverified evidence</button></form>`)}</div><div class="grid cols-equal" style="margin-top:18px">${panel('Immutable consent history', 'Recent consent grants & withdrawals', ch.length ? `<div class="table-wrap"><table><thead><tr><th>Consent type</th><th>State</th><th>Recorded (UTC)</th></tr></thead><tbody>${ch.map(row => `<tr><td>${esc(row.consent_type)}</td><td>${row.granted ? badge('granted') : badge('withdrawn')}</td><td class="small">${esc(row.recorded_at)}</td></tr>`).join('')}</tbody></table></div>` : empty('No consent updates recorded yet'))}${panel('Data export & erasure', 'Export your JSON record or permanently erase personal data & snapshots', `<div class="stack">${button('Download my data (JSON)', 'export-data', '', 'secondary')}<div class="divider"></div><form class="form" data-form="erasure"><label>Confirm current password<input name="password" type="password" required></label><label>Type DELETE_MY_PERSONAL_DATA<input name="confirmation" required placeholder="DELETE_MY_PERSONAL_DATA"></label><button class="button ghost" type="submit">Erase my personal data</button></form></div>`)}</div>`;
}

async function studentMock() {
  if (!quizQuestions.length) {
    const q = await api('/mock/questions' + qs({ role: mockRole }));
    quizQuestions = q.questions;
  }
  const hist = await api('/mock/history');
  const start = quizPage * 5, end = Math.min(start + 5, quizQuestions.length), slice = quizQuestions.slice(start, end);
  return `<div class="page-intro"><p>Practice only. Aptitude has 30 deterministic questions; the two coding items are role-scoped reasoning checks, not executable programming assessments. Interview reflections are reviewed by humans, not AI.</p></div><div class="grid cols-2">${panel('Practice session', '32 questions · 30 aptitude + 2 role-scoped reasoning checks', `<form class="form" data-form="set-mock-role" style="margin-bottom:14px"><div class="form inline"><label>Question bank track<select name="mock_role"><option value="backend" ${mockRole === 'backend' ? 'selected' : ''}>Backend</option><option value="fullstack" ${mockRole === 'fullstack' ? 'selected' : ''}>Full stack</option><option value="embedded" ${mockRole === 'embedded' ? 'selected' : ''}>Embedded systems</option><option value="data" ${mockRole === 'data' ? 'selected' : ''}>Data & SQL</option></select></label><div style="display:flex;align-items:end">${'<button class="button secondary" type="submit">Load role track</button>'}</div></div></form><div class="row spread" style="margin-bottom:14px"><span class="chip">Questions ${start + 1}–${end} / ${quizQuestions.length}</span><span class="chip">Answered ${Object.keys(quizAnswers).length}</span></div>${slice.map(q => `<div class="qitem"><strong>${esc(q.id.toUpperCase())}. ${esc(q.question)}</strong><div class="choices">${q.choices.map(choice => `<label class="choice"><input data-answer="${esc(q.id)}" value="${esc(choice)}" type="radio" name="${esc(q.id)}" ${quizAnswers[q.id] === choice ? 'checked' : ''}>${esc(choice)}</label>`).join('')}</div></div>`).join('')}<div class="row spread"><button class="button secondary" data-action="quiz-prev" ${quizPage === 0 ? 'disabled' : ''}>Previous</button><button class="button secondary" data-action="quiz-next" ${end === quizQuestions.length ? 'disabled' : ''}>Next 5</button></div><div class="divider"></div><form data-form="mock" class="form"><label>Target role<input name="role" value="${esc(mockRole)}" required></label><label>Interview reflection (human-reviewed)<textarea name="interview_reflection" minlength="12" required placeholder="Briefly describe how you would approach a role-specific technical question."></textarea></label><button class="button" type="submit">Submit practice report</button></form><div id="mock-result" style="margin-top:12px"></div>`)}${panel('Recent attempts', 'Practice scores are never verified competencies', hist.length ? hist.map(h => `<div class="listitem"><strong>${esc(h.role)}</strong> ${badge(h.interview_status)}<div class="sub">${esc(h.created_at)}</div><div style="margin-top:9px">Aptitude: ${h.aptitude_score}/30 · Reasoning: ${h.coding_score}/20</div><p>Weak topics: ${esc(h.weak_topics.join(', ') || 'None recorded')}</p>${h.reviewer_feedback ? `<div class="alert good" style="margin-top:8px">Reviewer feedback (${h.readiness_rating}/4): ${esc(h.reviewer_feedback)}</div>` : ''}</div>`).join('') : empty('Complete a practice set to see reports'))}</div>`;
}

async function reviewerOverview() {
  const [students, pendingEv, pendingMocks, notifs] = await Promise.all([api('/students'), api('/reviews/evidence?status=submitted&limit=200'), api('/mocks/pending-reviews'), api('/notifications')]);
  return `<div class="banner"><div><div class="eyebrow">Independent reviewer workspace</div><h2>Human assessment with transparent rubrics.</h2><p>Review submitted student evidence and mock interview reflections within your college. Self-review is blocked at both API and database layers.</p><div style="margin-top:16px">${button('Open evidence queue', 'goto', 'data-target="reviews"', '')}</div></div><div class="symbol">◇</div></div><div class="grid stats">${metric('Active students', students.length, 'Current college only')}${metric('Pending evidence', pendingEv.length, 'Awaiting rubric review')}${metric('Pending mock reviews', pendingMocks.length, 'Practice feedback only')}${metric('AI auto-grading', 'Off', 'Disabled / not implemented')}</div><div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div>`;
}

async function studentPlacement() {
  const data = await api('/me/placement-dashboard');
  const apps = data.applications || [];
  const schedules = data.schedules || [];
  const offers = data.offers || [];
  const timeline = data.timeline || [];
  const activeScheds = schedules.filter(s => s.completion_status === 'scheduled' || s.completion_status === 'rescheduled').length;
  const openOffers = offers.filter(o => o.offer_status === 'issued').length;
  const confirmed = offers.filter(o => o.outcome_status === 'confirmed_placed').length;

  return `<div class="page-intro"><p>Track your applications, immutable application-time eligibility snapshots vs current live eligibility, scheduled assessments/interviews, and official offers. Officer internal notes are never disclosed here.</p></div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Applications', apps.length, 'Across campus drives')}${metric('Active schedules', activeScheds, 'Upcoming rounds')}${metric('Offers awaiting response', openOffers, 'Action required')}${metric('Confirmed placements', confirmed, 'Officer-verified outcomes')}</div>
  <div class="grid cols-2" style="margin-bottom:18px">${panel('My applications & snapshot comparison', 'Application-time snapshots stay immutable even if rules or competencies change later', apps.length ? apps.map(a => {
    const snap = a.rule_snapshot || {};
    const live = a.current_eligibility || {};
    const hist = a.stage_history || [];
    return `<div class="listitem"><div class="row spread"><div><strong>${esc(a.company)} · ${esc(a.title)}</strong><p>${esc((a.opportunity_kind || 'full_time').replace('_', ' '))} · Snapshot v${esc(snap.rule_version)} (Current v${esc(a.current_rule_version)})</p></div><div class="row" style="gap:6px">${a.drift_detected ? badge('eligibility drift') : ''}${badge(a.pipeline_stage || a.status)}</div></div>
    <div class="sub" style="margin-top:6px">Application-time snapshot (${esc(a.snapshot_immutable_at || a.applied_at)}): <b>${esc(snap.status || (snap.eligible ? 'eligible' : 'ineligible'))}</b> · Current live eligibility: <b>${esc(live.status || 'unknown')}</b></div>
    ${a.drift_detected ? `<div class="alert" style="margin-top:8px">Eligibility changed since applying: ${(live.reasons || []).map(esc).join(' · ')}</div>` : ''}
    ${hist.length ? `<div style="margin-top:8px">${hist.map(h => `<div class="sub">• ${esc(h.created_at)} — <b>${esc(h.to_stage)}</b>: ${esc(h.student_visible_note || '')}</div>`).join('')}</div>` : ''}
    ${a.status === 'pending_officer_review' ? `<div style="margin-top:8px">${button('Withdraw application', 'withdraw-app', `data-id="${a.id}"`, 'ghost')}</div>` : ''}</div>`;
  }).join('') : empty('No applications yet. Visit Opportunities to apply.'))}${panel('Assessments & interviews', 'Acknowledge schedules and inspect rescheduling or cancellation history', schedules.length ? schedules.map(sc => `<div class="listitem"><div class="row spread"><div><strong>${esc(sc.company)} · ${esc(sc.job_title)}</strong><p>${esc(sc.stage_type.replace('_', ' '))} · ${esc(sc.scheduled_at)}</p></div><div class="row" style="gap:6px">${badge(sc.completion_status)}${badge(sc.notification_status)}</div></div><div class="sub">Location / link: ${esc(sc.location_or_link)}${sc.reschedule_count ? ` · Rescheduled ${sc.reschedule_count}x` : ''}</div>${sc.cancellation_reason ? `<div class="alert" style="margin-top:6px">Cancelled: ${esc(sc.cancellation_reason)}</div>` : ''}${sc.notification_status === 'notified' && (sc.completion_status === 'scheduled' || sc.completion_status === 'rescheduled') ? `<div style="margin-top:8px">${button('Acknowledge schedule', 'acknowledge-schedule', `data-id="${sc.id}"`, 'secondary')}</div>` : ''}${(sc.history || []).length ? `<div style="margin-top:6px">${sc.history.map(h => `<div class="sub">• ${esc(h.created_at)} ${esc(h.event_type)}: ${esc(h.reason || '')}</div>`).join('')}</div>` : ''}</div>`).join('') : empty('No assessments or interviews scheduled yet'))}</div>
  <div class="grid cols-2">${panel('Offers & placement outcomes', 'Projected or issued offers are never counted as confirmed placements until officer verification', offers.length ? offers.map(o => `<div class="listitem"><div class="row spread"><div><strong>${esc(o.company)} · ${esc(o.job_title)}</strong><p>${esc(o.opportunity_kind.replace('_', ' '))} · Deadline ${esc(o.response_deadline)}</p></div><div class="row" style="gap:6px">${badge(o.offer_status)}${badge(o.outcome_status)}</div></div><div class="sub">Issued: ${esc(o.issue_date)} · Terms: ${esc(o.compensation_summary)}</div>${o.correction_reason ? `<div class="alert" style="margin-top:6px">Officer correction: ${esc(o.correction_reason)}</div>` : ''}${o.offer_status === 'issued' ? `<form class="form" style="margin-top:10px" data-form="respond-offer" data-id="${o.id}"><div class="form inline"><label>Response<select name="decision"><option value="accept">Accept offer</option><option value="decline">Decline offer</option></select></label><label>Response note (optional)<input name="note" maxlength="500" placeholder="Optional note to placement office"></label></div><button class="button" type="submit">Submit offer response</button></form>` : ''}</div>`).join('') : empty('No offers issued yet'))}${panel('Placement activity timeline', 'Chronological record of your applications, appeals, and outcomes', timeline.length ? timeline.slice(0, 20).map(ev => `<div class="listitem"><div class="row spread"><strong>${esc(ev.company)} · ${esc(ev.job_title)}</strong>${badge(ev.kind)}</div><div class="sub">${esc(ev.timestamp)}</div><p>${esc(ev.detail)}</p></div>`).join('') : empty('No placement activity recorded yet'))}</div>`;
}

async function officerOverview() {
  const [analytics, students, demand, ops, notifs] = await Promise.all([api('/analytics'), api('/students'), api('/market/skill-demand'), api('/officer/operations'), api('/notifications')]);
  const stageRows = Object.entries(ops.stage_counts || {}).filter(([, n]) => n > 0);
  return `<div class="banner"><div><div class="eyebrow">Placement office · oversight by design</div><h2>Evidence-backed readiness and human-controlled placement orchestration.</h2><p>Track drives, stage transitions, schedules, offers, confirmed outcomes, eligibility drift, and unverified academic records using stored facts only.</p></div><div class="symbol">▣</div></div>
  <div class="grid stats">${metric('Active drives', ops.active_drives ?? 0, 'Upcoming or open')}${metric('Awaiting officer action', ops.students_awaiting_action ?? 0, 'Submitted / screening')}${metric('Schedules to coordinate', ops.schedules_requiring_coordination ?? 0, 'Scheduled / rescheduled')}${metric('Confirmed outcomes', ops.confirmed_outcomes?.total ?? 0, `FT ${ops.confirmed_outcomes?.full_time ?? 0} · Int ${ops.confirmed_outcomes?.internship ?? 0}`)}</div>
  <div class="grid stats" style="margin-top:18px">${metric('Offers awaiting response', ops.offers_awaiting_response ?? 0, 'Issued to students')}${metric('Offers pending verify', ops.offers_pending_verification ?? 0, 'Accepted, needs confirmation')}${metric('Eligibility drift alerts', ops.eligibility_drift_count ?? 0, 'Pending apps with drift')}${metric('Unverified academics', ops.unverified_academics_count ?? 0, 'Self-registered students')}</div>
  <div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Applications by pipeline stage', 'Real stored counts across tenant applications', stageRows.length ? `<div class="table-wrap"><table><thead><tr><th>Stage</th><th>Count</th></tr></thead><tbody>${stageRows.map(([st, n]) => `<tr><td>${badge(st)}</td><td class="strong">${n}</td></tr>`).join('')}</tbody></table></div>` : empty('No applications yet'), button('Open placement pipeline', 'goto', 'data-target="applications"'))}${panel('Upcoming drive deadlines', 'Next active campus drives by close/drive date', (ops.upcoming_deadlines || []).length ? ops.upcoming_deadlines.map(d => `<div class="listitem"><div class="row spread"><div><strong>${esc(d.company)} · ${esc(d.title)}</strong><p>Close: ${esc(d.application_close_date || '—')} · Drive: ${esc(d.date_text)}</p></div>${badge(d.state)}</div></div>`).join('') : empty('No upcoming drives'), button('Manage drives', 'goto', 'data-target="drives"'))}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Cohort verification coverage', 'The denominator includes all claimed or evidenced skills', analytics.skill_coverage.map(s => spark(s.skill, s.verified, s.claimed_or_evidenced)).join('') || empty('No skill data'))}${panel('Student readiness', 'Per-student verification states', `<div class="table-wrap"><table><thead><tr><th>Student</th><th>Programme</th><th>Verified</th></tr></thead><tbody>${students.map(st => `<tr><td class="strong">${esc(st.name)}</td><td>${esc(st.branch)}</td><td>${st.skills.filter(s => s.state === 'verified').length}/${st.skills.length}</td></tr>`).join('')}</tbody></table></div>${button('Review evidence', 'goto', 'data-target="reviews"')}`)}</div>
  <div style="margin-top:18px">${panel('Skill demand across scheduled college drives', 'This is not a real-time industry labour-market feed', demand.items.map(x => spark(x.skill, x.verified_students, demand.students)).join('') || empty('No scheduled drive requirements'))}</div>
  <div style="margin-top:18px">${panel('Evidence limitations', 'Guardrails against misleading predictions', `<div class="stack">${analytics.limitations.map(l => `<div class="alert">${esc(l)}</div>`).join('')}</div>`)}</div>`;
}

async function officerReviews() {
  const [items, rubricData] = await Promise.all([
    api('/reviews/evidence' + qs({ status: reviewFilters.status, skill: reviewFilters.skill, limit: 100 })),
    api('/reviews/rubrics'),
  ]);
  const rubrics = rubricData.rubrics || [];
  return `<div class="page-intro"><p>Review only evidence from your college. Choose an explicit competency rubric and validity period (30–730 days). To verify competence, all three rubric dimensions must score 3 or 4 out of 4. Every verification or rejection triggers a deterministic eligibility recalculation without auto-approving any application.</p></div>
  <div style="margin-bottom:18px">${panel('Filter review queue', 'Single-query tenant-scoped queue', `<form class="form" data-form="filter-reviews"><div class="form inline"><label>Status<select name="status"><option value="submitted" ${reviewFilters.status === 'submitted' ? 'selected' : ''}>Submitted (pending)</option><option value="verified" ${reviewFilters.status === 'verified' ? 'selected' : ''}>Verified history</option><option value="rejected" ${reviewFilters.status === 'rejected' ? 'selected' : ''}>Rejected history</option><option value="all" ${reviewFilters.status === 'all' ? 'selected' : ''}>All statuses</option></select></label><label>Skill filter<input name="skill" value="${esc(reviewFilters.skill)}" placeholder="e.g. Python"></label></div><div class="row"><button class="button secondary" type="submit">Filter queue</button>${button('Reset', 'reset-review-filters', '', 'ghost')}</div></form>`)}</div>
  <div class="grid cols-equal">${items.map(e => {
    const href = safeHref(e.source_url);
    const atts = (e.attachments || []).map(a => `<div class="sub">${button(`Download ${a.original_filename}`, 'download-att', `data-eid="${e.id}" data-aid="${a.id}" data-name="${esc(a.original_filename)}"`, 'ghost')}</div>`).join('');
    const myCoiBlocked = ['conflict_declared', 'review_declined', 'reassigned_pending', 'reassigned'].includes(e.my_coi_status || '');
    const assignedElsewhere = e.coi_reassignment_status === 'reassigned' && e.reassigned_to_reviewer_id && Number(e.reassigned_to_reviewer_id) !== Number(me.id);
    const pendingReassign = e.coi_reassignment_status === 'reassigned_pending' || myCoiBlocked || assignedElsewhere;
    const isSelf = Number(e.user_id) === Number(me.id);
    const coiFormHtml = (e.status === 'submitted' && !pendingReassign && !isSelf)
      ? `<div class="divider"></div><form class="form" data-form="declare-coi"><input type="hidden" name="target_type" value="evidence"><input type="hidden" name="target_id" value="${e.id}"><div class="sub strong">Conflict-of-Interest (COI) Declaration</div><div class="form inline"><label>COI status<select name="declaration_status"><option value="conflict_declared">Declare conflict of interest</option><option value="review_declined">Decline review</option></select></label><label>Reason category<select name="conflict_reason_code"><option value="mentor_or_supervisor">Mentor / project supervisor</option><option value="personal_or_family">Personal or family tie</option><option value="department_policy">Department separation policy</option><option value="other_declared">Other declared conflict</option></select></label></div><label>Confidential COI rationale (min 8 chars; never shared with students)<input name="rationale" minlength="8" required placeholder="Explain relationship or recusal reason"></label><button class="button ghost" type="submit">Declare COI / recuse</button></form>`
      : '';
    const reviewFormHtml = pendingReassign
      ? `<div class="alert">Assessment blocked by Reviewer COI state (${esc(e.coi_reassignment_status || e.my_coi_status || 'blocked')}). ${e.reassigned_to_name ? 'Assigned assessor: ' + esc(e.reassigned_to_name) + '.' : 'Awaiting placement officer COI reassignment.'}</div>`
      : `<form class="form" data-form="review" data-id="${e.id}"><input type="hidden" name="expected_version" value="${Number(e.row_version || 1)}"><div class="form inline"><label>Competency rubric<select name="rubric_code">${rubrics.map(rb => `<option value="${esc(rb.code)}">${esc(rb.title)}</option>`).join('')}</select></label><label>Assessment method<select name="method"><option value="practical_challenge">Practical modification challenge</option><option value="lab_assessment">Supervised lab assessment</option><option value="mentor_assessment">Mentor-led technical assessment</option></select></label></div><div class="form inline"><label>Technical understanding (0–4)<select name="technical_understanding">${[0,1,2,3,4].map(n => `<option value="${n}" ${n === 3 ? 'selected' : ''}>${n}</option>`).join('')}</select></label><label>Independent execution (0–4)<select name="independent_execution">${[0,1,2,3,4].map(n => `<option value="${n}" ${n === 3 ? 'selected' : ''}>${n}</option>`).join('')}</select></label></div><div class="form inline"><label>Validation and reasoning (0–4)<select name="validation">${[0,1,2,3,4].map(n => `<option value="${n}" ${n === 3 ? 'selected' : ''}>${n}</option>`).join('')}</select></label><label>Validity window (days, 30–730)<input name="validity_days" type="number" min="30" max="730" value="365" required></label></div><div class="form inline"><label>Assessment outcome<select name="decision"><option value="verified">Verified after actual assessment</option><option value="rejected">Not demonstrated / insufficient evidence</option></select></label><label>Reviewer COI attestation<select name="coi_attestation"><option value="no_known_conflict">No known conflict</option></select></label></div><label>Re-verification requirement note (optional)<input name="reverification_note" maxlength="500" placeholder="e.g. Re-assess after next project cycle or framework upgrade"></label><label>Specific assessor notes / rejection reason (min 12 characters)<textarea name="note" minlength="12" required placeholder="Describe actual questions or tasks completed, observed result and limits"></textarea></label><button class="button" type="submit">Save human-reviewed result</button></form>${coiFormHtml}`;
    const actionBlock = e.status === 'submitted'
      ? reviewFormHtml
      : `<div class="alert ${e.status === 'verified' ? 'good' : ''}"><strong>Reviewed by ${esc(e.verifier_name || 'Reviewer #' + e.verified_by)}</strong> (${esc(e.verification_method || 'n/a')} · Rubric: ${esc(e.rubric_code || 'practical_competency_v1')})${e.verified_at ? `<div class="sub">Reviewed at: ${esc(e.verified_at)}</div>` : ''}<div style="margin-top:6px">${esc(e.review_note || '')}</div>${e.expires_at ? `<div class="sub">Expires: ${esc(e.expires_at)} (${esc(e.validity_days || 365)} days)</div>` : ''}${e.reverification_note ? `<div class="sub">Re-verification: ${esc(e.reverification_note)}</div>` : ''}</div>`;
    const coiChip = e.my_coi_status ? badge(e.my_coi_status) : (e.coi_reassignment_status && e.coi_reassignment_status !== 'unattested' ? badge(e.coi_reassignment_status) : '');
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(e.student_name)} · ${esc(e.kind)}${e.supersedes_evidence_id ? ` · Resubmission of #${e.supersedes_evidence_id}` : ''} · v${Number(e.row_version || 1)}</div><h2>${esc(e.skill)}</h2><p>#${e.id} · ${esc(e.title)}${e.linked_action_count ? ` · Linked to ${e.linked_action_count} action(s)` : ''}</p></div><div class="row" style="gap:6px">${coiChip}${badge(e.status)}</div></div><p>${esc(e.details)}</p>${href ? `<p style="margin-top:6px"><a target="_blank" rel="noopener noreferrer" href="${esc(href)}">Inspect source reference</a></p>` : ''}${atts}<div class="divider"></div>${actionBlock}</section>`;
  }).join('') || empty('No evidence items match the current filter')}</div>`;
}

async function mockReviewsView() {
  const pending = await api('/mocks/pending-reviews');
  return `<div class="page-intro"><p>Provide constructive human feedback on student practice rounds. Feedback never verifies a professional skill or overrides placement eligibility.</p></div><div class="grid cols-equal">${pending.map(m => {
    const myCoiBlocked = ['conflict_declared', 'review_declined', 'reassigned_pending', 'reassigned'].includes(m.my_coi_status || '');
    const assignedElsewhere = m.coi_reassignment_status === 'reassigned' && m.reassigned_to_reviewer_id && Number(m.reassigned_to_reviewer_id) !== Number(me.id);
    const pendingReassign = m.coi_reassignment_status === 'reassigned_pending' || myCoiBlocked || assignedElsewhere;
    const coiChip = m.my_coi_status ? badge(m.my_coi_status) : (m.coi_reassignment_status && m.coi_reassignment_status !== 'unattested' ? badge(m.coi_reassignment_status) : '');
    const bodyHtml = pendingReassign
      ? `<div class="alert">Mock feedback blocked by Reviewer COI state (${esc(m.coi_reassignment_status || m.my_coi_status || 'blocked')}). ${m.reassigned_to_name ? 'Assigned assessor: ' + esc(m.reassigned_to_name) + '.' : 'Awaiting placement officer reassignment.'}</div>`
      : `<form class="form" data-form="mock-review" data-id="${m.id}"><div class="form inline"><label>Readiness rating (1–4, practice only)<select name="readiness_rating">${[1,2,3,4].map(n => `<option value="${n}" ${n === 2 ? 'selected' : ''}>${n}</option>`).join('')}</select></label><label>Reviewer COI attestation<select name="coi_attestation"><option value="no_known_conflict">No known conflict</option></select></label></div><label>Reviewer feedback (minimum 12 chars)<textarea name="feedback" minlength="12" required></textarea></label><button class="button secondary" type="submit">Save practice feedback</button></form><div class="divider"></div><form class="form" data-form="declare-coi"><input type="hidden" name="target_type" value="mock"><input type="hidden" name="target_id" value="${m.id}"><div class="form inline"><label>COI declaration<select name="declaration_status"><option value="conflict_declared">Declare conflict of interest</option><option value="review_declined">Decline review</option></select></label><label>Reason category<select name="conflict_reason_code"><option value="mentor_or_supervisor">Mentor / project supervisor</option><option value="personal_or_family">Personal or family tie</option><option value="department_policy">Department separation policy</option><option value="other_declared">Other declared conflict</option></select></label></div><label>Confidential COI rationale (min 8 chars)<input name="rationale" minlength="8" required placeholder="Explain conflict or recusal reason"></label><button class="button ghost" type="submit">Declare COI / recuse</button></form>`;
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(m.student_name)} · ${esc(m.role)}</div><h2>Mock #${m.id}</h2><p>Aptitude ${m.aptitude_score}/30 · Reasoning ${m.coding_score}/20</p></div><div class="row" style="gap:6px">${coiChip}${badge(m.interview_status)}</div></div><p>Weak topics: ${esc(m.weak_topics.join(', ') || 'None')}</p><div class="divider"></div>${bodyHtml}</section>`;
  }).join('') || empty('No mock reflections awaiting review')}</div>`;
}

async function officerDrives() {
  const jobs = await api('/jobs');
  return `<div class="page-intro"><p>Drive rules are deterministic, versioned and recorded in application snapshots. Closing a drive stops new applications and appeals without deleting existing records.</p></div>
  <div style="margin-bottom:18px">${panel('Create a campus drive', 'T&P officers and college admins own official eligibility rules and application windows', `<form data-form="create-job" class="form"><div class="form inline"><label>Company<input name="company" required placeholder="e.g. Northwind Labs"></label><label>Position<input name="title" required placeholder="e.g. Backend Engineer"></label></div><div class="form inline"><label>Opportunity type<select name="opportunity_kind"><option value="full_time">Full time</option><option value="internship">Internship</option></select></label><label>Location<input name="location" maxlength="120" placeholder="e.g. Bengaluru / Hybrid"></label></div><div class="form inline"><label>Role slug<input name="role_type" required value="backend"></label><label>Drive date<input type="date" name="date_text" required value="2027-02-06"></label></div><div class="form inline"><label>Application open date (optional)<input type="date" name="application_open_date"></label><label>Application close date (optional)<input type="date" name="application_close_date"></label></div><div class="form inline"><label>Minimum CGPA<input name="min_cgpa" type="number" min="0" max="10" step="0.1" value="7.0" required></label><label>Maximum backlogs<input name="max_backlogs" type="number" min="0" max="20" value="0" required></label></div><div class="form inline"><label>Allowed branches (comma separated, optional)<input name="allowed_branches" placeholder="e.g. Computer Engineering"></label><label>Allowed grad years (comma separated, optional)<input name="allowed_graduation_years" placeholder="e.g. 2027, 2028"></label></div><label>Required skills (comma separated)<input name="required_skills" value="Python, SQL" required></label><label>Description (optional)<textarea name="description" maxlength="1000" placeholder="Role scope and expectations"></textarea></label><button type="submit" class="button">Create versioned drive</button></form>`)}</div>
  <div class="grid cols-equal">${jobs.map(j => {
    const lockedRules = j.state === 'closed' || j.state === 'completed';
    const isCompleted = j.state === 'completed';
    const restrictions = [
      j.application_open_date ? `Open: ${j.application_open_date}` : '',
      j.application_close_date ? `Close: ${j.application_close_date}` : '',
      (j.allowed_branches || []).length ? `Branches: ${j.allowed_branches.join(', ')}` : '',
      (j.allowed_graduation_years || []).length ? `Cohort: ${j.allowed_graduation_years.join(', ')}` : '',
    ].filter(Boolean).join(' · ');
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(j.company)} · ${esc((j.opportunity_kind || 'full_time').replace('_', ' '))}</div><h2>${esc(j.title)}</h2><p>${esc(j.date_text)}${j.location ? ' · ' + esc(j.location) : ''} · Rule v${j.rule_version} · State v${Number(j.row_version || 1)}</p>${restrictions ? `<div class="sub">${esc(restrictions)}</div>` : ''}</div>${badge(j.state)}</div>${isCompleted ? `<div class="alert">Completed drives are terminal and cannot be reopened.</div>` : `<form class="form" data-form="job-state" data-id="${j.id}" style="margin-bottom:12px"><input type="hidden" name="expected_version" value="${Number(j.row_version || 1)}"><div class="row"><select name="state" aria-label="Drive status" style="flex:1;border-radius:9px;border:1px solid #344560;background:#0d1728;padding:9px;color:#ebf4ff">${['upcoming','open','closed','completed'].map(s => `<option value="${s}" ${j.state === s ? 'selected' : ''}>${s}</option>`).join('')}</select><button class="button ghost" type="submit">Update status</button></div></form>`}${lockedRules ? `<div class="sub">Eligibility rules are locked on ${esc(j.state)} drives (Min CGPA ${j.min_cgpa}, Max backlogs ${j.max_backlogs}, Skills: ${esc(j.required_skills.join(', '))}).</div>` : `<form class="form" data-form="rules" data-id="${j.id}"><input type="hidden" name="expected_rule_version" value="${Number(j.rule_version || 1)}"><div class="form inline"><label>Minimum CGPA<input name="min_cgpa" type="number" min="0" max="10" step="0.1" value="${j.min_cgpa}" required></label><label>Maximum backlogs<input name="max_backlogs" type="number" min="0" max="20" value="${j.max_backlogs}" required></label></div><label>Required skills, comma separated<input name="required_skills" value="${esc(j.required_skills.join(', '))}" required></label><div class="form inline"><label>Allowed branches (optional)<input name="allowed_branches" value="${esc((j.allowed_branches || []).join(', '))}"></label><label>Allowed grad years (optional)<input name="allowed_graduation_years" value="${esc((j.allowed_graduation_years || []).join(', '))}"></label></div><button class="button secondary" type="submit">Save new rule version</button></form>`}</section>`;
  }).join('')}</div>`;
}

async function officerApplications() {
  const [ov, schedData, offerData, coiData] = await Promise.all([
    api('/officer/applications/overview' + qs(officerAppFilters)),
    api('/schedules'),
    api('/offers'),
    api('/coi/declarations'),
  ]);
  const s = ov.summary || {};
  const drives = ov.drives || [];
  const apps = ov.applications || [];
  const appeals = ov.appeals || [];
  const unverified = ov.unverified_students || [];
  const schedules = schedData.schedules || [];
  const offers = offerData.offers || [];
  const coiDecls = coiData.declarations || [];
  const eligibleReviewers = coiData.eligible_reviewers || [];
  const nextStages = {
    application_submitted: ['officer_screening', 'shortlisted', 'rejected'],
    officer_screening: ['shortlisted', 'assessment', 'rejected'],
    shortlisted: ['assessment', 'interview', 'final_selection', 'rejected'],
    assessment: ['interview', 'final_selection', 'rejected'],
    interview: ['final_selection', 'rejected'],
    final_selection: ['rejected'],
  };
  const historyPanel = selectedStudentHistory ? `<div style="margin-bottom:18px">${panel(`Decision history · ${selectedStudentHistory.student.name}`, 'Immutable eligibility recalculations and criteria changes', (selectedStudentHistory.decisions || []).length ? `<div class="table-wrap"><table><thead><tr><th>Time / Trigger</th><th>Drive</th><th>Change</th><th>Detail</th></tr></thead><tbody>${selectedStudentHistory.decisions.map(d => `<tr><td class="small">${esc(d.created_at)}<div>${badge(d.trigger_event)}</div></td><td>${esc(d.company)} · ${esc(d.job_title)}</td><td>${esc(d.previous_status || 'initial')} → ${badge(d.new_status)}</td><td class="small">${(d.changed_criteria || []).map(ch => `<div><b>${esc(ch.criterion)}</b>: ${esc(ch.from_status || 'none')} → ${esc(ch.to_status)}</div>`).join('')}<div class="sub">${esc(d.application_status_note)}</div></td></tr>`).join('')}</tbody></table></div>` : empty('No eligibility decision history recorded for this student yet'), button('Close history', 'close-student-history', '', 'ghost'))}</div>` : '';
  return `<div class="page-intro"><p>Manage the full placement pipeline: stage transitions with private officer notes, interview/assessment scheduling, official offers, verified placement outcomes, appeals, and academic verification.</p></div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Pending applications', s.pending_applications ?? 0, 'Awaiting officer review')}${metric('Schedules', schedules.filter(x => x.completion_status === 'scheduled' || x.completion_status === 'rescheduled').length, 'Active coordination')}${metric('Offers', offers.length, `${offers.filter(o => o.outcome_status === 'confirmed_placed').length} confirmed placed`)}${metric('Unverified academics', s.unverified_students ?? 0, 'Self-registered students')}</div>
  ${historyPanel}
  <div style="margin-bottom:18px">${panel('Filter applications & appeals', 'Scope oversight by campus drive and application status', `<form class="form" data-form="filter-officer-apps"><div class="form inline"><label>Drive<select name="job_id"><option value="">All drives</option>${drives.map(d => `<option value="${Number(d.id)}" ${String(officerAppFilters.job_id) === String(d.id) ? 'selected' : ''}>${esc(d.company)} · ${esc(d.title)}</option>`).join('')}</select></label><label>Application status<select name="status"><option value="">All statuses</option><option value="pending_officer_review" ${officerAppFilters.status === 'pending_officer_review' ? 'selected' : ''}>Pending review</option><option value="approved" ${officerAppFilters.status === 'approved' ? 'selected' : ''}>Approved</option><option value="rejected" ${officerAppFilters.status === 'rejected' ? 'selected' : ''}>Rejected</option><option value="withdrawn" ${officerAppFilters.status === 'withdrawn' ? 'selected' : ''}>Withdrawn</option></select></label></div><div class="row"><button class="button secondary" type="submit">Apply filters</button>${button('Reset', 'reset-officer-app-filters', '', 'ghost')}</div></form>`)}</div>
  <div class="grid cols-2">${panel('Application Pipeline', 'Stage transitions, private officer notes, scheduling, and offer issuance', apps.map(a => {
    const allowedNext = nextStages[a.pipeline_stage] || [];
    const canSchedule = !['rejected', 'withdrawn', 'offer_declined'].includes(a.pipeline_stage);
    const canOffer = ['shortlisted', 'assessment', 'interview', 'final_selection'].includes(a.pipeline_stage) && !a.offer;
    return `<div class="listitem"><div class="row spread"><div><strong>${esc(a.student_name)}</strong><p>${esc(a.company)} · ${esc(a.title)} · Snapshot v${esc(a.snapshot_rule_version)} (Current v${esc(a.current_rule_version)})</p></div><div class="row" style="gap:6px">${a.eligibility_drift ? badge('eligibility drift') : ''}${badge(a.pipeline_stage || a.status)}${button('History', 'view-student-history', `data-id="${a.user_id}"`, 'ghost')}</div></div>
    ${a.eligibility_drift ? `<div class="alert" style="margin-top:8px"><strong>Live eligibility drift detected:</strong> ${a.drift_reasons.map(esc).join(' · ')}</div>` : ''}
    ${a.internal_notes ? `<div class="sub" style="margin-top:6px"><b>Confidential internal notes (officer-only):</b> ${esc(a.internal_notes)}</div>` : ''}
    ${allowedNext.length ? `<form class="form" style="margin-top:10px" data-form="advance-stage" data-id="${a.id}"><input type="hidden" name="expected_version" value="${Number(a.row_version || 1)}"><div class="form inline"><label>Advance to stage (v${Number(a.row_version || 1)})<select name="to_stage">${allowedNext.map(st => `<option value="${st}">${esc(st.replace('_', ' '))}</option>`).join('')}</select></label><label>Student-visible note (min 6 chars)<input name="student_visible_note" minlength="6" required placeholder="Status update visible to student"></label></div><label>Internal note (confidential, officer-only)<input name="internal_note" maxlength="1000" placeholder="Optional private officer note"></label><button class="button secondary" type="submit">Update pipeline stage</button></form>` : ''}
    ${canSchedule ? `<form class="form" style="margin-top:10px" data-form="create-schedule" data-id="${a.id}"><div class="sub strong">Schedule assessment / interview</div><div class="form inline"><label>Type<select name="stage_type"><option value="assessment">Assessment</option><option value="technical_interview">Technical interview</option><option value="hr_interview">HR interview</option><option value="group_discussion">Group discussion</option></select></label><label>Date & time (UTC ISO)<input name="scheduled_at" required placeholder="2027-02-15T10:00:00Z"></label></div><label>Room or HTTPS meeting link<input name="location_or_link" required placeholder="Lab 302 or https://..."></label><button class="button ghost" type="submit">Create schedule</button></form>` : ''}
    ${canOffer ? `<form class="form" style="margin-top:10px" data-form="issue-offer" data-id="${a.id}"><div class="sub strong">Issue official offer</div><div class="form inline"><label>Issue date<input name="issue_date" type="date" required value="2027-02-20"></label><label>Response deadline<input name="response_deadline" type="date" required value="2027-02-27"></label></div><label>Compensation / offer terms summary (confidential)<input name="compensation_summary" required minlength="4" maxlength="300" placeholder="e.g. INR 8 LPA FTE — synthetic demo offer"></label><button class="button" type="submit">Issue offer</button></form>` : ''}
    </div>`;
  }).join('') || empty('No applications match the current filters'), button('Run expiry sweep', 'run-expiry-sweep', '', 'secondary'))}${panel('Student appeals', 'Reviewing an appeal does not silently change eligibility', appeals.map(a => `<div class="listitem"><div class="row spread"><div><strong>Appeal #${a.id} · ${esc(a.student_name)}</strong><p>${esc(a.company)} · ${esc(a.job_title)} · v${Number(a.row_version || 1)}</p></div>${badge(a.state)}</div><p style="margin-top:8px">${esc(a.reason)}</p>${a.state === 'open' ? `<form data-form="appeal-decision" data-id="${a.id}" class="form" style="margin-top:12px"><input type="hidden" name="expected_version" value="${Number(a.row_version || 1)}"><label>Review status<select name="state"><option value="resolved">Resolved</option><option value="rejected">Rejected</option></select></label><label>Review note<input name="note" minlength="12" required placeholder="Document the appeal outcome"></label><button type="submit" class="button secondary">Record appeal review</button></form>` : `<div class="sub">${esc(a.review_note || 'Reviewed')}</div>`}</div>`).join('') || empty('No appeals'))}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Interview & Assessment Coordination', 'Local scheduling with rescheduling and cancellation history (no paid services)', schedules.length ? schedules.map(sc => `<div class="listitem"><div class="row spread"><div><strong>#${sc.id} · ${esc(sc.student_name)}</strong><p>${esc(sc.company)} · ${esc(sc.stage_type.replace('_', ' '))} · ${esc(sc.scheduled_at)} · v${Number(sc.row_version || 1)}</p></div><div class="row" style="gap:6px">${badge(sc.completion_status)}${badge(sc.notification_status)}</div></div><div class="sub">${esc(sc.location_or_link)}${sc.reschedule_count ? ` · Rescheduled ${sc.reschedule_count}x` : ''}</div>${(sc.completion_status === 'scheduled' || sc.completion_status === 'rescheduled') ? `<form class="form" style="margin-top:8px" data-form="update-schedule" data-id="${sc.id}"><input type="hidden" name="expected_version" value="${Number(sc.row_version || 1)}"><div class="form inline"><label>Action<select name="action"><option value="complete">Mark completed</option><option value="reschedule">Reschedule</option><option value="cancel">Cancel</option></select></label><label>New UTC ISO time (for reschedule)<input name="scheduled_at" placeholder="2027-02-18T11:00:00Z"></label></div><label>Reason / note (min 6 chars for reschedule/cancel)<input name="reason" maxlength="500" placeholder="Reason for update"></label><button class="button ghost" type="submit">Update schedule</button></form>` : ''}</div>`).join('') : empty('No schedules created yet'))}${panel('Offers & Confirmed Placement Outcomes', 'Verify accepted offers to confirm placement outcomes; duplicate confirmed outcomes per type are blocked', offers.length ? offers.map(o => `<div class="listitem"><div class="row spread"><div><strong>#${o.id} · ${esc(o.student_name)}</strong><p>${esc(o.company)} · ${esc(o.job_title)} (${esc(o.opportunity_kind.replace('_', ' '))}) · v${Number(o.row_version || 1)}</p></div><div class="row" style="gap:6px">${badge(o.offer_status)}${badge(o.outcome_status)}</div></div><div class="sub">Deadline: ${esc(o.response_deadline)} · Terms: ${esc(o.compensation_summary)}</div>${o.outcome_status === 'pending_officer_verification' ? `<form class="form" style="margin-top:8px" data-form="verify-offer-outcome" data-id="${o.id}"><input type="hidden" name="expected_version" value="${Number(o.row_version || 1)}"><label>Verification note (min 6 chars)<input name="note" required minlength="6" placeholder="Confirm official offer acceptance record"></label><button class="button" type="submit">Verify confirmed placement</button></form>` : ''}${(o.offer_status !== 'withdrawn_by_officer' && o.offer_status !== 'superseded') ? `<form class="form" style="margin-top:8px" data-form="correct-offer" data-id="${o.id}"><input type="hidden" name="expected_version" value="${Number(o.row_version || 1)}"><div class="form inline"><label>Correction status<select name="new_offer_status"><option value="withdrawn_by_officer">Withdraw by officer</option><option value="superseded">Supersede</option></select></label><label>Correction reason (min 12 chars)<input name="reason" required minlength="12" placeholder="Document auditable correction reason"></label></div><button class="button ghost" type="submit">Record correction</button></form>` : ''}</div>`).join('') : empty('No offers issued yet'))}</div>
  <div style="margin-top:18px">${panel('Reviewer COI & Reassignment Queue', 'Confidential to reviewers, placement officers and college admins; conflicted assessors remain blocked', coiDecls.length ? coiDecls.map(cd => {
    const canReassign = ['conflict_declared', 'review_declined', 'reassigned_pending'].includes(cd.declaration_status);
    const candidatesForReassign = eligibleReviewers.filter(rv => Number(rv.id) !== Number(cd.reviewer_id) && Number(rv.id) !== Number(cd.student_id));
    return `<div class="listitem"><div class="row spread"><div><strong>COI #${cd.id} · ${esc(cd.target_type)} #${cd.target_id}</strong><p>Assessor: ${esc(cd.reviewer_name)} · Student: ${esc(cd.student_name)} · Reason: ${esc(cd.conflict_reason_code)} · v${Number(cd.row_version || 1)}</p></div><div class="row" style="gap:6px">${badge(cd.declaration_status)}</div></div>${cd.rationale ? `<div class="sub">Confidential rationale: ${esc(cd.rationale)}</div>` : ''}${cd.reassigned_to_name ? `<div class="sub">Reassigned to: <b>${esc(cd.reassigned_to_name)}</b> (${esc(cd.decided_at || '')})</div>` : ''}${canReassign && candidatesForReassign.length ? `<form class="form" style="margin-top:8px" data-form="reassign-coi" data-id="${cd.id}"><input type="hidden" name="expected_version" value="${Number(cd.row_version || 1)}"><div class="form inline"><label>Reassign to eligible assessor<select name="reassigned_to_reviewer_id">${candidatesForReassign.map(rv => `<option value="${rv.id}">${esc(rv.name)} (${esc(rv.role)})</option>`).join('')}</select></label><label>Reassignment audit note (min 6 chars)<input name="note" required minlength="6" value="Reassigned after reviewer COI recusal"></label></div><button class="button secondary" type="submit">Reassign assessor</button></form>` : ''}</div>`;
  }).join('') : empty('No reviewer COI declarations recorded yet'))}</div>
  <div style="margin-top:18px">${panel('Students Awaiting Academic Verification', 'Confirm official CGPA and backlog count for self-registered students before eligibility checks can pass', unverified.length ? `<div class="grid cols-equal">${unverified.map(st => `<div class="listitem"><strong>${esc(st.name)}</strong><p>${esc(st.email)} · ${esc(st.branch || 'Branch unset')}</p><form class="form" style="margin-top:10px" data-form="verify-academics" data-id="${st.id}"><label>Official branch<input name="branch" required minlength="2" value="${esc(st.branch || '')}"></label><div class="form inline"><label>Verified CGPA<input name="cgpa" type="number" min="0" max="10" step="0.1" required></label><label>Verified backlogs<input name="backlogs" type="number" min="0" max="20" required value="0"></label></div><label>Verification note (min 6 chars)<input name="note" required minlength="6" placeholder="e.g. Verified against Sem 6 marksheet"></label><button class="button secondary" type="submit">Verify academic standing</button></form></div>`).join('')}</div>` : empty('All active students have college-verified academic records'))}</div>`;
}

async function collegeUsersView() {
  const users = await api('/college/users');
  return `<div class="grid cols-2">${panel('Provision college user', 'Tenant-scoped provisioning (platform_admin blocked)', `<form class="form" data-form="provision-user"><label>Full name<input name="name" required></label><label>Email<input name="email" type="email" required></label><label>Role<select name="role"><option value="student">student</option><option value="reviewer">reviewer</option><option value="officer">officer</option><option value="recruiter">recruiter</option></select></label><label>Branch / department<input name="branch"></label><div class="form inline"><label>CGPA (students)<input name="cgpa" type="number" step="0.1" min="0" max="10" value="0"></label><label>Backlogs (students)<input name="backlogs" type="number" min="0" max="20" value="0"></label></div><label>Initial password (10+ chars, strong)<input name="password" type="password" minlength="10" required></label><button class="button" type="submit">Create user</button></form>`)}${panel('Workspace users', `${users.length} account(s) in this college`, `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Role</th><th>Status</th><th>Action</th></tr></thead><tbody>${users.map(u => `<tr><td class="strong">${esc(u.name)}<div class="sub">${esc(u.email)}</div></td><td>${badge(u.role)}</td><td>${u.erased_at ? badge('erased') : u.is_active ? badge('active') : badge('suspended')}</td><td>${!u.erased_at && u.role !== 'platform_admin' ? button(u.is_active ? 'Deactivate' : 'Activate', 'toggle-user', `data-id="${u.id}" data-active="${u.is_active ? 'false' : 'true'}"`, 'ghost') : '—'}</td></tr>`).join('')}</tbody></table></div>`)}</div>`;
}

async function officerAudit() {
  const [logs, integrity] = await Promise.all([api('/audit'), api('/audit/verify')]);
  return `<div class="page-intro"><p>Per-college, append-only (DB-trigger-enforced), SHA-256 hash-chained event records. Signed checkpoints are exportable off-host; external WORM anchoring remains a governance decision (HO-11).</p></div><div class="alert ${integrity.integrity === 'chain_matches' ? 'good' : ''}">Chain check: ${esc(integrity.integrity)} · ${integrity.events_checked} event(s) inspected · ${esc(integrity.limitation)}</div><div style="margin-top:18px"></div>${panel('Governance activity', 'Last 40 scoped audit events', logs.length ? `<div class="table-wrap"><table><thead><tr><th>Event</th><th>Actor</th><th>Timestamp</th><th>Hash prefix</th><th>Details</th></tr></thead><tbody>${logs.map(l => `<tr><td>${esc(l.action)}</td><td>#${l.actor_id}</td><td>${esc(l.created_at)}</td><td><code>${esc(l.digest.slice(0, 15))}…</code></td><td class="small">${esc(l.payload)}</td></tr>`).join('')}</tbody></table></div>` : empty('No audit events'), button('Download signed audit checkpoint (JSON)', 'export-audit-checkpoint', 'data-scope="tenant"', 'secondary'))}`;
}

async function recruiterOverview() {
  const c = await api('/recruiter/candidates');
  return `<div class="banner"><div><div class="eyebrow">Recruiter access · consent-gated</div><h2>Review evidence-backed competencies, not opaque rankings.</h2><p>Only students who explicitly opt into recruiter sharing are discoverable. There is no automatic candidate ranking.</p>${button('Search consented candidates', 'goto', 'data-target="candidates"', '')}</div><div class="symbol">⌁</div></div><div class="grid stats">${metric('Consented candidates', c.length, 'Current college only')}${metric('Assessed skills', c.reduce((s, p) => s + p.verified_skills.length, 0), 'Human-verified, unexpired')}${metric('Algorithmic ranking', 'Disabled', 'No hidden score')}${metric('Data scope', '1 college', 'Tenant-restricted')}</div>${panel('What a recruiter can inspect', 'No unconsented or unverified personal skill claims', c.map(s => `<div class="listitem"><strong>${esc(s.name)}</strong><p>${esc(s.branch)}</p><div class="row" style="margin-top:9px">${s.verified_skills.length ? s.verified_skills.map(v => badge(v.name)).join('') : badge('no verified claims shared')}</div></div>`).join('') || empty('No students have opted into recruiter discovery yet.'))}`;
}

async function recruiterCandidates() {
  const c = await api('/recruiter/candidates' + qs(recruiterFilters));
  const dossierHtml = selectedDossier ? (() => {
    const pHref = safeHref(selectedDossier.portfolio_url);
    return `<div style="margin-bottom:18px">${panel(`Verified dossier · ${selectedDossier.name}`, 'Consent-gated verified skills only — CGPA, backlogs, email & unverified claims excluded', `<p><b>${esc(selectedDossier.headline || selectedDossier.branch)}</b>${selectedDossier.graduation_year ? ' · Class of ' + esc(selectedDossier.graduation_year) : ''}</p>${selectedDossier.bio ? `<p style="margin-top:8px">${esc(selectedDossier.bio)}</p>` : ''}${pHref ? `<p style="margin-top:8px"><a target="_blank" rel="noopener noreferrer" href="${esc(pHref)}">Open portfolio</a></p>` : ''}<div class="divider"></div><div class="row">${selectedDossier.verified_skills.length ? selectedDossier.verified_skills.map(v => badge(`${v.name} (${(v.verification_methods || []).join('/') || 'verified'})`)).join('') : empty('No unexpired verified skills')}</div><p class="small" style="margin-top:12px">${esc(selectedDossier.disclaimer)}</p>`, button('Close dossier', 'close-dossier', '', 'ghost'))}</div>`;
  })() : '';
  return `<div class="page-intro"><p>Search only consented profiles containing independent reviewer-attested, unexpired competencies. The profile list is college-scoped and deliberately unranked.</p></div>
  <div style="margin-bottom:18px">${panel('Filter consented candidates', 'Requires ALL listed verified skills (comma separated)', `<form class="form" data-form="filter-candidates"><div class="form inline"><label>Verified skills (comma separated)<input name="skill" value="${esc(recruiterFilters.skill)}" placeholder="e.g. Python, SQL"></label><label>Branch<input name="branch" value="${esc(recruiterFilters.branch)}" placeholder="e.g. Computer"></label></div><div class="row"><input name="graduation_year" aria-label="Filter by graduation year" type="number" min="2020" max="2040" value="${esc(recruiterFilters.graduation_year)}" placeholder="Graduation year" style="max-width:180px;border-radius:9px;border:1px solid #344560;background:#0d1728;padding:10px 12px;color:#ebf4ff"><button class="button secondary" type="submit">Apply filters</button>${button('Reset', 'reset-recruiter-filters', '', 'ghost')}</div></form>`)}</div>
  ${dossierHtml}
  <div class="grid cols-equal">${c.map(s => `<section class="panel"><div class="eyebrow">Opt-in verified profile</div><h2>${esc(s.name)}</h2><p>${esc(s.branch)}${s.graduation_year ? ' · ' + esc(s.graduation_year) : ''}${s.headline ? ' · ' + esc(s.headline) : ''}</p><div class="divider"></div><h3>Verified skills</h3><div class="row" style="margin-top:12px">${s.verified_skills.length ? s.verified_skills.map(v => badge(v.name)).join('') : empty('No skills independently assessed yet')}</div><p style="margin-top:14px;font-size:12px">${esc(s.why_matched)}</p><div style="margin-top:12px">${button('View verified dossier', 'open-dossier', `data-id="${s.id}"`, 'secondary')}</div></section>`).join('') || empty('No consented candidates match the current filters.')}</div>`;
}

async function platformOverview() {
  const [data, notifs] = await Promise.all([api('/admin/overview'), api('/notifications')]);
  return `<div class="banner"><div><div class="eyebrow">Platform governance · zero student PII</div><h2>Multi-tenant health and audit integrity.</h2><p>Platform administrators manage college workspaces and retention hygiene without inspecting student profiles or evidence records.</p></div><div class="symbol">◎</div></div><div class="grid stats">${metric('College tenants', data.tenants.length, 'Total registered')}${metric('Active tenants', data.tenants.filter(t => t.status === 'active').length, 'Operational')}${metric('PII exposed', String(data.pii_exposed), 'Aggregates only')}${metric('AI agents', 'Disabled', 'Not implemented')}</div><div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div><div style="margin-top:18px">${panel('Tenant audit summary', 'Per-tenant hash-chain integrity check', `<div class="table-wrap"><table><thead><tr><th>College</th><th>Status</th><th>Users</th><th>Students</th><th>Drives</th><th>Evidence</th><th>Audit</th></tr></thead><tbody>${data.tenants.map(t => `<tr><td class="strong">${esc(t.name)}<div class="sub">${esc(t.slug)}</div></td><td>${badge(t.status)}</td><td>${t.active_users}</td><td>${t.active_students}</td><td>${t.drives}</td><td>${t.evidence_items}</td><td>${badge(t.audit_integrity)} (${t.audit_events})</td></tr>`).join('')}</tbody></table></div>`, button('Run session & orphan retention dry-run', 'retention-dry-run'))}</div>`;
}

async function platformTenants() {
  const tenants = await api('/admin/tenants');
  return `<div class="grid cols-2">${panel('Create college tenant', 'Creates an isolated tenant workspace', `<form class="form" data-form="create-tenant"><label>College name<input name="name" required minlength="3"></label><label>Slug (lowercase alphanumeric/hyphen)<input name="slug" required pattern="[a-z0-9][a-z0-9-]{1,48}[a-z0-9]" placeholder="e.g. cedar-tech"></label><button class="button" type="submit">Create tenant</button></form>`)}${panel('Registered tenants', 'Suspend or reactivate workspaces', `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Slug</th><th>Status</th><th>Action</th></tr></thead><tbody>${tenants.map(t => `<tr><td class="strong">${esc(t.name)}</td><td><code>${esc(t.slug)}</code></td><td>${badge(t.status)}</td><td>${button(t.status === 'active' ? 'Suspend' : 'Activate', 'toggle-tenant', `data-id="${t.id}" data-status="${t.status === 'active' ? 'suspended' : 'active'}"`, 'ghost')}</td></tr>`).join('')}</tbody></table></div>`)}</div>`;
}

async function platformAuditView() {
  const [logs, integrity, secFail] = await Promise.all([api('/admin/audit'), api('/admin/audit/verify'), api('/admin/security-failures?limit=30')]);
  const failures = secFail.items || [];
  return `<div class="page-intro"><p>Dedicated platform governance audit log and isolated security-failure telemetry, strictly separated from college tenant audit tables. Append-only via database triggers.</p></div><div class="alert ${integrity.integrity === 'chain_matches' ? 'good' : ''}">Platform chain check: ${esc(integrity.integrity)} · ${integrity.events_checked} event(s) inspected · ${esc(integrity.limitation)}</div><div style="margin-top:18px"></div>${panel('Platform governance events', 'Last 40 platform events', logs.length ? `<div class="table-wrap"><table><thead><tr><th>Event</th><th>Actor</th><th>Timestamp</th><th>Hash prefix</th><th>Details</th></tr></thead><tbody>${logs.map(l => `<tr><td>${esc(l.action)}</td><td>#${l.actor_id}</td><td>${esc(l.created_at)}</td><td><code>${esc(l.digest.slice(0, 15))}…</code></td><td class="small">${esc(l.payload)}</td></tr>`).join('')}</tbody></table></div>` : empty('No platform events yet'), button('Download signed checkpoint (JSON)', 'export-audit-checkpoint', 'data-scope="platform"', 'secondary'))}<div style="margin-top:18px">${panel('Security failure telemetry (non-PII)', 'Recent rejected logins, CSRF, SSRF, upload, and role checks', failures.length ? `<div class="table-wrap"><table><thead><tr><th>When (UTC)</th><th>Code / HTTP</th><th>Operation</th><th>Detail</th></tr></thead><tbody>${failures.map(f => `<tr><td class="small">${esc(f.created_at)}</td><td>${badge(f.failure_code)} <span class="sub">${esc(f.http_status)}</span></td><td>${esc(f.operation)}</td><td class="small">${esc(f.detail)}</td></tr>`).join('')}</tbody></table></div>` : empty('No security failure events recorded'))}</div>`;
}

async function accountSecurityView() {
  const [sessData, notice] = await Promise.all([api('/auth/sessions'), api('/privacy/notice')]);
  const sessions = sessData.sessions || [];
  return `<div class="page-intro"><p>Manage your password, active sessions across devices, and review SkillGraph data handling & governance boundaries (${esc(notice.notice_version)}).</p></div>
  <div class="grid cols-equal">${panel('Rotate account password', 'Changing your password immediately revokes all other active sessions', `<form class="form" data-form="change-password"><label>Current password<input name="current_password" type="password" autocomplete="current-password" required></label><label>New password (10+ chars, upper, lower, digit, symbol)<input name="new_password" type="password" autocomplete="new-password" minlength="10" required></label><button class="button secondary" type="submit">Update password</button></form><div class="divider"></div>${button('Sign out all devices', 'logout-all', '', 'ghost')}`)}${panel('Privacy & programme locks notice', `Version ${esc(notice.notice_version)} · Legal sign-off: ${esc(notice.legal_signoff_status)}`, `<p>${esc(notice.summary)}</p><div class="row" style="margin-top:12px"><span class="chip orange">AI agents: ${notice.agents_implemented ? 'On' : 'Disabled'}</span><span class="chip orange">A7: ${esc(notice.a7_status)}</span><span class="chip">${esc(notice.minor_dpdp_status)}</span></div>`)}</div>
  <div style="margin-top:18px">${panel('Active & recent sessions', 'Opaque session references only (never exposes token secrets or CSRF)', sessions.length ? `<div class="table-wrap"><table><thead><tr><th>Session ref</th><th>Status</th><th>Issued / Expires (UTC)</th><th>Client IP / Agent</th><th>Action</th></tr></thead><tbody>${sessions.map(s => `<tr><td><code>${esc(s.session_ref)}</code>${s.is_current ? ` ${badge('current')}` : ''}</td><td>${s.active ? badge('active') : badge('revoked')}</td><td class="small">${esc(s.created_at)}<div class="sub">Expires: ${esc(s.expires_at)}</div></td><td class="small">${esc(s.ip_addr || '—')}<div class="sub">${esc(s.user_agent || '—')}</div></td><td>${s.active && !s.is_current ? button('Revoke session', 'revoke-session', `data-ref="${esc(s.session_ref)}"`, 'ghost') : s.is_current ? '<span class="sub">Current session</span>' : '—'}</td></tr>`).join('')}</tbody></table></div>` : empty('No session records'))}</div>`;
}

const screens = {
  student: { overview: studentOverview, profile: studentProfile, gaps: studentGaps, jobs: studentJobs, placement: studentPlacement, mock: studentMock, privacy: studentPrivacy, security: accountSecurityView },
  reviewer: { overview: reviewerOverview, reviews: officerReviews, 'mock-reviews': mockReviewsView, security: accountSecurityView },
  officer: { overview: officerOverview, reviews: officerReviews, 'mock-reviews': mockReviewsView, drives: officerDrives, applications: officerApplications, audit: officerAudit, security: accountSecurityView },
  college_admin: { overview: officerOverview, reviews: officerReviews, 'mock-reviews': mockReviewsView, drives: officerDrives, applications: officerApplications, users: collegeUsersView, audit: officerAudit, security: accountSecurityView },
  recruiter: { overview: recruiterOverview, candidates: recruiterCandidates, security: accountSecurityView },
  platform_admin: { overview: platformOverview, tenants: platformTenants, 'platform-audit': platformAuditView, security: accountSecurityView },
};

async function render() {
  try {
    me = await api('/me');
    if (me.csrf_token) {
      csrfToken = me.csrf_token;
    }
    const fn = (screens[me.role] || {})[view] || screens[me.role].overview;
    root.innerHTML = shell('<div class="muted">Loading college-scoped records…</div>');
    const content = await fn();
    const node = document.getElementById('viewContent');
    if (node) node.innerHTML = content;
  } catch (e) {
    if (String(e.message).includes('session') || String(e.message).includes('sign in')) {
      clearSession();
      return loginPage();
    }
    if (!me) return loginPage();
    root.innerHTML = shell(`<div class="alert error">${esc(e.message)}</div>`);
    notify(e.message, true);
  }
}

function formData(f) { return Object.fromEntries(new FormData(f).entries()); }

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const s = String(reader.result || '');
      resolve(s.includes(',') ? s.split(',', 2)[1] : s);
    };
    reader.onerror = () => reject(new Error('Could not read selected file'));
    reader.readAsDataURL(file);
  });
}

async function submitForm(form) {
  const t = form.dataset.form, d = formData(form), id = Number(form.dataset.id);
  try {
    if (t === 'login') {
      const r = await api('/auth/login', { method: 'POST', body: d });
      csrfToken = r.csrf_token || '';
      view = 'overview';
      notify('Signed in to isolated workspace');
      return render();
    }
    if (t === 'register') {
      d.tenant_id = Number(d.tenant_id);
      await api('/auth/register', { method: 'POST', body: d });
      authMode = 'login';
      notify('Student account registered. You can now sign in.');
      return loginPage();
    }
    if (t === 'update-profile') {
      const payload = {
        roll_number: d.roll_number || '',
        graduation_year: d.graduation_year ? Number(d.graduation_year) : null,
        headline: d.headline || '',
        bio: d.bio || '',
        portfolio_url: d.portfolio_url || '',
        target_roles: (d.target_roles || '').split(',').map(s => s.trim()).filter(Boolean),
      };
      await api('/me/profile', { method: 'PUT', body: payload });
      notify('Profile updated');
      return render();
    }
    if (t === 'filter-jobs') {
      jobFilters = {
        opportunity_kind: d.opportunity_kind || '',
        state: d.state || '',
        skill: (d.skill || '').trim(),
        eligibility_status: d.eligibility_status || '',
      };
      return render();
    }
    if (t === 'filter-officer-apps') {
      officerAppFilters = { job_id: d.job_id || '', status: d.status || '' };
      return render();
    }
    if (t === 'create-learning-action') {
      const payload = {
        skill: d.skill,
        objective: d.objective,
        description: d.description || '',
        status: d.status || 'planned',
        target_date: d.target_date || null,
        job_id: d.job_id ? Number(d.job_id) : null,
      };
      await api('/learning/actions', { method: 'POST', body: payload });
      notify('Learning action created (unverified preparation only)');
      return render();
    }
    if (t === 'update-learning-action') {
      await api(`/learning/actions/${id}`, {
        method: 'PATCH',
        body: {
          status: d.status,
          target_date: d.target_date ?? '',
          completion_notes: d.completion_notes || '',
        },
      });
      notify('Learning action updated');
      return render();
    }
    if (t === 'link-action-evidence') {
      await api(`/learning/actions/${id}/link-evidence`, {
        method: 'POST',
        body: { evidence_id: Number(d.evidence_id) },
      });
      notify('Existing evidence linked to learning action');
      return render();
    }
    if (t === 'submit-action-evidence') {
      const payload = {
        kind: d.kind,
        title: d.title,
        source_url: d.source_url || '',
        details: d.details || '',
        supersedes_evidence_id: d.supersedes_evidence_id ? Number(d.supersedes_evidence_id) : null,
      };
      await api(`/learning/actions/${id}/submit-evidence`, { method: 'POST', body: payload });
      notify('Evidence submitted and linked for human review (not verified)');
      return render();
    }
    if (t === 'verify-academics') {
      d.cgpa = Number(d.cgpa);
      d.backlogs = Number(d.backlogs);
      await api(`/college/students/${id}/verify-academics`, { method: 'POST', body: d });
      notify('Student academic standing verified and audit-logged');
      return render();
    }
    if (t === 'filter-reviews') {
      reviewFilters = { status: d.status || 'submitted', skill: (d.skill || '').trim() };
      return render();
    }
    if (t === 'filter-candidates') {
      recruiterFilters = { skill: (d.skill || '').trim(), branch: (d.branch || '').trim(), graduation_year: (d.graduation_year || '').trim() };
      selectedDossier = null;
      return render();
    }
    if (t === 'job-state') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      await api(`/jobs/${id}/state`, { method: 'PATCH', headers: ev ? { 'If-Match': String(ev) } : {}, body: { state: d.state, expected_version: ev } });
      notify('Drive status updated');
      return render();
    }
    if (t === 'evidence') {
      await api('/evidence', { method: 'POST', body: d });
      notify('Evidence submitted. It is not verified.');
      return render();
    }
    if (t === 'upload-attachment') {
      const file = form.elements.file.files[0];
      if (!file) throw Error('Choose a file first');
      const content_base64 = await fileToBase64(file);
      await api(`/evidence/${id}/attachments`, { method: 'POST', body: { filename: file.name, content_type: file.type, content_base64 } });
      notify('Attachment uploaded and signature-verified');
      return render();
    }
    if (t === 'learning-progress') {
      await api('/learning/progress', { method: 'POST', body: d });
      notify('Learning progress updated');
      return render();
    }
    if (t === 'consent') {
      await api('/consent', { method: 'POST', body: { github_consent: !!form.elements.github_consent.checked, share_with_recruiters: !!form.elements.share_with_recruiters.checked } });
      notify('Consent updated and logged');
      return render();
    }
    if (t === 'change-password') {
      await api('/auth/change-password', { method: 'POST', body: d });
      form.reset();
      notify('Password updated; other sessions revoked');
      return;
    }
    if (t === 'erasure') {
      if (!confirm('Permanently erase your personal data and deactivate this account? This cannot be undone.')) return;
      await api('/me/erasure', { method: 'POST', body: d });
      clearSession();
      notify('Personal data erased and account deactivated');
      return loginPage();
    }
    if (t === 'github') {
      await api('/github/public-repo', { method: 'POST', body: d });
      notify('Public metadata imported as unverified evidence');
      view = 'profile';
      return render();
    }
    if (t === 'review') {
      d.technical_understanding = Number(d.technical_understanding);
      d.independent_execution = Number(d.independent_execution);
      d.validation = Number(d.validation);
      d.validity_days = Number(d.validity_days || 365);
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      if (ev) d.expected_version = ev;
      await api(`/evidence/${id}/review`, { method: 'POST', headers: ev ? { 'If-Match': String(ev) } : {}, body: d });
      notify('Human assessment recorded and eligibility recalculated');
      return render();
    }
    if (t === 'mock-review') {
      d.readiness_rating = Number(d.readiness_rating);
      await api(`/mocks/${id}/review`, { method: 'POST', body: d });
      notify('Practice feedback recorded');
      return render();
    }
    if (t === 'declare-coi') {
      d.target_id = Number(d.target_id);
      await api('/coi/declarations', { method: 'POST', body: d });
      notify('Reviewer COI declaration recorded');
      return render();
    }
    if (t === 'reassign-coi') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      await api(`/coi/declarations/${id}/reassign`, {
        method: 'POST',
        headers: ev ? { 'If-Match': String(ev) } : {},
        body: {
          action: 'reassign',
          reassigned_to_reviewer_id: Number(d.reassigned_to_reviewer_id),
          note: d.note,
          expected_version: ev,
        },
      });
      notify('COI assignment updated and audited');
      return render();
    }
    if (t === 'create-job') {
      d.min_cgpa = Number(d.min_cgpa);
      d.max_backlogs = Number(d.max_backlogs);
      d.required_skills = d.required_skills.split(',').map(s => s.trim()).filter(Boolean);
      d.allowed_branches = (d.allowed_branches || '').split(',').map(s => s.trim()).filter(Boolean);
      d.allowed_graduation_years = (d.allowed_graduation_years || '').split(',').map(s => s.trim()).filter(Boolean).map(Number);
      if (!d.application_open_date) delete d.application_open_date;
      if (!d.application_close_date) delete d.application_close_date;
      await api('/jobs', { method: 'POST', body: d });
      notify('New drive created with rule version 1');
      return render();
    }
    if (t === 'rules') {
      d.min_cgpa = Number(d.min_cgpa);
      d.max_backlogs = Number(d.max_backlogs);
      d.required_skills = d.required_skills.split(',').map(s => s.trim()).filter(Boolean);
      d.allowed_branches = (d.allowed_branches || '').split(',').map(s => s.trim()).filter(Boolean);
      d.allowed_graduation_years = (d.allowed_graduation_years || '').split(',').map(s => s.trim()).filter(Boolean).map(Number);
      const erv = d.expected_rule_version ? Number(d.expected_rule_version) : undefined;
      if (erv) d.expected_rule_version = erv;
      await api(`/jobs/${id}/rules`, { method: 'PUT', headers: erv ? { 'If-Match': String(erv) } : {}, body: d });
      notify('A new eligibility rule version was saved');
      return render();
    }
    if (t === 'advance-stage') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      if (ev) d.expected_version = ev;
      await api(`/applications/${id}/stage`, { method: 'POST', headers: ev ? { 'If-Match': String(ev) } : {}, body: d });
      notify('Application pipeline stage updated');
      return render();
    }
    if (t === 'create-schedule') {
      await api(`/applications/${id}/schedules`, { method: 'POST', body: d });
      notify('Assessment / interview schedule created');
      return render();
    }
    if (t === 'update-schedule') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      const payload = { action: d.action, reason: d.reason || '', ...(ev ? { expected_version: ev } : {}) };
      if (d.scheduled_at) payload.scheduled_at = d.scheduled_at;
      await api(`/schedules/${id}`, { method: 'PATCH', headers: ev ? { 'If-Match': String(ev) } : {}, body: payload });
      notify('Schedule updated');
      return render();
    }
    if (t === 'issue-offer') {
      await api(`/applications/${id}/offer`, { method: 'POST', body: d });
      notify('Official offer issued (awaiting student response)');
      return render();
    }
    if (t === 'respond-offer') {
      if (!confirm(`Confirm your decision to ${d.decision} this official offer? This action cannot be undone.`)) return;
      await api(`/offers/${id}/respond`, { method: 'POST', body: d });
      notify(`Offer response recorded (${d.decision})`);
      return render();
    }
    if (t === 'verify-offer-outcome') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      if (ev) d.expected_version = ev;
      await api(`/offers/${id}/verify-outcome`, { method: 'POST', headers: ev ? { 'If-Match': String(ev) } : {}, body: d });
      notify('Placement outcome verified as confirmed placed');
      return render();
    }
    if (t === 'correct-offer') {
      if (!confirm(`Record auditable offer correction (${d.new_offer_status})? This cancels any confirmed placement outcome.`)) return;
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      if (ev) d.expected_version = ev;
      await api(`/offers/${id}/correct`, { method: 'POST', headers: ev ? { 'If-Match': String(ev) } : {}, body: d });
      notify('Auditable offer correction recorded');
      return render();
    }
    if (t === 'appeal-decision') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      if (ev) d.expected_version = ev;
      await api(`/appeals/${id}/decision`, { method: 'POST', headers: ev ? { 'If-Match': String(ev) } : {}, body: d });
      notify('Appeal review recorded; it does not override eligibility');
      return render();
    }
    if (t === 'provision-user') {
      d.cgpa = Number(d.cgpa || 0);
      d.backlogs = Number(d.backlogs || 0);
      await api('/college/users', { method: 'POST', body: d });
      notify('College user provisioned');
      return render();
    }
    if (t === 'create-tenant') {
      await api('/admin/tenants', { method: 'POST', body: d });
      notify('College tenant created');
      return render();
    }
    if (t === 'set-mock-role') {
      mockRole = d.mock_role || 'backend';
      quizPage = 0;
      quizAnswers = {};
      quizQuestions = [];
      notify(`Loaded ${mockRole} practice track`);
      return render();
    }
    if (t === 'mock') {
      const result = await api('/mock/submit', { method: 'POST', body: { role: d.role, answers: quizAnswers, interview_reflection: d.interview_reflection } });
      notify('Practice report saved');
      quizPage = 0; quizAnswers = {}; quizQuestions = [];
      await render();
      const r = document.getElementById('mock-result');
      if (r) r.innerHTML = `<div class="alert good">Practice report #${result.id}: Aptitude ${result.aptitude_score}/30; reasoning ${result.coding_score}/20. This is not a verified professional skill.</div>`;
      return;
    }
  } catch (e) { notify(e.message, true); }
}

root.addEventListener('submit', e => {
  const f = e.target.closest('form[data-form]');
  if (f) { e.preventDefault(); submitForm(f); }
});
root.addEventListener('change', e => {
  if (e.target.matches('[data-answer]')) quizAnswers[e.target.dataset.answer] = e.target.value;
});
root.addEventListener('click', async e => {
  const n = e.target.closest('button[data-nav]');
  if (n) { view = n.dataset.nav; quizPage = 0; return render(); }
  const b = e.target.closest('button[data-action]');
  if (!b) return;
  const act = b.dataset.action;
  try {
    if (act === 'auth-mode-register') { authMode = 'register'; return loginPage(); }
    if (act === 'auth-mode-login') { authMode = 'login'; return loginPage(); }
    if (act === 'pick-account') {
      root.querySelector('input[name="email"]').value = b.dataset.email;
      root.querySelector('input[name="password"]').value = 'DemoPass123!';
      notify('Demo account selected. Click Enter dashboard.');
      return;
    }
    if (act === 'logout') {
      await api('/auth/logout', { method: 'POST' }).catch(() => {});
      clearSession();
      return loginPage();
    }
    if (act === 'logout-all') {
      await api('/auth/logout-all', { method: 'POST' });
      clearSession();
      notify('All sessions revoked');
      return loginPage();
    }
    if (act === 'export-data') {
      const data = await api('/me/data-export');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = 'skillgraph-my-data.json'; a.click();
      URL.revokeObjectURL(url);
      notify('Personal data export downloaded');
      return;
    }
    if (act === 'download-att') {
      const res = await api(`/evidence/${b.dataset.eid}/attachments/${b.dataset.aid}`, { raw: true });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = b.dataset.name || 'attachment'; a.click();
      URL.revokeObjectURL(url);
      return;
    }
    if (act === 'toggle-user') {
      await api(`/college/users/${b.dataset.id}`, { method: 'PATCH', body: { is_active: b.dataset.active === 'true' } });
      notify('User status updated');
      return render();
    }
    if (act === 'toggle-tenant') {
      await api(`/admin/tenants/${b.dataset.id}`, { method: 'PATCH', body: { status: b.dataset.status } });
      notify('Tenant status updated');
      return render();
    }
    if (act === 'retention-dry-run') {
      const r = await api('/admin/retention/run', { method: 'POST', body: { dry_run: true } });
      notify(`Retention dry-run: ${r.eligible_expired_sessions} session(s), ${r.orphaned_upload_files} orphaned upload(s)`);
      return;
    }
    if (act === 'revoke-session') {
      await api(`/auth/sessions/${b.dataset.ref}`, { method: 'DELETE' });
      notify('Session revoked');
      return render();
    }
    if (act === 'run-expiry-sweep') {
      const res = await api('/officer/expiry-sweep', { method: 'POST' });
      notify(`Expiry sweep complete: ${res.students_swept} student(s) updated, ${res.decisions_recorded} decision(s) recorded`);
      return render();
    }
    if (act === 'export-audit-checkpoint') {
      const ep = b.dataset.scope === 'platform' ? '/admin/audit/checkpoint' : '/audit/checkpoint';
      const cp = await api(ep);
      const blob = new Blob([JSON.stringify(cp, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `skillgraph-audit-checkpoint-${cp.scope}.json`; a.click();
      URL.revokeObjectURL(url);
      notify(`Signed audit checkpoint downloaded (Merkle root ${cp.merkle_root_sha256.slice(0, 12)}…)`);
      return;
    }
    if (act === 'goto') { view = b.dataset.target; return render(); }
    if (act === 'resume-print') {
      const p = await api('/me/profile');
      const items = p.skills.filter(x => x.state === 'verified');
      const otherItems = p.skills.filter(x => x.state !== 'verified');
      const w = window.open('', '_blank', 'noopener');
      if (!w) throw Error('Please allow pop-ups to open the printable resume');
      const doc = w.document;
      doc.open();
      doc.write('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SkillGraph Resume</title></head><body></body></html>');
      doc.close();
      const styleEl = doc.createElement('style');
      styleEl.textContent = 'body{font-family:Arial,sans-serif;color:#1c2c40;max-width:820px;margin:36px auto;padding:20px;line-height:1.6}h1{font-size:30px;margin-bottom:4px}h2{font-size:17px;border-bottom:1px solid #dae1eb;margin-top:25px;padding-bottom:6px}p{color:#41536b}.note{padding:12px;background:#f0f5f7}li{margin-bottom:10px}';
      doc.head.appendChild(styleEl);
      doc.title = `${me.name} · SkillGraph Resume`;
      const addEl = (tag, txt, cls) => {
        const el = doc.createElement(tag);
        if (cls) el.className = cls;
        if (txt !== undefined) el.textContent = txt;
        doc.body.appendChild(el);
        return el;
      };
      addEl('h1', me.name);
      addEl('p', `${me.branch} · ${me.tenant_name}`);
      addEl('h2', 'Verified competencies');
      if (items.length) {
        const ul = addEl('ul');
        for (const x of items) {
          const li = doc.createElement('li');
          const bld = doc.createElement('b');
          bld.textContent = x.name;
          li.appendChild(bld);
          li.appendChild(doc.createTextNode(` — reviewer-attested skill (${x.domain || 'General'}), supported by evidence #${x.evidence_ids.map(Number).join(', #')}`));
          ul.appendChild(li);
        }
      } else {
        addEl('p', 'No independently assessed skills recorded yet.');
      }
      addEl('h2', 'Declared or submitted competencies');
      const ul2 = addEl('ul');
      for (const x of otherItems) {
        const li = doc.createElement('li');
        li.textContent = `${x.name} (${x.domain || 'General'}) — ${x.state}`;
        ul2.appendChild(li);
      }
      addEl('p', 'Generated SkillGraph profile. Assessment does not prove historical authorship.', 'note');
      w.focus();
      return;
    }
    if (act === 'quiz-prev') { quizPage = Math.max(0, quizPage - 1); return render(); }
    if (act === 'quiz-next') { quizPage = Math.min(6, quizPage + 1); return render(); }
    if (act === 'withdraw-evidence') {
      if (!confirm('Withdraw this unreviewed evidence submission and delete its attachments?')) return;
      await api(`/evidence/${b.dataset.id}`, { method: 'DELETE' });
      notify('Unreviewed evidence withdrawn');
      return render();
    }
    if (act === 'withdraw-app') {
      if (!confirm('Withdraw this pending placement application? Open schedules for it will be cancelled.')) return;
      await api(`/applications/${b.dataset.id}/withdraw`, { method: 'POST' });
      notify('Pending application withdrawn');
      return render();
    }
    if (act === 'reset-job-filters') { jobFilters = { opportunity_kind: '', state: '', skill: '', eligibility_status: '' }; return render(); }
    if (act === 'reset-officer-app-filters') { officerAppFilters = { job_id: '', status: '' }; return render(); }
    if (act === 'recalculate-eligibility') {
      const res = await api('/me/eligibility/recalculate', { method: 'POST', body: {} });
      notify(`Eligibility recalculated (${res.decisions.length} drive(s) updated; trigger: ${res.trigger_event})`);
      return render();
    }
    if (act === 'view-student-history') {
      selectedStudentHistory = await api(`/officer/students/${b.dataset.id}/decision-history`);
      return render();
    }
    if (act === 'close-student-history') { selectedStudentHistory = null; return render(); }
    if (act === 'acknowledge-schedule') {
      await api(`/schedules/${b.dataset.id}/acknowledge`, { method: 'POST' });
      notify('Schedule acknowledged');
      return render();
    }
    if (act === 'reset-review-filters') { reviewFilters = { status: 'submitted', skill: '' }; return render(); }
    if (act === 'reset-recruiter-filters') { recruiterFilters = { skill: '', branch: '', graduation_year: '' }; selectedDossier = null; return render(); }
    if (act === 'open-dossier') {
      selectedDossier = await api(`/recruiter/candidates/${b.dataset.id}`);
      return render();
    }
    if (act === 'close-dossier') { selectedDossier = null; return render(); }
    if (act === 'apply') {
      const out = await api(`/jobs/${b.dataset.id}/apply`, { method: 'POST' });
      if (out.status === 'not_eligible') {
        notify(out.decision.reasons.join(' · '), true);
      } else if (out.reapplied) {
        notify('Withdrawn application re-submitted to officer review');
      } else if (out.existing) {
        notify(`Application already recorded with status: ${out.status}`);
      } else {
        notify('Application sent to officer review');
      }
      return render();
    }
    if (act === 'appeal') {
      const reason = prompt('Explain what you believe should be reviewed. This will not automatically override the rules.');
      if (!reason) return;
      if (reason.trim().length < 12) throw Error('Give at least 12 characters explaining your appeal');
      const out = await api(`/jobs/${b.dataset.id}/appeal`, { method: 'POST', body: { reason } });
      notify('Appeal #' + out.appeal_id + ' submitted for human review');
      return render();
    }
  } catch (err) { notify(err.message, true); }
});

render();
