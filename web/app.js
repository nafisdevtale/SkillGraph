/* SkillGraph | Human-reviewed, tenant-scoped proof-to-opportunity frontend. AI agents: disabled/not implemented. */
const root = document.getElementById('root');
const toastBox = document.getElementById('toast');
let csrfToken = '';
let me = null, view = 'overview', authMode = 'login', quizPage = 0, quizAnswers = {}, quizQuestions = [], mockRole = 'backend';
let jobFilters = { opportunity_kind: '', state: '', skill: '', eligibility_status: '' };
let reviewFilters = { status: 'submitted', skill: '', kind: '', assigned_to_me: '' };
let recruiterFilters = { skill: '', branch: '', graduation_year: '' };
let officerAppFilters = { job_id: '', status: '' };
let reportFilters = { branch: '', graduation_year: '', job_id: '', skill_category: '', evidence_status: '' };
let selectedDossier = null;
let selectedStudentHistory = null;
let selectedMentorStudent = null;
let selectedDriveRoster = null;
let shouldFocusMain = false;

const newIdemKey = () => (globalThis.crypto && crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`);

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
  if (res.status === 401 && path !== '/auth/login' && !opts.ignoreAuthRedirect) {
    const hadSession = Boolean(me || csrfToken);
    clearSession();
    if (hadSession) {
      notify('Session expired or revoked. Please sign in again.', true);
      loginPage();
    }
    throw Error(typeof data.detail === 'string' ? data.detail : 'Please sign in');
  }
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
  reviewFilters = { status: 'submitted', skill: '', kind: '', assigned_to_me: '' };
  recruiterFilters = { skill: '', branch: '', graduation_year: '' };
  officerAppFilters = { job_id: '', status: '' };
  reportFilters = { branch: '', graduation_year: '', job_id: '', skill_category: '', evidence_status: '' };
  selectedStudentHistory = null;
  selectedMentorStudent = null;
  selectedDriveRoster = null;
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

function renderReadinessPanel(rd, title = 'Structured Student Readiness Intelligence') {
  if (!rd || !rd.indicators) return empty('Readiness indicators unavailable');
  const ind = rd.indicators;
  const items = [
    ['Profile completeness', `${ind.profile_completeness?.completed_items ?? 0}/${ind.profile_completeness?.total_items ?? 0}`, ind.profile_completeness?.supporting_facts || ''],
    ['Evidence coverage', `${ind.evidence_coverage?.skills_with_evidence ?? 0}/${ind.evidence_coverage?.total_claimed_skills ?? 0} skills`, `${ind.evidence_coverage?.total_evidence_items ?? 0} artifact(s) submitted`],
    ['Verified skill coverage', `${ind.verified_skill_coverage?.verified_count ?? 0}/${ind.verified_skill_coverage?.total_claimed_skills ?? 0} skills`, `${ind.verified_skill_coverage?.expiring_soon_count ?? 0} expiring soon · ${ind.verified_skill_coverage?.expired_count ?? 0} expired`],
    ['Pending evidence', `${ind.pending_evidence?.count ?? 0}`, 'Awaiting independent human review'],
    ['Selected-drive skill gaps', `${ind.skill_gaps_against_selected_drives?.supported_unique_skills ?? 0}/${ind.skill_gaps_against_selected_drives?.required_unique_skills ?? 0} met`, `${ind.skill_gaps_against_selected_drives?.unresolved_requirements_count ?? 0} unresolved CONF-14 · ${ind.skill_gaps_against_selected_drives?.missing_information_count ?? 0} missing info`],
    ['Learning progress', `${ind.learning_progress?.total_actions ?? 0} actions`, `${ind.learning_progress?.completed_unverified ?? 0} completed (unverified) · ${ind.learning_progress?.evidence_submitted ?? 0} evidenced`],
    ['Active applications', `${ind.active_placement_applications?.active_count ?? 0}`, `${ind.active_placement_applications?.total_count ?? 0} total recorded`],
    ['Interview progress', `${ind.interview_progress?.upcoming ?? 0} upcoming`, `${ind.interview_progress?.completed ?? 0} completed · ${ind.interview_progress?.acknowledged ?? 0} acknowledged`],
    ['Offer status', `${ind.offer_status?.confirmed_placed ?? 0} confirmed`, `${ind.offer_status?.awaiting_response ?? 0} awaiting response · ${ind.offer_status?.accepted ?? 0} accepted`],
  ];
  return panel(
    title,
    'No composite percentage — structured, evidence-backed indicators only (engine ' + esc(rd.engine_version || 'det-intel-v1.0') + ')',
    `<div class="readiness-grid">${items.map(([lbl, val, detail]) => `<div class="readiness-card"><div class="r-label">${esc(lbl)}</div><div class="r-val">${esc(val)}</div><div class="sub">${esc(detail)}</div></div>`).join('')}</div><p class="small" style="margin-top:10px">${esc(rd.disclaimer || '')}</p>`
  );
}

function renderSkillGraphPanel(graph, title = 'Verified Skill Graph & Provenance') {
  if (!graph) return empty('Skill graph unavailable');
  const chains = graph.provenance_chains || [];
  const s = graph.summary || {};
  const stageLabels = [['claimed', '1. Claimed'], ['evidence_submitted', '2. Evidence'], ['evidence_reviewed', '3. Reviewed'], ['evidence_approved', '4. Approved'], ['verified_skill', '5. Verified']];
  const body = chains.length
    ? `<div class="row" style="margin-bottom:12px"><span class="chip">Domains: ${s.domains ?? 0}</span><span class="chip green">Verified: ${s.verified ?? 0}</span><span class="chip">Evidence-linked: ${s.evidence_linked ?? 0}</span><span class="chip">Claimed: ${s.claimed ?? 0}</span><span class="chip orange">Expired: ${s.expired ?? 0}</span><span class="chip orange">Expiring soon: ${s.expiring_soon ?? 0}</span><span class="chip">Experiences: ${s.experiences_linked ?? 0}</span><span class="chip">Actions: ${s.learning_actions_linked ?? 0}</span></div>
    <div class="skill-graph">${(graph.domains || []).map(dm => {
      const dmChains = chains.filter(ch => ch.domain === dm.domain);
      return `<div class="sg-domain"><div class="sg-domain-head"><strong>${esc(dm.domain)}</strong><span class="small">${dmChains.length} skill(s)</span></div>
      <div class="sg-nodes">${dmChains.map(ch => {
        const fs = ch.five_stage_status || {};
        const freshTag = ch.freshness_status && ch.freshness_status !== 'not_applicable' ? badge(ch.freshness_status) : '';
        const relSkills = (ch.taxonomy_related_skills || []).map(rs => rs.skill).join(', ');
        return `<div class="sg-node ${esc(ch.state)}"><div class="row spread"><strong>${esc(ch.skill)}</strong><div class="row" style="gap:6px">${freshTag}${badge(ch.state)}</div></div><p class="small" style="margin-top:6px">${esc(ch.state_explanation)}</p>
        <div class="stage-steps">${stageLabels.map(([k, lbl]) => `<span class="stage-step ${fs[k] ? 'done' : ''}">${fs[k] ? '✓ ' : ''}${lbl}</span>`).join('')}</div>
        <div class="sub" style="margin-top:6px">Sufficiency: <b>${esc(String(ch.sufficiency_indicator || '').replace(/_/g, ' '))}</b>${ch.days_until_expiry != null ? ` · Days until expiry: ${esc(ch.days_until_expiry)}` : ''}</div>
        <div class="sg-chain">${(ch.evidence_chain || []).map(ev => `<div class="small">#${ev.evidence_id} ${esc(ev.title)} (${esc(ev.kind)}) ${badge(ev.status)}${ev.verifier_name ? ` · Reviewer: ${esc(ev.verifier_name)}` : ''}${ev.supersedes_evidence_id ? ` · supersedes #${ev.supersedes_evidence_id}` : ''}</div>`).join('') || '<div class="small">No evidence linked yet</div>'}</div>
        ${(ch.experience_refs || []).length ? `<div class="sub" style="margin-top:6px">Experiences (self-reported): ${ch.experience_refs.map(er => esc(er.title)).join(', ')}</div>` : ''}
        ${(ch.learning_action_refs || []).length ? `<div class="sub" style="margin-top:4px">Learning actions (prep only): ${ch.learning_action_refs.map(ar => `#${ar.action_id} ${esc(ar.status)}`).join(', ')}</div>` : ''}
        ${relSkills ? `<div class="sub" style="margin-top:4px">Related taxonomy skills (informational, not equivalent): ${esc(relSkills)}</div>` : ''}
        ${(ch.required_by_drives || []).length ? `<div class="sub" style="margin-top:6px">Required by: ${ch.required_by_drives.map(d => `${esc(d.company)} (${esc(d.title)})`).join(', ')}</div>` : ''}</div>`;
      }).join('')}</div></div>`;
    }).join('')}</div><p class="small" style="margin-top:12px">${esc(graph.disclaimer || '')} Engine: <code>${esc(graph.engine_version || 'det-intel-v1.0')}</code></p>`
    : empty('No skills recorded in this graph yet.');
  return panel(title, 'Deterministic graph: Domains → Skills → Evidence → Reviewers → Experiences/Actions → Drives', body);
}

function navItems() {
  if (me.role === 'student') {
    return [['overview', '◈', 'Overview'], ['profile', '◇', 'Skill passport'], ['gaps', '◎', 'Skill-gap closure'], ['jobs', '⌁', 'Opportunities'], ['placement', '▣', 'Placement hub'], ['engines', '⬡', 'Engines & RISE'], ['ai-gov', '⊘', 'AI governance'], ['mock', '▤', 'Practice rounds'], ['privacy', '◎', 'Consent & privacy'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'reviewer') {
    return [['overview', '◈', 'Overview'], ['students', '⊞', 'Students & mentoring'], ['reviews', '◇', 'Evidence reviews'], ['engines', '⬡', 'Engines & RISE'], ['ai-gov', '⊘', 'AI governance'], ['mock-reviews', '▤', 'Mock reflections'], ['reports', '◫', 'Reports'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'college_admin') {
    return [['overview', '◈', 'Overview'], ['students', '⊞', 'Students & mentoring'], ['reviews', '◇', 'Evidence reviews'], ['engines', '⬡', 'Engines & RISE'], ['ai-gov', '⊘', 'AI governance'], ['mock-reviews', '▤', 'Mock reflections'], ['drives', '▣', 'Drives & rules'], ['applications', '⌁', 'Applications & appeals'], ['reports', '◫', 'Reports'], ['users', '⊞', 'College users'], ['audit', '◎', 'Governance'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'officer') {
    return [['overview', '◈', 'Overview'], ['students', '⊞', 'Students & mentoring'], ['reviews', '◇', 'Evidence reviews'], ['engines', '⬡', 'Engines & RISE'], ['ai-gov', '⊘', 'AI governance'], ['mock-reviews', '▤', 'Mock reflections'], ['drives', '▣', 'Drives & rules'], ['applications', '⌁', 'Applications & appeals'], ['reports', '◫', 'Reports'], ['audit', '◎', 'Governance'], ['security', '⛨', 'Account & security']];
  }
  if (me.role === 'platform_admin') {
    return [['overview', '◈', 'Platform overview'], ['tenants', '▣', 'College tenants'], ['platform-audit', '◎', 'Platform audit'], ['security', '⛨', 'Account & security']];
  }
  return [['overview', '◈', 'Overview'], ['candidates', '◇', 'Verified candidates'], ['security', '⛨', 'Account & security']];
}

function shell(content) {
  const names = {
    overview: 'Overview', profile: 'Skill passport', gaps: 'Skill-gap closure', jobs: 'Career opportunities', placement: 'Placement hub',
    mock: 'Practice assessment', privacy: 'Privacy controls', security: 'Account & security', students: 'Students & mentoring', reviews: 'Evidence verification',
    'mock-reviews': 'Mock reflection reviews', drives: 'Campus drives', reports: 'Institutional reports',
    applications: 'Applications and appeals', users: 'College user provisioning',
    engines: 'Four Engines & RISE Exchange', 'ai-gov': 'AI Governance & Local Runtime',
    audit: 'Governance audit', candidates: 'Candidate discovery', tenants: 'College tenants', 'platform-audit': 'Platform audit log',
  };
  return `<div class="layout"><a class="skip-link" href="#main-content">Skip to main content</a><aside class="sidebar"><div class="brand"><div class="logo" aria-hidden="true">S</div><div>SkillGraph<span class="brand-sub">PROOF → OPPORTUNITY</span></div></div><nav class="nav" aria-label="Workspace navigation">${navItems().map(([id, i, t]) => `<button type="button" data-nav="${id}" class="${view === id ? 'active' : ''}" ${view === id ? 'aria-current="page"' : ''}><span aria-hidden="true">${i}</span>${esc(t)}</button>`).join('')}</nav><div class="side-footer"><b>${esc(me.tenant_name)}</b><div>${esc(me.name)} · ${esc(me.role)}</div><div class="muted">Isolated college workspace</div><div class="divider"></div><b>AI Status</b><div class="muted">Contracts ready; inference &amp; autonomous agents disabled</div></div></aside><main id="main-content" class="main" tabindex="-1"><header class="topbar"><div><div class="eyebrow">SkillGraph / ${esc(me.role)} workspace</div><h1>${esc(names[view] || 'Overview')}</h1><div class="mobile-identity">${esc(me.name)} · ${esc(me.role)} · ${esc(me.tenant_name)}</div></div><div class="top-actions"><span class="chip green">● Human-reviewed proof</span><span class="chip">${esc(me.tenant_name)}</span>${button('Sign out', 'logout', '', 'ghost')}</div></header><div id="viewContent">${content}</div><div class="footer-note">SkillGraph human-reviewed workflow · No autonomous AI decisions or unverified skill certifications. Paid external AI APIs: none.</div></main></div>`;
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
    : `<form class="form" data-form="login"><label>Email<input name="email" type="email" autocomplete="username" required value="${demo ? 'rahul@northstar.demo' : ''}"></label><label>Password<input name="password" type="password" autocomplete="current-password" required value="${demo ? 'DemoPass123!' : ''}"></label><button type="submit" class="button">Enter dashboard →</button></form>${tenants.length ? `<div class="row spread" style="margin-top:12px">${button('Register as student', 'auth-mode-register', '', 'ghost')}</div>` : ''}`
  }
  ${demo && !isReg ? `<div class="divider"></div><div class="row spread"><h3>Switch perspectives</h3><span class="muted small">Local demo accounts</span></div><div class="stack" style="gap:8px;margin-top:13px">${demo.users.map(u => `<button type="button" class="account" data-action="pick-account" data-email="${esc(u.email)}"><span>${esc(u.role)} · ${esc(u.tenant)}</span><small>${esc(u.email)}</small></button>`).join('')}</div><div class="divider"></div><div class="disclaimer">Demo accounts are disabled in production mode. Never enter real student data or production credentials in a local demo.</div>` : `<div class="divider"></div><div class="disclaimer">Protected by session revocation, CSRF validation, rate limiting, and tenant isolation.</div>`}
  </div></div></div>`;
}

async function studentOverview() {
  const [p, jobs, mocks, applications, notifs, readiness] = await Promise.all([api('/me/profile'), api('/jobs'), api('/mock/history'), api('/applications'), api('/notifications'), api('/me/readiness')]);
  const verified = p.skills.filter(x => x.state === 'verified').length;
  const pending = p.evidence.filter(x => x.status === 'submitted').length;
  let body = `<div class="banner"><div><div class="eyebrow">Your evidence to opportunity journey</div><h2>Build skills that can be independently demonstrated.</h2><p>Claimed skills are not verified automatically. Add evidence, attach supporting files, seek a reviewer's practical assessment, then compare your verified profile against versioned job requirements.</p><div style="margin-top:16px">${button('View skill passport', 'goto', 'data-target="profile"', '')}</div></div><div class="symbol">◈</div></div>`;
  body += `<div class="grid stats">${metric('Skill claims', p.skills.length, 'All declared competencies')}${metric('Verified skills', verified, 'Assessed and unexpired')}${metric('Evidence to review', pending, 'Awaiting authorised evaluator')}${metric('Practice reports', mocks.length, 'Educational practice only')}</div>`;
  body += `<div style="margin-top:18px">${renderReadinessPanel(readiness, 'My Structured Readiness Intelligence')}</div>`;
  body += `<div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div>`;
  body += `<div class="grid cols-2" style="margin-top:18px">${panel('My competency states', 'Evidence does not equal independent verification', p.skills.length ? `<div class="table-wrap"><table><thead><tr><th>Competency</th><th>State</th><th>Evidence</th></tr></thead><tbody>${p.skills.map(s => `<tr><td class="strong">${esc(s.name)}</td><td>${badge(s.state)}</td><td>${s.evidence_ids.length} item(s)</td></tr>`).join('')}</tbody></table></div>` : empty('No skill claims yet'), button('Manage proof', 'goto', 'data-target="profile"'))}${panel('Upcoming opportunities', 'Live rules, explicit reasoning, no secret matching score', jobs.map(j => `<div class="listitem"><strong>${esc(j.title)}</strong><p>${esc(j.company)} · ${esc(j.date_text)} · Rule v${j.rule_version}</p><div class="row" style="margin-top:10px">${j.required_skills.map(s => badge(s)).join('')}</div></div>`).join('') || empty('No drives'), button('Check eligibility', 'goto', 'data-target="jobs"'))}</div>`;
  body += `<div class="grid cols-equal" style="margin-top:18px">${panel('Placement workflow', 'Decisions remain reviewable', `<div class="stack">${applications.length ? applications.slice(0, 4).map(a => `<div class="row spread"><div><b>${esc(a.title)}</b><p>${esc(a.company)}</p></div>${badge(a.status)}</div>`).join('') : empty('No applications yet')}</div>`)}${panel('Recommended next action', 'Proof-first progression', pending ? `<div class="alert">You have ${pending} submitted evidence item(s). A reviewer can assess them using a scored practical rubric before any skill becomes verified.</div>` : verified ? `<div class="alert good">You have verified competency evidence. Compare it against a target job and submit an application if rules are satisfied.</div>` : `<div class="alert">Choose a skill and attach project or lab evidence. A file or repository alone does not establish authorship or competence.</div>`)}</div>`;
  return body;
}

async function studentProfile() {
  const [p, tax, graph, expData, sp] = await Promise.all([
    api('/me/profile'),
    api('/skills/taxonomy'),
    api('/me/skill-graph'),
    api('/me/experiences'),
    api('/me/skill-profile'),
  ]);
  const d = p.profile_details || {};
  const st = p.student || {};
  const exps = expData.experiences || [];
  const resubNeeded = sp.evidence_requiring_resubmission || [];
  const projBacked = sp.project_backed_skills || [];
  const expBacked = sp.experience_backed_skills || [];
  const devHist = sp.skill_development_history || [];
  const domainsList = (tax.domains || []).join(', ');
  const taxSkills = (tax.skills || []).map(x => `<option value="${esc(x.skill)}">${esc(x.domain)}</option>`).join('');
  const resubmittableEv = (p.evidence || []).filter(ev => ev.status === 'rejected' || (ev.status === 'verified' && ev.expires_at && ev.expires_at <= new Date().toISOString()));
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
  <div style="margin-top:18px">${panel('Profile & academic standing', 'College-verified CGPA/backlogs are read-only; edit your career profile below', `<div class="row" style="margin-bottom:14px"><span class="chip">Branch: ${esc(st.branch || '—')}</span>${academicBadges}</div><form class="form" data-form="update-profile"><div class="form inline"><label>Roll number<input name="roll_number" maxlength="40" value="${esc(d.roll_number || '')}" placeholder="e.g. CS2027-014"></label><label>Graduation year<input name="graduation_year" type="number" min="2020" max="2040" value="${esc(d.graduation_year ?? '')}" placeholder="e.g. 2027"></label></div><div class="form inline"><label>Degree programme<input name="degree_programme" maxlength="100" value="${esc(d.degree_programme || '')}" placeholder="e.g. B.Tech Computer Engineering"></label><label>Current semester (1–12)<input name="current_semester" type="number" min="1" max="12" value="${esc(d.current_semester ?? '')}" placeholder="e.g. 7"></label></div><label>Headline<input name="headline" maxlength="140" value="${esc(d.headline || '')}" placeholder="e.g. Backend Engineering Student"></label><label>HTTPS portfolio URL (optional)<input name="portfolio_url" type="url" value="${esc(d.portfolio_url || '')}" placeholder="https://..."></label><label>Target roles (comma separated, up to 6)<input name="target_roles" value="${esc((d.target_roles || []).join(', '))}" placeholder="e.g. Backend Developer, Data Engineer"></label><label>Short bio<textarea name="bio" maxlength="800" placeholder="Describe the technical work you enjoy and are building proof for">${esc(d.bio || '')}</textarea></label><button class="button secondary" type="submit">Save profile</button></form>`)}</div>
  <div style="margin-top:18px">${renderSkillGraphPanel(graph, 'My Verified Skill Graph & Provenance')}</div>
  <div style="margin-top:18px">${panel('Structured Competency Profile & Restrictions', '5-stage separation: claimed → evidence submitted → reviewed → approved → verified skill', `<div class="row" style="margin-bottom:10px"><span class="chip">Project-backed: ${esc(projBacked.join(', ') || 'None')}</span><span class="chip">Experience-backed (self-reported): ${esc(expBacked.join(', ') || 'None')}</span><span class="chip orange">CONF-14: ${esc(sp.competency_restrictions?.CONF_14 || 'OPEN_DECISION')}</span><span class="chip orange">Equivalence: ${esc(sp.competency_restrictions?.competency_level_equivalence || 'UNRESOLVED_FAIL_CLOSED')}</span></div>${resubNeeded.length ? `<div class="alert" style="margin-bottom:10px"><strong>Evidence requiring resubmission:</strong> ${resubNeeded.map(r => `#${r.evidence_id} ${esc(r.skill)} (${esc(r.status)})`).join(' · ')}</div>` : ''}${devHist.length ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Event</th><th>Skill</th><th>Detail</th></tr></thead><tbody>${devHist.slice(0, 12).map(h => `<tr><td class="small">${esc(h.timestamp || '—')}</td><td>${badge(h.kind)}</td><td class="strong">${esc(h.skill)}</td><td class="small">${esc(h.detail)}</td></tr>`).join('')}</tbody></table></div>` : empty('No skill development events yet')}`)}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Evidence-backed profile', `Domains: ${esc(domainsList || 'General')}`, `<datalist id="taxonomy-skills">${taxSkills}</datalist><form class="form" style="margin-bottom:14px" data-form="claim-skill"><div class="form inline"><label>Declare a competency (claimed only)<input name="skill" list="taxonomy-skills" required minlength="2" maxlength="70" placeholder="e.g. Docker, PostgreSQL"></label><div style="display:flex;align-items:end"><button class="button secondary" type="submit">Claim skill</button></div></div></form>` + (p.skills.length ? `<div class="table-wrap"><table><thead><tr><th>Skill & Domain</th><th>Status & explanation</th><th>Evidence</th></tr></thead><tbody>${p.skills.map(s => `<tr><td><div class="strong">${esc(s.name)}</div><div class="sub">${esc(s.domain || 'General / Custom')}</div></td><td>${badge(s.state)}<div class="sub">${esc(s.state_explanation || '')}${s.verifier_name ? ` · Verifier: ${esc(s.verifier_name)}` : ''}${s.rejected_count ? ` · Rejected attempts: ${s.rejected_count}` : ''}</div></td><td>${s.evidence_ids.map(id => '#' + id).join(', ') || '—'}</td></tr>`).join('')}</tbody></table></div>` : empty('No claimed skills')), button('Make printable resume', 'resume-print'))}${panel('Submit additional proof', 'Submission is not certification', `<form class="form" data-form="evidence"><label>Competency<input name="skill" list="taxonomy-skills" required placeholder="e.g. SQL"></label><label>Evidence type<select name="kind"><option value="project">Engineering project</option><option value="lab">Practical lab</option><option value="test">Assessment result</option><option value="mentor_attestation">Mentor attestation</option><option value="certificate">Certificate</option><option value="github">GitHub link (consent required)</option></select></label><label>Evidence title<input name="title" required minlength="4" placeholder="e.g. API with database tests"></label><label>HTTPS source URL (optional)<input name="source_url" type="url" placeholder="https://..."></label>${resubmittableEv.length ? `<label>Resubmission superseding prior evidence (optional)<select name="supersedes_evidence_id"><option value="">New standalone submission</option>${resubmittableEv.map(rv => `<option value="${rv.id}">Supersede #${rv.id} (${esc(rv.status)}): ${esc(rv.title)}</option>`).join('')}</select></label>` : ''}<label>What does this evidence show?<textarea name="details" placeholder="Explain the work and limitations; no automatic authorship inference"></textarea></label><button class="button" type="submit">Submit for review</button></form>`)}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Projects, internships, research & work', 'Self-reported career history (not independently verified unless submitted as evidence)', `<form class="form" data-form="add-experience" style="margin-bottom:14px"><div class="form inline"><label>Category<select name="kind"><option value="project">Project</option><option value="internship">Internship</option><option value="research">Research</option><option value="work">Work experience</option><option value="leadership">Leadership</option></select></label><label>Title<input name="title" required minlength="3" maxlength="120" placeholder="e.g. Distributed Task Queue"></label></div><div class="form inline"><label>Organization / institution<input name="organization" maxlength="120" placeholder="e.g. Northstar Tech Lab"></label><label>Role (optional)<input name="role_title" maxlength="100" placeholder="e.g. Backend Intern"></label></div><div class="form inline"><label>Start date<input name="start_date" type="date"></label><label>End date<input name="end_date" type="date"></label></div><label>Skills used (comma separated)<input name="skills_used" placeholder="e.g. Python, SQL, Docker"></label><label>HTTPS project URL (optional)<input name="project_url" type="url" placeholder="https://..."></label><label>Summary<textarea name="summary" maxlength="800" placeholder="What you built, measured, and learned"></textarea></label><button class="button secondary" type="submit">Add entry</button></form>${exps.length ? exps.map(ex => { const pHref = safeHref(ex.project_url); return `<div class="listitem"><div class="row spread"><div><strong>${esc(ex.title)}</strong><p>${esc(ex.organization || '—')}${ex.role_title ? ' · ' + esc(ex.role_title) : ''}${ex.start_date ? ' · ' + esc(ex.start_date) + (ex.end_date ? ' → ' + esc(ex.end_date) : ' → present') : ''}</p></div><div class="row" style="gap:6px">${badge(ex.kind)}${button('Remove', 'delete-experience', `data-id="${ex.id}"`, 'ghost')}</div></div>${ex.summary ? `<p style="margin-top:6px">${esc(ex.summary)}</p>` : ''}${(ex.skills_used || []).length ? `<div class="row" style="margin-top:6px">${ex.skills_used.map(sk => badge(sk)).join('')}</div>` : ''}${pHref ? `<div class="sub" style="margin-top:6px"><a target="_blank" rel="noopener noreferrer" href="${esc(pHref)}">Open project link</a></div>` : ''}</div>`; }).join('') : empty('No project, internship, research, work, or leadership entries recorded yet.')}`)}${panel('Artifact trail', 'Unreviewed submitted evidence may be withdrawn; reviewed records stay immutable', p.evidence.length ? `<div class="table-wrap"><table><thead><tr><th>Evidence & timestamps</th><th>Skill / Type</th><th>Review state</th><th>Assessor note & rubric</th></tr></thead><tbody>${p.evidence.map(e => { const href = safeHref(e.source_url); return `<tr><td><div class="strong">#${e.id} · ${esc(e.title)}</div><div class="sub">${esc(e.details)}</div><div class="sub">Submitted: ${esc(e.created_at || '—')}${e.supersedes_evidence_id ? ` · Supersedes #${e.supersedes_evidence_id}` : ''}</div>${href ? `<a class="sub" target="_blank" rel="noopener noreferrer" href="${esc(href)}">Open source reference</a>` : ''}${attHtml(e)}</td><td>${esc(e.skill)}<div class="sub">${esc(e.kind)}</div></td><td>${badge(e.status)}${e.status === 'submitted' ? `<div style="margin-top:8px">${button('Withdraw', 'withdraw-evidence', `data-id="${e.id}"`, 'ghost')}</div>` : ''}</td><td>${e.verifier_name ? `<div class="sub strong">Assessor: ${esc(e.verifier_name)}</div>` : ''}${e.verified_at ? `<div class="sub">Reviewed: ${esc(e.verified_at)}${e.expires_at ? ' · Expires: ' + esc(e.expires_at) : ''}</div>` : ''}${esc(e.review_note || 'No independent review yet')}${e.rubric_json && (e.status === 'verified' || e.status === 'rejected') ? `<div class="sub">Rubric (${esc(e.rubric_code || 'practical_competency_v1')}): ${esc(e.rubric_json)}</div>` : ''}${e.reverification_note ? `<div class="sub">Re-verify: ${esc(e.reverification_note)}</div>` : ''}</td></tr>`; }).join('')}</tbody></table></div>` : empty('No evidence items'))}</div>`;
}

async function studentGaps() {
  const [gapsData, actionsData, histData, recData] = await Promise.all([
    api('/me/skill-gaps'),
    api('/learning/actions'),
    api('/me/decision-history'),
    api('/me/recommendations?include_dismissed=true'),
  ]);
  const s = gapsData.summary || {};
  const opps = gapsData.opportunities || [];
  const actions = actionsData.actions || [];
  const decisions = histData.decisions || [];
  const timeline = histData.timeline || [];
  const recs = recData.recommendations || [];

  const allUnverifiedEvBySkill = {};
  for (const opp of opps) {
    for (const gi of opp.gap_items || []) {
      const k = gi.skill.toLowerCase();
      if (!allUnverifiedEvBySkill[k]) allUnverifiedEvBySkill[k] = gi.evidence_items || [];
    }
  }

  return `<div class="page-intro"><p>${esc(gapsData.notice || 'Completing a learning action does NOT verify a competency. Only independent human review verifies skills.')}</p></div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Open skill gaps', s.total_gap_entries ?? 0, 'Across campus drives')}${metric('Open learning actions', s.open_learning_actions ?? 0, 'Preparation tracking only')}${metric('Evidence awaiting review', s.evidence_awaiting_review ?? 0, 'Pending human rubric')}${metric('Expired competencies', s.expired_competencies ?? 0, 'Need re-verification')}</div>
  <div style="margin-bottom:18px">${panel('Deterministic Learning Recommendations', `Generated from local taxonomy & approved drive requirements · Pending: ${recData.pending_count ?? 0} · Accepted: ${recData.accepted_count ?? 0} · Dismissed: ${recData.dismissed_count ?? 0}`, recs.length ? recs.map(rc => `<div class="listitem"><div class="row spread"><div><strong>${esc(rc.skill)} · ${esc(rc.target_drive_label)}</strong><p>${esc(rc.requirement_addressed)}</p></div><div class="row" style="gap:6px">${badge(rc.trigger_gap_type)}${badge(rc.student_decision)}</div></div><p style="margin-top:6px">${esc(rc.why_suggested)}</p><div class="sub" style="margin-top:4px">Suggested evidence: ${esc(rc.evidence_to_demonstrate_progress)}</div><div class="sub" style="margin-top:4px">Activity: ${esc(rc.suggested_activity)} · Human reviewer required for verification.</div>${rc.mentor_feedback ? `<div class="alert good" style="margin-top:6px">Mentor feedback: ${esc(rc.mentor_feedback)}</div>` : ''}<div class="row" style="margin-top:8px">${rc.student_decision !== 'accepted' ? button('Accept & create action', 'decide-recommendation', `data-key="${esc(rc.recommendation_key)}" data-skill="${esc(rc.skill)}" data-job="${rc.target_job_id ?? ''}" data-decision="accepted"`, 'secondary') : `<span class="chip green">Accepted${rc.linked_action_id ? ` (Action #${rc.linked_action_id})` : ''}</span>`}${rc.student_decision !== 'dismissed' ? button('Dismiss', 'decide-recommendation', `data-key="${esc(rc.recommendation_key)}" data-skill="${esc(rc.skill)}" data-job="${rc.target_job_id ?? ''}" data-decision="dismissed"`, 'ghost') : ''}</div><div class="sub" style="margin-top:4px">${esc(rc.non_guarantee_notice)}</div></div>`).join('') : empty('No open skill-gap recommendations right now.'))}</div>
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
    ${linkableEv.length ? `<form class="form" style="margin-top:10px" data-form="link-action-evidence" data-id="${a.id}"><div class="row"><select name="evidence_id" aria-label="Select existing ${esc(a.skill)} evidence to link to action #${a.id}" style="flex:1">${linkableEv.map(ev => `<option value="${ev.id}">#${ev.id} · ${esc(ev.title)} (${esc(ev.status)})</option>`).join('')}</select><button class="button ghost" type="submit">Link existing</button></div></form>` : ''}
    <form class="form" style="margin-top:10px" data-form="submit-action-evidence" data-id="${a.id}"><div class="sub strong">Submit new evidence for ${esc(a.skill)}</div><div class="form inline"><label>Type<select name="kind"><option value="project">Engineering project</option><option value="lab">Practical lab</option><option value="test">Assessment result</option><option value="mentor_attestation">Mentor attestation</option><option value="certificate">Certificate</option><option value="github">GitHub link (consent required)</option></select></label><label>Title<input name="title" required minlength="4" maxlength="150" placeholder="e.g. SQL Joins Lab Report"></label></div><label>HTTPS source URL (optional)<input name="source_url" type="url" placeholder="https://..."></label><label>What does this evidence demonstrate?<input name="details" maxlength="1000" placeholder="Explain what was built and how it was tested"></label>${resubmittable.length ? `<label>Resubmission superseding prior evidence (optional)<select name="supersedes_evidence_id"><option value="">New standalone submission</option>${resubmittable.map(rv => `<option value="${rv.id}">Supersede #${rv.id} (${esc(rv.status)}): ${esc(rv.title)}</option>`).join('')}</select></label>` : ''}<button class="button secondary" type="submit">Submit & link evidence</button></form></div>`;
  }).join('') : empty('No learning actions created yet. Pick a skill gap and create your first action.'))}</div>
  <div class="grid cols-2">${panel('Eligibility Decision History', 'Immutable record of recalculations, changed criteria, and application impact', decisions.length ? `<div class="table-wrap"><table><thead><tr><th>When / Trigger</th><th>Drive</th><th>Change</th><th>Changed criteria & app status</th></tr></thead><tbody>${decisions.map(d => `<tr><td class="small">${esc(d.created_at)}<div>${badge(d.trigger_event)}</div></td><td>${esc(d.company)} · ${esc(d.job_title)}<div class="sub">Rule v${esc(d.rule_version)}</div></td><td>${esc(d.previous_status || 'initial')} → ${badge(d.new_status)}</td><td class="small">${(d.changed_criteria || []).map(ch => `<div><b>${esc(ch.criterion)}</b>: ${esc(ch.from_status || 'none')} → ${esc(ch.to_status)}</div>`).join('')}<div class="sub">${esc(d.application_status_note)}</div></td></tr>`).join('')}</tbody></table></div>` : empty('No eligibility recalculation events recorded yet'))}${panel('Closure Activity Trail', 'Combined timeline of learning actions, evidence reviews, and eligibility updates', timeline.length ? timeline.slice(0, 20).map(ev => `<div class="listitem"><div class="row spread"><strong>${esc(ev.title)}</strong>${badge(ev.kind)}</div><div class="sub">${esc(ev.timestamp)}</div><p>${esc(ev.detail)}</p></div>`).join('') : empty('No activity recorded yet'))}</div>`;
}

async function studentJobs() {
  const [matchData, pmData, apps, appeals, timeline] = await Promise.all([
    api('/me/opportunity-matches' + qs(jobFilters)),
    api('/me/placement-matches' + qs({ opportunity_kind: jobFilters.opportunity_kind, state: jobFilters.state })),
    api('/applications'),
    api('/appeals'),
    api('/me/placement-timeline'),
  ]);
  const matches = matchData.items || [];
  const pmByJob = Object.fromEntries((pmData.matches || []).map(m => [Number(m.job.id), m]));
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
    const pm = pmByJob[Number(j.id)];
    const matchGridHtml = pm
      ? `<div class="match-grid"><div class="match-card"><h4>1. Administrative Eligibility ${badge(pm.administrative_eligibility?.status || 'unknown')}</h4><p>${esc(pm.administrative_eligibility?.note || '')}</p></div><div class="match-card"><h4>2. Evidence-Backed Skill Alignment</h4><p>${pm.evidence_backed_skill_alignment?.verified_supported_count ?? 0}/${pm.evidence_backed_skill_alignment?.required_count ?? 0} verified (unweighted, unranked)</p></div><div class="match-card"><h4>3. Skill-Gap Analysis</h4><p>Missing: ${esc((pm.skill_gap_analysis?.missing_skills || []).join(', ') || 'None')} · Pending: ${esc((pm.skill_gap_analysis?.pending_evidence || []).map(x => x.skill).join(', ') || 'None')} · Unresolved CONF-14: ${(pm.skill_gap_analysis?.unresolved_competency_requirements || []).length}</p></div><div class="match-card"><h4>4. Placement Suitability Context</h4><p>${pm.placement_suitability_information?.related_self_reported_experiences ?? 0} related exp · ${pm.placement_suitability_information?.related_learning_actions ?? 0} learning action(s) (context only)</p></div></div>`
      : '';
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(j.company)} · ${esc((j.opportunity_kind || 'full_time').replace('_', ' '))}</div><h2>${esc(j.title)}</h2><p>${esc(j.date_text)}${j.location ? ' · ' + esc(j.location) : ''} · Rule v${j.rule_version} · Min CGPA ${j.min_cgpa} · Max backlogs ${j.max_backlogs}</p>${(j.application_open_date || j.application_close_date || (j.allowed_branches || []).length || (j.allowed_graduation_years || []).length) ? `<div class="sub">${[j.application_open_date ? `Open: ${esc(j.application_open_date)}` : '', j.application_close_date ? `Close: ${esc(j.application_close_date)}` : '', (j.allowed_branches || []).length ? `Branches: ${esc(j.allowed_branches.join(', '))}` : '', (j.allowed_graduation_years || []).length ? `Grad years: ${esc(j.allowed_graduation_years.join(', '))}` : ''].filter(Boolean).join(' · ')}</div>` : ''}${j.required_skill_levels && Object.keys(j.required_skill_levels).length ? `<div class="sub">Level requirements (CONF-14 fail-closed): ${Object.entries(j.required_skill_levels).map(([sk, lv]) => `${esc(sk)}=${esc(lv)}`).join(', ')}</div>` : ''}</div>${statusChip}</div>${j.description ? `<p style="margin-bottom:10px">${esc(j.description)}</p>` : ''}<div class="row">${skillPills(e.skill_breakdown) || j.required_skills.map(s => badge(s)).join('')}</div>${matchGridHtml}<div class="divider"></div>${e.eligible ? `<div class="alert good">Current rule conditions are satisfied. Any candidacy-affecting decision remains subject to T&P review.</div>` : `<div class="alert">${e.reasons.map(esc).join('<br>')}</div>`}${critHtml}${path.length ? `<div style="margin-top:17px"><h3>Proof-generating learning plan</h3>${path.map(g => `<div class="listitem"><strong>${esc(g.skill)}</strong>${g.tasks.map(t => { const title = typeof t === 'string' ? t : t.title; const st = typeof t === 'string' ? 'not_started' : t.status; return `<div class="row spread" style="margin-top:8px"><span class="small">${esc(title)}</span><form data-form="learning-progress" class="row" style="gap:6px"><input type="hidden" name="skill" value="${esc(g.skill)}"><input type="hidden" name="task_title" value="${esc(title)}"><select name="status" aria-label="Status for ${esc(title)}"><option value="not_started" ${st === 'not_started' ? 'selected' : ''}>Not started</option><option value="in_progress" ${st === 'in_progress' ? 'selected' : ''}>In progress</option><option value="completed" ${st === 'completed' ? 'selected' : ''}>Completed</option></select><button class="button ghost" type="submit">Save</button></form></div>`; }).join('')}</div>`).join('')}</div>` : ''}<div class="row" style="margin-top:17px">${isClosed ? `<span class="chip">Submissions closed</span>` : e.eligible ? (appObj && appObj.status !== 'withdrawn' ? `${badge(appObj.status)}` : button(appObj && appObj.status === 'withdrawn' ? 'Re-apply (officer approval)' : 'Apply (officer approval)', 'apply', `data-id="${j.id}"`, '')) : `<form class="form" style="width:100%" data-form="submit-appeal" data-id="${j.id}"><label>Request eligibility review (min 12 chars — does not override rules)<input name="reason" minlength="12" maxlength="600" required placeholder="Explain what should be reviewed by the placement office"></label><button class="button secondary" type="submit">Submit eligibility appeal</button></form>`}</div></section>`;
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
  }).join('') : empty('No applications yet. Visit Opportunities to apply.'))}${panel('Assessments & interviews', 'Acknowledge schedules and inspect rescheduling, cancellation, and outcome records', schedules.length ? schedules.map(sc => `<div class="listitem"><div class="row spread"><div><strong>${esc(sc.company)} · ${esc(sc.job_title)}</strong><p>${esc(sc.stage_type.replace('_', ' '))} · ${esc(sc.scheduled_at)}</p></div><div class="row" style="gap:6px">${badge(sc.completion_status)}${badge(sc.notification_status)}${sc.interview_outcome && sc.interview_outcome !== 'pending' ? badge(sc.interview_outcome) : ''}</div></div><div class="sub">Location / link: ${esc(sc.location_or_link)}${sc.reschedule_count ? ` · Rescheduled ${sc.reschedule_count}x` : ''}</div>${sc.outcome_note ? `<div class="sub" style="margin-top:4px">Outcome note: ${esc(sc.outcome_note)}</div>` : ''}${sc.cancellation_reason ? `<div class="alert" style="margin-top:6px">Cancelled: ${esc(sc.cancellation_reason)}</div>` : ''}${sc.notification_status === 'notified' && (sc.completion_status === 'scheduled' || sc.completion_status === 'rescheduled') ? `<div style="margin-top:8px">${button('Acknowledge schedule', 'acknowledge-schedule', `data-id="${sc.id}"`, 'secondary')}</div>` : ''}${(sc.history || []).length ? `<div style="margin-top:6px">${sc.history.map(h => `<div class="sub">• ${esc(h.created_at)} ${esc(h.event_type)}: ${esc(h.reason || '')}</div>`).join('')}</div>` : ''}</div>`).join('') : empty('No assessments or interviews scheduled yet'))}</div>
  <div class="grid cols-2">${panel('Offers & placement outcomes', 'Projected or issued offers are never counted as confirmed placements until officer verification', offers.length ? offers.map(o => `<div class="listitem"><div class="row spread"><div><strong>${esc(o.company)} · ${esc(o.job_title)}</strong><p>${esc(o.opportunity_kind.replace('_', ' '))} · Deadline ${esc(o.response_deadline)}</p></div><div class="row" style="gap:6px">${badge(o.offer_status)}${badge(o.outcome_status)}</div></div><div class="sub">Issued: ${esc(o.issue_date)} · Terms: ${esc(o.compensation_summary)}</div>${o.correction_reason ? `<div class="alert" style="margin-top:6px">Officer correction: ${esc(o.correction_reason)}</div>` : ''}${(o.audit_history || []).length ? `<div style="margin-top:6px">${o.audit_history.map(ah => `<div class="sub">• ${esc(ah.created_at)} ${esc(ah.event_type)} (${esc(ah.new_status || 'recorded')}): ${esc(ah.reason || '')}</div>`).join('')}</div>` : ''}${o.offer_status === 'issued' ? `<form class="form" style="margin-top:10px" data-form="respond-offer" data-id="${o.id}"><input type="hidden" name="expected_version" value="${Number(o.row_version || 1)}"><div class="form inline"><label>Response<select name="decision"><option value="accept">Accept offer</option><option value="decline">Decline offer</option></select></label><label>Response note (optional)<input name="note" maxlength="500" placeholder="Optional note to placement office"></label></div><button class="button" type="submit">Submit offer response</button></form>` : ''}</div>`).join('') : empty('No offers issued yet'))}${panel('Placement activity timeline', 'Chronological record of your applications, appeals, and outcomes', timeline.length ? timeline.slice(0, 20).map(ev => `<div class="listitem"><div class="row spread"><strong>${esc(ev.company)} · ${esc(ev.job_title)}</strong>${badge(ev.kind)}</div><div class="sub">${esc(ev.timestamp)}</div><p>${esc(ev.detail)}</p></div>`).join('') : empty('No placement activity recorded yet'))}</div>`;
}

async function officerOverview() {
  const [analytics, students, demand, ops, notifs] = await Promise.all([api('/analytics'), api('/students'), api('/market/skill-demand'), api('/officer/operations'), api('/notifications')]);
  const stageRows = Object.entries(ops.stage_counts || {}).filter(([, n]) => n > 0);
  return `<div class="banner"><div><div class="eyebrow">Placement office · oversight by design</div><h2>Evidence-backed readiness and human-controlled placement orchestration.</h2><p>Track drives, stage transitions, schedules, offers, confirmed outcomes, eligibility drift, and unverified academic records using stored facts only.</p></div><div class="symbol">▣</div></div>
  <div class="grid stats">${metric('Active drives', ops.active_drives ?? 0, 'Upcoming or open')}${metric('Awaiting officer action', ops.students_awaiting_action ?? 0, 'Submitted / screening')}${metric('Schedules to coordinate', ops.schedules_requiring_coordination ?? 0, 'Scheduled / rescheduled')}${metric('Confirmed outcomes', ops.confirmed_outcomes?.total ?? 0, `FT ${ops.confirmed_outcomes?.full_time ?? 0} · Int ${ops.confirmed_outcomes?.internship ?? 0}`)}</div>
  <div class="grid stats" style="margin-top:18px">${metric('Offers awaiting response', ops.offers_awaiting_response ?? 0, 'Issued to students')}${metric('Offers pending verify', ops.offers_pending_verification ?? 0, 'Accepted, needs confirmation')}${metric('Eligibility drift alerts', ops.eligibility_drift_count ?? 0, 'Pending apps with drift')}${metric('Unverified academics', ops.unverified_academics_count ?? 0, 'Self-registered students')}</div>
  <div class="grid stats" style="margin-top:18px">${metric('Evidence verified', analytics.evidence_verified ?? 0, 'Human-assessed')}${metric('Total applications', analytics.applications ?? 0, 'Stored submissions')}${metric('Approved applications', analytics.approved_applications ?? 0, 'Officer-approved')}${metric('Active students', students.length, 'Tenant cohort')}</div>
  <div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Applications by pipeline stage', 'Real stored counts across tenant applications', stageRows.length ? `<div class="table-wrap"><table><thead><tr><th>Stage</th><th>Count</th></tr></thead><tbody>${stageRows.map(([st, n]) => `<tr><td>${badge(st)}</td><td class="strong">${n}</td></tr>`).join('')}</tbody></table></div>` : empty('No applications yet'), button('Open placement pipeline', 'goto', 'data-target="applications"'))}${panel('Upcoming drive deadlines', 'Next active campus drives by close/drive date', (ops.upcoming_deadlines || []).length ? ops.upcoming_deadlines.map(d => `<div class="listitem"><div class="row spread"><div><strong>${esc(d.company)} · ${esc(d.title)}</strong><p>Close: ${esc(d.application_close_date || '—')} · Drive: ${esc(d.date_text)}</p></div>${badge(d.state)}</div></div>`).join('') : empty('No upcoming drives'), button('Manage drives', 'goto', 'data-target="drives"'))}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Cohort verification coverage', 'The denominator includes all claimed or evidenced skills', analytics.skill_coverage.map(s => spark(s.skill, s.verified, s.claimed_or_evidenced)).join('') || empty('No skill data'))}${panel('Student readiness', 'Click any student to open their mentoring & skill-graph dossier', `<div class="table-wrap"><table><thead><tr><th>Student</th><th>Programme</th><th>Verified</th><th>Action</th></tr></thead><tbody>${students.map(st => `<tr><td class="strong">${esc(st.name)}</td><td>${esc(st.branch)}</td><td>${st.skills.filter(s => s.state === 'verified').length}/${st.skills.length}</td><td>${button('Open dossier', 'open-mentor-student', `data-id="${st.id}"`, 'ghost')}</td></tr>`).join('')}</tbody></table></div>${button('Review evidence', 'goto', 'data-target="reviews"')}`)}</div>
  <div style="margin-top:18px">${panel('Skill demand across scheduled college drives', 'This is not a real-time industry labour-market feed', demand.items.map(x => spark(x.skill, x.verified_students, demand.students)).join('') || empty('No scheduled drive requirements'))}</div>
  <div style="margin-top:18px">${panel('Evidence limitations', 'Guardrails against misleading predictions', `<div class="stack">${analytics.limitations.map(l => `<div class="alert">${esc(l)}</div>`).join('')}</div>`)}</div>`;
}

async function studentsMentoringView() {
  const isOfficer = me.role === 'officer' || me.role === 'college_admin';
  const [students, assignData, coiMeta] = await Promise.all([
    api('/students'),
    api('/mentor/assignments'),
    isOfficer ? api('/coi/declarations') : Promise.resolve({ eligible_reviewers: [] }),
  ]);
  const assignments = assignData.assignments || [];
  const eligibleMentors = coiMeta.eligible_reviewers || [];

  const dossierHtml = selectedMentorStudent ? (() => {
    const st = selectedMentorStudent.profile?.student || {};
    const d = selectedMentorStudent.profile?.profile_details || {};
    const exps = selectedMentorStudent.experiences?.experiences || [];
    const actions = selectedMentorStudent.actions?.actions || [];
    return `<div style="margin-bottom:18px">${panel(`Student Dossier · ${st.name || 'Student'}`, `${esc(st.branch || '—')} · Academics: ${st.academic_verified ? `CGPA ${esc(st.cgpa)}, Backlogs ${esc(st.backlogs)} (verified)` : 'Unverified (unknown)'}`, `<div class="row" style="margin-bottom:12px">${d.degree_programme ? `<span class="chip">${esc(d.degree_programme)}</span>` : ''}${d.current_semester ? `<span class="chip">Sem ${esc(d.current_semester)}</span>` : ''}${d.graduation_year ? `<span class="chip">Class of ${esc(d.graduation_year)}</span>` : ''}${d.headline ? `<span class="chip">${esc(d.headline)}</span>` : ''}</div>
    ${renderSkillGraphPanel(selectedMentorStudent.graph, 'Student Skill Graph & Evidence Provenance')}
    ${selectedMentorStudent.readiness ? `<div style="margin-top:18px">${renderReadinessPanel(selectedMentorStudent.readiness, 'Student Structured Readiness Indicators')}</div>` : ''}
    <div class="grid cols-2" style="margin-top:18px">${panel('Projects & Experiences', 'Self-reported career history', exps.length ? exps.map(ex => `<div class="listitem"><div class="row spread"><strong>${esc(ex.title)}</strong>${badge(ex.kind)}</div><div class="sub">${esc(ex.organization || '—')}${ex.role_title ? ' · ' + esc(ex.role_title) : ''}</div>${ex.summary ? `<p style="margin-top:4px">${esc(ex.summary)}</p>` : ''}</div>`).join('') : empty('No experiences recorded'))}${panel('Learning Actions & Mentor Feedback', 'Advisory coaching only — feedback never verifies a skill', actions.length ? actions.map(a => `<div class="listitem"><div class="row spread"><div><strong>#${a.id} · ${esc(a.skill)}</strong><p>${esc(a.objective)}</p></div>${badge(a.status)}</div>${a.mentor_feedback ? `<div class="alert good" style="margin-top:6px">Mentor feedback (${esc(a.mentor_feedback_by_name || 'Mentor')}): ${esc(a.mentor_feedback)}</div>` : ''}<form class="form" style="margin-top:8px" data-form="mentor-feedback" data-id="${a.id}"><label>Advisory mentor feedback (min 6 chars)<input name="feedback" minlength="6" maxlength="1000" required placeholder="Specific next step or review suggestion"></label>${isOfficer ? `<label>Override reason (required when unassigned or overwriting another mentor)<input name="override_reason" maxlength="400" placeholder="Reason for officer/admin override (min 6 chars if overriding)"></label>` : ''}<button class="button secondary" type="submit">Save advisory feedback</button></form></div>`).join('') : empty('No learning actions created yet'))}</div>`, button('Close dossier', 'close-mentor-student', '', 'ghost'))}</div>`;
  })() : '';

  return `<div class="page-intro"><p>Inspect college-scoped student dossiers, verified skill graphs, self-reported experiences, and learning actions. Mentor feedback is strictly advisory and never verifies competencies automatically.</p></div>
  ${dossierHtml}
  <div class="grid cols-2" style="margin-bottom:18px">${panel(isOfficer ? 'Active mentor assignments' : 'My assigned mentees', `${assignments.length} assignment(s) in this workspace`, assignments.length ? `<div class="table-wrap"><table><thead><tr><th>Mentor</th><th>Student</th><th>Status</th><th>Action</th></tr></thead><tbody>${assignments.map(ma => `<tr><td>${esc(ma.mentor_name)}</td><td class="strong">${esc(ma.student_name)}<div class="sub">${esc(ma.student_branch || '')}</div></td><td>${badge(ma.status)}</td><td>${button('Open dossier', 'open-mentor-student', `data-id="${ma.student_id}"`, 'ghost')}</td></tr>`).join('')}</tbody></table></div>` : empty('No mentor assignments recorded yet'))}${isOfficer ? panel('Assign faculty mentor / reviewer', 'Connect a reviewer or officer to a student for advisory mentoring', eligibleMentors.length && students.length ? `<form class="form" data-form="assign-mentor"><div class="form inline"><label>Mentor / reviewer<select name="mentor_id">${eligibleMentors.map(m => `<option value="${m.id}">${esc(m.name)} (${esc(m.role)})</option>`).join('')}</select></label><label>Student<select name="student_id">${students.map(st => `<option value="${st.id}">${esc(st.name)} (${esc(st.branch || '—')})</option>`).join('')}</select></label></div><div class="form inline"><label>Status<select name="status"><option value="active">Active</option><option value="ended">Ended</option></select></label><label>Note (optional)<input name="note" maxlength="300" placeholder="e.g. Final-year backend capstone mentor"></label></div><button class="button secondary" type="submit">Save mentor assignment</button></form>` : empty('Need eligible mentors and students')) : panel('Mentoring guardrails', 'Separation of advisory coaching and verification', '<div class="alert">Providing mentor feedback on a learning action is advisory only. If you have a conflict of interest on a student’s evidence or mock review, declare COI and recuse yourself in the review queue.</div>')}</div>
  ${panel('College student roster', `${students.length} active student(s) in your college`, students.length ? `<div class="table-wrap"><table><thead><tr><th>Student</th><th>Branch</th><th>Academics</th><th>Verified / Total</th><th>Action</th></tr></thead><tbody>${students.map(st => `<tr><td class="strong">${esc(st.name)}</td><td>${esc(st.branch || '—')}</td><td>${st.academic_verified ? `<span class="chip green">CGPA ${esc(st.cgpa)}</span>` : `<span class="chip orange">Unverified</span>`}</td><td>${st.skills.filter(s => s.state === 'verified').length}/${st.skills.length}</td><td>${button('Open dossier', 'open-mentor-student', `data-id="${st.id}"`, 'secondary')}</td></tr>`).join('')}</tbody></table></div>` : empty('No active students'))}`;
}

async function officerReviews() {
  const isOfficer = me.role === 'officer' || me.role === 'college_admin';
  const [items, rubricData, myCoiData] = await Promise.all([
    api('/reviews/evidence' + qs({
      status: reviewFilters.status,
      skill: reviewFilters.skill,
      kind: reviewFilters.kind,
      assigned_to_me: reviewFilters.assigned_to_me ? 'true' : '',
      limit: 100,
    })),
    api('/reviews/rubrics'),
    api('/coi/declarations'),
  ]);
  const rubrics = rubricData.rubrics || [];
  const eligibleReviewers = myCoiData.eligible_reviewers || [];
  const myCoiDecls = (myCoiData.declarations || []).filter(cd => Number(cd.reviewer_id) === Number(me.id) || Number(cd.reassigned_to_reviewer_id) === Number(me.id));
  return `<div class="page-intro"><p>Review only evidence from your college. Choose an explicit competency rubric and validity period (30–730 days). To verify competence, all three rubric dimensions must score 3 or 4 out of 4. Every verification or rejection triggers a deterministic eligibility recalculation without auto-approving any application.</p></div>
  <div style="margin-bottom:18px">${panel('Filter review queue', 'Single-query tenant-scoped queue', `<form class="form" data-form="filter-reviews"><div class="form inline"><label>Status<select name="status"><option value="submitted" ${reviewFilters.status === 'submitted' ? 'selected' : ''}>Submitted (pending)</option><option value="verified" ${reviewFilters.status === 'verified' ? 'selected' : ''}>Verified history</option><option value="rejected" ${reviewFilters.status === 'rejected' ? 'selected' : ''}>Rejected history</option><option value="all" ${reviewFilters.status === 'all' ? 'selected' : ''}>All statuses</option></select></label><label>Evidence type<select name="kind"><option value="">All types</option><option value="project" ${reviewFilters.kind === 'project' ? 'selected' : ''}>Project</option><option value="lab" ${reviewFilters.kind === 'lab' ? 'selected' : ''}>Lab</option><option value="test" ${reviewFilters.kind === 'test' ? 'selected' : ''}>Test</option><option value="mentor_attestation" ${reviewFilters.kind === 'mentor_attestation' ? 'selected' : ''}>Mentor attestation</option><option value="certificate" ${reviewFilters.kind === 'certificate' ? 'selected' : ''}>Certificate</option><option value="github" ${reviewFilters.kind === 'github' ? 'selected' : ''}>GitHub</option></select></label></div><div class="form inline"><label>Skill filter<input name="skill" value="${esc(reviewFilters.skill)}" placeholder="e.g. Python"></label><label>Assignment scope<select name="assigned_to_me"><option value="" ${!reviewFilters.assigned_to_me ? 'selected' : ''}>All visible evidence</option><option value="true" ${reviewFilters.assigned_to_me ? 'selected' : ''}>Assigned to me</option></select></label></div><div class="row"><button class="button secondary" type="submit">Filter queue</button>${button('Reset', 'reset-review-filters', '', 'ghost')}</div></form>`)}</div>
  <div class="grid cols-equal">${items.map(e => {
    const href = safeHref(e.source_url);
    const atts = (e.attachments || []).map(a => `<div class="sub">${button(`Download ${a.original_filename}`, 'download-att', `data-eid="${e.id}" data-aid="${a.id}" data-name="${esc(a.original_filename)}"`, 'ghost')}</div>`).join('');
    const myCoiBlocked = ['conflict_declared', 'review_declined', 'reassigned_pending', 'reassigned'].includes(e.my_coi_status || '');
    const assignedElsewhere = e.coi_reassignment_status === 'reassigned' && e.reassigned_to_reviewer_id && Number(e.reassigned_to_reviewer_id) !== Number(me.id);
    const pendingReassign = e.coi_reassignment_status === 'reassigned_pending' || myCoiBlocked || assignedElsewhere;
    const isSelf = Number(e.user_id) === Number(me.id);
    const assignFormHtml = (isOfficer && e.status === 'submitted' && eligibleReviewers.length)
      ? `<form class="form" style="margin-bottom:10px" data-form="assign-reviewer" data-id="${e.id}"><div class="form inline"><label>Assigned reviewer${e.assigned_reviewer_name ? ` (currently ${esc(e.assigned_reviewer_name)})` : ''}<select name="reviewer_id">${eligibleReviewers.filter(rv => Number(rv.id) !== Number(e.user_id)).map(rv => `<option value="${rv.id}" ${Number(e.assigned_reviewer_id) === Number(rv.id) ? 'selected' : ''}>${esc(rv.name)} (${esc(rv.role)})</option>`).join('')}</select></label><div style="display:flex;align-items:end"><button class="button ghost" type="submit">Assign reviewer</button></div></div></form>`
      : (e.assigned_reviewer_name ? `<div class="sub" style="margin-bottom:8px">Assigned reviewer: <b>${esc(e.assigned_reviewer_name)}</b></div>` : '');
    const coiFormHtml = (e.status === 'submitted' && !pendingReassign && !isSelf)
      ? `<div class="divider"></div><form class="form" data-form="declare-coi"><input type="hidden" name="target_type" value="evidence"><input type="hidden" name="target_id" value="${e.id}"><div class="sub strong">Conflict-of-Interest (COI) Declaration</div><div class="form inline"><label>COI status<select name="declaration_status"><option value="conflict_declared">Declare conflict of interest</option><option value="review_declined">Decline review</option></select></label><label>Reason category<select name="conflict_reason_code"><option value="mentor_or_supervisor">Mentor / project supervisor</option><option value="personal_or_family">Personal or family tie</option><option value="department_policy">Department separation policy</option><option value="other_declared">Other declared conflict</option></select></label></div><label>Confidential COI rationale (min 8 chars; never shared with students)<input name="rationale" minlength="8" required placeholder="Explain relationship or recusal reason"></label><button class="button ghost" type="submit">Declare COI / recuse</button></form>`
      : '';
    const reviewFormHtml = pendingReassign
      ? `<div class="alert">Assessment blocked by Reviewer COI state (${esc(e.coi_reassignment_status || e.my_coi_status || 'blocked')}). ${e.reassigned_to_name ? 'Assigned assessor: ' + esc(e.reassigned_to_name) + '.' : 'Awaiting placement officer COI reassignment.'}</div>`
      : `<form class="form" data-form="review" data-id="${e.id}"><input type="hidden" name="expected_version" value="${Number(e.row_version || 1)}"><div class="form inline"><label>Competency rubric<select name="rubric_code">${rubrics.map(rb => `<option value="${esc(rb.code)}">${esc(rb.title)}</option>`).join('')}</select></label><label>Assessment method<select name="method"><option value="practical_challenge">Practical modification challenge</option><option value="lab_assessment">Supervised lab assessment</option><option value="mentor_assessment">Mentor-led technical assessment</option></select></label></div><div class="form inline"><label>Technical understanding (0–4)<select name="technical_understanding">${[0,1,2,3,4].map(n => `<option value="${n}" ${n === 3 ? 'selected' : ''}>${n}</option>`).join('')}</select></label><label>Independent execution (0–4)<select name="independent_execution">${[0,1,2,3,4].map(n => `<option value="${n}" ${n === 3 ? 'selected' : ''}>${n}</option>`).join('')}</select></label></div><div class="form inline"><label>Validation and reasoning (0–4)<select name="validation">${[0,1,2,3,4].map(n => `<option value="${n}" ${n === 3 ? 'selected' : ''}>${n}</option>`).join('')}</select></label><label>Validity window (days, 30–730)<input name="validity_days" type="number" min="30" max="730" value="365" required></label></div><div class="form inline"><label>Assessment outcome<select name="decision"><option value="verified">Verified after actual assessment</option><option value="rejected">Not demonstrated / insufficient evidence</option></select></label><label>Reviewer COI attestation<select name="coi_attestation"><option value="no_known_conflict">No known conflict</option></select></label></div><label>Re-verification requirement note (optional)<input name="reverification_note" maxlength="500" placeholder="e.g. Re-assess after next project cycle or framework upgrade"></label><label>Specific assessor notes / rejection reason (min 12 characters)<textarea name="note" minlength="12" required placeholder="Describe actual questions or tasks completed, observed result and limits"></textarea></label><button class="button" type="submit">Save human-reviewed result</button></form>${coiFormHtml}`;
    const actionBlock = e.status === 'submitted'
      ? `${assignFormHtml}${reviewFormHtml}`
      : `<div class="alert ${e.status === 'verified' ? 'good' : ''}"><strong>Reviewed by ${esc(e.verifier_name || 'Reviewer #' + e.verified_by)}</strong> (${esc(e.verification_method || 'n/a')} · Rubric: ${esc(e.rubric_code || 'practical_competency_v1')})${e.verified_at ? `<div class="sub">Reviewed at: ${esc(e.verified_at)}</div>` : ''}<div style="margin-top:6px">${esc(e.review_note || '')}</div>${e.expires_at ? `<div class="sub">Expires: ${esc(e.expires_at)} (${esc(e.validity_days || 365)} days)</div>` : ''}${e.reverification_note ? `<div class="sub">Re-verification: ${esc(e.reverification_note)}</div>` : ''}</div>`;
    const coiChip = e.my_coi_status ? badge(e.my_coi_status) : (e.coi_reassignment_status && e.coi_reassignment_status !== 'unattested' ? badge(e.coi_reassignment_status) : '');
    const rc = e.review_context;
    const rcHtml = rc ? `<div class="alert" style="margin:8px 0"><strong>Review context:</strong> Domain <b>${esc(rc.skill_domain)}</b> · Current state ${badge(rc.student_current_skill_state)} · Prior verified: ${rc.prior_verified_count} · Expired: ${rc.prior_expired_count} · Rejected: ${rc.prior_rejected_count}<div class="sub">${esc(rc.sufficiency_hint)}</div></div>` : '';
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(e.student_name)} · ${esc(e.kind)}${e.supersedes_evidence_id ? ` · Resubmission of #${e.supersedes_evidence_id}` : ''} · v${Number(e.row_version || 1)}</div><h2>${esc(e.skill)}</h2><p>#${e.id} · ${esc(e.title)}${e.linked_action_count ? ` · Linked to ${e.linked_action_count} action(s)` : ''}</p></div><div class="row" style="gap:6px">${coiChip}${badge(e.status)}</div></div><p>${esc(e.details)}</p>${rcHtml}${href ? `<p style="margin-top:6px"><a target="_blank" rel="noopener noreferrer" href="${esc(href)}">Inspect source reference</a></p>` : ''}${atts}<div class="divider"></div>${actionBlock}</section>`;
  }).join('') || empty('No evidence items match the current filter')}</div>
  <div style="margin-top:18px">${panel('My COI declarations & reassignments', 'Confidential record of conflicts you declared or items reassigned to you', myCoiDecls.length ? `<div class="table-wrap"><table><thead><tr><th>Target</th><th>Student</th><th>Status</th><th>Reason / Reassignment</th></tr></thead><tbody>${myCoiDecls.map(cd => `<tr><td>${esc(cd.target_type)} #${cd.target_id}</td><td>${esc(cd.student_name)}</td><td>${badge(cd.declaration_status)}</td><td class="small">${esc(cd.conflict_reason_code)}${cd.reassigned_to_name ? ` → ${esc(cd.reassigned_to_name)}` : ''}</td></tr>`).join('')}</tbody></table></div>` : empty('No COI declarations involving your account'))}</div>`;
}

async function mockReviewsView() {
  const [pending, histData] = await Promise.all([
    api('/mocks/pending-reviews'),
    api('/mocks/review-history'),
  ]);
  const revHist = histData.reviews || [];
  return `<div class="page-intro"><p>Provide constructive human feedback on student practice rounds. Feedback never verifies a professional skill or overrides placement eligibility.</p></div><div class="grid cols-equal">${pending.map(m => {
    const myCoiBlocked = ['conflict_declared', 'review_declined', 'reassigned_pending', 'reassigned'].includes(m.my_coi_status || '');
    const assignedElsewhere = m.coi_reassignment_status === 'reassigned' && m.reassigned_to_reviewer_id && Number(m.reassigned_to_reviewer_id) !== Number(me.id);
    const pendingReassign = m.coi_reassignment_status === 'reassigned_pending' || myCoiBlocked || assignedElsewhere;
    const coiChip = m.my_coi_status ? badge(m.my_coi_status) : (m.coi_reassignment_status && m.coi_reassignment_status !== 'unattested' ? badge(m.coi_reassignment_status) : '');
    const bodyHtml = pendingReassign
      ? `<div class="alert">Mock feedback blocked by Reviewer COI state (${esc(m.coi_reassignment_status || m.my_coi_status || 'blocked')}). ${m.reassigned_to_name ? 'Assigned assessor: ' + esc(m.reassigned_to_name) + '.' : 'Awaiting placement officer reassignment.'}</div>`
      : `<form class="form" data-form="mock-review" data-id="${m.id}"><div class="form inline"><label>Readiness rating (1–4, practice only)<select name="readiness_rating">${[1,2,3,4].map(n => `<option value="${n}" ${n === 2 ? 'selected' : ''}>${n}</option>`).join('')}</select></label><label>Reviewer COI attestation<select name="coi_attestation"><option value="no_known_conflict">No known conflict</option></select></label></div><label>Reviewer feedback (minimum 12 chars)<textarea name="feedback" minlength="12" required></textarea></label><button class="button secondary" type="submit">Save practice feedback</button></form><div class="divider"></div><form class="form" data-form="declare-coi"><input type="hidden" name="target_type" value="mock"><input type="hidden" name="target_id" value="${m.id}"><div class="form inline"><label>COI declaration<select name="declaration_status"><option value="conflict_declared">Declare conflict of interest</option><option value="review_declined">Decline review</option></select></label><label>Reason category<select name="conflict_reason_code"><option value="mentor_or_supervisor">Mentor / project supervisor</option><option value="personal_or_family">Personal or family tie</option><option value="department_policy">Department separation policy</option><option value="other_declared">Other declared conflict</option></select></label></div><label>Confidential COI rationale (min 8 chars)<input name="rationale" minlength="8" required placeholder="Explain conflict or recusal reason"></label><button class="button ghost" type="submit">Declare COI / recuse</button></form>`;
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(m.student_name)} · ${esc(m.role)}</div><h2>Mock #${m.id}</h2><p>Aptitude ${m.aptitude_score}/30 · Reasoning ${m.coding_score}/20</p></div><div class="row" style="gap:6px">${coiChip}${badge(m.interview_status)}</div></div><p>Weak topics: ${esc(m.weak_topics.join(', ') || 'None')}</p><div class="divider"></div>${bodyHtml}</section>`;
  }).join('') || empty('No mock reflections awaiting review')}</div>
  <div style="margin-top:18px">${panel('Completed mock reviews history', 'Recent human-authored practice feedback (never verifies skills)', revHist.length ? `<div class="table-wrap"><table><thead><tr><th>Mock / Track</th><th>Student</th><th>Reviewer</th><th>Rating</th><th>Feedback</th></tr></thead><tbody>${revHist.map(rh => `<tr><td>#${rh.mock_id} · ${esc(rh.role)}<div class="sub">${esc(rh.reviewed_at)}</div></td><td class="strong">${esc(rh.student_name)}</td><td>${esc(rh.reviewer_name)}</td><td>${rh.readiness_rating}/4</td><td class="small">${esc(rh.feedback)}</td></tr>`).join('')}</tbody></table></div>` : empty('No completed mock reviews yet'))}</div>`;
}

async function officerDrives() {
  const jobs = await api('/jobs');
  const rosterHtml = selectedDriveRoster ? (() => {
    const r = selectedDriveRoster;
    const rc = r.requirement_coverage || {};
    const perSkill = Object.entries(rc.per_skill_verified_counts || {});
    const unres = rc.unresolved_level_requirements || [];
    return `<div style="margin-bottom:18px">${panel(`Requirement coverage & explainable matches · ${r.job.company} · ${r.job.title}`, `Rule v${r.job.rule_version} · Cohort: ${rc.cohort_size ?? 0} · Eligible: ${rc.eligible ?? 0} · Ineligible: ${rc.ineligible ?? 0} · Unknown: ${rc.unknown_pending_verification ?? 0} · Ranking disabled`, `${perSkill.length ? `<div class="row" style="margin-bottom:10px">${perSkill.map(([sk, cnt]) => `<span class="chip">${esc(sk)}: ${cnt}/${rc.cohort_size ?? 0} verified</span>`).join('')}</div>` : ''}${unres.length ? `<div class="alert" style="margin-bottom:10px"><strong>CONF-14 unresolved level warning:</strong> ${unres.map(u => `${esc(u.skill)}=${esc(u.requested_level)} (${esc(u.status)})`).join(' · ')}</div>` : ''}${(r.students || []).length ? `<div class="table-wrap"><table><thead><tr><th>Student</th><th>Admin Eligibility</th><th>Skill Alignment</th><th>Skill Gaps / Unresolved</th><th>Suitability Context</th></tr></thead><tbody>${r.students.map(st => { const m = st.match || {}; return `<tr><td class="strong">${esc(st.name)}<div class="sub">${esc(st.branch || '—')}</div></td><td>${badge(m.administrative_eligibility?.status || 'unknown')}<div class="sub">Overall: ${esc(m.eligibility_result || '')}</div></td><td>${m.evidence_backed_skill_alignment?.verified_supported_count ?? 0}/${m.evidence_backed_skill_alignment?.required_count ?? 0} verified</td><td class="small">Missing: ${esc((m.missing_requirements || []).join(', ') || 'None')}${m.unresolved_requirements?.length ? ` · Unresolved: ${m.unresolved_requirements.length}` : ''}</td><td class="small">${m.placement_suitability_information?.related_learning_actions ?? 0} action(s) · ${esc(m.placement_suitability_information?.existing_application_stage || 'No app')}</td></tr>`; }).join('')}</tbody></table></div>` : empty('No active students in this college')}`, button('Close roster', 'close-drive-roster', '', 'ghost'))}</div>`;
  })() : '';
  return `<div class="page-intro"><p>Drive rules are deterministic, versioned and recorded in application snapshots. Closing a drive stops new applications and appeals without deleting existing records. Level requirements remain fail-closed until CONF-14 rubric equivalence is approved.</p></div>
  ${rosterHtml}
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
    const levelsText = Object.entries(j.required_skill_levels || {}).map(([k, v]) => `${k}:${v}`).join(', ');
    return `<section class="panel"><div class="panelhead"><div><div class="eyebrow">${esc(j.company)} · ${esc((j.opportunity_kind || 'full_time').replace('_', ' '))}</div><h2>${esc(j.title)}</h2><p>${esc(j.date_text)}${j.location ? ' · ' + esc(j.location) : ''} · Rule v${j.rule_version} · State v${Number(j.row_version || 1)}</p>${restrictions ? `<div class="sub">${esc(restrictions)}</div>` : ''}</div><div class="row" style="gap:6px">${badge(j.state)}${button('Eligibility roster', 'view-drive-roster', `data-id="${j.id}"`, 'ghost')}</div></div>${isCompleted ? `<div class="alert">Completed drives are terminal and cannot be reopened.</div>` : `<form class="form" data-form="job-state" data-id="${j.id}" style="margin-bottom:12px"><input type="hidden" name="expected_version" value="${Number(j.row_version || 1)}"><div class="row"><select name="state" aria-label="Drive status for ${esc(j.title)}" style="flex:1;border-radius:9px;border:1px solid #344560;background:#0d1728;padding:9px;color:#ebf4ff">${['upcoming','open','closed','completed'].map(s => `<option value="${s}" ${j.state === s ? 'selected' : ''}>${s}</option>`).join('')}</select><button class="button ghost" type="submit">Update status</button></div></form>`}${lockedRules ? `<div class="sub">Eligibility rules and metadata are locked on ${esc(j.state)} drives (Min CGPA ${j.min_cgpa}, Max backlogs ${j.max_backlogs}, Skills: ${esc(j.required_skills.join(', '))}).</div>` : `<form class="form" data-form="edit-job" data-id="${j.id}" style="margin-bottom:12px"><input type="hidden" name="expected_version" value="${Number(j.row_version || 1)}"><div class="sub strong">Edit drive metadata</div><div class="form inline"><label>Title<input name="title" required minlength="3" maxlength="100" value="${esc(j.title)}"></label><label>Location<input name="location" maxlength="120" value="${esc(j.location || '')}"></label></div><div class="form inline"><label>Drive date<input name="date_text" type="date" required value="${esc(j.date_text)}"></label><label>Type<select name="opportunity_kind"><option value="full_time" ${(j.opportunity_kind || 'full_time') === 'full_time' ? 'selected' : ''}>Full time</option><option value="internship" ${j.opportunity_kind === 'internship' ? 'selected' : ''}>Internship</option></select></label></div><button class="button ghost" type="submit">Save drive details</button></form><form class="form" data-form="rules" data-id="${j.id}"><input type="hidden" name="expected_rule_version" value="${Number(j.rule_version || 1)}"><div class="form inline"><label>Minimum CGPA<input name="min_cgpa" type="number" min="0" max="10" step="0.1" value="${j.min_cgpa}" required></label><label>Maximum backlogs<input name="max_backlogs" type="number" min="0" max="20" value="${j.max_backlogs}" required></label></div><div class="form inline"><label>Application open date<input name="application_open_date" type="date" value="${esc(j.application_open_date || '')}"></label><label>Application close date<input name="application_close_date" type="date" value="${esc(j.application_close_date || '')}"></label></div><label>Required skills, comma separated<input name="required_skills" value="${esc(j.required_skills.join(', '))}" required></label><label>Required skill levels (optional, e.g. SQL:proficient — CONF-14 fail-closed)<input name="required_skill_levels" value="${esc(levelsText)}" placeholder="Skill:verified|proficient|advanced"></label><div class="form inline"><label>Allowed branches (optional)<input name="allowed_branches" value="${esc((j.allowed_branches || []).join(', '))}"></label><label>Allowed grad years (optional)<input name="allowed_graduation_years" value="${esc((j.allowed_graduation_years || []).join(', '))}"></label></div><button class="button secondary" type="submit">Save new rule version</button></form>`}</section>`;
  }).join('')}</div>`;
}

async function officerApplications() {
  const [ov, schedData, offerData, coiData, escData] = await Promise.all([
    api('/officer/applications/overview' + qs(officerAppFilters)),
    api('/schedules'),
    api('/offers'),
    api('/coi/declarations'),
    api('/escalations'),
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
  const escalations = escData.escalations || [];
  const nextStages = {
    application_submitted: ['officer_screening', 'shortlisted', 'rejected'],
    officer_screening: ['shortlisted', 'assessment', 'rejected'],
    shortlisted: ['assessment', 'interview', 'final_selection', 'rejected'],
    assessment: ['interview', 'final_selection', 'rejected'],
    interview: ['final_selection', 'rejected'],
    final_selection: ['rejected'],
  };
  const historyPanel = selectedStudentHistory ? `<div style="margin-bottom:18px">${panel(`Decision history · ${selectedStudentHistory.student.name}`, 'Immutable eligibility recalculations and criteria changes', (selectedStudentHistory.decisions || []).length ? `<div class="table-wrap"><table><thead><tr><th>Time / Trigger</th><th>Drive</th><th>Change</th><th>Detail</th></tr></thead><tbody>${selectedStudentHistory.decisions.map(d => `<tr><td class="small">${esc(d.created_at)}<div>${badge(d.trigger_event)}</div></td><td>${esc(d.company)} · ${esc(d.job_title)}</td><td>${esc(d.previous_status || 'initial')} → ${badge(d.new_status)}</td><td class="small">${(d.changed_criteria || []).map(ch => `<div><b>${esc(ch.criterion)}</b>: ${esc(ch.from_status || 'none')} → ${esc(ch.to_status)}</div>`).join('')}<div class="sub">${esc(d.application_status_note)}</div></td></tr>`).join('')}</tbody></table></div>` : empty('No eligibility decision history recorded for this student yet'), button('Close history', 'close-student-history', '', 'ghost'))}</div>` : '';
  return `<div class="page-intro"><p>Manage the full placement pipeline: stage transitions with private officer notes, interview/assessment scheduling and outcomes, official offers, verified placement outcomes, appeals, COI reassignments, escalations, and academic verification.</p></div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Pending applications', s.pending_applications ?? 0, 'Awaiting officer review')}${metric('Schedules', schedules.filter(x => x.completion_status === 'scheduled' || x.completion_status === 'rescheduled').length, 'Active coordination')}${metric('Offers', offers.length, `${offers.filter(o => o.outcome_status === 'confirmed_placed').length} confirmed placed`)}${metric('Open escalations', escalations.filter(e => e.status === 'open' || e.status === 'in_review').length, 'Governance inbox')}</div>
  ${historyPanel}
  <div style="margin-bottom:18px">${panel('Filter applications & appeals', 'Scope oversight by campus drive and application status', `<form class="form" data-form="filter-officer-apps"><div class="form inline"><label>Drive<select name="job_id"><option value="">All drives</option>${drives.map(d => `<option value="${Number(d.id)}" ${String(officerAppFilters.job_id) === String(d.id) ? 'selected' : ''}>${esc(d.company)} · ${esc(d.title)}</option>`).join('')}</select></label><label>Application status<select name="status"><option value="">All statuses</option><option value="pending_officer_review" ${officerAppFilters.status === 'pending_officer_review' ? 'selected' : ''}>Pending review</option><option value="approved" ${officerAppFilters.status === 'approved' ? 'selected' : ''}>Approved</option><option value="rejected" ${officerAppFilters.status === 'rejected' ? 'selected' : ''}>Rejected</option><option value="withdrawn" ${officerAppFilters.status === 'withdrawn' ? 'selected' : ''}>Withdrawn</option></select></label></div><div class="row"><button class="button secondary" type="submit">Apply filters</button>${button('Reset', 'reset-officer-app-filters', '', 'ghost')}</div></form>`)}</div>
  <div class="grid cols-2">${panel('Application Pipeline', 'Stage transitions, private officer notes, immutable snapshots, scheduling, and offer issuance', apps.map(a => {
    const allowedNext = nextStages[a.pipeline_stage] || [];
    const canSchedule = !['rejected', 'withdrawn', 'offer_declined'].includes(a.pipeline_stage);
    const canOffer = ['shortlisted', 'assessment', 'interview', 'final_selection'].includes(a.pipeline_stage) && !a.offer;
    const snap = a.rule_snapshot || {};
    const stageHist = a.stage_history || [];
    return `<div class="listitem"><div class="row spread"><div><strong>${esc(a.student_name)}</strong><p>${esc(a.company)} · ${esc(a.title)} · Snapshot v${esc(a.snapshot_rule_version)} (Current v${esc(a.current_rule_version)})</p></div><div class="row" style="gap:6px">${a.eligibility_drift ? badge('eligibility drift') : ''}${badge(a.pipeline_stage || a.status)}${button('History', 'view-student-history', `data-id="${a.user_id}"`, 'ghost')}</div></div>
    <div class="sub" style="margin-top:4px">Snapshot: <b>${esc(snap.status || (snap.eligible ? 'eligible' : 'ineligible'))}</b> · Live: <b>${esc(a.live_status || 'unknown')}</b></div>
    ${a.eligibility_drift ? `<div class="alert" style="margin-top:8px"><strong>Live eligibility drift detected:</strong> ${a.drift_reasons.map(esc).join(' · ')}</div>` : ''}
    ${a.internal_notes ? `<div class="sub" style="margin-top:6px"><b>Confidential internal notes (officer-only):</b> ${esc(a.internal_notes)}</div>` : ''}
    ${stageHist.length ? `<div style="margin-top:6px">${stageHist.map(sh => `<div class="sub">• ${esc(sh.created_at)} <b>${esc(sh.from_stage || 'initial')} → ${esc(sh.to_stage)}</b>: ${esc(sh.student_visible_note || '')}</div>`).join('')}</div>` : ''}
    ${allowedNext.length ? `<form class="form" style="margin-top:10px" data-form="advance-stage" data-id="${a.id}"><input type="hidden" name="expected_version" value="${Number(a.row_version || 1)}"><div class="form inline"><label>Advance to stage (v${Number(a.row_version || 1)})<select name="to_stage">${allowedNext.map(st => `<option value="${st}">${esc(st.replace('_', ' '))}</option>`).join('')}</select></label><label>Student-visible note (min 6 chars)<input name="student_visible_note" minlength="6" required placeholder="Status update visible to student"></label></div><label>Internal note (confidential, officer-only)<input name="internal_note" maxlength="1000" placeholder="Optional private officer note"></label><button class="button secondary" type="submit">Update pipeline stage</button></form>` : ''}
    ${canSchedule ? `<form class="form" style="margin-top:10px" data-form="create-schedule" data-id="${a.id}"><div class="sub strong">Schedule assessment / interview</div><div class="form inline"><label>Type<select name="stage_type"><option value="assessment">Assessment</option><option value="technical_interview">Technical interview</option><option value="hr_interview">HR interview</option><option value="group_discussion">Group discussion</option></select></label><label>Date & time (UTC ISO)<input name="scheduled_at" required placeholder="2027-02-15T10:00:00Z"></label></div><label>Room or HTTPS meeting link<input name="location_or_link" required placeholder="Lab 302 or https://..."></label><button class="button ghost" type="submit">Create schedule</button></form>` : ''}
    ${canOffer ? `<form class="form" style="margin-top:10px" data-form="issue-offer" data-id="${a.id}"><div class="sub strong">Issue official offer</div><div class="form inline"><label>Issue date<input name="issue_date" type="date" required value="2027-02-20"></label><label>Response deadline<input name="response_deadline" type="date" required value="2027-02-27"></label></div><label>Compensation / offer terms summary (confidential)<input name="compensation_summary" required minlength="4" maxlength="300" placeholder="e.g. INR 8 LPA FTE — synthetic demo offer"></label><button class="button" type="submit">Issue offer</button></form>` : ''}
    </div>`;
  }).join('') || empty('No applications match the current filters'), button('Run expiry sweep', 'run-expiry-sweep', '', 'secondary'))}${panel('Student appeals', 'Reviewing an appeal does not silently change eligibility', appeals.map(a => `<div class="listitem"><div class="row spread"><div><strong>Appeal #${a.id} · ${esc(a.student_name)}</strong><p>${esc(a.company)} · ${esc(a.job_title)} · v${Number(a.row_version || 1)}</p></div>${badge(a.state)}</div><p style="margin-top:8px">${esc(a.reason)}</p>${a.state === 'open' ? `<form data-form="appeal-decision" data-id="${a.id}" class="form" style="margin-top:12px"><input type="hidden" name="expected_version" value="${Number(a.row_version || 1)}"><label>Review status<select name="state"><option value="resolved">Resolved</option><option value="rejected">Rejected</option></select></label><label>Review note<input name="note" minlength="12" required placeholder="Document the appeal outcome"></label><button type="submit" class="button secondary">Record appeal review</button></form>` : `<div class="sub">${esc(a.review_note || 'Reviewed')}</div>`}</div>`).join('') || empty('No appeals'))}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Interview & Assessment Coordination', 'Local scheduling with rescheduling, cancellation, and structured outcome recording', schedules.length ? schedules.map(sc => `<div class="listitem"><div class="row spread"><div><strong>#${sc.id} · ${esc(sc.student_name)}</strong><p>${esc(sc.company)} · ${esc(sc.stage_type.replace('_', ' '))} · ${esc(sc.scheduled_at)} · v${Number(sc.row_version || 1)}</p></div><div class="row" style="gap:6px">${badge(sc.completion_status)}${badge(sc.notification_status)}${sc.interview_outcome && sc.interview_outcome !== 'pending' ? badge(sc.interview_outcome) : ''}</div></div><div class="sub">${esc(sc.location_or_link)}${sc.reschedule_count ? ` · Rescheduled ${sc.reschedule_count}x` : ''}</div>${sc.outcome_note ? `<div class="sub">Outcome note: ${esc(sc.outcome_note)}</div>` : ''}${(sc.completion_status === 'scheduled' || sc.completion_status === 'rescheduled') ? `<form class="form" style="margin-top:8px" data-form="update-schedule" data-id="${sc.id}"><input type="hidden" name="expected_version" value="${Number(sc.row_version || 1)}"><div class="form inline"><label>Action<select name="action"><option value="complete">Mark completed</option><option value="reschedule">Reschedule</option><option value="cancel">Cancel</option></select></label><label>Outcome (on complete)<select name="interview_outcome"><option value="pending">Pending</option><option value="pass">Pass</option><option value="hold">Hold</option><option value="fail">Fail</option><option value="no_show">No show</option></select></label></div><div class="form inline"><label>New UTC ISO time (for reschedule)<input name="scheduled_at" placeholder="2027-02-18T11:00:00Z"></label><label>New room / link (optional)<input name="location_or_link" maxlength="300" placeholder="Updated room or HTTPS link"></label></div><label>Reason / outcome note<input name="reason" maxlength="500" placeholder="Reason for update (min 6 chars for reschedule/cancel)"></label><label>Outcome note (optional)<input name="outcome_note" maxlength="500" placeholder="Structured panel takeaway"></label><button class="button ghost" type="submit">Update schedule</button></form>` : ''}</div>`).join('') : empty('No schedules created yet'))}${panel('Offers & Confirmed Placement Outcomes', 'Verify accepted offers to confirm placement outcomes; duplicate confirmed outcomes per type are blocked', offers.length ? offers.map(o => `<div class="listitem"><div class="row spread"><div><strong>#${o.id} · ${esc(o.student_name)}</strong><p>${esc(o.company)} · ${esc(o.job_title)} (${esc(o.opportunity_kind.replace('_', ' '))}) · v${Number(o.row_version || 1)}</p></div><div class="row" style="gap:6px">${badge(o.offer_status)}${badge(o.outcome_status)}</div></div><div class="sub">Deadline: ${esc(o.response_deadline)} · Terms: ${esc(o.compensation_summary)}</div>${o.outcome_status === 'pending_officer_verification' ? `<form class="form" style="margin-top:8px" data-form="verify-offer-outcome" data-id="${o.id}"><input type="hidden" name="expected_version" value="${Number(o.row_version || 1)}"><label>Verification note (min 6 chars)<input name="note" required minlength="6" placeholder="Confirm official offer acceptance record"></label><button class="button" type="submit">Verify confirmed placement</button></form>` : ''}${(o.offer_status !== 'withdrawn_by_officer' && o.offer_status !== 'superseded') ? `<form class="form" style="margin-top:8px" data-form="correct-offer" data-id="${o.id}"><input type="hidden" name="expected_version" value="${Number(o.row_version || 1)}"><div class="form inline"><label>Correction status<select name="new_offer_status"><option value="withdrawn_by_officer">Withdraw by officer</option><option value="superseded">Supersede</option></select></label><label>Correction reason (min 12 chars)<input name="reason" required minlength="12" placeholder="Document auditable correction reason"></label></div><button class="button ghost" type="submit">Record correction</button></form>` : ''}</div>`).join('') : empty('No offers issued yet'))}</div>
  <div class="grid cols-2" style="margin-top:18px">${panel('Reviewer COI & Reassignment Queue', 'Confidential to reviewers, placement officers and college admins; conflicted assessors remain blocked', coiDecls.length ? coiDecls.map(cd => {
    const canReassign = ['conflict_declared', 'review_declined', 'reassigned_pending'].includes(cd.declaration_status);
    const candidatesForReassign = eligibleReviewers.filter(rv => Number(rv.id) !== Number(cd.reviewer_id) && Number(rv.id) !== Number(cd.student_id));
    return `<div class="listitem"><div class="row spread"><div><strong>COI #${cd.id} · ${esc(cd.target_type)} #${cd.target_id}</strong><p>Assessor: ${esc(cd.reviewer_name)} · Student: ${esc(cd.student_name)} · Reason: ${esc(cd.conflict_reason_code)} · v${Number(cd.row_version || 1)}</p></div><div class="row" style="gap:6px">${badge(cd.declaration_status)}</div></div>${cd.rationale ? `<div class="sub">Confidential rationale: ${esc(cd.rationale)}</div>` : ''}${cd.reassigned_to_name ? `<div class="sub">Reassigned to: <b>${esc(cd.reassigned_to_name)}</b> (${esc(cd.decided_at || '')})</div>` : ''}${canReassign && candidatesForReassign.length ? `<form class="form" style="margin-top:8px" data-form="reassign-coi" data-id="${cd.id}"><input type="hidden" name="expected_version" value="${Number(cd.row_version || 1)}"><div class="form inline"><label>Reassign to eligible assessor<select name="reassigned_to_reviewer_id">${candidatesForReassign.map(rv => `<option value="${rv.id}">${esc(rv.name)} (${esc(rv.role)})</option>`).join('')}</select></label><label>Reassignment audit note (min 6 chars)<input name="note" required minlength="6" value="Reassigned after reviewer COI recusal"></label></div><div class="row"><button class="button secondary" type="submit">Reassign assessor</button>${cd.declaration_status !== 'reassigned_pending' ? button('Mark pending', 'mark-coi-pending', `data-id="${cd.id}" data-ver="${Number(cd.row_version || 1)}"`, 'ghost') : ''}</div></form>` : ''}</div>`;
  }).join('') : empty('No reviewer COI declarations recorded yet'))}${panel('Workflow Escalations Inbox', 'Track stalled reviews, COI conflicts, academic discrepancies, and policy questions', `<form class="form" style="margin-bottom:14px" data-form="create-escalation"><div class="form inline"><label>Target type<select name="target_type"><option value="evidence">Evidence</option><option value="application">Application</option><option value="student">Student</option><option value="drive">Drive</option><option value="coi">COI declaration</option></select></label><label>Target ID<input name="target_id" type="number" min="1" required placeholder="e.g. 1"></label></div><div class="form inline"><label>Category<select name="category"><option value="stalled_review">Stalled review</option><option value="coi_conflict">COI conflict</option><option value="academic_discrepancy">Academic discrepancy</option><option value="eligibility_policy">Eligibility policy</option><option value="other">Other</option></select></label><label>Summary (min 8 chars)<input name="summary" required minlength="8" maxlength="600" placeholder="Describe escalation reason"></label></div><button class="button secondary" type="submit">Create escalation</button></form>${escalations.length ? escalations.map(es => `<div class="listitem"><div class="row spread"><div><strong>#${es.id} · ${esc(es.target_type)} #${es.target_id}</strong><p>${esc(es.category.replace(/_/g, ' '))} · Raised by ${esc(es.raised_by_name)} · v${Number(es.row_version || 1)}</p></div>${badge(es.status)}</div><p style="margin-top:4px">${esc(es.summary)}</p>${es.resolution_note ? `<div class="sub">Resolution (${esc(es.resolved_by_name || 'Officer')}): ${esc(es.resolution_note)}</div>` : ''}${(es.status === 'open' || es.status === 'in_review') ? `<form class="form" style="margin-top:8px" data-form="update-escalation" data-id="${es.id}"><input type="hidden" name="expected_version" value="${Number(es.row_version || 1)}"><div class="form inline"><label>Next status<select name="status"><option value="in_review">In review</option><option value="resolved">Resolved</option><option value="dismissed">Dismissed</option></select></label><label>Resolution note (min 6 chars)<input name="resolution_note" required minlength="6" maxlength="600" placeholder="Document outcome"></label></div><button class="button ghost" type="submit">Update escalation</button></form>` : ''}</div>`).join('') : empty('No escalations recorded yet')}`)}</div>
  <div style="margin-top:18px">${panel('Students Awaiting Academic Verification', 'Confirm official CGPA and backlog count for self-registered students before eligibility checks can pass', unverified.length ? `<div class="grid cols-equal">${unverified.map(st => `<div class="listitem"><strong>${esc(st.name)}</strong><p>${esc(st.email)} · ${esc(st.branch || 'Branch unset')}</p><form class="form" style="margin-top:10px" data-form="verify-academics" data-id="${st.id}"><label>Official branch<input name="branch" required minlength="2" value="${esc(st.branch || '')}"></label><div class="form inline"><label>Verified CGPA<input name="cgpa" type="number" min="0" max="10" step="0.1" required></label><label>Verified backlogs<input name="backlogs" type="number" min="0" max="20" required value="0"></label></div><label>Verification note (min 6 chars)<input name="note" required minlength="6" placeholder="e.g. Verified against Sem 6 marksheet"></label><button class="button secondary" type="submit">Verify academic standing</button></form></div>`).join('')}</div>` : empty('All active students have college-verified academic records'))}</div>`;
}

async function institutionalReportsView() {
  const isOfficer = me.role === 'officer' || me.role === 'college_admin';
  const [rep, fairAudit] = await Promise.all([
    api('/reports/institutional' + qs(reportFilters)),
    isOfficer ? api('/intelligence/fairness-audit') : Promise.resolve(null),
  ]);
  const sum = rep.student_skill_and_evidence_summary || {};
  const dq = rep.data_quality_and_missing_indicators || {};
  const gaps = rep.skill_gap_summary || [];
  const roleCov = rep.role_specific_skill_coverage || [];
  const drives = rep.drive_participation_and_eligibility || [];
  const workload = rep.review_workload || [];
  const stageRows = rep.application_progress ? Object.entries(rep.application_progress).filter(([, n]) => n > 0) : [];
  const opts = rep.available_filter_options || {};
  const subBranches = rep.subgroup_breakdowns?.by_branch || [];
  const subYears = rep.subgroup_breakdowns?.by_graduation_year || [];
  const unres = rep.unresolved_requirements_summary || {};
  const psInfo = rep.privacy_suppression || {};
  const supTok = psInfo.display_token || '<3 (suppressed)';
  const fmtCount = v => (v === null || v === undefined ? supTok : String(v));
  const supBanner = (psInfo.cohort_suppressed || psInfo.evidence_filter_suppressed || psInfo.skill_filter_suppressed || psInfo.complementary_suppression_applied)
    ? `<div class="alert" style="margin-bottom:18px"><strong>Privacy suppression active (threshold &lt;${esc(psInfo.threshold ?? 3)}):</strong> Non-zero counts for small cohorts/groups are withheld as <code>${esc(supTok)}</code>${psInfo.complementary_suppression_applied ? ' with complementary secondary suppression' : ''}. Exact zeros are preserved.</div>`
    : '';
  const exportBtns = isOfficer
    ? `<div class="row">${button('Export JSON', 'export-report', 'data-format="json"', 'secondary')}${button('Export CSV', 'export-report', 'data-format="csv"', 'ghost')}</div>`
    : '';
  return `<div class="page-intro"><p>${esc(rep.privacy_notice || '')} Generated: <code>${esc(rep.generated_at)}</code>. Engine: <code>${esc(rep.engine_version || 'det-intel-v1.0')}</code>. Scope: <strong>${esc(rep.scope)}</strong>.</p></div>
  ${supBanner}
  <div style="margin-bottom:18px">${panel('Filter institutional intelligence', 'Authorized tenant-scoped filters (small groups <3 are privacy-suppressed)', `<form class="form" data-form="filter-reports"><div class="form inline"><label>Branch / department<select name="branch"><option value="">All branches</option>${(opts.branches || []).map(b => `<option value="${esc(b)}" ${reportFilters.branch === b ? 'selected' : ''}>${esc(b)}</option>`).join('')}</select></label><label>Graduation year<select name="graduation_year"><option value="">All cohorts</option>${(opts.graduation_years || []).map(y => `<option value="${y}" ${String(reportFilters.graduation_year) === String(y) ? 'selected' : ''}>${y}</option>`).join('')}</select></label><label>Drive<select name="job_id"><option value="">All drives</option>${(opts.drives || []).map(d => `<option value="${d.id}" ${String(reportFilters.job_id) === String(d.id) ? 'selected' : ''}>${esc(d.label)}</option>`).join('')}</select></label></div><div class="form inline"><label>Skill category<select name="skill_category"><option value="">All categories</option>${(opts.skill_categories || []).map(c => `<option value="${esc(c)}" ${reportFilters.skill_category === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></label><label>Evidence status<select name="evidence_status"><option value="">All statuses</option>${(opts.evidence_statuses || []).map(st => `<option value="${esc(st)}" ${reportFilters.evidence_status === st ? 'selected' : ''}>${esc(st)}</option>`).join('')}</select></label></div><div class="row"><button class="button secondary" type="submit">Apply filters</button>${button('Reset filters', 'reset-report-filters', '', 'ghost')}</div></form>`)}</div>
  <div class="grid stats" style="margin-bottom:18px">${metric('Active students', fmtCount(sum.active_students), 'After active filters')}${metric('Verified skills', fmtCount(sum.skill_state_counts?.verified), 'Human-assessed, unexpired')}${metric('Unverified academics', fmtCount(dq.unverified_academics_count), 'Missing/unknown standing')}${metric('Unresolved CONF-14', unres.count ?? 0, 'Fail-closed requirements')}</div>
  <div style="margin-bottom:18px">${panel('Data quality & missing-vs-zero semantics', 'Distinguishes undefined denominators (null) and privacy-suppressed counts (<3) from measured zeros', `<div class="row" style="margin-bottom:10px"><span class="chip orange">Unverified academics: ${esc(fmtCount(dq.unverified_academics_count))}</span><span class="chip">Unset grad year: ${esc(fmtCount(dq.unset_graduation_year_count))}</span><span class="chip">Drives without windows: ${dq.drives_without_windows_count ?? 0}</span><span class="chip orange">A7: ${esc(dq.a7_status || 'MANDATORILY_DISABLED')}</span></div><div class="alert">${esc(dq.missing_vs_zero_policy || '')}</div>`, exportBtns)}</div>
  <div class="grid cols-2" style="margin-bottom:18px">${panel('Evidence & skill state breakdown', 'Aggregated from stored facts only', `<div class="table-wrap"><table><thead><tr><th>Category</th><th>Count</th></tr></thead><tbody>${Object.entries(sum.skill_state_counts || {}).map(([k, v]) => `<tr><td>Skill: ${badge(k)}</td><td class="strong">${esc(fmtCount(v))}</td></tr>`).join('')}${Object.entries(sum.evidence_by_status || {}).map(([k, v]) => `<tr><td>Evidence: ${badge(k)}</td><td class="strong">${esc(fmtCount(v))}</td></tr>`).join('')}</tbody></table></div>`)}${panel('Review workload & COI counts', 'Confidential COI rationales are never included in reports', workload.length ? `<div class="table-wrap"><table><thead><tr><th>Reviewer</th><th>Pending</th><th>Verified</th><th>Rejected</th><th>COI</th></tr></thead><tbody>${workload.map(w => `<tr><td class="strong">${esc(w.reviewer_name)}<div class="sub">${esc(w.role)}</div></td><td>${esc(fmtCount(w.assigned_pending))}</td><td>${esc(fmtCount(w.verified_count))}</td><td>${esc(fmtCount(w.rejected_count))}</td><td>${esc(fmtCount(w.coi_declarations_count))}</td></tr>`).join('')}</tbody></table></div>` : empty('No reviewers'))}</div>
  <div class="grid cols-2" style="margin-bottom:18px">${panel('Role-specific skill coverage', 'Students meeting ALL verified required skills for each role track', roleCov.length ? `<div class="table-wrap"><table><thead><tr><th>Role track</th><th>Drives</th><th>Full match</th><th>Ratio</th></tr></thead><tbody>${roleCov.map(rc => `<tr><td class="strong">${esc(rc.role_type)}</td><td>${rc.drives}</td><td>${esc(fmtCount(rc.students_meeting_all_verified_skills))}/${esc(fmtCount(rc.cohort_size))}</td><td>${rc.coverage_ratio === null ? '— (null)' : `${(rc.coverage_ratio * 100).toFixed(1)}%`}</td></tr>`).join('')}</tbody></table></div>` : empty('No role tracks'))}${panel('Privacy-preserving subgroup summaries', esc(rep.subgroup_breakdowns?.policy || 'Small groups <3 suppressed'), `<div class="table-wrap"><table><thead><tr><th>Group</th><th>Students</th><th>With verified skill</th></tr></thead><tbody>${subBranches.map(b => `<tr><td>Branch: ${esc(b.group)}</td><td>${b.students.suppressed ? badge('suppressed') : esc(b.students.display)}</td><td>${b.students_with_verified_skill.suppressed ? badge('suppressed') : esc(b.students_with_verified_skill.display)}</td></tr>`).join('')}${subYears.map(y => `<tr><td>Cohort: ${esc(y.group)}</td><td>${y.students.suppressed ? badge('suppressed') : esc(y.students.display)}</td><td>${y.students_with_verified_skill.suppressed ? badge('suppressed') : esc(y.students_with_verified_skill.display)}</td></tr>`).join('')}</tbody></table></div>`)}</div>
  <div style="margin-bottom:18px">${panel('Cohort skill-gap matrix across drives', 'Separates missing skills from claimed, pending, expired, and verified skills', gaps.length ? `<div class="table-wrap"><table><thead><tr><th>Skill</th><th>Drives</th><th>Verified</th><th>Pending</th><th>Claimed</th><th>Expired</th><th>Missing</th><th>Actions</th></tr></thead><tbody>${gaps.map(g => `<tr><td class="strong">${esc(g.skill)}</td><td>${g.drives}</td><td>${esc(fmtCount(g.verified))}</td><td>${esc(fmtCount(g.evidence_linked))}</td><td>${esc(fmtCount(g.claimed))}</td><td>${esc(fmtCount(g.expired))}</td><td>${esc(fmtCount(g.missing))}</td><td>${esc(fmtCount(g.learning_actions))}</td></tr>`).join('')}</tbody></table></div>` : empty('No drive skill requirements configured'))}</div>
  ${isOfficer ? `<div class="grid cols-2" style="margin-bottom:18px">${panel('Drive eligibility & conversion rates', 'Conversion rate shows — (null) when eligible count is zero', drives.length ? `<div class="table-wrap"><table><thead><tr><th>Drive</th><th>Eligible</th><th>Ineligible</th><th>Unknown</th><th>Applied</th><th>Conv. rate</th></tr></thead><tbody>${drives.map(d => `<tr><td class="strong">${esc(d.company)} · ${esc(d.title)}<div class="sub">${badge(d.state)}</div></td><td>${esc(fmtCount(d.eligible_count))}</td><td>${esc(fmtCount(d.ineligible_count))}</td><td>${esc(fmtCount(d.unknown_pending_verification_count))}</td><td>${esc(fmtCount(d.applications_count))}</td><td>${d.application_conversion_rate === null ? '— (null)' : `${(d.application_conversion_rate * 100).toFixed(1)}%`}</td></tr>`).join('')}</tbody></table></div>` : empty('No drives'))}${panel('Application funnel & offers', 'Excludes compensation terms for aggregate privacy', stageRows.length ? `<div class="table-wrap"><table><thead><tr><th>Stage</th><th>Count</th></tr></thead><tbody>${stageRows.map(([st, n]) => `<tr><td>${badge(st)}</td><td class="strong">${esc(fmtCount(n))}</td></tr>`).join('')}</tbody></table></div>` : empty('No applications yet'))}</div>` : ''}
  ${fairAudit ? panel('Fairness & Consistency Audit', `Status: ${fairAudit.status} · Demographic attributes collected: No (${fairAudit.demographic_fairness_claims})`, `<div class="row" style="margin-bottom:10px">${badge(fairAudit.status)}<span class="chip green">Determinism: ${fairAudit.determinism_verified ? 'Verified' : 'Failed'}</span><span class="chip">Pairs checked: ${fairAudit.student_job_pairs_evaluated}</span><span class="chip">Equivalent groups: ${fairAudit.equivalent_input_groups_checked}</span><span class="chip">Unsupported diffs: ${(fairAudit.unsupported_differences || []).length}</span></div><div class="sub">Explainable factors — Unverified academics: ${fairAudit.explainable_factors?.missing_academic_verification_students ?? 0} · Incomplete evidence: ${fairAudit.explainable_factors?.incomplete_evidence_students ?? 0} · Distinct branches: ${fairAudit.explainable_factors?.distinct_branches ?? 0} · Drives with unresolved CONF-14: ${fairAudit.explainable_factors?.drives_with_unresolved_conf14_levels ?? 0}</div>`, button('Record audit snapshot', 'record-fairness-audit', '', 'secondary')) : ''}`;
}

async function collegeUsersView() {
  const users = await api('/college/users');
  return `<div class="grid cols-2">${panel('Provision college user', 'Leave CGPA/backlogs blank for students to keep academic standing unverified (null)', `<form class="form" data-form="provision-user"><label>Full name<input name="name" required></label><label>Email<input name="email" type="email" required></label><label>Role<select name="role"><option value="student">student</option><option value="reviewer">reviewer</option><option value="officer">officer</option><option value="recruiter">recruiter</option></select></label><label>Branch / department<input name="branch"></label><div class="form inline"><label>CGPA (optional — blank = unverified)<input name="cgpa" type="number" step="0.1" min="0" max="10" placeholder="Leave blank if unknown"></label><label>Backlogs (optional — blank = unverified)<input name="backlogs" type="number" min="0" max="20" placeholder="Leave blank if unknown"></label></div><label>Initial password (10+ chars, strong)<input name="password" type="password" minlength="10" required></label><button class="button" type="submit">Create user</button></form>`)}${panel('Workspace users', `${users.length} account(s) in this college`, `<div class="table-wrap"><table><thead><tr><th>Name & academics</th><th>Role</th><th>Status</th><th>Actions</th></tr></thead><tbody>${users.map(u => `<tr><td class="strong">${esc(u.name)}<div class="sub">${esc(u.email)}${u.role === 'student' ? ` · ${u.academic_verified ? `CGPA ${esc(u.cgpa)}, Backlogs ${esc(u.backlogs)} (verified)` : 'Academics unverified'}` : ''}</div>${!u.erased_at && u.role === 'student' ? `<form class="form" style="margin-top:8px" data-form="edit-college-user" data-id="${u.id}"><div class="form inline"><input name="branch" aria-label="Branch for ${esc(u.name)}" value="${esc(u.branch || '')}" placeholder="Branch"><input name="cgpa" aria-label="CGPA for ${esc(u.name)}" type="number" step="0.1" min="0" max="10" value="${u.cgpa ?? ''}" placeholder="CGPA"><input name="backlogs" aria-label="Backlogs for ${esc(u.name)}" type="number" min="0" max="20" value="${u.backlogs ?? ''}" placeholder="Backlogs"><button class="button ghost" type="submit">Save</button></div></form>` : ''}</td><td>${badge(u.role)}</td><td>${u.erased_at ? badge('erased') : u.is_active ? badge('active') : badge('suspended')}</td><td>${!u.erased_at && u.role !== 'platform_admin' ? button(u.is_active ? 'Deactivate' : 'Activate', 'toggle-user', `data-id="${u.id}" data-active="${u.is_active ? 'false' : 'true'}"`, 'ghost') : '—'}</td></tr>`).join('')}</tbody></table></div>`)}</div>`;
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
  const [data, notifs, opsStatus] = await Promise.all([api('/admin/overview'), api('/notifications'), api('/admin/ops/status')]);
  const lastRet = opsStatus.last_retention_run;
  return `<div class="banner"><div><div class="eyebrow">Platform governance · zero student PII</div><h2>Multi-tenant health and audit integrity.</h2><p>Platform administrators manage college workspaces and retention hygiene without inspecting student profiles or evidence records.</p></div><div class="symbol">◎</div></div><div class="grid stats">${metric('College tenants', data.tenants.length, 'Total registered')}${metric('Active tenants', data.tenants.filter(t => t.status === 'active').length, 'Operational')}${metric('PII exposed', String(data.pii_exposed), 'Aggregates only')}${metric('AI agents', 'Disabled', 'Not implemented')}</div>
  <div style="margin-top:18px">${panel('Live infrastructure & operations status', `Environment: ${esc(opsStatus.environment)} · Uptime: ${esc(opsStatus.uptime_seconds)}s · External WORM anchoring: ${esc(opsStatus.external_anchoring_status)}`, `<div class="row" style="margin-bottom:10px"><span class="chip ${opsStatus.service_status === 'ok' ? 'green' : 'orange'}">Service: ${esc(opsStatus.service_status)}</span><span class="chip ${opsStatus.database?.database === 'ok' ? 'green' : 'orange'}">DB: ${esc(opsStatus.database?.backend || '—')} (${esc(opsStatus.database?.database || '—')}, v${esc(opsStatus.database?.schema_version ?? '—')})</span><span class="chip ${opsStatus.storage?.status === 'ok' ? 'green' : 'orange'}">Storage: ${esc(opsStatus.storage?.backend || '—')} (${esc(opsStatus.storage?.status || '—')})</span><span class="chip ${opsStatus.rate_limiter?.status === 'degraded' ? 'orange' : 'green'}">Rate limiter: ${esc(opsStatus.rate_limiter?.backend || '—')} (${esc(opsStatus.rate_limiter?.status || 'ok')})</span><span class="chip">24h security failures: ${esc(opsStatus.security_failures_last_24h ?? '—')}</span></div><div class="sub">Last retention run: ${lastRet ? `${esc(lastRet.at)} — ${esc(JSON.stringify(lastRet.detail))}` : 'None recorded yet'}</div>`, `<div class="row">${button('Retention dry-run', 'retention-dry-run', '', 'secondary')}${button('Run live retention cleanup', 'retention-live-run', '', 'ghost')}</div>`)}</div>
  <div style="margin-top:18px">${renderNotificationsPanel(notifs)}</div>
  <div style="margin-top:18px">${panel('Tenant audit summary', 'Per-tenant hash-chain integrity check', `<div class="table-wrap"><table><thead><tr><th>College</th><th>Status</th><th>Users</th><th>Students</th><th>Drives</th><th>Evidence</th><th>Audit</th></tr></thead><tbody>${data.tenants.map(t => `<tr><td class="strong">${esc(t.name)}<div class="sub">${esc(t.slug)}</div></td><td>${badge(t.status)}</td><td>${t.active_users}</td><td>${t.active_students}</td><td>${t.drives}</td><td>${t.evidence_items}</td><td>${badge(t.audit_integrity)} (${t.audit_events})</td></tr>`).join('')}</tbody></table></div>`)}</div>`;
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
  student: { overview: studentOverview, profile: studentProfile, gaps: studentGaps, jobs: studentJobs, placement: studentPlacement, engines: enginesRiseView, 'ai-gov': aiGovernanceView, mock: studentMock, privacy: studentPrivacy, security: accountSecurityView },
  reviewer: { overview: reviewerOverview, students: studentsMentoringView, reviews: officerReviews, engines: enginesRiseView, 'ai-gov': aiGovernanceView, 'mock-reviews': mockReviewsView, reports: institutionalReportsView, security: accountSecurityView },
  officer: { overview: officerOverview, students: studentsMentoringView, reviews: officerReviews, engines: enginesRiseView, 'ai-gov': aiGovernanceView, 'mock-reviews': mockReviewsView, drives: officerDrives, applications: officerApplications, reports: institutionalReportsView, audit: officerAudit, security: accountSecurityView },
  college_admin: { overview: officerOverview, students: studentsMentoringView, reviews: officerReviews, engines: enginesRiseView, 'ai-gov': aiGovernanceView, 'mock-reviews': mockReviewsView, drives: officerDrives, applications: officerApplications, reports: institutionalReportsView, users: collegeUsersView, audit: officerAudit, security: accountSecurityView },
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
    if (shouldFocusMain) {
      shouldFocusMain = false;
      const mainEl = document.getElementById('main-content');
      if (mainEl) mainEl.focus({ preventScroll: true });
    }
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
  if (form.dataset.submitting === '1') return;
  form.dataset.submitting = '1';
  const submitBtn = form.querySelector('button[type="submit"]');
  if (submitBtn) submitBtn.disabled = true;
  const t = form.dataset.form, d = formData(form), id = Number(form.dataset.id);
  try {
    if (t === 'rise-facility') {
      await api('/engines/rise/facilities', { method: 'POST', body: { facility_code: d.facility_code, name: d.name, capacity: Number(d.capacity) } });
      notify('RISE shared facility registered');
      return render();
    }
    if (t === 'rise-capacity') {
      await api(`/engines/rise/facilities/${id}/capacity`, { method: 'POST', body: { expected_version: Number(d.expected_version), new_capacity: Number(d.new_capacity) } });
      notify('RISE facility capacity reconciled');
      return render();
    }
    if (t === 'rise-proof') {
      await api(`/engines/rise/reservations/${id}/execution-proof`, {
        method: 'POST',
        body: {
          token_digest_sha256: d.token_digest_sha256,
          actual_start_utc: d.actual_start_utc,
          actual_end_utc: d.actual_end_utc,
          nda_safe_feedback: d.nda_safe_feedback || '',
        },
      });
      notify('RISE supervisor execution proof verified');
      return render();
    }
    if (t === 'login') {
      const r = await api('/auth/login', { method: 'POST', body: d, ignoreAuthRedirect: true });
      csrfToken = r.csrf_token || '';
      view = 'overview';
      shouldFocusMain = true;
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
        degree_programme: d.degree_programme || '',
        current_semester: d.current_semester ? Number(d.current_semester) : null,
        headline: d.headline || '',
        bio: d.bio || '',
        portfolio_url: d.portfolio_url || '',
        target_roles: (d.target_roles || '').split(',').map(s => s.trim()).filter(Boolean),
      };
      await api('/me/profile', { method: 'PUT', body: payload });
      notify('Profile updated');
      return render();
    }
    if (t === 'claim-skill') {
      await api('/skills/claim', { method: 'POST', body: { skill: d.skill } });
      notify('Skill claimed (not yet evidenced or verified)');
      return render();
    }
    if (t === 'add-experience') {
      const payload = {
        kind: d.kind,
        title: d.title,
        organization: d.organization || '',
        role_title: d.role_title || '',
        start_date: d.start_date || null,
        end_date: d.end_date || null,
        summary: d.summary || '',
        project_url: d.project_url || '',
        skills_used: (d.skills_used || '').split(',').map(s => s.trim()).filter(Boolean),
      };
      await api('/me/experiences', { method: 'POST', headers: { 'Idempotency-Key': newIdemKey() }, body: payload });
      notify('Experience entry saved (self-reported)');
      return render();
    }
    if (t === 'submit-appeal') {
      const out = await api(`/jobs/${id}/appeal`, { method: 'POST', headers: { 'Idempotency-Key': newIdemKey() }, body: { reason: d.reason } });
      notify('Appeal #' + out.appeal_id + ' submitted for human review');
      return render();
    }
    if (t === 'assign-reviewer') {
      await api(`/evidence/${id}/assign-reviewer`, { method: 'POST', body: { reviewer_id: Number(d.reviewer_id) } });
      notify('Reviewer assigned to evidence #' + id);
      return render();
    }
    if (t === 'assign-mentor') {
      await api('/mentor/assignments', { method: 'POST', body: { mentor_id: Number(d.mentor_id), student_id: Number(d.student_id), status: d.status || 'active', note: d.note || '' } });
      notify('Mentor assignment saved');
      return render();
    }
    if (t === 'mentor-feedback') {
      const payload = { feedback: d.feedback };
      if (d.override_reason && d.override_reason.trim()) payload.override_reason = d.override_reason.trim();
      await api(`/learning/actions/${id}/feedback`, { method: 'POST', body: payload });
      notify('Advisory mentor feedback saved (does not verify skill)');
      if (selectedMentorStudent?.profile?.student?.id) {
        const sid = selectedMentorStudent.profile.student.id;
        const [profile, graph, experiences, actions, readiness] = await Promise.all([
          api(`/students/${sid}/profile`),
          api(`/students/${sid}/skill-graph`),
          api(`/students/${sid}/experiences`),
          api(`/students/${sid}/learning-actions`),
          api(`/students/${sid}/readiness`),
        ]);
        selectedMentorStudent = { profile, graph, experiences, actions, readiness };
      }
      return render();
    }
    if (t === 'create-escalation') {
      await api('/escalations', { method: 'POST', body: { target_type: d.target_type, target_id: Number(d.target_id), category: d.category, summary: d.summary } });
      notify('Workflow escalation created');
      return render();
    }
    if (t === 'update-escalation') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      await api(`/escalations/${id}`, { method: 'PATCH', headers: ev ? { 'If-Match': String(ev) } : {}, body: { status: d.status, resolution_note: d.resolution_note, ...(ev ? { expected_version: ev } : {}) } });
      notify('Escalation updated');
      return render();
    }
    if (t === 'edit-job') {
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      await api(`/jobs/${id}`, { method: 'PATCH', headers: ev ? { 'If-Match': String(ev) } : {}, body: { title: d.title, location: d.location || '', date_text: d.date_text, opportunity_kind: d.opportunity_kind, ...(ev ? { expected_version: ev } : {}) } });
      if (selectedDriveRoster?.job?.id && Number(selectedDriveRoster.job.id) === Number(id)) {
        selectedDriveRoster = await api(`/jobs/${id}/placement-matches`);
      }
      notify('Drive metadata updated');
      return render();
    }
    if (t === 'edit-college-user') {
      const payload = { branch: d.branch || '' };
      if (d.cgpa !== '' && d.cgpa !== undefined) payload.cgpa = Number(d.cgpa);
      if (d.backlogs !== '' && d.backlogs !== undefined) payload.backlogs = Number(d.backlogs);
      await api(`/college/users/${id}`, { method: 'PATCH', body: payload });
      notify('Student academic record updated and eligibility recalculated');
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
    if (t === 'filter-reports') {
      reportFilters = {
        branch: d.branch || '',
        graduation_year: d.graduation_year || '',
        job_id: d.job_id || '',
        skill_category: d.skill_category || '',
        evidence_status: d.evidence_status || '',
      };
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
      reviewFilters = { status: d.status || 'submitted', skill: (d.skill || '').trim(), kind: d.kind || '', assigned_to_me: d.assigned_to_me || '' };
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
      if (selectedDriveRoster?.job?.id && Number(selectedDriveRoster.job.id) === Number(id)) {
        selectedDriveRoster = await api(`/jobs/${id}/placement-matches`);
      }
      notify('Drive status updated');
      return render();
    }
    if (t === 'evidence') {
      const payload = { skill: d.skill, kind: d.kind, title: d.title, source_url: d.source_url || '', details: d.details || '' };
      if (d.supersedes_evidence_id) payload.supersedes_evidence_id = Number(d.supersedes_evidence_id);
      await api('/evidence', { method: 'POST', headers: { 'Idempotency-Key': newIdemKey() }, body: payload });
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
      if (!d.application_open_date) delete d.application_open_date;
      if (!d.application_close_date) delete d.application_close_date;
      if (typeof d.required_skill_levels === 'string') {
        const parsedLevels = {};
        for (const pair of d.required_skill_levels.split(',').map(x => x.trim()).filter(Boolean)) {
          const [sk, lv] = pair.split(':').map(x => (x || '').trim());
          if (sk && lv) parsedLevels[sk] = lv;
        }
        if (Object.keys(parsedLevels).length) d.required_skill_levels = parsedLevels;
        else delete d.required_skill_levels;
      }
      const erv = d.expected_rule_version ? Number(d.expected_rule_version) : undefined;
      if (erv) d.expected_rule_version = erv;
      await api(`/jobs/${id}/rules`, { method: 'PUT', headers: erv ? { 'If-Match': String(erv) } : {}, body: d });
      if (selectedDriveRoster?.job?.id && Number(selectedDriveRoster.job.id) === Number(id)) {
        selectedDriveRoster = await api(`/jobs/${id}/placement-matches`);
      }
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
      if (d.location_or_link) payload.location_or_link = d.location_or_link;
      if (d.action === 'complete' && d.interview_outcome) payload.interview_outcome = d.interview_outcome;
      if (d.outcome_note) payload.outcome_note = d.outcome_note;
      await api(`/schedules/${id}`, { method: 'PATCH', headers: ev ? { 'If-Match': String(ev) } : {}, body: payload });
      notify('Schedule updated');
      return render();
    }
    if (t === 'issue-offer') {
      await api(`/applications/${id}/offer`, { method: 'POST', headers: { 'Idempotency-Key': newIdemKey() }, body: d });
      notify('Official offer issued (awaiting student response)');
      return render();
    }
    if (t === 'respond-offer') {
      if (!confirm(`Confirm your decision to ${d.decision} this official offer? This action cannot be undone.`)) return;
      const ev = d.expected_version ? Number(d.expected_version) : undefined;
      await api(`/offers/${id}/respond`, { method: 'POST', headers: { 'Idempotency-Key': newIdemKey(), ...(ev ? { 'If-Match': String(ev) } : {}) }, body: { decision: d.decision, note: d.note || '' } });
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
      d.cgpa = d.cgpa === '' || d.cgpa === undefined ? null : Number(d.cgpa);
      d.backlogs = d.backlogs === '' || d.backlogs === undefined ? null : Number(d.backlogs);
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
  finally {
    delete form.dataset.submitting;
    if (submitBtn) submitBtn.disabled = false;
  }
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
  if (n) { view = n.dataset.nav; quizPage = 0; shouldFocusMain = true; return render(); }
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
    if (act === 'retention-live-run') {
      if (!confirm('Execute LIVE retention cleanup (deletes expired sessions and orphaned upload files)? This cannot be undone.')) return;
      const r = await api('/admin/retention/run', { method: 'POST', body: { dry_run: false } });
      notify(`Retention cleanup executed: ${r.deleted_expired_sessions ?? 0} session(s), ${r.deleted_orphaned_files ?? 0} orphaned file(s) removed`);
      return render();
    }
    if (act === 'delete-experience') {
      if (!confirm('Remove this experience entry from your profile?')) return;
      await api(`/me/experiences/${b.dataset.id}`, { method: 'DELETE' });
      notify('Experience entry removed');
      return render();
    }
    if (act === 'open-mentor-student') {
      const sid = b.dataset.id;
      const [profile, graph, experiences, actions, readiness] = await Promise.all([
        api(`/students/${sid}/profile`),
        api(`/students/${sid}/skill-graph`),
        api(`/students/${sid}/experiences`),
        api(`/students/${sid}/learning-actions`),
        api(`/students/${sid}/readiness`),
      ]);
      selectedMentorStudent = { profile, graph, experiences, actions, readiness };
      view = 'students';
      shouldFocusMain = true;
      return render();
    }
    if (act === 'close-mentor-student') { selectedMentorStudent = null; return render(); }
    if (act === 'view-drive-roster') {
      selectedDriveRoster = await api(`/jobs/${b.dataset.id}/placement-matches`);
      return render();
    }
    if (act === 'close-drive-roster') { selectedDriveRoster = null; return render(); }
    if (act === 'decide-recommendation') {
      const res = await api('/me/recommendations/decision', {
        method: 'POST',
        body: {
          recommendation_key: b.dataset.key,
          skill: b.dataset.skill,
          job_id: b.dataset.job ? Number(b.dataset.job) : null,
          decision: b.dataset.decision,
          create_learning_action: b.dataset.decision === 'accepted',
        },
      });
      notify(res.decision === 'accepted' ? `Recommendation accepted${res.learning_action_id ? ` (Action #${res.learning_action_id})` : ''}` : 'Recommendation dismissed');
      return render();
    }
    if (act === 'reset-report-filters') {
      reportFilters = { branch: '', graduation_year: '', job_id: '', skill_category: '', evidence_status: '' };
      return render();
    }
    if (act === 'record-fairness-audit') {
      const res = await api('/intelligence/fairness-audit', { method: 'POST' });
      notify(`Fairness audit snapshot #${res.snapshot_id} recorded (${res.status})`);
      return render();
    }
    if (act === 'mark-coi-pending') {
      const ev = b.dataset.ver ? Number(b.dataset.ver) : undefined;
      await api(`/coi/declarations/${b.dataset.id}/reassign`, {
        method: 'POST',
        headers: ev ? { 'If-Match': String(ev) } : {},
        body: { action: 'mark_pending', note: 'Marked pending reassignment by placement office', ...(ev ? { expected_version: ev } : {}) },
      });
      notify('COI declaration marked pending reassignment');
      return render();
    }
    if (act === 'export-report') {
      const fmt = b.dataset.format === 'csv' ? 'csv' : 'json';
      const res = await api('/reports/institutional/export' + qs({ format: fmt, ...reportFilters }), { raw: true });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `skillgraph-institutional-report.${fmt}`; a.click();
      URL.revokeObjectURL(url);
      notify(`Institutional report exported (${fmt.toUpperCase()})`);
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
    if (act === 'reset-review-filters') { reviewFilters = { status: 'submitted', skill: '', kind: '', assigned_to_me: '' }; return render(); }
    if (act === 'reset-recruiter-filters') { recruiterFilters = { skill: '', branch: '', graduation_year: '' }; selectedDossier = null; return render(); }
    if (act === 'open-dossier') {
      selectedDossier = await api(`/recruiter/candidates/${b.dataset.id}`);
      return render();
    }
    if (act === 'close-dossier') { selectedDossier = null; return render(); }
    if (act === 'ucev-recompute') {
      const res = await api('/engines/ucev/recompute', { method: 'POST', body: { method: 'M1', verify_with_oracle: true } });
      notify(`UCEV recomputed (${Object.keys(res.states || {}).length} nodes, oracle match: ${res.oracle_match})`);
      return render();
    }
    if (act === 'ucev-resolve') {
      await api(`/engines/ucev/contradictions/${b.dataset.id}/resolve`, {
        method: 'POST',
        body: { expected_version: Number(b.dataset.ver), status: 'RESOLVED', resolution_note: 'Reviewed by authorized human assessor.' },
      });
      notify('Contradiction resolved by human reviewer');
      return render();
    }
    if (act === 'care-sample-plan') {
      await api('/engines/care/plan', {
        method: 'POST',
        body: {
          learner_ref: 'self',
          learner_constraints: { weekly_available_hours: 20, rest_hours: 4, care_hours: 2, work_hours: 0, commute_hours: 2, initial_savings_inr: '2000.00', protected_reserve_floor_inr_by_month: { 1: '500.00' } },
          candidate_plans: [
            { plan_id: 'track-a', title: 'Core Lab Track', channel: 'CH-1', resource_status: 'CONFIRMED_FREE', weekly_hours_required: 8, gain: 0.85, reuse: 0.7, accessibility: 0.9, occupational_diversity: 0.65, feasibility_margin: 0.7, scenario_stability: 0.8, neg_directional_transition_cost: -0.2, ledger_entries: [{ date_iso: '2026-12-05', month_index: 1, kind: 'PLAN_COMMITMENT', amount_inr: '300.00', description: 'Workbook' }] },
            { plan_id: 'track-b', title: 'Broad Cross-Channel Track', channel: 'CH-2', resource_status: 'CONFIRMED_FREE', weekly_hours_required: 10, gain: 0.65, reuse: 0.6, accessibility: 0.8, occupational_diversity: 0.92, feasibility_margin: 0.6, scenario_stability: 0.88, neg_directional_transition_cost: -0.35, ledger_entries: [] },
          ],
        },
      });
      notify('CARE 7D and 5D Pareto plan generated');
      return render();
    }
    if (act === 'care-decide') {
      await api(`/engines/care/plans/${b.dataset.id}/decision`, { method: 'POST', body: { decision: b.dataset.dec } });
      notify(`Plan decision recorded: ${b.dataset.dec}`);
      return render();
    }
    if (act === 'rise-hold') {
      const start = new Date(Date.now() + 3600 * 1000).toISOString().slice(0, 19) + 'Z';
      const end = new Date(Date.now() + 7200 * 1000).toISOString().slice(0, 19) + 'Z';
      await api('/engines/rise/reservations', { method: 'POST', body: { facility_id: Number(b.dataset.id), start_utc: start, end_utc: end, seats: 1, ttl_seconds: 900, idempotency_key: newIdemKey() } });
      notify('RISE HELD reservation created (not yet confirmed)');
      return render();
    }
    if (act === 'rise-confirm') {
      await api(`/engines/rise/reservations/${b.dataset.id}/transition`, { method: 'POST', body: { expected_version: Number(b.dataset.ver), target_status: 'CONFIRMED_RESERVED' } });
      notify('RISE reservation confirmed');
      return render();
    }
    if (act === 'rise-cancel') {
      await api(`/engines/rise/reservations/${b.dataset.id}/transition`, { method: 'POST', body: { expected_version: Number(b.dataset.ver), target_status: 'CANCELLED', reason_code: 'LEARNER_VOLUNTARY' } });
      notify('RISE reservation cancelled');
      return render();
    }
    if (act === 'rise-safety-hold') {
      await api(`/engines/rise/facilities/${b.dataset.id}/availability`, {
        method: 'POST',
        body: { expected_version: Number(b.dataset.ver), availability_state: 'UNAVAILABLE', reason_code: 'SAFETY_HOLD' },
      });
      notify('Immediate protective safety hold placed on facility');
      return render();
    }
    if (act === 'rise-safety-clear') {
      await api(`/engines/rise/facilities/${b.dataset.id}/availability`, {
        method: 'POST',
        body: { expected_version: Number(b.dataset.ver), availability_state: 'AVAILABLE' },
      });
      notify('Safety hold cleared by independent authority');
      return render();
    }
    if (act === 'agent-preview-role') {
      let body;
      if (me.role === 'student') {
        body = { agent_id: 'A0', purpose: 'ROUTE_INTENT', payload: { intent_text: 'help me understand my skill gap plan' } };
      } else if (me.role === 'reviewer') {
        body = { agent_id: 'A0', purpose: 'EXPLAIN_WORKFLOW_STEP', payload: { intent_text: 'explain human assessment step' } };
      } else if (me.role === 'officer') {
        body = { agent_id: 'A6', purpose: 'ASSIST_RPL_DOSSIER_DRAFT', payload: { opportunity_id: 'rpl-preview', disposition_status: 'UNKNOWN' } };
      } else {
        body = { agent_id: 'A3', purpose: 'SUMMARIZE_FORESIGHT_SIGNAL', payload: { query_skill: 'systems engineering', channel: 'CH-1' } };
      }
      lastAgentPreview = await api('/agents/invoke', { method: 'POST', body });
      notify(`${body.agent_id} deterministic fallback preview generated`);
      return render();
    }
    if (act === 'verify-ui10-blocked') {
      try {
        await api('/ui-10/research');
        lastUi10Result = 'UNEXPECTED: UI-10 returned 200!';
      } catch (e) {
        lastUi10Result = `Verified fail-closed block: ${e.message}`;
      }
      return render();
    }
    if (act === 'agent-run-eval') {
      lastEvalResult = await api('/agents/eval/run', { method: 'POST' });
      notify(`Offline agent eval: ${lastEvalResult.passed_checks}/${lastEvalResult.total_checks} passed`);
      return render();
    }
    if (act === 'apply') {
      const out = await api(`/jobs/${b.dataset.id}/apply`, { method: 'POST', headers: { 'Idempotency-Key': newIdemKey() } });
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
  } catch (err) { notify(err.message, true); }
});

let lastAgentPreview = null;
let lastEvalResult = null;
let lastUi10Result = null;

async function enginesRiseView() {
  const [status, ucevNodes, contradictions, carePlans, fairEvals, facilities, reservations] = await Promise.all([
    api('/engines/status'),
    api('/engines/ucev/nodes'),
    api('/engines/ucev/contradictions'),
    api('/engines/care/plans'),
    api('/engines/fair/evaluations'),
    api('/engines/rise/facilities'),
    api('/engines/rise/reservations'),
  ]);
  const c = status.counts || {};
  const nodes = ucevNodes.nodes || [];
  const ctrs = contradictions.contradictions || [];
  const plans = carePlans.plans || [];
  const evals = fairEvals.evaluations || [];
  const facs = facilities.facilities || [];
  const ress = reservations.reservations || [];
  const canManageRise = ['officer', 'college_admin'].includes(me.role);
  const canSafetyHold = ['reviewer', 'officer', 'college_admin'].includes(me.role);
  const canResolve = ['reviewer', 'officer', 'college_admin'].includes(me.role);

  let html = `<div class="banner"><div><div class="eyebrow">Four deterministic mathematical engines</div><h2>UCEV · CARE · FAIR · RISE</h2><p>All four engines execute deterministically with strict tenant isolation, explicit human authority, and zero hidden composite scores. Conflict/gap locks: <b>ENG-RB-06</b> local canonical, <b>CONF-14</b> OPEN_DECISION.</p></div><div class="symbol" aria-hidden="true">⬡</div></div>`;
  html += `<div class="grid stats">${metric('UCEV CACG nodes', c.ucev_nodes ?? 0, `${c.ucev_open_contradictions ?? 0} open contradiction(s)`)}${metric('CARE plans', c.care_plans ?? 0, 'Separate 7D & 5D frontiers')}${metric('FAIR evaluations', c.fair_evaluations ?? 0, '6-state immutable matrix')}${metric('RISE facilities', c.rise_facilities ?? 0, `${c.rise_reservations ?? 0} reservation(s)`)}</div>`;

  const ucevRows = nodes.length
    ? `<div class="table-wrap"><table><thead><tr><th>Key</th><th>Type</th><th>T vs S Kind</th><th>Status</th><th>Currency</th><th>Weakest Trust</th></tr></thead><tbody>${nodes.slice(0, 12).map(n => `<tr><td class="strong">${esc(n.node_key)}</td><td>${esc(n.node_type)}</td><td>${badge(n.record_kind)}</td><td>${badge(n.status)}</td><td>${badge(n.currency_state)}</td><td>${esc(n.trust?.weakest_property || 'n/a')}</td></tr>`).join('')}</tbody></table></div>`
    : empty('No UCEV CACG nodes recorded in this workspace yet.');
  const ctrList = ctrs.length
    ? `<div style="margin-top:12px">${ctrs.slice(0, 8).map(ct => `<div class="listitem"><div class="row spread"><div><strong>${esc(ct.competency_id)}</strong> — ${esc(ct.summary)}<p class="small">Version ${ct.version} · ${ct.resolution_note ? esc(ct.resolution_note) : 'Awaiting human review'}</p></div><div class="row">${badge(ct.status)}${canResolve && ct.status === 'OPEN' ? button('Resolve (COI cleared)', 'ucev-resolve', `data-id="${ct.id}" data-ver="${ct.version}"`, 'secondary') : ''}</div></div></div>`).join('')}</div>`
    : '';
  html += `<div style="margin-top:18px">${panel('Engine 1 · UCEV (Verification & Provenance)', 'Historical contribution T(l,a,r) strictly separated from current proficiency S(l,c,t)', ucevRows + ctrList, button('Run M1 + Oracle check', 'ucev-recompute', '', 'secondary'))}</div>`;

  const careBody = plans.length
    ? plans.slice(0, 3).map(pl => {
        const f7 = pl.developmental_7d_frontier || [];
        const f5 = pl.foresight_5d_frontier || [];
        return `<div class="listitem"><div class="row spread"><div><strong>Plan #${pl.id}</strong> ${badge(pl.planning_status)} ${badge(pl.decision_status)}<p class="small">No single scalar score — two separate Pareto frontiers below.</p></div><div class="row">${me.role === 'student' ? `${button('Accept', 'care-decide', `data-id="${pl.id}" data-dec="ACCEPT"`, 'secondary')}${button('Reject', 'care-decide', `data-id="${pl.id}" data-dec="REJECT"`, 'ghost')}${button('Dismiss', 'care-decide', `data-id="${pl.id}" data-dec="DISMISS"`, 'ghost')}` : ''}</div></div>
        <div class="grid cols-2" style="margin-top:10px">
          <div><div class="small strong">7D Developmental Frontier (${f7.length} non-dominated)</div><div class="table-wrap"><table><thead><tr><th>Plan</th><th>Gain</th><th>Reuse</th><th>Access</th><th>Diversity</th></tr></thead><tbody>${f7.map(p => `<tr><td>${esc(p.plan_id)}</td><td>${esc(p.gain)}</td><td>${esc(p.reuse)}</td><td>${esc(p.accessibility)}</td><td>${esc(p.occupational_diversity)}</td></tr>`).join('') || '<tr><td colspan="5">None feasible</td></tr>'}</tbody></table></div></div>
          <div><div class="small strong">5D Career Foresight Frontier (${f5.length}, omits gain/reuse)</div><div class="table-wrap"><table><thead><tr><th>Plan</th><th>Access</th><th>Diversity</th><th>Margin</th><th>Stability</th></tr></thead><tbody>${f5.map(p => `<tr><td>${esc(p.plan_id)}</td><td>${esc(p.accessibility)}</td><td>${esc(p.occupational_diversity)}</td><td>${esc(p.feasibility_margin)}</td><td>${esc(p.scenario_stability)}</td></tr>`).join('') || '<tr><td colspan="5">None feasible</td></tr>'}</tbody></table></div></div>
        </div></div>`;
      }).join('')
    : empty('No CARE pathway plans generated yet. Click Generate sample plan to preview.');
  html += `<div style="margin-top:18px">${panel('Engine 2 · CARE (Mastery & Constraint-Aware Planning)', 'Exact integer-paise dated ledger (ENG-RB-01) · HELD is never confirmed access', careBody, button('Generate sample plan', 'care-sample-plan', '', 'secondary'))}</div>`;

  const fairBody = evals.length
    ? `<div class="table-wrap"><table><thead><tr><th>ID</th><th>Opportunity</th><th>Disposition</th><th>Blind mode</th><th>Requirements</th><th>Hiring decision</th></tr></thead><tbody>${evals.slice(0, 8).map(ev => `<tr><td>#${ev.id}</td><td class="strong">${esc(ev.opportunity_id)}</td><td>${badge(ev.disposition_status)}</td><td>${ev.blind_mode ? 'ON' : 'OFF'}</td><td>${(ev.matrix || []).map(m => `${esc(m.requirement_id)}:${badge(m.state)}`).join(' ')}</td><td>Human only</td></tr>`).join('')}</tbody></table></div>`
    : empty('No FAIR 6-state matrix evaluations recorded yet.');
  html += `<div style="margin-top:18px">${panel('Engine 3 · FAIR (6-State Evaluation & Selective Disclosure)', 'Missing evidence is UNKNOWN (never auto-GAP) · PREFERRED never blocks · 14-day internal appeal target', fairBody)}</div>`;

  const facTable = facs.length
    ? `<div class="table-wrap"><table><thead><tr><th>Code</th><th>Facility</th><th>Capacity</th><th>Availability (CSM-11)</th><th>Safety Hold</th><th>Version</th><th>Actions</th></tr></thead><tbody>${facs.map(f => {
        const isReporter = f.safety_hold_reporter_id != null && Number(f.safety_hold_reporter_id) === Number(me.id);
        const holdBtn = f.availability_state === 'AVAILABLE' && canSafetyHold ? button('Safety hold', 'rise-safety-hold', `data-id="${f.id}" data-ver="${f.version}"`, 'ghost') : '';
        const clearBtn = f.safety_hold_active && canManageRise ? (isReporter ? '<span class="small muted">Independent lift required</span>' : button('Clear hold', 'rise-safety-clear', `data-id="${f.id}" data-ver="${f.version}"`, 'secondary')) : '';
        const capForm = canManageRise ? `<form class="row" data-form="rise-capacity" data-id="${f.id}" style="gap:6px;margin-top:6px"><input type="hidden" name="expected_version" value="${f.version}"><label class="small">New cap<input name="new_capacity" type="number" min="0" value="${f.capacity}" aria-label="New capacity for ${esc(f.facility_code)}" style="width:72px"></label><button type="submit" class="button ghost">Update cap</button></form>` : '';
        return `<tr><td class="strong">${esc(f.facility_code)}</td><td>${esc(f.name)}</td><td>${f.capacity}${capForm}</td><td>${badge(f.availability_state)}</td><td>${f.safety_hold_active ? badge('SAFETY_HOLD') : 'Clear'}</td><td>v${f.version}</td><td><div class="row" style="gap:6px">${f.availability_state === 'AVAILABLE' ? button('Hold 1 seat', 'rise-hold', `data-id="${f.id}"`, 'secondary') : ''}${holdBtn}${clearBtn}</div></td></tr>`;
      }).join('')}</tbody></table></div>`
    : empty('No RISE shared facilities registered yet.');
  const resTable = ress.length
    ? `<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>ID</th><th>Facility</th><th>Window (UTC)</th><th>Seats</th><th>Status (CSM-12)</th><th>Version</th><th>Actions</th></tr></thead><tbody>${ress.slice(0, 10).map(r => {
        const canProof = canSafetyHold && r.status === 'CONFIRMED_RESERVED' && Number(r.learner_id) !== Number(me.id);
        const proofForm = canProof ? `<form class="form" data-form="rise-proof" data-id="${r.id}" style="margin-top:8px;min-width:220px"><label class="small">Token SHA-256 (64 hex)<input name="token_digest_sha256" required minlength="64" maxlength="64" placeholder="64-char sha256"></label><label class="small">Actual start (UTC)<input name="actual_start_utc" required value="${esc(r.start_utc)}"></label><label class="small">Actual end (UTC)<input name="actual_end_utc" required value="${esc(r.end_utc)}"></label><label class="small">NDA-safe feedback<input name="nda_safe_feedback" maxlength="500"></label><button type="submit" class="button secondary">Verify proof</button></form>` : '';
        return `<tr><td>#${r.id}</td><td>#${r.facility_id}</td><td class="small">${esc(r.start_utc)} → ${esc(r.end_utc)}</td><td>${r.seats}</td><td>${badge(r.status)}</td><td>v${r.version}</td><td>${r.status === 'HELD' ? `${button('Confirm', 'rise-confirm', `data-id="${r.id}" data-ver="${r.version}"`, 'secondary')} ${button('Cancel', 'rise-cancel', `data-id="${r.id}" data-ver="${r.version}"`, 'ghost')}` : r.status === 'CONFIRMED_RESERVED' ? `${button('Cancel', 'rise-cancel', `data-id="${r.id}" data-ver="${r.version}"`, 'ghost')}${proofForm}` : '—'}</td></tr>`;
      }).join('')}</tbody></table></div>`
    : '';
  const facForm = canManageRise
    ? `<form class="form inline-grid" data-form="rise-facility" style="margin-top:14px"><label>Code<input name="facility_code" required placeholder="LAB-01"></label><label>Name<input name="name" required placeholder="Shared Robotics Lab"></label><label>Capacity<input name="capacity" type="number" min="0" value="10" required></label><button type="submit" class="button secondary">Register facility</button></form>`
    : '';
  html += `<div style="margin-top:18px">${panel('Engine 4 · RISE (Shared Infrastructure & MVCC Reservations)', 'Separate CSM-11 availability & CSM-12 reservation lifecycles · Peak concurrent sweep-line capacity', facTable + resTable + facForm)}</div>`;
  return html;
}

async function aiGovernanceView() {
  const [st, rt] = await Promise.all([api('/agents/status'), api('/agents/runtime/health')]);
  const canAudit = ['officer', 'college_admin'].includes(me.role);
  const invs = canAudit ? ((await api('/agents/invocations')).invocations || []) : [];

  let html = `<div class="banner"><div><div class="eyebrow">Governance locks &amp; local advisory AI runtime</div><h2>AI Inference Disabled by Default</h2><p>All 8 agent contracts (A0–A7) and exact 23 IV-06 allowlist tuples are installed for offline governance and deterministic fallback. Paid external AI APIs: <b>0</b>.</p></div><div class="symbol" aria-hidden="true">⊘</div></div>`;
  html += `<div class="grid stats">${metric('AI inference', st.ai_inference_enabled ? 'ENABLED' : 'DISABLED', 'Default fail-closed')}${metric('A7 predictive', st.a7_status, 'Unconditionally blocked')}${metric('UI-10 research', st.ui_10_status, 'HTTP 403 fail-closed')}${metric('Allowlist tuples', st.allowlist_tuple_count, 'Deny-by-default IV-06')}</div>`;

  const previewLabel = me.role === 'student'
    ? 'Preview A0 deterministic route'
    : me.role === 'reviewer'
      ? 'Preview A0 workflow step'
      : me.role === 'officer'
        ? 'Preview A6 RPL draft (fallback)'
        : 'Preview A3 foresight summary (fallback)';
  const a0ScopeNote = ['officer', 'college_admin'].includes(me.role)
    ? '<p class="small" style="margin-top:8px">Per IV-06 allowlist, A0 is scoped to learner and assessor roles only; your role uses its permitted advisory fallback tuple.</p>'
    : '';
  const agentRows = (st.agents || []).map(a => `<tr><td class="strong">${esc(a.agent_id)}</td><td>${badge(a.status)}</td></tr>`).join('');
  html += `<div class="grid cols-2" style="margin-top:18px">
    ${panel('Eight-Agent Contract Roster', 'Advisory only — zero authoritative write grants', `<div class="table-wrap"><table><thead><tr><th>Agent</th><th>Status</th></tr></thead><tbody>${agentRows}</tbody></table></div>`)}
    ${panel('Bounded Inference & Adapter Health', `Adapter: ${esc(rt.adapter)}`, `<div class="stack"><div class="row spread"><span>Max depth / fan-out / queue</span><b>${st.bounded_inference_limits.max_depth} / ${st.bounded_inference_limits.max_fan_out} / ${st.bounded_inference_limits.queue_max_depth}</b></div><div class="row spread"><span>LLM concurrency</span><b>${st.bounded_inference_limits.llm_concurrency}</b></div><div class="row spread"><span>Cycles permitted</span><b>${st.bounded_inference_limits.cycles_permitted ? 'YES' : 'NO'}</b></div><div class="row spread"><span>CONF-14 rubric equivalence</span><b>${esc(st.conf_14_status)}</b></div><div class="row spread"><span>Deterministic fallback ready</span><b>${rt.deterministic_fallback_ready ? 'YES' : 'NO'}</b></div></div><div class="row" style="margin-top:14px">${button(previewLabel, 'agent-preview-role', '', 'secondary')}${button('Verify UI-10 blocked (403)', 'verify-ui10-blocked', '', 'ghost')}${canAudit ? button('Run offline eval harness', 'agent-run-eval', '', 'secondary') : ''}</div>${a0ScopeNote}${lastAgentPreview ? `<div class="alert" style="margin-top:12px"><b>${esc(lastAgentPreview.agent_id)} preview (${esc(lastAgentPreview.csm26_state)}):</b> ${esc(lastAgentPreview.output?.summary || '')}</div>` : ''}${lastUi10Result ? `<div class="alert good" style="margin-top:12px"><b>UI-10 check:</b> ${esc(lastUi10Result)}</div>` : ''}${lastEvalResult ? `<div class="alert good" style="margin-top:12px"><b>Offline eval:</b> ${lastEvalResult.passed_checks}/${lastEvalResult.total_checks} checks passed (AI inference used: false).</div>` : ''}`)}
  </div>`;

  if (canAudit) {
    html += `<div style="margin-top:18px">${panel('Metadata-Only Invocation Log (DELTA-IV05-07)', 'Zero prompt or output transcripts stored', invs.length ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Agent</th><th>Tuple</th><th>Purpose</th><th>State (CSM-26)</th><th>Fallback</th></tr></thead><tbody>${invs.slice(0, 15).map(i => `<tr><td class="small">${esc(i.created_at)}</td><td class="strong">${esc(i.agent_id)}</td><td>${esc(i.tuple_id || '')}</td><td>${esc(i.purpose)}</td><td>${badge(i.csm26_state)}</td><td>${i.fallback_used ? 'YES' : 'NO'}</td></tr>`).join('')}</tbody></table></div>` : empty('No agent invocations recorded yet.'))}</div>`;
  }
  return html;
}

render();
