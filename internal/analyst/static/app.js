import { api, isSafeIdentifier } from '/api.js';

const rootEl = document.getElementById('app-root');
const announcer = document.getElementById('status-announcer');
const offlineBadge = document.getElementById('offline-indicator');

let activeController = null;

// Safe DOM builder: never uses innerHTML on backend-supplied data.
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = String(v);
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, String(v));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function badge(label, kind = 'neutral') {
  return el('span', { class: `badge badge-${kind}`, text: label });
}

function announce(msg) {
  if (announcer) announcer.textContent = msg;
}

function clearAndRender(nodes) {
  rootEl.replaceChildren(...(Array.isArray(nodes) ? nodes : [nodes]));
}

function renderError(msg) {
  clearAndRender(el('div', { class: 'alert alert-err', role: 'alert' }, [
    el('strong', { text: 'Error: ' }),
    el('span', { text: msg }),
  ]));
}

function makeTable(headers, rows) {
  const thead = el('thead', {}, el('tr', {}, headers.map((h) => el('th', { text: h }))));
  const tbody = el('tbody', {}, rows.map((cells) => el('tr', {}, cells.map((c) => el('td', {}, c)))));
  return el('table', {}, [thead, tbody]);
}

function setActiveNav(routeName) {
  document.querySelectorAll('#nav-list a').forEach((a) => {
    if (a.dataset.route === routeName) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
}

async function renderDashboard(signal) {
  setActiveNav('dashboard');
  const data = await api.dashboard(signal);
  if (offlineBadge) {
    offlineBadge.textContent = data.offline_mode ? 'Offline Mode Enforced' : 'Online Fetch Permitted';
    offlineBadge.className = data.offline_mode ? 'badge badge-ok' : 'badge badge-warn';
  }
  const cases = data.cases || [];
  const execs = data.recent_executions || [];
  const reports = data.reports || [];
  const sub = data.subsystems || {};

  const cards = el('div', { class: 'grid' }, [
    el('div', { class: 'card' }, [el('h2', { text: 'Cases' }), el('p', { text: String(cases.length) })]),
    el('div', { class: 'card' }, [el('h2', { text: 'Executions' }), el('p', { text: String(execs.length) })]),
    el('div', { class: 'card' }, [el('h2', { text: 'XML Reports' }), el('p', { text: String(reports.length) })]),
    el('div', { class: 'card' }, [
      el('h2', { text: 'Subsystems' }),
      el('p', {}, [
        badge(`Intel KB: ${sub.intel ? sub.intel.total_records : 0} records`, 'info'),
        ' ',
        badge(`ATT&CK: ${sub.attack && sub.attack.loaded ? sub.attack.dataset_version : 'unloaded'}`, sub.attack && sub.attack.loaded ? 'ok' : 'warn'),
        ' ',
        badge(`Local AI: ${sub.ai && sub.ai.model_loaded ? sub.ai.model : 'unavailable'}`, sub.ai && sub.ai.model_loaded ? 'ok' : 'warn'),
      ]),
    ]),
  ]);

  const caseTable = cases.length === 0
    ? el('p', { class: 'muted', text: 'No cases ingested yet.' })
    : makeTable(['Case ID', 'Filename', 'State', 'SHA-256'], cases.slice(0, 10).map((c) => [
      el('a', { href: `#case/${encodeURIComponent(c.id)}`, text: c.id }),
      c.original_filename || '',
      badge(c.state, 'info'),
      el('a', { href: `#sample/${encodeURIComponent(c.sample_sha256)}`, text: (c.sample_sha256 || '').slice(0, 16) + '...' }),
    ]));

  clearAndRender([
    el('h1', { text: 'Analyst Dashboard' }),
    el('p', { class: 'muted', text: 'Operational health and case overview. Operational status is distinct from forensic verdicts.' }),
    cards,
    el('section', { class: 'card' }, [el('h2', { text: 'Recent Cases' }), caseTable]),
  ]);
  announce('Dashboard loaded');
}

async function renderCases(signal) {
  setActiveNav('cases');
  const data = await api.listCases(0, 50, signal);
  const cases = data.cases || [];
  const table = cases.length === 0
    ? el('p', { class: 'muted', text: 'No cases registered.' })
    : makeTable(['Case ID', 'Sample SHA-256', 'Filename', 'State', 'Created'], cases.map((c) => [
      el('a', { href: `#case/${encodeURIComponent(c.id)}`, text: c.id }),
      el('a', { href: `#sample/${encodeURIComponent(c.sample_sha256)}`, text: c.sample_sha256 }),
      c.original_filename || '',
      badge(c.state, 'info'),
      c.created_at || '',
    ]));
  clearAndRender([el('h1', { text: 'Cases & Samples' }), el('div', { class: 'card' }, table)]);
}

async function renderCaseDetail(id, signal) {
  setActiveNav('cases');
  const data = await api.getCase(id, signal);
  const c = data.case;
  const ev = data.evidence || [];
  const execs = data.executions || [];
  const reps = data.reports || [];

  clearAndRender([
    el('h1', { text: `Case ${c.id}` }),
    el('div', { class: 'card' }, [
      el('p', {}, [el('strong', { text: 'State: ' }), badge(c.state, 'info')]),
      el('p', {}, [el('strong', { text: 'Sample SHA-256: ' }), el('a', { href: `#sample/${encodeURIComponent(c.sample_sha256)}`, text: c.sample_sha256 })]),
      el('p', {}, [el('strong', { text: 'Original Filename: ' }), el('code', { text: c.original_filename || '' })]),
    ]),
    el('div', { class: 'card' }, [
      el('h2', { text: `Executions (${execs.length})` }),
      execs.length === 0 ? el('p', { class: 'muted', text: 'No executions recorded.' }) : makeTable(['Execution ID', 'State', 'Created'], execs.map((e) => [
        el('a', { href: `#execution/${encodeURIComponent(e.execution_id)}`, text: e.execution_id }),
        badge(e.state, e.state === 'COMPLETED' ? 'ok' : 'warn'),
        e.created_at || '',
      ])),
    ]),
    el('div', { class: 'card' }, [
      el('h2', { text: `Evidence (${ev.length})` }),
      ev.length === 0 ? el('p', { class: 'muted', text: 'No evidence items.' }) : makeTable(['Evidence ID', 'Class', 'Type', 'Verification'], ev.map((item) => [
        item.id, badge(item.class, item.class === 'raw' ? 'info' : 'neutral'), item.type, badge(item.verification_status, item.verification_status === 'verified' ? 'ok' : 'warn'),
      ])),
    ]),
    el('div', { class: 'card' }, [
      el('h2', { text: `Forensic Reports (${reps.length})` }),
      reps.length === 0 ? el('p', { class: 'muted', text: 'No reports generated yet.' }) : makeTable(['Report ID', 'Completeness', 'SHA-256'], reps.map((r) => [
        r.report_id, badge(r.completeness_status, 'info'), el('code', { text: r.report_sha256 }),
      ])),
    ]),
  ]);
}

async function renderSampleDetail(sha, signal) {
  setActiveNav('cases');
  const data = await api.getSample(sha, signal);
  const s = data.sample;
  clearAndRender([
    el('h1', { text: 'Sample Metadata (Read-Only)' }),
    el('div', { class: 'alert', text: 'Sample bytes are never rendered or executed in the browser.' }),
    el('div', { class: 'card' }, [
      el('p', {}, [el('strong', { text: 'SHA-256: ' }), el('code', { text: s.sample_sha256 })]),
      el('p', {}, [el('strong', { text: 'Original Filename: ' }), el('code', { text: s.original_filename || '' })]),
      el('p', {}, [el('strong', { text: 'Case ID: ' }), el('a', { href: `#case/${encodeURIComponent(s.id)}`, text: s.id })]),
      el('p', {}, [el('strong', { text: 'Case State: ' }), badge(s.state, 'info')]),
    ]),
  ]);
}

async function renderExecutions(signal) {
  setActiveNav('executions');
  const data = await api.listExecutions('', signal);
  const execs = data.executions || [];
  const table = execs.length === 0
    ? el('p', { class: 'muted', text: 'No executions found.' })
    : makeTable(['Execution ID', 'Case ID', 'State', 'Runtime', 'Created'], execs.map((e) => [
      el('a', { href: `#execution/${encodeURIComponent(e.execution_id)}`, text: e.execution_id }),
      el('a', { href: `#case/${encodeURIComponent(e.case_id)}`, text: e.case_id }),
      badge(e.state, e.state === 'COMPLETED' ? 'ok' : 'warn'),
      e.runtime_id || '—',
      e.created_at || '',
    ]));
  clearAndRender([el('h1', { text: 'Executions' }), el('div', { class: 'card' }, table)]);
}

async function renderExecutionDetail(id, signal) {
  setActiveNav('executions');
  const data = await api.getExecution(id, signal);
  const ex = data.execution;
  clearAndRender([
    el('h1', { text: `Execution ${ex.execution_id}` }),
    el('div', { class: 'card' }, [
      el('p', {}, [el('strong', { text: 'Case: ' }), el('a', { href: `#case/${encodeURIComponent(ex.case_id)}`, text: ex.case_id })]),
      el('p', {}, [el('strong', { text: 'Lifecycle State: ' }), badge(ex.state, ex.state === 'COMPLETED' ? 'ok' : 'warn')]),
      el('p', {}, [el('strong', { text: 'Runtime Backend: ' }), el('code', { text: data.runtime_backend })]),
      el('p', {}, [el('strong', { text: 'Isolation Configured: ' }), badge(String(data.isolation_configured), 'info'), ' ', el('strong', { text: 'Empirically Verified: ' }), badge(String(data.isolation_verified), data.isolation_verified ? 'ok' : 'warn')]),
      ex.error ? el('p', { class: 'alert alert-err', text: `Error: ${ex.error}` }) : null,
      ex.cleanup_error ? el('p', { class: 'alert alert-err', text: `Cleanup Error: ${ex.cleanup_error}` }) : null,
      el('p', {}, [
        el('a', { href: `#telemetry?exec=${encodeURIComponent(ex.execution_id)}`, text: 'Inspect Telemetry & Behavior' }),
      ]),
    ]),
  ]);
}

async function renderEvidence(signal) {
  setActiveNav('evidence');
  const data = await api.listEvidence('', '', signal);
  const items = data.evidence || [];
  const table = items.length === 0
    ? el('p', { class: 'muted', text: 'No evidence records found.' })
    : makeTable(['Evidence ID', 'Case', 'Class', 'Type', 'Parent', 'SHA-256', 'Verification'], items.map((r) => [
      r.id,
      el('a', { href: `#case/${encodeURIComponent(r.case_id)}`, text: r.case_id }),
      badge(r.class, r.class === 'raw' ? 'info' : 'neutral'),
      r.type,
      r.parent_evidence_id || '—',
      el('code', { text: (r.sha256 || '').slice(0, 16) + '...' }),
      badge(r.verification_status, r.verification_status === 'verified' ? 'ok' : 'warn'),
    ]));
  clearAndRender([
    el('h1', { text: 'Evidence Explorer' }),
    el('p', { class: 'muted', text: 'SHA-256 verification confirms stored blob integrity, not off-host chain-of-custody authenticity.' }),
    el('div', { class: 'card' }, table),
  ]);
}

async function renderTelemetry(signal) {
  setActiveNav('telemetry');
  const execInput = el('input', { type: 'text', placeholder: 'Execution ID (e.g. exec-...)', 'aria-label': 'Execution ID' });
  const catSelect = el('select', { 'aria-label': 'Category filter' }, [
    el('option', { value: '', text: 'All categories' }),
    el('option', { value: 'process', text: 'process' }),
    el('option', { value: 'file', text: 'file' }),
    el('option', { value: 'network', text: 'network' }),
  ]);
  const outBox = el('div', { class: 'card' }, el('p', { class: 'muted', text: 'Enter an Execution ID to inspect bounded telemetry.' }));

  const loadTel = async () => {
    const eid = execInput.value.trim();
    if (!isSafeIdentifier(eid)) {
      outBox.replaceChildren(el('p', { class: 'alert alert-err', text: 'Invalid Execution ID.' }));
      return;
    }
    try {
      const res = await api.getTelemetry(eid, { category: catSelect.value, limit: 50 }, signal);
      const evs = res.events || [];
      const table = evs.length === 0
        ? el('p', { class: 'muted', text: 'No matching normalized events found in collected telemetry.' })
        : makeTable(['ID', 'Category', 'Trust', 'Timestamp', 'Details'], evs.map((ev) => [
          ev.normalized_id,
          ev.category,
          badge(ev.trust_level, 'neutral'),
          ev.normalized_timestamp,
          ev.dns_query || ev.network_endpoint || ev.file_ref || ev.subtype || '—',
        ]));
      outBox.replaceChildren(
        el('p', { text: `Total matching events: ${res.total_events} | Correlations: ${(res.correlations || []).length} | Behavioral records: ${(res.behavioral_records || []).length}` }),
        table,
      );
    } catch (err) {
      outBox.replaceChildren(el('p', { class: 'alert alert-err', text: err.message }));
    }
  };

  clearAndRender([
    el('h1', { text: 'Telemetry & Behavior' }),
    el('div', { class: 'toolbar' }, [execInput, catSelect, el('button', { text: 'Load Telemetry', onclick: loadTel })]),
    outBox,
  ]);
}

async function renderIntel(signal) {
  setActiveNav('intel');
  const st = await api.intelStatus(signal);
  const queryIn = el('input', { type: 'text', placeholder: 'SHA-256, domain, IP, or URL', 'aria-label': 'Indicator' });
  const resultBox = el('div', { class: 'card' }, el('p', { class: 'muted', text: 'Missing matches do not prove benignity.' }));

  const runLookup = async () => {
    try {
      const res = await api.intelLookup(queryIn.value.trim(), signal);
      const matches = res.matches || [];
      resultBox.replaceChildren(
        el('p', { text: `Normalized: ${res.normalized_value} (${res.indicator_type}) — ${res.message}` }),
        res.conflict ? el('p', { class: 'alert', text: res.conflict.summary }) : null,
        matches.length === 0 ? null : makeTable(['Source', 'Trust', 'Class', 'Confidence', 'Freshness'], matches.map((m) => [
          m.record.source_id, m.record.source_trust, m.record.classification, `${m.record.confidence} (${m.record.confidence_label})`, badge(m.freshness, m.freshness === 'fresh' ? 'ok' : 'warn'),
        ])),
      );
    } catch (err) {
      resultBox.replaceChildren(el('p', { class: 'alert alert-err', text: err.message }));
    }
  };

  clearAndRender([
    el('h1', { text: 'Threat Intelligence (Local KB)' }),
    el('div', { class: 'card' }, [
      el('p', { text: `Sources: ${st.status.total_sources} | Records: ${st.status.total_records} | Fresh: ${st.status.fresh_records} | Expired: ${st.status.expired_records} | Revoked: ${st.status.revoked_records}` }),
    ]),
    el('div', { class: 'toolbar' }, [queryIn, el('button', { text: 'Lookup IOC', onclick: runLookup })]),
    resultBox,
  ]);
}

async function renderAttack(signal) {
  setActiveNav('attack');
  const [st, data] = await Promise.all([api.attackStatus(signal), api.attackMappings('', signal)]);
  const sets = data.mapping_sets || [];
  clearAndRender([
    el('h1', { text: 'MITRE ATT&CK Explorer' }),
    el('p', { class: 'muted', text: 'Behavioral classifications are not malware verdicts or threat-actor attribution.' }),
    el('div', { class: 'card' }, [
      el('p', { text: st.message }),
    ]),
    el('div', { class: 'card' }, sets.length === 0 ? el('p', { class: 'muted', text: 'No ATT&CK mapping sets persisted.' }) : sets.map((s) => el('div', {}, [
      el('h2', { text: `${s.mapping_set_id} (Dataset ${s.dataset_version}, Exec ${s.execution_id})` }),
      makeTable(['Technique', 'Name', 'Class', 'Confidence', 'Evidence'], (s.mappings || []).map((m) => [
        m.technique_id, m.technique_name, badge(m.classification, m.classification === 'observed' ? 'ok' : 'warn'), m.confidence, (m.evidence_refs || []).join(', '),
      ])),
    ]))),
  ]);
}

async function renderRisk(signal) {
  setActiveNav('risk');
  const data = await api.listRisk('', signal);
  const items = data.assessments || [];
  clearAndRender([
    el('h1', { text: 'Risk Assessment' }),
    el('p', { class: 'muted', text: 'Risk categories and scores are analytical triage indicators, not malware verdicts.' }),
    el('div', { class: 'card' }, items.length === 0 ? el('p', { class: 'muted', text: 'No risk assessments persisted.' }) : makeTable(
      ['Assessment ID', 'Execution', 'Status', 'Category', 'Score', 'Confidence', 'Superseded'],
      items.map((a) => [
        a.assessment_id, a.execution_id, badge(a.status, a.status === 'completed' ? 'ok' : 'warn'), a.risk_category, a.score !== undefined && a.score !== null ? `${a.score}/100` : 'n/a', a.confidence, String(Boolean(a.superseded)),
      ]),
    )),
  ]);
}

async function renderAI(signal) {
  setActiveNav('ai');
  const [st, data] = await Promise.all([api.aiStatus(signal), api.aiAnalyses(signal)]);
  const analyses = data.analyses || [];
  clearAndRender([
    el('h1', { text: 'Local AI Analysis' }),
    el('p', { class: 'muted', text: 'AI findings are derived interpretations and remain visibly separate from observed evidence.' }),
    el('div', { class: 'card' }, [el('p', { text: `Backend: ${st.backend} | Model: ${st.model} | Status: ${st.message}` })]),
    el('div', { class: 'card' }, analyses.length === 0 ? el('p', { class: 'muted', text: 'No AI analyses recorded.' }) : makeTable(
      ['Analysis ID', 'Case', 'Status', 'Model', 'Findings'],
      analyses.map((a) => [a.analysis_id, a.case_id, badge(a.status, a.status === 'completed' ? 'ok' : 'warn'), a.model, a.output ? String((a.output.findings || []).length) : '0']),
    )),
  ]);
}

async function renderReports(signal) {
  setActiveNav('reports');
  const data = await api.listReports('', signal);
  const reports = data.reports || [];
  const caseIn = el('input', { type: 'text', placeholder: 'Case ID (e.g. CASE-...)', 'aria-label': 'Case ID for report' });
  const genBtn = el('button', { text: 'Generate XML Report' });
  const xmlViewer = el('div', { class: 'card' }, el('p', { class: 'muted', text: 'Select a report to inspect escaped XML or verify digest.' }));

  genBtn.addEventListener('click', async () => {
    const cid = caseIn.value.trim();
    if (!isSafeIdentifier(cid)) {
      xmlViewer.replaceChildren(el('p', { class: 'alert alert-err', text: 'Invalid Case ID.' }));
      return;
    }
    if (!window.confirm(`Generate a new immutable XML forensic report for ${cid}?`)) return;
    genBtn.disabled = true;
    try {
      const meta = await api.generateReport(cid);
      announce(`Generated report ${meta.report_id}`);
      await renderReports(signal);
    } catch (err) {
      xmlViewer.replaceChildren(el('p', { class: 'alert alert-err', text: err.message }));
    } finally {
      genBtn.disabled = false;
    }
  });

  const table = reports.length === 0
    ? el('p', { class: 'muted', text: 'No forensic XML reports generated.' })
    : makeTable(['Report ID', 'Case ID', 'Completeness', 'Validation', 'Actions'], reports.map((r) => [
      r.report_id,
      r.case_id,
      badge(r.completeness_status, 'info'),
      badge(r.validation_status, 'ok'),
      el('div', { class: 'toolbar' }, [
        el('button', {
          text: 'Inspect XML',
          onclick: async () => {
            const xmlText = await api.fetchReportXMLText(r.report_id);
            xmlViewer.replaceChildren(el('h2', { text: `XML Preview (${r.report_id})` }), el('pre', { text: xmlText }));
          },
        }),
        el('button', {
          text: 'Verify',
          onclick: async () => {
            try {
              const res = await api.verifyReport(r.report_id);
              xmlViewer.replaceChildren(el('p', { class: 'badge badge-ok', text: `Verified: XSD=${res.valid_xsd} Digest=${res.digest_valid}` }));
            } catch (err) {
              xmlViewer.replaceChildren(el('p', { class: 'alert alert-err', text: err.message }));
            }
          },
        }),
        el('a', { href: `/api/v1/reports/${encodeURIComponent(r.report_id)}/xml`, download: `${r.report_id}.xml`, text: 'Download XML' }),
      ]),
    ]));

  clearAndRender([
    el('h1', { text: 'Forensic Reports' }),
    el('div', { class: 'toolbar' }, [caseIn, genBtn]),
    el('div', { class: 'card' }, table),
    xmlViewer,
  ]);
}

async function route() {
  if (activeController) activeController.abort();
  activeController = new AbortController();
  const { signal } = activeController;
  const hash = (window.location.hash || '#dashboard').replace(/^#/, '');
  const [pathOnly] = hash.split('?');
  const parts = pathOnly.split('/');

  try {
    if (parts[0] === 'dashboard' || parts[0] === '') await renderDashboard(signal);
    else if (parts[0] === 'intake') await renderIntake(signal);
    else if (parts[0] === 'cases') await renderCases(signal);
    else if (parts[0] === 'case' && parts[1]) await renderCaseDetail(decodeURIComponent(parts[1]), signal);
    else if (parts[0] === 'sample' && parts[1]) await renderSampleDetail(decodeURIComponent(parts[1]), signal);
    else if (parts[0] === 'executions') await renderExecutions(signal);
    else if (parts[0] === 'execution' && parts[1]) await renderExecutionDetail(decodeURIComponent(parts[1]), signal);
    else if (parts[0] === 'evidence') await renderEvidence(signal);
    else if (parts[0] === 'telemetry') await renderTelemetry(signal);
    else if (parts[0] === 'intel') await renderIntel(signal);
    else if (parts[0] === 'attack') await renderAttack(signal);
    else if (parts[0] === 'risk') await renderRisk(signal);
    else if (parts[0] === 'ai') await renderAI(signal);
    else if (parts[0] === 'reports') await renderReports(signal);
    else renderError('Unknown route.');
  } catch (err) {
    if (err.status !== 408 || !signal.aborted) {
      renderError(err.message || 'Failed to load view.');
    }
  }
}

window.addEventListener('hashchange', route);
window.addEventListener('DOMContentLoaded', route);

async function renderIntake(signal) {
  setActiveNav('intake');
  const caseIn = el('input', { type: 'text', placeholder: 'Case ID (e.g. CASE-...)', 'aria-label': 'Case ID' });
  const fileIn = el('input', { type: 'file', 'aria-label': 'Compressed archive file' });
  const uploadBtn = el('button', { text: 'Upload Compressed Archive' });
  const statusBox = el('div', { class: 'card' }, el('p', { class: 'muted', text: 'Uploaded archives are hashed and metadata-validated without host-side extraction.' }));

  uploadBtn.addEventListener('click', async () => {
    const cid = caseIn.value.trim();
    const f = fileIn.files && fileIn.files[0];
    if (!isSafeIdentifier(cid) || !f) {
      statusBox.replaceChildren(el('p', { class: 'alert alert-err', text: 'Provide a valid Case ID and compressed archive file.' }));
      return;
    }
    uploadBtn.disabled = true;
    try {
      const rec = await api.uploadArchive(cid, f);
      announce(`Uploaded artifact ${rec.artifact_id}`);
      statusBox.replaceChildren(
        el('p', { class: 'badge badge-ok', text: `State: ${rec.state}` }),
        el('p', { text: `Artifact: ${rec.artifact_id} | Evidence: ${rec.evidence_id} | Format: ${rec.archive ? rec.archive.format : 'unknown'} | SHA-256: ${rec.sha256}` }),
      );
    } catch (err) {
      statusBox.replaceChildren(el('p', { class: 'alert alert-err', text: err.message }));
    } finally {
      uploadBtn.disabled = false;
    }
  });

  clearAndRender([
    el('h1', { text: 'Secure Archive Intake' }),
    el('p', { class: 'muted', text: 'Host-side extraction is disabled. Supported formats: zip, tar, gzip.' }),
    el('div', { class: 'toolbar' }, [caseIn, fileIn, uploadBtn]),
    statusBox,
  ]);
}
