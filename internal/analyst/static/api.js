// Typed-style API client for MANTIS Stage 13 Analyst REST endpoints.
// Enforces explicit timeouts, cancellation, safe error normalization, and zero credential storage.

const DEFAULT_TIMEOUT_MS = 15000;

export class APIError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export function isSafeIdentifier(value) {
  return typeof value === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(value) && !value.includes('..');
}

async function requestJSON(path, { method = 'GET', body = null, signal = null, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener('abort', () => controller.abort(), { once: true });
  }

  try {
    const opts = {
      method,
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    };
    if (body !== null) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const text = await resp.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        throw new APIError(`Malformed JSON response (HTTP ${resp.status})`, resp.status);
      }
    }
    if (!resp.ok) {
      throw new APIError(data.error || `Request failed with HTTP ${resp.status}`, resp.status);
    }
    return data;
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new APIError('Request timed out or was cancelled', 408);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  dashboard: (signal) => requestJSON('/api/v1/dashboard', { signal }),
  listCases: (offset = 0, limit = 50, signal) => requestJSON(`/api/v1/cases?offset=${offset}&limit=${limit}`, { signal }),
  getCase: (id, signal) => {
    if (!isSafeIdentifier(id)) return Promise.reject(new APIError('Invalid case identifier', 400));
    return requestJSON(`/api/v1/cases/${encodeURIComponent(id)}`, { signal });
  },
  getSample: (sha256, signal) => {
    if (!/^[a-fA-F0-9]{64}$/.test(sha256)) return Promise.reject(new APIError('Invalid SHA-256', 400));
    return requestJSON(`/api/v1/samples/${encodeURIComponent(sha256)}`, { signal });
  },
  listExecutions: (caseId = '', signal) => {
    const q = caseId ? `?case_id=${encodeURIComponent(caseId)}` : '';
    return requestJSON(`/api/v1/executions${q}`, { signal });
  },
  getExecution: (id, signal) => {
    if (!isSafeIdentifier(id)) return Promise.reject(new APIError('Invalid execution identifier', 400));
    return requestJSON(`/api/v1/executions/${encodeURIComponent(id)}`, { signal });
  },
  listEvidence: (caseId = '', cls = '', signal) => {
    const p = new URLSearchParams();
    if (caseId) p.set('case_id', caseId);
    if (cls) p.set('class', cls);
    const q = p.toString() ? `?${p.toString()}` : '';
    return requestJSON(`/api/v1/evidence${q}`, { signal });
  },
  getEvidence: (id, signal) => {
    if (!isSafeIdentifier(id)) return Promise.reject(new APIError('Invalid evidence identifier', 400));
    return requestJSON(`/api/v1/evidence/${encodeURIComponent(id)}`, { signal });
  },
  getTelemetry: (execId, { category = '', q = '', offset = 0, limit = 50 } = {}, signal) => {
    if (!isSafeIdentifier(execId)) return Promise.reject(new APIError('Invalid execution identifier', 400));
    const p = new URLSearchParams({ offset: String(offset), limit: String(limit) });
    if (category) p.set('category', category);
    if (q) p.set('q', q);
    return requestJSON(`/api/v1/telemetry/${encodeURIComponent(execId)}?${p.toString()}`, { signal });
  },
  intelStatus: (signal) => requestJSON('/api/v1/intel/status', { signal }),
  intelLookup: (indicator, signal) => requestJSON(`/api/v1/intel/lookup?indicator=${encodeURIComponent(indicator)}`, { signal }),
  attackStatus: (signal) => requestJSON('/api/v1/attack/status', { signal }),
  attackMappings: (execId = '', signal) => {
    const q = execId ? `?execution_id=${encodeURIComponent(execId)}` : '';
    return requestJSON(`/api/v1/attack/mappings${q}`, { signal });
  },
  listRisk: (execId = '', signal) => {
    const q = execId ? `?execution_id=${encodeURIComponent(execId)}` : '';
    return requestJSON(`/api/v1/risk${q}`, { signal });
  },
  aiStatus: (signal) => requestJSON('/api/v1/ai/status', { signal }),
  aiAnalyses: (signal) => requestJSON('/api/v1/ai/analyses', { signal }),
  listReports: (caseId = '', signal) => {
    const q = caseId ? `?case_id=${encodeURIComponent(caseId)}` : '';
    return requestJSON(`/api/v1/reports${q}`, { signal });
  },
  generateReport: (caseId, executionId = '') => requestJSON('/api/v1/reports/generate', {
    method: 'POST',
    body: { case_id: caseId, execution_id: executionId },
  }),
  verifyReport: (reportId) => {
    if (!isSafeIdentifier(reportId)) return Promise.reject(new APIError('Invalid report identifier', 400));
    return requestJSON(`/api/v1/reports/${encodeURIComponent(reportId)}/verify`, { method: 'POST' });
  },
  fetchReportXMLText: async (reportId) => {
    if (!isSafeIdentifier(reportId)) throw new APIError('Invalid report identifier', 400);
    const resp = await fetch(`/api/v1/reports/${encodeURIComponent(reportId)}/xml`);
    if (!resp.ok) throw new APIError(`Failed to fetch XML (HTTP ${resp.status})`, resp.status);
    return resp.text();
  },
  uploadArchive: async (caseId, file) => {
    if (!isSafeIdentifier(caseId)) throw new APIError('Invalid case identifier', 400);
    const form = new FormData();
    form.append('case_id', caseId);
    form.append('file', file);
    const resp = await fetch('/api/v1/intake/upload', { method: 'POST', body: form });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(data.error || `Upload failed (HTTP ${resp.status})`, resp.status);
    return data;
  },
  listArtifacts: (caseId, signal) => {
    if (!isSafeIdentifier(caseId)) return Promise.reject(new APIError('Invalid case identifier', 400));
    return requestJSON(`/api/v1/intake/artifacts?case_id=${encodeURIComponent(caseId)}`, { signal });
  },
};
