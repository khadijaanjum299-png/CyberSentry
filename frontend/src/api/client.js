const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';
const API_KEY = import.meta.env.VITE_API_KEY || '';

function buildHeaders(extra = {}) {
  const headers = { ...extra };
  if (API_KEY) {
    headers['X-API-Key'] = API_KEY;
  }
  return headers;
}

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: buildHeaders(options.headers || {}),
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      message = data.detail || data.message || message;
    } catch {
      // ignore json parse errors
    }
    throw new Error(message);
  }

  return res.json();
}

export const api = {
  getHealth: () => request('/health'),
  getDashboardStats: () => request('/dashboard/stats'),

  getMonitoringStatus: () => request('/monitoring/status'),
  startMonitoring: () => request('/monitoring/start', { method: 'POST' }),
  stopMonitoring: () => request('/monitoring/stop', { method: 'POST' }),
  runMonitoringOnce: () => request('/monitoring/run-once', { method: 'POST' }),
  updateMonitoringConfig: (payload) =>
    request('/monitoring/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  uploadLogFile: (file, isDemo = false) => {
    const form = new FormData();
    form.append('file', file);
    return request(`/monitoring/upload?is_demo=${isDemo}`, {
      method: 'POST',
      body: form,
    });
  },
  injectDemoData: (scenario = 'brute_force_and_tamper') =>
    request(`/monitoring/demo-inject?scenario=${encodeURIComponent(scenario)}`, {
      method: 'POST',
    }),
  clearDemoData: () => request('/monitoring/demo-data', { method: 'DELETE' }),

  getEvents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    return request(`/events?${qs.toString()}`);
  },

  getIncidents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    return request(`/incidents?${qs.toString()}`);
  },
  getIncident: (id) => request(`/incidents/${encodeURIComponent(id)}`),
  reinvestigateIncident: (id) =>
    request(`/incidents/${encodeURIComponent(id)}/investigate`, { method: 'POST' }),
  updateIncidentStatus: (id, payload) =>
    request(`/incidents/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  getReports: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    return request(`/reports?${qs.toString()}`);
  },
  generateReport: (incidentId) =>
    request(`/reports/generate/${encodeURIComponent(incidentId)}`, { method: 'POST' }),
  downloadReportPdf: async (reportId, fallbackName = 'incident_report.pdf') => {
    const res = await fetch(`${API_BASE}/reports/${encodeURIComponent(reportId)}/download`, {
      headers: buildHeaders(),
    });
    if (!res.ok) {
      throw new Error(`Failed to download PDF (${res.status})`);
    }
    const blob = await res.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fallbackName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  },
};
