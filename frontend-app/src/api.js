/**
 * QueryLens API client
 * All backend calls go through here so the base URL and auth headers
 * are managed in one place.
 */

const BASE = import.meta.env.VITE_API_BASE_URL || 'https://querylens-backend-fncw.onrender.com';
function headers(extra = {}) {
  const token = localStorage.getItem('ql_token');
  const demo  = localStorage.getItem('ql_demo') === 'true';
  return {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(demo  ? { 'x-demo-mode': 'true' } : {}),
    ...extra,
  };
}

async function get(path) {
  const res  = await fetch(`${BASE}${path}`, { headers: headers() });
  return res.json();
}

async function post(path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method:  'POST',
    headers: headers(),
    body:    JSON.stringify(body),
  });
  return res.json();
}

async function patch(path, body = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method:  'PATCH',
    headers: headers(),
    body:    JSON.stringify(body),
  });
  return res.json();
}

// ── Auth ─────────────────────────────────────────────────────────────────────
export const login  = (email, password) => post('/api/auth/login', { email, password });
export const logout = ()                => post('/api/auth/logout');

// ── Pipeline ─────────────────────────────────────────────────────────────────
export const investigate = (payload) => post('/api/investigate', {
  ...payload,
  demoMode: localStorage.getItem('ql_demo') === 'true',
});

export const generateSPL  = (question, previousSPLs = []) => post('/api/spl/generate',  { question, previousSPLs });
export const validateSPL  = (spl)                         => post('/api/spl/validate',  { spl });

// ── Data ─────────────────────────────────────────────────────────────────────
export const getDashboardStats  = ()      => get('/api/dashboard/stats');
export const getHistory         = (n=50)  => get(`/api/history?limit=${n}`);
export const getAlerts          = (n=50)  => get(`/api/alerts?limit=${n}`);
export const acknowledgeAlert   = (id)    => patch(`/api/alerts/${id}/acknowledge`);
export const resolveAlert       = (id)    => patch(`/api/alerts/${id}/resolve`);
export const getInvestigations  = ()      => get('/api/investigations');
export const getInvestigation   = (id)    => get(`/api/investigations/${id}`);
export const closeInvestigation = (id)    => patch(`/api/investigations/${id}/close`);
export const getSplTemplates    = (cat)   => get(`/api/spl/templates${cat ? `?category=${cat}` : ''}`);
export const getDbSchema        = ()      => get('/api/db/schema');
export const getReports         = ()      => get('/api/reports/summary');
export const dbTest             = ()      => get('/api/db-test');
