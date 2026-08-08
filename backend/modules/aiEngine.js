'use strict';

const { GoogleGenerativeAI } = require('@google/generative-ai');

const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

// Use gemini-1.5-flash — fast and capable enough for SOC tasks
function getModel() {
  return genAI.getGenerativeModel({
    model: 'gemini-1.5-flash',
    generationConfig: {
      temperature:     0.2,   // low — we want deterministic SPL, not creative
      topP:            0.8,
      maxOutputTokens: 2048,
    },
  });
}

// ── Retry helper ─────────────────────────────────────────────────────────────
async function callWithRetry(fn, retries = 2) {
  for (let i = 0; i <= retries; i++) {
    try {
      return await fn();
    } catch (err) {
      if (i === retries) throw err;
      await new Promise(r => setTimeout(r, 1000 * (i + 1)));
    }
  }
}

// ── JSON extraction helper ────────────────────────────────────────────────────
function extractJSON(text) {
  // Try full parse first
  try { return JSON.parse(text.trim()); } catch (_) {}
  // Try markdown code block
  const fence = text.match(/```(?:json)?\s*([\s\S]+?)```/);
  if (fence) try { return JSON.parse(fence[1].trim()); } catch (_) {}
  // Try first {...} block
  const obj = text.match(/\{[\s\S]+\}/);
  if (obj) try { return JSON.parse(obj[0]); } catch (_) {}
  return null;
}

// ── 1. NLP → SPL ─────────────────────────────────────────────────────────────

/**
 * Converts a natural-language security question to SPL.
 * @param {string} question
 * @param {string[]} previousSPLs  History for follow-up context
 * @returns {Promise<{ spl: string, explanation: string, confidence: number }>}
 */
async function generateSPL(question, previousSPLs = []) {
  const historyBlock = previousSPLs.length
    ? `\nPrevious queries in this investigation:\n${previousSPLs.map((s, i) => `${i + 1}. ${s}`).join('\n')}\n`
    : '';

  const prompt = `You are an expert Splunk SPL (Search Processing Language) query generator for a SOC (Security Operations Center).
${historyBlock}
Convert the following natural-language security investigation question into a valid, runnable Splunk SPL query.

Rules:
- Output ONLY valid SPL — no explanations inside the SPL itself
- Use realistic index names: index=security, index=network, index=endpoint, index=web
- Use realistic sourcetypes: WinEventLog:Security, syslog, firewall, dns, access_combined, sysmon
- Add reasonable time constraints using earliest/latest when the question implies a time range
- Prefer stats/timechart over raw event dumps when counting or aggregating is implied
- Never use blocked commands: script, run, sendemail, delete, rest, map, outputcsv
- Use $USER$, $HOST$, $IP$ as placeholders only if the question references a specific entity that wasn't named

Question: "${question}"

Respond with a JSON object in this exact format (no markdown fences):
{
  "spl": "<the complete SPL query>",
  "explanation": "<one sentence explaining what this query does>",
  "confidence": <0.0-1.0 float>
}`;

  const model = getModel();

  const result = await callWithRetry(async () => {
    const r = await model.generateContent(prompt);
    return r.response.text();
  });

  const parsed = extractJSON(result);
  if (parsed && parsed.spl) return parsed;

  // Fallback: try to extract raw SPL from response
  const splLine = result.split('\n').find(l => /^(index|search|sourcetype|\|)/.test(l.trim()));
  return {
    spl:         splLine || `index=security | search "${question}" | head 100`,
    explanation: 'Generated from natural language question',
    confidence:  0.5,
  };
}

// ── 2. Risk Analysis ─────────────────────────────────────────────────────────

/**
 * Analyses Splunk results and produces risk assessment.
 * @param {string}   question
 * @param {string}   spl
 * @param {object[]} events  Splunk result events (up to 20 passed to Gemini)
 * @param {string}   splunkSummary  One-line summary from the simulator
 * @returns {Promise<{ riskScore, riskLevel, findings, summary, mitre }>}
 */
async function analyzeResults(question, spl, events, splunkSummary) {
  // Truncate events to avoid token limits — send up to 15
  const sample = events.slice(0, 15).map(e => {
    const { _raw, ...rest } = e;
    return rest;
  });

  const prompt = `You are a senior SOC analyst AI assistant for QueryLens.

A SOC analyst asked: "${question}"

The following SPL query was executed:
${spl}

Splunk returned: ${splunkSummary}

Sample events (up to 15):
${JSON.stringify(sample, null, 2)}

Analyse these results and respond with a JSON object in this exact format:
{
  "riskScore": <integer 0-100>,
  "riskLevel": "<low|medium|high|critical>",
  "findings": [
    {
      "title": "<short finding title>",
      "detail": "<one sentence explanation>",
      "severity": "<low|medium|high|critical>"
    }
  ],
  "summary": "<2-3 sentence analyst-style summary of what was found and why it matters>",
  "mitre": [
    { "id": "<ATT&CK technique ID e.g. T1110>", "name": "<technique name>" }
  ],
  "isSuspicious": <true|false>
}

Guidelines:
- riskScore 0-20 = low, 21-50 = medium, 51-80 = high, 81-100 = critical
- Base severity on event counts, patterns, and context
- Include relevant MITRE ATT&CK techniques if applicable (max 3)
- findings array: 1-5 items
- Be concise and actionable`;

  const model = getModel();

  const result = await callWithRetry(async () => {
    const r = await model.generateContent(prompt);
    return r.response.text();
  });

  const parsed = extractJSON(result);
  if (parsed && parsed.riskScore !== undefined) return parsed;

  // Fallback
  const count = events.length;
  return {
    riskScore:    count > 50 ? 75 : count > 10 ? 45 : 20,
    riskLevel:    count > 50 ? 'high' : count > 10 ? 'medium' : 'low',
    findings:     [{ title: 'Events found', detail: splunkSummary, severity: 'medium' }],
    summary:      `Analysis returned ${count} events. ${splunkSummary}`,
    mitre:        [],
    isSuspicious: count > 5,
  };
}

// ── 3. Next Investigation Step ───────────────────────────────────────────────

/**
 * Recommends the next investigation question + pre-built SPL.
 * @param {string}   currentQuestion
 * @param {object}   analysis  Output of analyzeResults
 * @param {object[]} history   Array of { question, spl, riskLevel } from prior steps
 * @returns {Promise<{ nextQuestion, nextSPL, reasoning, priority }>}
 */
async function recommendNextStep(currentQuestion, analysis, history = []) {
  const historyBlock = history.length
    ? history.slice(-4).map((h, i) =>
        `Step ${i + 1}: Q="${h.question}" | Risk=${h.riskLevel}`
      ).join('\n')
    : 'This is the first step.';

  const prompt = `You are a SOC investigation AI assistant.

Current investigation step:
- Question: "${currentQuestion}"
- Risk Level: ${analysis.riskLevel} (score: ${analysis.riskScore})
- Summary: ${analysis.summary}
- Findings: ${analysis.findings.map(f => f.title).join(', ')}
- MITRE: ${analysis.mitre?.map(m => m.id + ' ' + m.name).join(', ') || 'none identified'}

Investigation history:
${historyBlock}

Based on these findings, recommend the single most important next investigation step for the SOC analyst.

Respond with a JSON object in this exact format:
{
  "nextQuestion": "<natural language question the analyst should ask next>",
  "nextSPL": "<the ready-to-run Splunk SPL for that question>",
  "reasoning": "<2 sentence explanation of why this is the logical next step>",
  "priority": "<immediate|high|medium|low>"
}

Guidelines:
- If risk is high/critical, recommend immediate follow-up (containment or deeper pivot)
- Pivot on the most suspicious entity found (IP, user, host)
- nextSPL must be complete, valid Splunk SPL — no placeholders except $entity$ patterns
- priority = immediate if critical, high if high-risk, medium/low otherwise`;

  const model = getModel();

  const result = await callWithRetry(async () => {
    const r = await model.generateContent(prompt);
    return r.response.text();
  });

  const parsed = extractJSON(result);
  if (parsed && parsed.nextQuestion) return parsed;

  // Fallback
  return {
    nextQuestion: `Investigate the source IPs associated with the previous finding`,
    nextSPL:      `index=network | stats count by src_ip, dest_ip | sort -count | head 20`,
    reasoning:    'Pivot to network activity to trace the origin of the suspicious events.',
    priority:     analysis.riskLevel === 'critical' ? 'immediate' : 'high',
  };
}

// ── 4. Demo-mode fallbacks (no API key) ─────────────────────────────────────

const DEMO_SPL_MAP = {
  'failed login':    { spl: 'index=security sourcetype=WinEventLog:Security EventCode=4625 | stats count by user, src_ip | sort -count', explanation: 'Count failed Windows login events grouped by user and source IP', confidence: 0.95 },
  'brute force':     { spl: 'index=security sourcetype=auth action=failure | bucket _time span=5m | stats count by user, src_ip, _time | where count>10', explanation: 'Detect brute-force by counting auth failures per 5-minute window', confidence: 0.92 },
  'lateral':         { spl: 'index=network sourcetype=firewall dest_port=445 | stats dc(dest_ip) as targets by src_ip | where targets>3 | sort -targets', explanation: 'Detect SMB lateral movement by counting unique destinations', confidence: 0.90 },
  'powershell':      { spl: 'index=endpoint sourcetype=sysmon EventCode=1 Image="*powershell*" CommandLine="*-enc*" | table _time, User, CommandLine, host', explanation: 'Find obfuscated PowerShell executions via Sysmon process creation', confidence: 0.93 },
  'exfil':           { spl: 'index=network sourcetype=firewall direction=outbound | stats sum(bytes_out) as total_bytes by src_ip, dest_ip | where total_bytes>1073741824 | sort -total_bytes', explanation: 'Identify hosts sending >1GB outbound', confidence: 0.88 },
  'admin':           { spl: 'index=security user IN ("admin","root","Administrator") | stats count by user, action, host | sort -_time', explanation: 'All actions performed by privileged accounts', confidence: 0.91 },
  'privilege':       { spl: 'index=security sourcetype=syslog (sudo OR "privilege escalation") | stats count by user, host | sort -count', explanation: 'Privilege escalation events via sudo or similar', confidence: 0.90 },
  'dns':             { spl: 'index=network sourcetype=dns | eval qlen=len(query) | where qlen>50 | stats count, avg(qlen) by src_ip | sort -count', explanation: 'DNS tunnelling detection via anomalous query lengths', confidence: 0.87 },
  'port scan':       { spl: 'index=network sourcetype=firewall | stats dc(dest_port) as unique_ports by src_ip | where unique_ports>50 | sort -unique_ports', explanation: 'Detect port scans by counting unique destination ports per source', confidence: 0.92 },
};

function demoGenerateSPL(question) {
  const q = question.toLowerCase();
  for (const [key, val] of Object.entries(DEMO_SPL_MAP)) {
    if (q.includes(key)) return val;
  }
  return {
    spl: `index=security | search "${question}" | stats count by user, src_ip | head 50`,
    explanation: 'Generic security search generated in demo mode',
    confidence:  0.6,
  };
}

function demoAnalyzeResults(question, events, splunkSummary) {
  const count = events.length;
  const score = Math.min(100, count * 2 + 15);
  const level = score > 75 ? 'high' : score > 40 ? 'medium' : 'low';
  return {
    riskScore:    score,
    riskLevel:    level,
    findings:     [
      { title: 'Events Detected',  detail: splunkSummary,         severity: level },
      { title: 'Event Volume',     detail: `${count} events found`, severity: count > 20 ? 'high' : 'low' },
    ],
    summary:      `Demo analysis: ${splunkSummary}. ${count} events were returned. Risk assessed as ${level} based on event volume and patterns.`,
    mitre:        [],
    isSuspicious: count > 5,
  };
}

function demoRecommendNextStep(currentQuestion, analysis) {
  return {
    nextQuestion: `Check the source IPs from the previous finding for additional suspicious activity`,
    nextSPL:      `index=network | stats count by src_ip, dest_ip, dest_port | sort -count | head 20`,
    reasoning:    `The ${analysis.riskLevel}-risk finding warrants pivoting to network connections to trace the source.`,
    priority:     analysis.riskLevel === 'high' || analysis.riskLevel === 'critical' ? 'immediate' : 'high',
  };
}

// ── Exported façade ─────────────────────────────────────────────────────────

/**
 * Routes calls to Gemini or demo fallbacks depending on GEMINI_API_KEY and demoMode flag.
 */
class AIEngine {
  constructor(demoMode = false) {
    this.demoMode = demoMode || !process.env.GEMINI_API_KEY;
  }

  async generateSPL(question, previousSPLs = []) {
    if (this.demoMode) return demoGenerateSPL(question);
    return generateSPL(question, previousSPLs);
  }

  async analyzeResults(question, spl, events, splunkSummary) {
    if (this.demoMode) return demoAnalyzeResults(question, events, splunkSummary);
    return analyzeResults(question, spl, events, splunkSummary);
  }

  async recommendNextStep(currentQuestion, analysis, history = []) {
    if (this.demoMode) return demoRecommendNextStep(currentQuestion, analysis);
    return recommendNextStep(currentQuestion, analysis, history);
  }
}

module.exports = { AIEngine };
