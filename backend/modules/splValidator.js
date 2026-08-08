'use strict';

/**
 * SPL Validator
 * Validates Splunk SPL queries for:
 *  1. Syntax structure (balanced pipes, quotes, brackets)
 *  2. Allowed command whitelist
 *  3. Blocked dangerous command blacklist
 *  4. Field injection patterns
 *  5. Policy warnings (broad wildcards, missing time constraints, etc.)
 */

// ── Command lists ────────────────────────────────────────────────────────────

const ALLOWED_COMMANDS = new Set([
  'search', 'index', 'sourcetype', 'source',
  'stats', 'chart', 'timechart', 'eventstats',
  'eval', 'where', 'rex', 'regex', 'extract',
  'table', 'fields', 'rename', 'sort', 'head', 'tail',
  'dedup', 'uniq', 'top', 'rare', 'anomalydetection',
  'bucket', 'bin', 'transaction',
  'lookup', 'inputlookup', 'outputlookup',
  'join', 'append', 'appendcols', 'union',
  'convert', 'fillnull', 'filldown',
  'iplocation', 'geostats',
  'multisearch', 'subsearch',
  'streamstats', 'accum', 'delta',
  'highlight', 'iconify',
  'format', 'mvexpand', 'mvcombine',
  'return', 'fieldformat',
  'makeresults',  // allowed with caution — warned not blocked
  'metadata', 'dbinspect',
]);

const BLOCKED_COMMANDS = new Set([
  'script',          // arbitrary code execution
  'run',             // alias for script in older Splunk
  'sendemail',       // data exfiltration vector
  'collect',         // writes to summary index — policy controlled
  'outputcsv',       // data exfiltration
  'outputtext',
  'sendalert',
  'delete',          // deletes indexed events
  'summarize',       // can clobber summary indexes
  'dispatch',        // arbitrary saved search execution
  'rest',            // REST API proxy — can reach internal APIs
  'map',             // iterative execution — DoS risk
  'localop',         // forces local computation — resource abuse
  'remote',
]);

// Patterns that indicate possible field injection / SSRF
const INJECTION_PATTERNS = [
  { re: /\$\{[^}]+\}/,            msg: 'Template injection pattern detected (${...})' },
  { re: /`[^`]+`/,                msg: 'Backtick command substitution detected' },
  { re: /file:\/\//i,             msg: 'File URI scheme detected' },
  { re: /https?:\/\/[^'"\s]+/i,   msg: 'External HTTP URL in query — possible SSRF' },
  { re: /exec\s*\(/i,             msg: 'exec() call detected' },
];

// ── Helpers ──────────────────────────────────────────────────────────────────

function stripStrings(spl) {
  // Remove quoted string contents so we don't flag values inside quotes
  return spl.replace(/"[^"]*"/g, '""').replace(/'[^']*'/g, "''");
}

function extractPipeCommands(spl) {
  // Split on pipe, grab first token of each segment
  return spl
    .split('|')
    .map(seg => seg.trim().split(/\s+/)[0].toLowerCase())
    .filter(Boolean);
}

function checkBalanced(spl) {
  const errors = [];
  let parens = 0, brackets = 0;
  let inSingle = false, inDouble = false;

  for (let i = 0; i < spl.length; i++) {
    const c = spl[i];
    if (c === "'" && !inDouble) inSingle = !inSingle;
    else if (c === '"' && !inSingle) inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (c === '(') parens++;
      else if (c === ')') parens--;
      else if (c === '[') brackets++;
      else if (c === ']') brackets--;
    }
  }

  if (inSingle) errors.push('Unclosed single quote detected');
  if (inDouble) errors.push('Unclosed double quote detected');
  if (parens > 0) errors.push(`${parens} unclosed parenthesis`);
  if (parens < 0) errors.push(`${Math.abs(parens)} extra closing parenthesis`);
  if (brackets > 0) errors.push(`${brackets} unclosed bracket`);
  if (brackets < 0) errors.push(`${Math.abs(brackets)} extra closing bracket`);

  return errors;
}

// ── Main export ──────────────────────────────────────────────────────────────

/**
 * @param {string} spl
 * @returns {{ valid: boolean, errors: string[], warnings: string[], sanitized: string }}
 */
function validate(spl) {
  const errors   = [];
  const warnings = [];

  if (!spl || !spl.trim()) {
    return { valid: false, errors: ['SPL query is empty'], warnings: [], sanitized: '' };
  }

  const trimmed = spl.trim();
  const stripped = stripStrings(trimmed);

  // 1. Balance check
  errors.push(...checkBalanced(trimmed));

  // 2. Command checks
  const commands = extractPipeCommands(stripped);

  commands.forEach(cmd => {
    if (BLOCKED_COMMANDS.has(cmd)) {
      errors.push(`Blocked command: "${cmd}" — not permitted in SOC queries`);
    } else if (cmd && !ALLOWED_COMMANDS.has(cmd) && cmd !== '') {
      // Unknown command — warn not block (Splunk has many custom commands)
      warnings.push(`Unknown command "${cmd}" — verify it exists in your Splunk instance`);
    }
  });

  // 3. Injection patterns (on stripped string)
  INJECTION_PATTERNS.forEach(({ re, msg }) => {
    if (re.test(stripped)) errors.push(msg);
  });

  // 4. Policy warnings
  if (/\*/.test(stripped) && !/index=\w/.test(stripped)) {
    warnings.push('Wildcard (*) without an index constraint may scan all data and be slow');
  }

  if (!/earliest|latest|_time|span/i.test(stripped)) {
    warnings.push('No time constraint detected — consider adding earliest/latest to limit scope');
  }

  if (/index\s*=\s*\*/i.test(stripped)) {
    warnings.push('index=* searches all indexes — narrow to a specific index for performance');
  }

  if (/\|\s*makeresults/i.test(stripped)) {
    warnings.push('makeresults generates synthetic events — ensure this is intentional');
  }

  const valid = errors.length === 0;

  // 5. Light sanitisation: remove any null bytes / control chars
  const sanitized = valid
    ? trimmed.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').trim()
    : '';

  return { valid, errors, warnings, sanitized };
}

module.exports = { validate };
