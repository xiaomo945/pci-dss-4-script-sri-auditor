'use strict';

const fs = require('node:fs');
const path = require('node:path');

const WEB_AUDITOR_UTM_URL = 'https://tryouraitools.com/tools/pci-dss-script-auditor/?utm_source=openvsx&utm_medium=ext&utm_campaign=pci_dss_sri';
const KIT_CATALOG_UTM_URL = 'https://tryouraitools.com/kit/?utm_source=openvsx&utm_medium=ext&utm_campaign=pci_dss_sri';
const CREEM_STARTER_9_URL = 'https://www.creem.io/product/prod_4PLpRylHKkJvatLkeJQiUX';
const CREEM_PCI_PRO_URL = 'https://www.creem.io/product/prod_2Oaib9RkwYpwhOUO06TVJt';
const CREEM_API_PASS_9_URL = 'https://www.creem.io/product/prod_2yrRHr0OZdowtBmDmryynL';

const MANAGER_EXPENSE_NOTE =
  'Quick PCI DSS 4.0.1 compliance request: I am using PCI DSS 4.0.1 Script Inventory & SRI Auditor in our IDE to enforce Req 6.4.3/11.6.1 script integrity and CSP controls before merge. Can I expense the $9 Starter Compliance Kit or PCI Pro Evidence Pack? Instant PDF/VAT receipt via Creem included.';

const SUPPORTED_EXTS = new Set(['.html', '.htm', '.jsx', '.tsx', '.liquid', '.vue', '.astro', '.ejs', '.hbs']);
const CONFIG_NAMES = new Set(['_headers', 'vercel.json', 'netlify.toml', 'next.config.js', 'next.config.mjs', 'next.config.ts']);

function isSupportedFile(filePath) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  if (CONFIG_NAMES.has(base)) return true;
  return SUPPORTED_EXTS.has(path.extname(base));
}

function lineNumberAtIndex(text, index) {
  if (!index || index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function scanFileContent(filePath, rawText) {
  const text = String(rawText || '');
  const findings = [];
  const inventory = [];
  const base = path.basename(filePath || 'template.html');

  // 1. Scan <script ...> and Next.js <Script ...> tags
  const scriptTagRx = /<(?:script|Script)\b([^>]*)>([\s\S]*?)<\/(?:script|Script)>/g;
  let m;
  while ((m = scriptTagRx.exec(text)) !== null) {
    const attrs = m[1] || '';
    const inner = (m[2] || '').trim();
    const line = lineNumberAtIndex(text, m.index);
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    const integrityMatch = attrs.match(/\bintegrity\s*=\s*["'](sha(?:256|384|512)-[A-Za-z0-9+/=]{16,})["']/i);
    const hasCrossOrigin = /\bcrossorigin\b/i.test(attrs);
    const hasNonce = /\bnonce\s*=/i.test(attrs);
    const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
    const scriptType = typeMatch ? typeMatch[1].toLowerCase() : '';

    if (srcMatch) {
      const src = srcMatch[1].trim();
      const isExternal = /^https?:\/\//i.test(src) || src.startsWith('//');
      inventory.push({
        file: base,
        filePath,
        line,
        src,
        external: isExternal,
        hasSri: Boolean(integrityMatch),
        hasCrossOrigin,
      });

      if (/^http:\/\//i.test(src) && !/^http:\/\/(localhost|127\.0\.0\.1)/i.test(src)) {
        findings.push({
          code: 'PCI_643_INSECURE_HTTP_SCRIPT',
          severity: 'CRITICAL',
          filePath,
          line,
          target: src,
          detail: `PCI DSS 4.0.1 Req 6.4.3: Script "${src}" loads over unencrypted HTTP. Switch to HTTPS with SRI hash.`,
        });
      }

      if (isExternal && !integrityMatch) {
        findings.push({
          code: 'PCI_643_MISSING_SRI_INTEGRITY',
          severity: 'CRITICAL',
          filePath,
          line,
          target: src,
          detail: `PCI DSS 4.0.1 Req 6.4.3: External script "${src}" lacks an integrity="sha384-..." SRI hash to assure script integrity.`,
        });
      } else if (isExternal && integrityMatch && !hasCrossOrigin) {
        findings.push({
          code: 'PCI_643_MISSING_CROSSORIGIN',
          severity: 'WARN',
          filePath,
          line,
          target: src,
          detail: `PCI DSS 4.0.1 Req 6.4.3: External SRI script "${src}" is missing crossorigin="anonymous" (required for browser SRI verification).`,
        });
      }
    } else if (inner.length > 0 && scriptType !== 'application/ld+json' && scriptType !== 'application/json') {
      if (!hasNonce) {
        findings.push({
          code: 'PCI_643_INLINE_SCRIPT_NO_NONCE',
          severity: 'HIGH',
          filePath,
          line,
          target: `${base}:${line}`,
          detail: 'PCI DSS 4.0.1 Req 6.4.3: Inline <script> without a CSP nonce= attribute increases payment-page skimming risk.',
        });
      }
    }
  }

  // 2. Scan Content-Security-Policy directives for unsafe-inline / unsafe-eval / wildcard
  const cspRx = /content-security-policy["']?\s*(?:content\s*=|:)\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\n>]+))/gi;
  let cm;
  while ((cm = cspRx.exec(text)) !== null) {
    const policy = cm[1] || cm[2] || cm[3] || '';
    const line = lineNumberAtIndex(text, cm.index);
    if (/'unsafe-inline'|'unsafe-eval'/i.test(policy)) {
      findings.push({
        code: 'PCI_643_UNSAFE_CSP_DIRECTIVE',
        severity: 'HIGH',
        filePath,
        line,
        target: `${base}:${line}`,
        detail: "PCI DSS 4.0.1 Req 6.4.3 / 11.6.1: CSP contains 'unsafe-inline' or 'unsafe-eval', weakening script authorization.",
      });
    }
    if (/script-src[^;]*\*/i.test(policy)) {
      findings.push({
        code: 'PCI_643_WILDCARD_SCRIPT_SRC',
        severity: 'HIGH',
        filePath,
        line,
        target: `${base}:${line}`,
        detail: 'PCI DSS 4.0.1 Req 6.4.3: CSP script-src contains wildcard (*). Allowlist only documented authorized payment script origins.',
      });
    }
  }

  // 3. Scan Req 11.6.1 dynamic script injection anti-patterns
  const dynRx = /(document\.write\s*\(\s*['"][^'"]*<script|createElement\s*\(\s*['"]script['"]\s*\)|dangerouslySetInnerHTML)/gi;
  let dm;
  while ((dm = dynRx.exec(text)) !== null) {
    const line = lineNumberAtIndex(text, dm.index);
    findings.push({
      code: 'PCI_1161_DYNAMIC_SCRIPT_INJECTION',
      severity: 'HIGH',
      filePath,
      line,
      target: dm[1].slice(0, 48),
      detail: `PCI DSS 4.0.1 Req 11.6.1: Dynamic script injection pattern "${dm[1].slice(0, 40)}" requires written justification and tamper monitoring.`,
    });
  }

  return { findings, inventory };
}

function walkWorkspaceFiles(rootDir, maxDepth = 4, depth = 0, out = []) {
  if (!rootDir || depth > maxDepth || !fs.existsSync(rootDir)) return out;
  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === 'dist' || ent.name === '.next' || ent.name === '.pci-dss-audit') {
      continue;
    }
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) {
      walkWorkspaceFiles(full, maxDepth, depth + 1, out);
    } else if (ent.isFile() && isSupportedFile(full)) {
      out.push(full);
    }
  }
  return out;
}

function summarizeAudit(scannedFiles, findings, inventory) {
  let criticalCount = 0;
  let highCount = 0;
  let warnCount = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') criticalCount += 1;
    else if (f.severity === 'HIGH') highCount += 1;
    else warnCount += 1;
  }
  const externalScripts = inventory.filter((i) => i.external);
  const missingSriCount = externalScripts.filter((i) => !i.hasSri).length;
  return {
    scannedFiles,
    findings,
    inventory,
    metrics: {
      totalScripts: inventory.length,
      externalScripts: externalScripts.length,
      missingSriCount,
      criticalCount,
      highCount,
      warnCount,
    },
  };
}

function scanWorkspace(rootDir) {
  const files = walkWorkspaceFiles(rootDir);
  const findings = [];
  const inventory = [];
  for (const fp of files) {
    let text = '';
    try {
      text = fs.readFileSync(fp, 'utf8');
    } catch {
      continue;
    }
    const res = scanFileContent(fp, text);
    findings.push(...res.findings);
    inventory.push(...res.inventory);
  }
  return summarizeAudit(files, findings, inventory);
}

function csvEscape(v) {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildScriptInventoryCsv(audit) {
  const header = 'file,line,script_src,is_external,has_sri_integrity,has_crossorigin,qsa_written_justification_required';
  const rows = (audit.inventory || []).map((i) =>
    [i.file, i.line, i.src, i.external, i.hasSri, i.hasCrossOrigin, i.external ? 'YES' : 'INTERNAL'].map(csvEscape).join(','),
  );
  return [header, ...rows, ''].join('\n');
}

function buildSarifReport(audit, rootDir = '') {
  const results = (audit.findings || []).map((f) => ({
    ruleId: f.code,
    level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
    message: { text: `${f.target}: ${f.detail}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: rootDir && f.filePath ? path.relative(rootDir, f.filePath).replace(/\\/g, '/') : f.filePath || 'workspace',
          },
          region: { startLine: Math.max(1, Number(f.line || 1)) },
        },
      },
    ],
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PCI DSS 4.0.1 Script Inventory & SRI Auditor',
            version: '1.0.0',
            informationUri: WEB_AUDITOR_UTM_URL,
          },
        },
        results,
      },
    ],
  };
}

function buildAuditMarkdownReport(audit) {
  const m = audit.metrics;
  const rows = (audit.findings || []).map(
    (f) => `| ${f.severity} | \`${f.code}\` | \`${f.target}\` | ${path.basename(f.filePath || 'workspace')}:${f.line || 1} | ${f.detail} |`,
  );
  return [
    '# PCI DSS 4.0.1 (Req 6.4.3 & 11.6.1) Script Inventory & SRI Audit Report',
    '',
    `- **Scanned Templates/Configs**: ${audit.scannedFiles.length}`,
    `- **Scripts Discovered**: ${m.totalScripts} (${m.externalScripts} external, ${m.missingSriCount} missing SRI integrity hash)`,
    `- **Findings**: ${m.criticalCount} CRITICAL | ${m.highCount} HIGH | ${m.warnCount} WARN`,
    '',
    rows.length === 0
      ? 'No PCI DSS 4.0.1 Req 6.4.3 / 11.6.1 script integrity violations detected.'
      : ['| Severity | Rule | Target | Location | Detail |', '| :--- | :--- | :--- | :--- | :--- |', ...rows].join('\n'),
    '',
    '---',
    `- **Live Web PCI Script & SRI Hash Generator**: ${WEB_AUDITOR_UTM_URL}`,
    `- **2027 Compliance Starter Pack ($9 via Creem, PDF/VAT receipt)**: ${CREEM_STARTER_9_URL}`,
    `- **PCI Pro QSA Evidence Pack (Creem)**: ${CREEM_PCI_PRO_URL}`,
    `- **Full Compliance Toolkit Catalog**: ${KIT_CATALOG_UTM_URL}`,
    '',
  ].join('\n');
}

module.exports = {
  WEB_AUDITOR_UTM_URL,
  KIT_CATALOG_UTM_URL,
  CREEM_STARTER_9_URL,
  CREEM_PCI_PRO_URL,
  CREEM_API_PASS_9_URL,
  MANAGER_EXPENSE_NOTE,
  isSupportedFile,
  scanFileContent,
  scanWorkspace,
  summarizeAudit,
  buildScriptInventoryCsv,
  buildSarifReport,
  buildAuditMarkdownReport,
};
