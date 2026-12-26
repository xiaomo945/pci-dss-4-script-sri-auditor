import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  CREEM_PCI_PRO_URL,
  CREEM_STARTER_9_URL,
  MANAGER_EXPENSE_NOTE,
  buildAuditMarkdownReport,
  buildSarifReport,
  buildScriptInventoryCsv,
  scanFileContent,
  summarizeAudit,
} = require('../src/auditor.js');

test('scanFileContent catches missing SRI, http script, inline no-nonce, unsafe CSP, and Req 11.6.1 dynamic injection', () => {
  const html = `<!doctype html>
<html><head>
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline' *">
  <script src="https://cdn.example.com/pay.js"></script>
  <script src="http://cdn.insecure.example/widget.js"></script>
  <script src="https://cdn.example.com/ok.js" integrity="sha384-abcdef1234567890abcdef1234567890"></script>
  <script>console.log('checkout');</script>
  <script type="application/ld+json">{"@type":"Organization"}</script>
</head><body>
  <script nonce="abc123">const s = document.createElement('script');</script>
</body></html>`;

  const res = scanFileContent('checkout.html', html);
  const codes = res.findings.map((f) => f.code);
  assert.ok(codes.includes('PCI_643_MISSING_SRI_INTEGRITY'));
  assert.ok(codes.includes('PCI_643_INSECURE_HTTP_SCRIPT'));
  assert.ok(codes.includes('PCI_643_MISSING_CROSSORIGIN'));
  assert.ok(codes.includes('PCI_643_INLINE_SCRIPT_NO_NONCE'));
  assert.ok(codes.includes('PCI_643_UNSAFE_CSP_DIRECTIVE'));
  assert.ok(codes.includes('PCI_643_WILDCARD_SCRIPT_SRC'));
  assert.ok(codes.includes('PCI_1161_DYNAMIC_SCRIPT_INJECTION'));
  assert.equal(res.inventory.length, 3);

  const audit = summarizeAudit(['checkout.html'], res.findings, res.inventory);
  assert.equal(buildSarifReport(audit).version, '2.1.0');
  const csv = buildScriptInventoryCsv(audit);
  assert.ok(csv.includes('https://cdn.example.com/pay.js'));
  const md = buildAuditMarkdownReport(audit);
  assert.ok(md.includes('utm_source=openvsx&utm_medium=ext&utm_campaign=pci_dss_sri'));
});

test('passes compliant SRI + crossorigin script cleanly with zero findings', () => {
  const cleanHtml = `<script src="https://js.stripe.com/v3/" integrity="sha384-abcdef1234567890abcdef1234567890" crossorigin="anonymous"></script>`;
  const res = scanFileContent('clean.html', cleanHtml);
  assert.equal(res.findings.length, 0);
  assert.equal(res.inventory.length, 1);
  assert.equal(res.inventory[0].hasSri, true);
});

test('manifest, README, and expense note obey strict Track B compliance (zero cross-site, zero banned terms)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '..', 'package.json'), 'utf8'));
  assert.equal(pkg.publisher, 'flyinghippo');
  assert.equal(pkg.name, 'pci-dss-4-script-sri-auditor');
  assert.ok(pkg.homepage.includes('utm_source=openvsx&utm_medium=ext&utm_campaign=pci_dss_sri'));
  assert.ok(CREEM_STARTER_9_URL.includes('prod_4PLpRylHKkJvatLkeJQiUX'));
  assert.ok(CREEM_PCI_PRO_URL.includes('prod_2Oaib9RkwYpwhOUO06TVJt'));
  assert.ok(MANAGER_EXPENSE_NOTE.includes('PDF/VAT receipt via Creem'));

  const readme = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'README.md'), 'utf8');
  assert.ok(readme.includes('PDF/VAT receipt via Creem'));
  const redlineRx = new RegExp(['perm' + 'anent', 'life' + 'time', 'for' + 'ever', ['useaitools', 'me'].join('\\.'), '\\u2014'].join('|'), 'i');
  assert.equal(redlineRx.test(readme), false);
});
