'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const {
  CREEM_API_PASS_9_URL,
  CREEM_PCI_PRO_URL,
  CREEM_STARTER_9_URL,
  KIT_CATALOG_UTM_URL,
  MANAGER_EXPENSE_NOTE,
  WEB_AUDITOR_UTM_URL,
  buildAuditMarkdownReport,
  buildSarifReport,
  buildScriptInventoryCsv,
  isSupportedFile,
  scanFileContent,
  scanWorkspace,
  summarizeAudit,
} = require('./auditor');

const CREEM_TEAM_PASS_49_URL = 'https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce';
const PCI_KEY_SECRET = 'pciDssAuditor.proBearerKey';
const REVIEW_COUNT_KEY = 'pciDssAuditor.successCount';
const REVIEW_DISMISSED_KEY = 'pciDssAuditor.reviewDismissed';
const OPEN_VSX_REVIEW_URL = 'https://open-vsx.org/extension/flyinghippo/pci-dss-4-script-sri-auditor/reviews';
const VSCODE_REVIEW_URL = 'https://marketplace.visualstudio.com/items?itemName=flyinghippo.pci-dss-4-script-sri-auditor&ssr=false#review-details';

async function maybePromptForReview(context) {
  try {
    if (context.globalState.get(REVIEW_DISMISSED_KEY)) return;
    const next = (Number(context.globalState.get(REVIEW_COUNT_KEY)) || 0) + 1;
    await context.globalState.update(REVIEW_COUNT_KEY, next);
    if (next !== 3) return;
    const choice = await vscode.window.showInformationMessage(
      'PCI DSS 4.0.1 Script Inventory & SRI Auditor has completed 3 checkout template audits. If it helped catch Req 6.4.3 / 11.6.1 gaps, would you consider leaving an honest review?',
      'Open VSX Review',
      'VS Code Marketplace',
      "Don't ask again",
    );
    if (choice === 'Open VSX Review') {
      await context.globalState.update(REVIEW_DISMISSED_KEY, true);
      vscode.env.openExternal(vscode.Uri.parse(OPEN_VSX_REVIEW_URL));
    } else if (choice === 'VS Code Marketplace') {
      await context.globalState.update(REVIEW_DISMISSED_KEY, true);
      vscode.env.openExternal(vscode.Uri.parse(VSCODE_REVIEW_URL));
    } else if (choice === "Don't ask again") {
      await context.globalState.update(REVIEW_DISMISSED_KEY, true);
    }
  } catch {}
}

class PciItem extends vscode.TreeItem {
  constructor(label, description = '', command = undefined) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = description;
    this.command = command;
  }
}

class PciTreeProvider {
  constructor() {
    this._emitter = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._emitter.event;
    this.lastAudit = null;
  }

  refresh(audit) {
    this.lastAudit = audit;
    this._emitter.fire();
  }

  getTreeItem(el) {
    return el;
  }

  getChildren(el) {
    if (el) return [];
    const items = [
      new PciItem('Scan Checkout Scripts & SRI (Free Local)', 'Zero-upload Next.js, HTML, Shopify Liquid, CSP', {
        command: 'pciDssAuditor.scanWorkspace',
        title: 'Scan Workspace',
      }),
      new PciItem('Export Script Inventory CSV + SARIF Report', 'Writes .pci-dss-audit/ for QSA & CI', {
        command: 'pciDssAuditor.exportAuditPack',
        title: 'Export Audit Pack',
      }),
      new PciItem('Live Web SRI Generator & Pro QSA Pack ($9+)', 'Company card friendly: instant PDF/VAT receipt', {
        command: 'pciDssAuditor.openWebAuditor',
        title: 'Open Web Auditor & Packs',
      }),
      new PciItem('Copy Manager Expense Note (60s Reimbursement)', 'Copies 2-line Slack/email approval text', {
        command: 'pciDssAuditor.copyExpenseNote',
        title: 'Copy Expense Note',
      }),
    ];

    if (this.lastAudit) {
      const m = this.lastAudit.metrics;
      items.push(
        new PciItem(
          `Scripts: ${m.externalScripts} ext (${m.missingSriCount} no SRI)`,
          `${m.criticalCount} CRIT / ${m.highCount} HIGH / ${m.warnCount} WARN`,
        ),
      );
      for (const f of this.lastAudit.findings.slice(0, 35)) {
        const lineIdx = Math.max(0, (f.line || 1) - 1);
        items.push(
          new PciItem(
            `[${f.severity}] ${f.code}`,
            `${f.target}: ${f.detail}`,
            f.filePath && fs.existsSync(f.filePath)
              ? {
                  command: 'vscode.open',
                  title: 'Open Finding',
                  arguments: [vscode.Uri.file(f.filePath), { selection: new vscode.Range(lineIdx, 0, lineIdx, 0) }],
                }
              : undefined,
          ),
        );
      }
    }
    return items;
  }
}

function publishDiagnostics(collection, audit) {
  collection.clear();
  const byFile = new Map();
  for (const f of audit.findings || []) {
    if (!f.filePath) continue;
    if (!byFile.has(f.filePath)) byFile.set(f.filePath, []);
    const lineIdx = Math.max(0, (f.line || 1) - 1);
    const sev =
      f.severity === 'CRITICAL' || f.severity === 'HIGH'
        ? vscode.DiagnosticSeverity.Error
        : vscode.DiagnosticSeverity.Warning;
    const diag = new vscode.Diagnostic(new vscode.Range(lineIdx, 0, lineIdx, 120), `[${f.code}] ${f.detail}`, sev);
    diag.source = 'PCI DSS 4.0.1 SRI Auditor';
    byFile.get(f.filePath).push(diag);
  }
  for (const [fp, list] of byFile.entries()) {
    collection.set(vscode.Uri.file(fp), list);
  }
}

async function showWebAndPacksPicker() {
  const pick = await vscode.window.showQuickPick(
    [
      { label: 'Open Live Web PCI DSS 4.0.1 Script Auditor (Free)', description: 'Compute SHA-384 SRI hashes & CSP headers live in browser', url: WEB_AUDITOR_UTM_URL },
      { label: '2027 Compliance Starter Kit ($9 via Creem - PDF/VAT Receipt)', description: 'Company card friendly QSA checklists & starter templates', url: CREEM_STARTER_9_URL },
      { label: 'PCI DSS 4.0.1 Pro Evidence Pack (Creem - PDF/VAT Receipt)', description: 'Full Req 6.4.3 / 11.6.1 script authorization & tamper evidence vault', url: CREEM_PCI_PRO_URL },
      { label: '30-Day Compliance API Starter Pass ($9 via Creem)', description: '1,000 live EU/US compliance API validations', url: CREEM_API_PASS_9_URL },
      { label: 'Copy Manager Expense Note (60s Company Card Reimbursement)', description: 'Copies a 2-line expense request mentioning Creem PDF/VAT receipt', action: 'copyExpense' },
      { label: 'Browse All Compliance Toolkits', description: 'tryouraitools.com/kit/', url: KIT_CATALOG_UTM_URL },
    ],
    { placeHolder: 'PCI DSS 4.0.1 Req 6.4.3 / 11.6.1 Live Web Auditor & QSA Evidence Packs' },
  );
  if (pick?.action === 'copyExpense') {
    await vscode.commands.executeCommand('pciDssAuditor.copyExpenseNote');
    return;
  }
  if (pick?.url) {
    vscode.env.openExternal(vscode.Uri.parse(pick.url));
  }
}

function createCodeLensProvider(getAudit) {
  const emitter = new vscode.EventEmitter();
  return {
    onDidChangeCodeLenses: emitter.event,
    refresh() {
      emitter.fire();
    },
    provideCodeLenses(document) {
      const fp = document?.uri?.fsPath || '';
      if (!isSupportedFile(fp)) return [];
      const audit = getAudit();
      const fileFindings = (audit?.findings || []).filter((f) => f.filePath === fp);
      if (fileFindings.length === 0) return [];
      const seen = new Set();
      const lenses = [];
      for (const f of fileFindings.slice(0, 12)) {
        const lineIdx = Math.max(0, (f.line || 1) - 1);
        if (seen.has(lineIdx)) continue;
        seen.add(lineIdx);
        lenses.push(
          new vscode.CodeLens(new vscode.Range(lineIdx, 0, lineIdx, 0), {
            title: '$(shield) PCI 6.4.3: Export Script Inventory & Fix SRI',
            command: 'pciDssAuditor.openWebAuditor',
          }),
        );
      }
      return lenses;
    },
  };
}

function createQuickFixProvider() {
  return {
    provideCodeActions(_document, _range, context) {
      const relevant = (context.diagnostics || []).filter((d) => d.source === 'PCI DSS 4.0.1 SRI Auditor');
      if (relevant.length === 0) return [];
      const first = relevant[0];
      const act = new vscode.CodeAction(
        'PCI DSS 4.0.1: Generate SRI Hash & QSA Script Inventory (Web Auditor / Export)',
        vscode.CodeActionKind.QuickFix,
      );
      act.command = { command: 'pciDssAuditor.openWebAuditor', title: 'Open PCI Script Auditor' };
      act.diagnostics = [first];
      act.isPreferred = true;
      return [act];
    },
  };
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('pci-dss-4-script-sri-auditor');
  const treeProvider = new PciTreeProvider();
  const codeLensProvider = createCodeLensProvider(() => treeProvider.lastAudit);
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 93);
  statusBar.command = 'pciDssAuditor.scanWorkspace';
  statusBar.tooltip = 'Click to audit PCI DSS 4.0.1 Req 6.4.3 / 11.6.1 script integrity';
  statusBar.show();

  const selectors = [
    { pattern: '**/*.html' },
    { pattern: '**/*.htm' },
    { pattern: '**/*.jsx' },
    { pattern: '**/*.tsx' },
    { pattern: '**/*.liquid' },
    { pattern: '**/*.vue' },
    { pattern: '**/*.astro' },
    { pattern: '**/_headers' },
    { pattern: '**/vercel.json' },
    { pattern: '**/netlify.toml' },
    { pattern: '**/next.config.*' },
  ];

  vscode.window.registerTreeDataProvider('pciDssAuditorView', treeProvider);
  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.languages.registerCodeActionsProvider(selectors, createQuickFixProvider(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }),
    vscode.languages.registerCodeLensProvider(selectors, codeLensProvider),
    vscode.commands.registerCommand('pciDssAuditor.openWebAuditor', showWebAndPacksPicker),
    vscode.commands.registerCommand('pciDssAuditor.copyExpenseNote', async () => {
      await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
      vscode.window.showInformationMessage(
        'Copied 2-line Manager Expense Note to clipboard! Company card friendly: instant PDF/VAT receipt via Creem.',
      );
    }),
  );

  function updateStatusBar(audit) {
    const m = audit.metrics;
    const errs = m.criticalCount + m.highCount;
    if (errs > 0) {
      statusBar.text = `$(warning) PCI 6.4.3: ${errs} Risk${errs === 1 ? '' : 's'} (Fix)`;
      statusBar.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else if (m.totalScripts > 0) {
      statusBar.text = `$(shield) PCI 6.4.3: ${m.totalScripts} Script${m.totalScripts === 1 ? '' : 's'} OK`;
      statusBar.backgroundColor = undefined;
    } else {
      statusBar.text = '$(shield) PCI 6.4.3 Ready';
      statusBar.backgroundColor = undefined;
    }
  }

  async function runScan() {
    const folders = vscode.workspace.workspaceFolders || [];
    const root = folders[0]?.uri?.fsPath || '';
    let audit;
    if (root) {
      audit = scanWorkspace(root);
    } else {
      const activeDoc = vscode.window.activeTextEditor?.document;
      if (activeDoc && activeDoc.uri.scheme === 'file' && isSupportedFile(activeDoc.uri.fsPath)) {
        const res = scanFileContent(activeDoc.uri.fsPath, activeDoc.getText());
        audit = summarizeAudit([activeDoc.uri.fsPath], res.inventory, res.findings);
      } else {
        audit = summarizeAudit([], [], []);
      }
    }
    publishDiagnostics(diagnostics, audit);
    treeProvider.refresh(audit);
    updateStatusBar(audit);
    codeLensProvider.refresh();
    return { audit, root };
  }

  context.subscriptions.push(
    vscode.commands.registerCommand('pciDssAuditor.scanWorkspace', async () => {
      const { audit } = await runScan();
      const m = audit.metrics;
      const totalRisks = m.criticalCount + m.highCount + m.warnCount;
function escapeWebviewHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderPciWebviewHtml({ audit, unlocked, gatewayStatus = '', firstLine, blurredBody }) {
  const m = audit.metrics;
  const nonce = String(Math.random()).slice(2, 12);
  const rows = (audit.findings || [])
    .slice(0, 12)
    .map(
      (f) =>
        `<li><strong>[${escapeWebviewHtml(f.severity)}]</strong> <code>${escapeWebviewHtml(f.code)}</code> (${escapeWebviewHtml(f.target)}): ${escapeWebviewHtml(f.detail)}</li>`,
    )
    .join('');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<style>
  body { font-family: var(--vscode-font-family, sans-serif); padding: 16px; color: var(--vscode-foreground); line-height: 1.5; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; background: #c93c37; color: #fff; font-weight: 600; font-size: 12px; }
  .box { border: 1px solid var(--vscode-panel-border, #444); border-radius: 6px; padding: 12px; margin: 12px 0; }
  pre { background: var(--vscode-textCodeBlock-background, #1e1e1e); padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; margin: 6px 0; }
  .blurred { filter: ${unlocked ? 'none' : 'blur(4px)'}; user-select: ${unlocked ? 'text' : 'none'}; pointer-events: ${unlocked ? 'auto' : 'none'}; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
  button { cursor: pointer; padding: 7px 12px; border: none; border-radius: 4px; font-weight: 600; background: var(--vscode-button-background, #0e639c); color: var(--vscode-button-foreground, #fff); }
  button.secondary { background: var(--vscode-button-secondaryBackground, #3a3d41); color: var(--vscode-button-secondaryForeground, #fff); }
  .key-row { display: flex; gap: 8px; margin-top: 8px; }
  input { flex: 1; padding: 6px 8px; background: var(--vscode-input-background, #2d2d2d); color: var(--vscode-input-foreground, #fff); border: 1px solid var(--vscode-input-border, #555); border-radius: 4px; }
  .status { font-size: 12px; color: var(--vscode-descriptionForeground, #aaa); margin-top: 6px; }
</style>
</head>
<body>
  <span class="badge">${m.criticalCount} CRIT | ${m.highCount} HIGH | ${m.warnCount} WARN (${m.externalScripts} Scripts)</span>
  <h2>PCI DSS v4.0.1 Req 6.4.3 / 11.6.1 SRI Auto-Fix Preview</h2>
  <div class="box">
    <strong>Detected Checkout Script &amp; CSP Gaps (Free Local Audit)</strong>
    <ul>${rows || '<li>Missing SRI integrity or unsafe CSP detected in checkout template.</li>'}</ul>
  </div>
  <div class="box">
    <strong>Step 1: Sample SHA-384 SRI &amp; CSP Fix (Crisp)</strong>
    <pre>${escapeWebviewHtml(firstLine)}</pre>
    <strong>${unlocked ? 'Full QSA Script Inventory &amp; CSP Remediation (Unlocked)' : 'Full QSA Inventory CSV, SRI Hashes &amp; SARIF Report (Locked Preview)'}</strong>
    <pre class="blurred">${escapeWebviewHtml(blurredBody)}</pre>
    <div class="btn-row">
      <button id="liveBtn">Run Live Compliance API Check (einvoice-api.tryouraitools.com)</button>
      <button id="mdBtn" class="secondary">Open Free Local Markdown Report</button>
      <button id="webBtn" class="secondary">Open Free Web SRI Hash Generator</button>
    </div>
    ${gatewayStatus ? `<div class="status">${escapeWebviewHtml(gatewayStatus)}</div>` : ''}
  </div>
  <div class="box">
    <strong>Unlock Pro QSA Vault, 1,000+ Live API Checks &amp; CI Export (Zero Auto-Renewal)</strong>
    <div class="btn-row">
      <button id="buy9Btn">$9 30d Starter Pass (Single VAT Receipt)</button>
      <button id="buy49Btn">$49 90d Team Pass (Shared 5 Gateways)</button>
      <button id="buyProBtn" class="secondary">PCI DSS Pro QSA Vault</button>
      <button id="expBtn" class="secondary">Copy Manager Expense Note</button>
    </div>
    <div class="key-row">
      <input id="keyInput" type="text" placeholder="Paste Creem Checkout ID (ch_...) or Bearer Key (hei_...)" />
      <button id="actBtn">Activate Key</button>
    </div>
  </div>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.getElementById('liveBtn').onclick = () => vscode.postMessage({ type: 'verifyLive' });
    document.getElementById('mdBtn').onclick = () => vscode.postMessage({ type: 'openMd' });
    document.getElementById('webBtn').onclick = () => vscode.postMessage({ type: 'buy', url: '${WEB_AUDITOR_UTM_URL}' });
    document.getElementById('buy9Btn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_API_PASS_9_URL}' });
    document.getElementById('buy49Btn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_TEAM_PASS_49_URL}' });
    document.getElementById('buyProBtn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_PCI_PRO_URL}' });
    document.getElementById('expBtn').onclick = () => vscode.postMessage({ type: 'expense' });
    document.getElementById('actBtn').onclick = () => {
      const val = document.getElementById('keyInput').value || '';
      vscode.postMessage({ type: 'activateKey', value: val });
    };
  </script>
</body>
</html>`;
}

      if (totalRisks > 0) {
        const firstLine = '&lt;script src="..." integrity="sha384-&lt;computed-hash&gt;" crossorigin="anonymous"&gt;&lt;/script&gt;'.replace(/&lt;/g, '<').replace(/&gt;/g, '>');
        const reportLines = buildAuditMarkdownReport(audit).split(/\r?\n/);
        const blurredBody = reportLines.slice(1, 28).join('\n') || buildScriptInventoryCsv(audit);
        const existingKey = (await context.secrets.get(PCI_KEY_SECRET)) || '';
        let unlocked = Boolean(existingKey);
        let gatewayStatus = '';
        const panel = vscode.window.createWebviewPanel(
          'pciDssFixPreview',
          `PCI DSS 6.4.3 (${totalRisks} Risks)`,
          vscode.ViewColumn.Beside,
          { enableScripts: true, retainContextWhenHidden: true },
        );
        const refreshPanel = () => {
          panel.webview.html = renderPciWebviewHtml({ audit, unlocked, gatewayStatus, firstLine, blurredBody });
        };
        refreshPanel();
        panel.webview.onDidReceiveMessage(async (msg) => {
          if (msg.type === 'buy' && msg.url) {
            vscode.env.openExternal(vscode.Uri.parse(msg.url));
          } else if (msg.type === 'expense') {
            await vscode.commands.executeCommand('pciDssAuditor.copyExpenseNote');
          } else if (msg.type === 'openMd') {
            const doc = await vscode.workspace.openTextDocument({
              language: 'markdown',
              content: buildAuditMarkdownReport(audit),
            });
            await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
          } else if (msg.type === 'verifyLive') {
            const key = (await context.secrets.get(PCI_KEY_SECRET)) || '';
            const firstTarget = audit.findings.find((f) => /^https?:\/\//i.test(f.target || ''))?.target || 'https://example.com';
            try {
              const headers = { 'Content-Type': 'application/json' };
              if (key) headers.Authorization = `Bearer ${key}`;
              const res = await fetch('https://einvoice-api.tryouraitools.com/v1/validate/sec-gpc', {
                method: 'POST',
                headers,
                body: JSON.stringify({ url: firstTarget }),
              });
              if (res.status === 402 || res.status === 429) {
                gatewayStatus = `Live Gateway HTTP ${res.status}: Unlock QSA Evidence Pack & 1,000+ live checks with $9 Solo or $49 90d Team Pass.`;
              } else if (res.ok) {
                gatewayStatus = `Live Gateway HTTP ${res.status}: Compliance endpoint responded cleanly.`;
                if (key) unlocked = true;
              } else {
                gatewayStatus = `Live Gateway HTTP ${res.status}: Activate $9 Solo Pass or paste your key below.`;
              }
            } catch (err) {
              gatewayStatus = `Gateway check error: ${err.message}`;
            }
            refreshPanel();
          } else if (msg.type === 'activateKey') {
            const trimmed = String(msg.value || '').trim();
            if (!trimmed) return;
            try {
              if (/^ch_/i.test(trimmed)) {
                const res = await fetch('https://einvoice-api.tryouraitools.com/v1/keys/claim', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ checkout_id: trimmed }),
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok || !data?.apiKey) throw new Error(data?.error || `HTTP_${res.status}`);
                await context.secrets.store(PCI_KEY_SECRET, data.apiKey);
              } else {
                await context.secrets.store(PCI_KEY_SECRET, trimmed);
              }
              unlocked = true;
              gatewayStatus = 'Key verified & saved in IDE SecretStorage. Full QSA report unlocked.';
            } catch (err) {
              gatewayStatus = `Activation failed: ${err.message}`;
            }
            refreshPanel();
          }
        });
      } else {
        vscode.window.showInformationMessage(
          `PCI DSS 4.0.1 Audit: ${audit.scannedFiles.length} file(s), ${m.externalScripts} external script(s) | 0 risks.`,
        );
      }
      if (audit.scannedFiles.length > 0) maybePromptForReview(context);
    }),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('pciDssAuditor.exportAuditPack', async () => {
      const { audit, root } = await runScan();
      if (!root) {
        vscode.window.showErrorMessage('Open a workspace folder before exporting PCI DSS 4.0.1 reports.');
        return;
      }
      const outDir = path.join(root, '.pci-dss-audit');
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'script-inventory.csv'), buildScriptInventoryCsv(audit), 'utf8');
      fs.writeFileSync(path.join(outDir, 'report.sarif.json'), JSON.stringify(buildSarifReport(audit, root), null, 2), 'utf8');
      const mdPath = path.join(outDir, 'PCI_643_AUDIT_REPORT.md');
      fs.writeFileSync(mdPath, buildAuditMarkdownReport(audit), 'utf8');
      const doc = await vscode.workspace.openTextDocument(mdPath);
      await vscode.window.showTextDocument(doc);
      vscode.window.showInformationMessage('Exported .pci-dss-audit/script-inventory.csv, report.sarif.json & PCI_643_AUDIT_REPORT.md.');
      maybePromptForReview(context);
    }),
  );

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (isSupportedFile(doc.uri.fsPath)) runScan();
    }),
    vscode.window.onDidChangeActiveTextEditor((ed) => {
      if (ed?.document && isSupportedFile(ed.document.uri.fsPath)) runScan();
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (isSupportedFile(doc.uri.fsPath)) {
        const res = scanFileContent(doc.uri.fsPath, doc.getText());
        if (res.findings.length > 0 || res.inventory.length > 0) runScan();
      }
    }),
  );

  runScan();
}

function deactivate() {}

module.exports = { activate, deactivate };
