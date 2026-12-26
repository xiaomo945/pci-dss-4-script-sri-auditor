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
      if (totalRisks > 0) {
        const pick = await vscode.window.showQuickPick(
          [
            {
              label: '$(eye) Preview PCI 6.4.3 Fix & SRI Audit Report (.md)',
              description: `${m.criticalCount} CRIT, ${m.highCount} HIGH, ${m.warnCount} WARN across ${m.externalScripts} script(s)`,
              action: 'preview',
            },
            {
              label: '$(file-code) Export QSA Script Inventory CSV + SARIF 2.1.0',
              description: 'Writes .pci-dss-audit/ files in workspace for QSA sign-off',
              action: 'export',
            },
            {
              label: '$(globe) Live Web PCI DSS 4.0.1 SRI Hash Generator (Free)',
              description: 'Compute SHA-384 integrity & CSP headers on tryouraitools.com',
              url: WEB_AUDITOR_UTM_URL,
            },
            {
              label: '$(pass) 2027 Compliance Starter Kit - $9 (Creem PDF/VAT Receipt)',
              description: 'Company card friendly starter pack & QSA checklists',
              url: CREEM_STARTER_9_URL,
            },
            {
              label: '$(shield) PCI DSS 4.0.1 Pro Evidence Pack (Creem)',
              description: 'Req 6.4.3 / 11.6.1 authorization & tamper evidence vault',
              url: CREEM_PCI_PRO_URL,
            },
            {
              label: '$(note) Copy Manager Expense Note (60s Reimbursement)',
              description: 'Company card approval wording + Creem PDF/VAT receipt',
              action: 'expense',
            },
          ],
          { placeHolder: `PCI DSS 4.0.1: ${totalRisks} gap(s) found - Preview SRI fixes or export QSA pack` },
        );
        if (pick?.action === 'preview') {
          const doc = await vscode.workspace.openTextDocument({
            language: 'markdown',
            content: buildAuditMarkdownReport(audit),
          });
          await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
        } else if (pick?.action === 'export') {
          await vscode.commands.executeCommand('pciDssAuditor.exportAuditPack');
        } else if (pick?.action === 'expense') {
          await vscode.commands.executeCommand('pciDssAuditor.copyExpenseNote');
        } else if (pick?.url) {
          vscode.env.openExternal(vscode.Uri.parse(pick.url));
        }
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
