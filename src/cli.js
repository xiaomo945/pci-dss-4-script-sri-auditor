#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { buildAuditMarkdownReport, buildSarifReport, buildScriptInventoryCsv, scanWorkspace } = require('./auditor');

const args = process.argv.slice(2);
const dirIdx = args.indexOf('--dir');
const targetDir = path.resolve(dirIdx !== -1 && args[dirIdx + 1] ? args[dirIdx + 1] : process.cwd());
const sarifIdx = args.indexOf('--sarif');
const sarifOut = sarifIdx !== -1 && args[sarifIdx + 1] ? path.resolve(args[sarifIdx + 1]) : null;
const csvIdx = args.indexOf('--csv');
const csvOut = csvIdx !== -1 && args[csvIdx + 1] ? path.resolve(args[csvIdx + 1]) : null;

const audit = scanWorkspace(targetDir);
console.log(buildAuditMarkdownReport(audit));

if (sarifOut) {
  fs.mkdirSync(path.dirname(sarifOut), { recursive: true });
  fs.writeFileSync(sarifOut, JSON.stringify(buildSarifReport(audit, targetDir), null, 2), 'utf8');
}
if (csvOut) {
  fs.mkdirSync(path.dirname(csvOut), { recursive: true });
  fs.writeFileSync(csvOut, buildScriptInventoryCsv(audit), 'utf8');
}

if (audit.metrics.criticalCount > 0) {
  process.exitCode = 1;
}
