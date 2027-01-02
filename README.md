# PCI DSS v4.0.1 Script & SRI Guard (Req 6.4.3 / 11.6.1)

![PCI DSS v4.0.1 Script & SRI Guard Preview](https://raw.githubusercontent.com/xiaomo945/pci-dss-4-script-sri-auditor/main/media/pci-dss-sri-auditor-readme-1200x627.png)

- **Install on VS Code Marketplace**: [marketplace.visualstudio.com/items?itemName=flyinghippo.pci-dss-4-script-sri-auditor](https://marketplace.visualstudio.com/items?itemName=flyinghippo.pci-dss-4-script-sri-auditor)
- **Install on Open VSX (Cursor / Windsurf / VSCodium)**: [open-vsx.org/extension/flyinghippo/pci-dss-4-script-sri-auditor](https://open-vsx.org/extension/flyinghippo/pci-dss-4-script-sri-auditor)
- **GitHub Marketplace Action**: [github.com/marketplace/actions/pci-dss-4-0-1-script-inventory-sri-auditor](https://github.com/marketplace/actions/pci-dss-4-0-1-script-inventory-sri-auditor)
- **Free Companion Web Tool**: [tryouraitools.com/tools/pci-dss-script-auditor/](https://tryouraitools.com/tools/pci-dss-script-auditor/?utm_source=github&utm_medium=readme&utm_campaign=pci_dss_sri)

```bash
code --install-extension flyinghippo.pci-dss-4-script-sri-auditor
```


Enforce **PCI DSS v4.0.1 Requirements 6.4.3 & 11.6.1** directly inside Cursor, Windsurf, VSCodium, and VS Code with **100% local zero-upload static scanning** across Next.js, React, Shopify Liquid, and HTML checkout templates. Company card friendly: instant Creem PDF/VAT receipt for 60-second expense reimbursement.

> **Free Local IDE Scanner + Live Web SRI Hash Generator & QSA Compliance Packs:**
> - **Live Web PCI DSS Script & SRI Auditor**: [tryouraitools.com/tools/pci-dss-script-auditor/](https://tryouraitools.com/tools/pci-dss-script-auditor/?utm_source=github&utm_medium=readme&utm_campaign=pci_dss_sri)
> - **2027 Compliance Starter Pack ($9 via Creem)**: [Get $9 Starter Pack](https://www.creem.io/product/prod_4PLpRylHKkJvatLkeJQiUX)
> - **PCI DSS 4.0.1 Pro QSA Evidence Vault**: [Get PCI Pro Pack via Creem](https://www.creem.io/product/prod_2Oaib9RkwYpwhOUO06TVJt)
> - **30-Day Compliance API Starter Pass ($9 via Creem)**: [Get $9 API Starter Pass](https://www.creem.io/product/prod_2yrRHr0OZdowtBmDmryynL)
> - **Company Card Friendly**: Instant PDF/VAT receipt via Creem for 60-second expense reimbursement (run `PCI DSS 4.0.1: Copy Manager Expense Note` in Command Palette).

| Capability | Free Local IDE & CI Action | Pro QSA Packs & Web Auditor |
| :--- | :---: | :---: |
| External `<script>` inventory + missing `integrity="sha384-..."` SRI detection (Req 6.4.3) | Unlimited | Unlimited |
| Plaintext `http://` scripts, missing `crossorigin`, inline scripts without CSP `nonce=` | Unlimited | Unlimited |
| Unsafe CSP (`'unsafe-inline'`, `'unsafe-eval'`, `script-src *`) & Req 11.6.1 dynamic script injection | Unlimited | Unlimited |
| Inline CodeLens on flagged lines + CSV script inventory + SARIF 2.1.0 export | Unlimited | Unlimited |
| Full QSA written-justification templates, live SRI generator & compliance evidence vault | - | Included ($9+ Creem) |

## Companion Web Auditor Preview (PCIGuard 4.0.1)

![PCIGuard 4.0.1 Companion Web Auditor 30s Walkthrough](https://raw.githubusercontent.com/xiaomo945/pci-dss-4-script-sri-auditor/main/media/demo-30s.gif)

## Companion GitHub Action (Free CI Req 6.4.3 Gate)

```yaml
- uses: xiaomo945/pci-dss-4-script-sri-auditor@v1
  with:
    working-directory: '.'
    sarif-output: '.pci-dss-audit/report.sarif.json'
    csv-output: '.pci-dss-audit/script-inventory.csv'
```

## Related Compliance Toolkits
- **Full 2027 Developer & Compliance Toolkit Catalog**: [tryouraitools.com/kit/](https://tryouraitools.com/kit/?utm_source=github&utm_medium=readme&utm_campaign=pci_dss_sri)

## 2027 PCI DSS 4.0.1 Quick Reference
- Free Public Checklist (Req 6.4.3 & 11.6.1): [PCI DSS 4.0.1 Script Inventory & SRI Checklist Gist](https://gist.github.com/xiaomo945/435f10644398751885692958a1fea8b9) | [All 22 Q1 Compliance Checklists](https://gist.github.com/xiaomo945/1f9313d6413dcced0ee33b0f5e3bfce5)

- **Study #18 (2027 PCI DSS 4.0.1 Req 6.4.3 Empirical Audit)**: [Open Audit Findings Gist](https://gist.github.com/xiaomo945/393d3f7187b3eb19f0e473b3b6255347) · [Zero-Upload PCI Script Auditor](https://tryouraitools.com/tools/pci-dss-script-auditor/) · [Req 6.4.3 Script Inventory Generator](https://tryouraitools.com/tools/pci-643-script-inventory-generator/)
- **Live Study #18 Canonical Report (PCI DSS 4.0.1 Req 6.4.3 SRI/CSP Audit)**: [Read Full Report](https://tryouraitools.com/research/pci-dss-643-client-side-script-sri-csp-audit-2027/)

## Feedback & Reviews

Found a real issue caught before CI/prod? Please [leave a quick review on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=flyinghippo.pci-dss-4-script-sri-auditor&ssr=false#review-details) (or open a GitHub issue) so we can prioritize new checks.
