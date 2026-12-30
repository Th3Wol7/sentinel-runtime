# Use and develop the dashboard

**Which data am I looking at?** The dashboard can display an imported file, a saved analysis, a local capture or sample data. Check the selected source before using a score to make a release decision.

## Choose a starting point

| Goal | Action | What changes |
| --- | --- | --- |
| Inspect your computer | Run `python start.py` from the repository root and use the tab it opens | **This computer** appears for this launcher session. |
| Review an existing file | Choose **Open report** and select `report.json` | The browser validates the file and opens the available inventory or findings. |
| Analyze a new capture | Connect to the control plane and choose **Analyze** | The server receives the capture and optional supporting files. The result belongs to the signed-in identity. |
| Return to earlier work | Connect to the same server and account, then use **My analyses** | The selected saved report becomes the source for the dashboard. |

**Open report** accepts a report or a legacy findings array. **Analyze** needs a capture. If the SBOM appears empty after an import, check whether the file contains only findings. [Report compatibility](../docs/user-guide.md#report-compatibility) explains the available exports.

## Follow a finding

1. In **Runtime SBOM**, find the component and check its version, attribution and activity. Components without matches still matter for inventory.
2. In **Vulnerabilities**, select the finding. Compare the priority reason with the score breakdown. **Reachability** shows path evidence. **Exploit Prediction** shows threat context.
3. Choose **Trace score to evidence**. In **Runtime Graph**, select a relationship and follow the evidence reference. **Reset** returns to the full graph.
4. Use **Reports** to export the result. Keep the original capture for replay. Use **Case & Evidence** for shared investigation records and notes.

**Agent Fleet** shows collectors and retained uploads. **Timeline** can show historical observations. Host, container and memory views depend on evidence in the selected source. A blank view cannot establish absence.

## Run the frontend in development

Use Node.js 22.14 or later and npm. Run from the repository root.

```sh
cd frontend
npm ci
npm run dev
```

Open the address printed by Vite. This server serves the dashboard. It does not start the local inspector. If the control plane runs at another origin, add the exact Vite origin to `SENTINEL_CORS_ORIGINS` on that server.

## Check a UI change

From `frontend` run `npm run build`. It runs TypeScript checks before producing `dist/`. Run `node --test tests/reports.test.mjs` on Node 26 as in CI. On Node 22.14 use `node --experimental-strip-types --test tests/reports.test.mjs`.

Open [the validation report](../sentinel-validation/README.md), trace the sample call and export the technical CSV. Check that components without findings survive. The [MCP artifact tool](../plugin/README.md) uses the same import, HAR redaction and export code through [inspect.mjs](inspect.mjs).

Navigation lives in [App.tsx](src/App.tsx), server requests in [api.ts](src/api.ts) and local response checks in [local.ts](src/local.ts). Use the existing styles under [src/styles](src/styles) for both themes.
