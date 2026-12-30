# User Guide

## Inspect this computer

On Windows, double-click **Start Sentinel.cmd**. From a terminal in the repository root, run `python start.py`. Use Python 3.10 or newer with Tk and Node.js 22.14 or newer with npm. The first launch downloads dependencies and builds the dashboard in `.sentinel-local/`. Allow several minutes. Later launches reuse the environment.

Use the browser tab that opens automatically. The **This computer** view requires the temporary key from that launch. Opening the address in a separate browser gives you the standard dashboard. Close the launcher with Ctrl+C to stop the service. It stores local account data under `~/.sentinel/local/` unless you set `SENTINEL_DATA_DIR`.

### Scan the whole computer

Choose **Running apps → Scan this computer** in the tab opened by the launcher. This starts a five-minute review. It sends supported product names and versions to NVD or OSV and downloads network lists. Leave it running while you use your apps. Choose **Stop scan** for a partial report. Checks already in progress may take time to finish.

Expand a finding to compare the executable, PID, start time, product identity, advisory and observed connections. Filter by **DROP matches** or **Public TCP peers** to include connections that have since closed. Check the number of covered samples. Use **All observations** for processes with unknown versions. Expand the network sources for Docker mappings. Save the JSON before another scan. It contains potentially sensitive process and network details.

Review [update instructions and coverage](workstation.md). The scan is read-only. Only run update commands in a trusted terminal after checking the exact package, backing up data and arranging downtime. Restart and rescan to verify the running version.

### Inspect a running app

1. In **Running apps**, enter the app name or PID. Select the process and check its start time.
2. Review established TCP peers and ports listening on all interfaces. To flag exact address matches, load a trusted text file with one IP per line. The list stays on your machine and clears when you leave this view. Sampling can miss short connections and restricted processes. A peer address alone cannot establish data direction, content or intent.
3. Select **Capture libraries**. Open the runtime SBOM or save the capture. Check the file paths before sharing it. A mapped library does not prove a function ran. For imports and calls, [trace a run](../README.md#capture-your-first-run).
4. When Windows supplies a product name and version from the executable on disk, compare them with the running app. **Find product in NVD** sends those two fields to the public catalog. Confirm the vendor, product and version before sending the selected identifier for a CVE lookup. The search considers up to 100 catalog entries and displays up to 100 CVEs. Check affected configurations with the publisher before updating or removing software.

### Check a network peer

Enable **Check public peers against Spamhaus DROP** to download the [IPv4 and IPv6 lists](https://www.spamhaus.org/blocklists/do-not-route-or-peer/). Review the [terms](https://www.spamhaus.org/drop/terms/) first. Check publication dates, then select **IP list matches** and inspect a peer’s prefix and listing ID. Manual IP matches are labeled separately.

The launcher caches both lists together in memory for an hour. A failed download, mismatched record count or publication more than seven days old at download leaves reputation unchecked. No match only means the address did not match these lists. Verify the destination with the software publisher before taking action.

### Review request data

1. In your own application’s browser developer tools, open **Network**, reproduce the action and export a sanitized HAR. Protect the original even after sanitization.
2. Open **HTTP requests** and select the HAR. The tab accepts up to 16 MiB and 10,000 entries. Processing stays in this tab.
3. Check the destination origin, method, response status availability and reported body size. Filter for HTTP and flagged fields. Field names in headers, URLs, forms and JSON can suggest credentials, personal identifiers, payment or location data. These are hints. Missing, binary or oversized bodies may remain unclassified. Text parsing stops at 262,144 characters per body.
4. Confirm the intended destination and data in the application. A recorded status can come from a cache. The log cannot establish delivery or prove which OS process made a request. Choose **Clear request summary** when done.

### Review Windows registrations

Select **Installed apps → Scan all** for a fresh snapshot of all registered product versions, including hidden frameworks and resources. The registration browser below keeps its own refresh time and filters. The scan groups duplicates and checks running applications first. Choose **Running** to restrict results to confirmed process matches.

By default the scan stays on this computer. Built-in version rules cover selected releases of PostgreSQL, MongoDB, MySQL Server, Docker Desktop, Python, Windscribe and VMware Workstation. Vendor build numbers can differ from the application version. Verify the build before acting.

For broader coverage select **Include live NVD checks** before starting. Sentinel sends product names and versions or CPE identifiers to NVD. It spaces requests by 6.5 seconds, so hundreds of versions can take hours. **Stop scan** retains results already received. Reopen Installed apps in the same launcher session to check progress. A new scan replaces the previous snapshot.

| Result | Next step |
| --- | --- |
| Update | Expand the entry to check the local version rule and CVE. Update with the publisher’s installer after compatibility checks. If support ended, replace the app or remove it only if no longer needed. |
| Review | NVD returned candidates. Confirm platform, version and affected configuration with the publisher. |
| Unchecked | The lookup is pending, unavailable, ambiguous or outside coverage. Check manually in the registration browser. |
| No matches | The lookup returned no CVEs. Other vulnerabilities may exist. |

The scan never installs or removes software. A process match cannot prove that a vulnerable function ran.

Open **This computer → Installed apps**. Windows may register an app more than once. Sentinel groups records with the same name, publisher and version. Different versions stay separate. Search by name, version, publisher, source or registration key. Select a result to see the records behind it.

**Show frameworks and resources** includes Appx components hidden by default. **Raw registrations** lists each record individually, including those components. Clear the search to see the full list.

**Running** means Sentinel matched a process at the last refresh. Expand the executable to see its PID, start time and match method. Sentinel checks the Appx application directory. For desktop apps it checks the install directory or executable icon path and requires matching product and version metadata. Missing metadata or restricted access can prevent a match. A missing badge is inconclusive.

Compare the registered version with the app before choosing **Find product in NVD**. This sends the name and version to NVD. Confirm the matching catalog identifier before checking CVEs. Both views share successful lookups for that product version and identifier until you refresh or leave the view. Review the publisher’s advisory to confirm applicability.

**Refresh inventory** rereads machine uninstall registry views, current-user uninstall entries, current-user Appx packages and running processes. Check warnings for unavailable sources. Other users’ private registrations, entries without display names and portable tools can be absent.

### Scan a folder or drive

Select **Folder or drive**, then **Choose folder or drive**. Pick a project folder or drive root in the desktop dialog. Review progress or stop early. Sentinel checks Python `.dist-info/METADATA`, npm `package.json` under `node_modules`, embedded Maven `pom.properties` in JARs, package entries in .NET `.deps.json`, Composer 2 `composer/installed.json` and product versions in local Windows executables. The scanner limits JSON documents to 256 KiB, JARs to 64 MiB and Maven records to 16 KiB. It groups copies by ecosystem, name and version and shows the first path. The scan skips links, inaccessible entries and invalid metadata. It stops at 10,000 distinct versions.

Filter the list before selecting **Check … with OSV**. Use **Review with NVD** separately for Windows files. OSV receives up to 100 non-Windows package names, ecosystems and versions, including any private names on that page. An empty result does not guarantee safety. Disk inventory cannot establish which app used a package.

Local inspection runs with your account permissions. Windows and Linux support library snapshots where the OS allows access. macOS lacks this mapping view. The hosted API, production mode and headless launcher do not expose local inspection. Sentinel never kills processes or uninstalls applications.

### Troubleshoot local inspection

| Symptom | Action |
|---|---|
| **This computer** is missing | Run `python start.py` from the repository root and use the tab it opens. A hosted dashboard cannot inspect your computer. |
| The folder picker does not appear | Check that `python -m tkinter` opens a window in your desktop session. Close it and try again. |
| A process disappears or capture fails | Refresh the list. Confirm the PID and start time. Your account may lack access to protected processes. |
| The scan reports skipped items | Try a narrower folder you own. A stopped or capped scan covers only the entries already visited. |
| A lookup fails | Treat the product or package as unchecked. Retry later or consult the publisher. |

## Install the analysis tools
Run `bash scripts/install.sh` from the repository root. Build the default parser with
`cargo build --locked --release --manifest-path backend/memory-parser/Cargo.toml`
and put its release directory on PATH. Follow the [verified workflow](../sentinel-validation/README.md)
to create workload.json. The examples below are secondary exports.

## Analyze a service (local)
```bash
# 1. Recover + correlate + rank (loaded -> vulnerable -> reachable -> risk)
sentinel-orchestrate --snapshot workload.json --source ./app --json > findings.json

# 2. Report
sentinel-report -i findings.json --type executive --format pdf -o report.pdf

# 3. Attack graph (for Neo4j or the dashboard)
cat findings.json | sentinel-graph --format cypher | cypher-shell
```

## Forensics from a core dump
```bash
sentinel-memory-parser --core core.1234 --format agent > loaded.json   # streams huge cores
sentinel-pycore --core core.1234 --python python3.10-dbg --format agent # CPython sys.modules
sentinel-orchestrate --source ./app --snapshot loaded.json --inventory target-versions.json --json
```

## Non-Python runtimes
```bash
sentinel-runtimes go ./bin --format json \
  | sentinel-vulnintel -i - --online --epss --kev --json
```

## Fleet (central)
```bash
# server
SENTINEL_ADMIN_USER=admin SENTINEL_ADMIN_PASSWORD=... sentinel-control --host 0.0.0.0
# agent
sentinel-fleet enroll --server http://host:8787 --enroll-token "$T" --name web-01
sentinel-fleet run --interval 30
# push evidence for investigation
sentinel-ingest --server http://host:8787 --token "$ADMIN" --case inc1 --findings findings.json
```

### Monitor cooperating workloads

Give each application a separate JSON file in a directory writable only by trusted publishers. Grant the agent read access to the directory and files. The Python helper uses a private temporary file and atomic replacement. Run the agent under an account with read access after replacement.

```python
from sentinel_agent.capture import publish

# Call inside the application after exercising a representative request.
publish("/srv/sentinel/orders.json")
```

Run `sentinel-fleet run --interval 30 --workload-dir /srv/sentinel` after enrollment. The agent checks direct children ending in `.json` every heartbeat. It skips unchanged files until restart and retries failed uploads. Each regular file can contain up to 16 MiB. The agent checks local hostname and process identity. Without a directory or `--artifact`, it sends heartbeats only.

Select the host in **Agent Fleet**. Download the capture for independent verification or choose **Analyze workload** to save a personal report. Leave online checks off for CommonJS and Java captures. See [runtime operations](operations.md) for timeline and release comparisons. Use TLS across hosts.

### Inspect a score

Open **Vulnerabilities** and choose **Trace score to evidence**. Select a relationship to see its report path, evidence record and capture SHA-256. Select either endpoint to explore its neighbors. **Reset** shows the full capture, including packages without findings. **Finding paths** opens the earlier diagram. Export the full investigation alongside the graph so the evidence paths resolve.

## Report compatibility

In the dashboard, choose **Open report** to read a current `report.json` or a legacy JSON array of findings. Each finding needs a nonempty `cve`. Missing scores appear as unscored. A findings-only file cannot recover packages without findings, so use the original capture to rebuild the inventory.

In **Reports**, choose the format that your downstream tool expects.

| Download | Contents |
|---|---|
| Technical (CSV) or Raw (JSON) | `runtime.csv` or `runtime.json` with the full available inventory |
| Findings only (JSON) | `findings.json` with a top-level array for older integrations |
| Findings only (CSV) | `findings.csv` with the original columns in order, `cve,component,version,severity,loaded,reachable,epss,kev,risk,fixed` |

CSV is for export. Use JSON to reopen a report. Keep the original bundle for replay and verification. A report import never replaces the target snapshot required for a new scan.

## Investigate a finding

Pass a report or findings array to `sentinel-ingest --findings` with the server, token and case options above. In **Investigate**, select that case and ask about a package or advisory ID. The [assistant](../backend/assistant/README.md) explains cited fields and suggests how to check the affected path. A static path alone cannot confirm a function call.

Build the dashboard in `frontend/dist` with the [local instructions](../README.md#run-the-dashboard) or deploy it behind [Helm ingress](../infra/helm).

## Kubernetes

From the repository root, install the chart with an ingress class available in your cluster.

```sh
helm install sentinel ./infra/helm --set dashboard.enabled=true \
  --set ingress.enabled=true --set ingress.className=nginx --set ingress.host=sentinel.example.com
```

## Check a service before deployment

Run a representative request or test suite under the [runtime collector](operations.md#check-runtime-packages). Exercise optional features as well as startup. For Node ES modules use `sentinel run --esm --out web-node server.mjs`. For a Java service start the JVM with the [inventory agent](operations.md#collect-snapshots-from-the-target). Ruby and PHP captures currently support inventory and replay.

For npm or Maven, synchronize advisories against the capture and analyze it again with the exported feed. Review unchecked packages separately. A source load or class origin alone cannot prove a vulnerable function ran. Run `sentinel verify reviewed` against your analysis directory before [publishing to Dependency-Track](operations.md#verify-a-cloud-resource-or-publish-an-sbom). Keep the capture and feed with the report so another engineer can repeat the check.
