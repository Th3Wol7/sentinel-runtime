# Scan this computer

## Which scan answers my question?

| | Scan this computer | Scan all |
| --- | --- | --- |
| Where | **This computer → Running apps** | **This computer → Installed apps** on Windows |
| Question | Which processes and TCP connections appeared during my test? | Which registered product versions need attention, including closed apps? |
| Time | Five-minute sampling window | One fresh inventory. Optional lookups continue after collection. |
| Network | Checks supported products and downloads reputation lists | Local by default. Live NVD checks require a separate selection. |
| Evidence to keep | Save the JSON before starting another review | Expand the version, record its reason and CVE IDs, and check the publisher’s guidance |

A browser can have several processes and one registered version. These scans count different things. For example, three PIDs with the same product identity can contribute three process observations and one version check. An app with no confirmed PID can still need a patch.

## Follow a connection back to an application

1. Start **Scan this computer** before using the feature you want to check. Record when you performed the action.
2. Select **Public TCP peers**. Expand the process and compare its start time with the observed peer times. A PID can be reused after a process exits.
3. Check the reputation source and how many samples included network data. A public address alone says nothing about reputation. A DROP match is a reason to investigate the endpoint.
4. If you need request details, [review a sanitized HAR](user-guide.md#review-request-data) from the application. Sentinel cannot link an arbitrary HAR entry to a PID or infer payload contents from a TCP connection.
5. Use [Scan all](user-guide.md#review-windows-registrations) for registered versions. Verify the publisher and running build before applying any update.

## Release checks

| Operation | Expected evidence | Failure behavior |
| --- | --- | --- |
| Local scan | A launcher session starts one read-only sampling window. Status reads preserve the same process and start time. | Reject foreign origins and credentials. Never run an installer from an HTTP request. |
| Correlation | Show the version source, exact advisory identifier and reason for priority. | Unknown versions, unsupported packages, unavailable feeds and truncated results stay visible. |
| Exposure | A listed peer remains in the report after disconnection. Count distinct addresses and show listener observations separately. | A missing network sample cannot count as a clean observation. |
| Update | The operator runs the native package manager separately and scans again. | Preserve the prior report for export. Never infer remediation from starting an installer. |

The release checks use local API fixtures, frontend validation, a live launcher scan and the existing replay suite. The desktop launcher owns this workflow. Hosted dashboards and fleet workers cannot invoke it.

## Interpret the evidence

Start the launcher and choose **This computer → Running apps → Scan this computer**. The report is held in memory by the local launcher. It includes 61 scheduled observations five seconds apart. The first and last timestamps bound sightings. They do not prove uninterrupted activity. A slow platform lookup can delay samples. Process identity includes PID, start time and executable name. Versions describe the on-disk file or its registered package. Restart an updated application before rescanning.

- **Urgent** means a DROP match or a curated affected version with an all-interface TCP listener.
- **Update** means a curated version match without that listener.
- **Review** means a catalog candidate or an all-interface listener with no higher priority.
- **Observed** means the other criteria were absent. Check coverage before drawing conclusions.

Priorities are triage suggestions. Version matches cannot prove a vulnerable function ran. Public peers alone do not establish direction, intent, data contents or compromise. Confirm the publisher and configuration. Prefer patching a required application. Consider removing an unused application only after checking dependent services and backups.

## Coverage and trust boundaries

The first sample supplies automatic online queries. A later process can reuse an already identified executable. Additional versions stay unchecked online until a new scan. Inventory and network evidence continue if online checks fail. Never treat an unavailable or partial lookup as clearance.

- Windows checks executable names and version resources against [the supported mappings](../backend/control-plane/sentinel_control/local_products.py). MySQL can use an exact registered executable path. Publisher advisories cover selected Docker Desktop, MongoDB, MySQL, PostgreSQL, Python, VMware Workstation and Windscribe releases. Other Windows matches, including Chrome, Edge and Firefox, are NVD candidates. Results can overlap and are limited to 100 per query. Metadata does not authenticate a publisher.
- Linux uses dpkg ownership for matching executable files on Python 3.10+. For merged system directories it checks a legacy path only when both paths identify the same file. Debian and Ubuntu LTS source packages use OSV. Replaced binaries, custom builds and unsupported distributions may lack attribution. Review vendor backports. The desktop scan does not inspect container filesystems.
- Windows Firewall evidence covers active-store TCP allow rules with matching executable or unrestricted program and explicit listener port or unrestricted port. Compare profile names yourself. Rule ranges, block precedence, interface restrictions and upstream routes can change effective access. Docker checks local published ports through the standard client and local socket. These checks cannot demonstrate internet reachability.
- The scanner downloads IPv4 and IPv6 [Spamhaus DROP](https://www.spamhaus.org/drop/terms/) ranges. Only established public TCP peers are matched. Short connections and UDP can be missed. The exported JSON includes peer addresses, executable names, advisory IDs, source metadata and container image names. Treat it as private. The export is an observation record, separate from a replayable runtime SBOM.

## Install a managed update

In the project directory, use the exact `python start.py --update` command displayed for the process. The two arguments identify its PID and start time. Check the current executable, version and planned command. The terminal requires the exact package ID and checks the process again before invoking the package manager. Cancel by pressing Enter. Follow the package manager's own prompts. No elevation is required for the scan.

On Windows this uses WinGet with an exact ID and source. MySQL and MongoDB show available versions only because a default update may change database series. Follow the vendor migration guide. VMware and unidentified applications require their publisher's updater. On Debian and Ubuntu refresh package indexes first. Sentinel delegates to sudo and apt-get with `--only-upgrade` for the owning binary package. Review the entire transaction, including dependencies. Never run a command copied from an untrusted report.

A package manager can affect other users or services. Back up first. Check service health and compare a new report after restarting. If the previous version still appears, check for a second installation or a process still mapped to the old file.
