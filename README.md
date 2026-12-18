# Problem Finder

**Expose. Explore. Explain.**

Problem Finder is a read-only explicit diagnostic scanner built around a fixed **90-check Linux problem catalogue**, presented as one searchable/filterable inventory with persistent Favourites, Metadata Details, findings counts, and optional per-check privileged inspection.

Current release: **0.0.9**

Repository: <https://github.com/linspectacles/problem-finder>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/problem-finder.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/problem-finder.png"
      alt="Problem Finder screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Problem Finder answers a broad but deliberately evidence-bound question: **which conditions in the current system match this fixed catalogue of Linux problem signals, faults, limits, thresholds and recorded events?**

Unlike a background health monitor, Problem Finder does **nothing until Scan is pressed**. All 90 checks are enabled by default; each Scan assesses the currently enabled checks. Search, Category, Status, Favourites and the findings-only filter change only what is shown.

It does not compute an overall health score and does not turn every unusual value into a problem. Each check keeps its own source, scope, result, problem condition and evidence in Metadata Details.

## Highlights

- **90 explicit checks** across **15 categories**, all enabled by default.
- One global **Scan / Scan Again** action for the enabled check set; there is no hidden or background scanning.
- One inventory with **Favourite, Check, Category, Status, Result, Findings, and Class** columns.
- Search, Category, Status, Favourites and **Show only checks with findings** are presentation-only filters.
- **Configuration → Checks** enables or disables individual checks persistently; disabled checks are not scanned and do not appear in the main inventory.
- Persistent user Favourites identified by stable check ID.
- Canonical default ordering is **Check A–Z globally**, independent of Category; deliberate user sorting then persists.
- `Status`, `Result`, and `Findings` are deliberately separate so a completed result of `0` is not confused with an unavailable check.
- Metadata Details preserves scope, source, evidence, notes, snapshot time, access path and displayed-result provenance.
- The top **Findings** counter counts how many checks in the current snapshot have one or more findings; it is not a total of all matching items.
- Five result classes are used by the catalogue: **Fault, Event, Signal, Threshold, and Limit**. They describe check type, not a synthetic severity score.
- Category cells reuse the established Kernel Modules category palette across the A–Z category list.
- Optional in-place privileged inspection is limited to a fixed nine-check allow-list; the GUI itself is never elevated.

## Inventory meanings

Problem Finder intentionally separates acquisition state from the value reported by the source:

- **Observed** — the check completed.
- **Restricted** — access prevented a complete assessment.
- **Unavailable** — the source or facility is not present.
- **Failed** — the check could not complete.
- **Not scanned** — no current Scan has assessed the check.

**Result** is the value reported by the source. A valid completed result can be `0`.

**Findings** is the number of items matching that check's problem condition. A check can therefore legitimately report a non-zero Result but `0` Findings.

Metadata Details records:

- Check
- Category
- Class
- Status
- Result
- Findings
- Access
- Result Source
- Scope
- Definition, where supplied
- Evidence
- Source
- Note
- Scan Snapshot

## The 90-check catalogue

The catalogue below is the actual registry shipped by Problem Finder 0.0.9. All 90 checks are enabled by default; a Scan assesses the checks currently enabled under **Configuration → Checks**.

### Boot — 1 check

- **Missing current-kernel initramfs** — `Fault`

### Cgroups — 6 checks

- **Cgroup memory OOM events** — `Event`
- **Cgroup OOM kills** — `Event`
- **Cgroup memory.high events** — `Event`
- **Cgroup memory.max events** — `Event`
- **Cgroup pids.max events** — `Event`
- **Cgroup CPU throttling reported** — `Event`

### Filesystems — 12 checks

- **Filesystem space near full** — `Threshold`
- **Filesystem space exhausted** — `Limit`
- **Filesystem inodes near full** — `Threshold`
- **Filesystem inodes exhausted** — `Limit`
- **Error-forced read-only filesystems** — `Fault` — Counts only explicit kernel emergency read-only state; intentional read-only mounts are never flagged.
- **ext4 reported errors** — `Fault`
- **XFS reported sick structures** — `Fault`
- **Btrfs read errors** — `Event`
- **Btrfs write errors** — `Event`
- **Btrfs flush errors** — `Event`
- **Btrfs corruption errors** — `Fault`
- **Btrfs generation errors** — `Fault`

### Hardware / RAS — 5 checks

- **Corrected ECC errors** — `Event`
- **Uncorrectable ECC errors** — `Fault`
- **PCIe corrected AER errors** — `Event`
- **PCIe uncorrectable non-fatal errors** — `Fault`
- **PCIe fatal errors** — `Fault`

### IPC — 4 checks

- **SysV semaphore limit pressure** — `Threshold`
- **SysV shared-memory limit pressure** — `Threshold`
- **SysV message-queue limit pressure** — `Threshold`
- **POSIX message-queue pressure** — `Threshold`

### Kernel & Records — 4 checks

- **High-priority journal entries** — `Event`
- **Kernel warnings/errors** — `Event`
- **Coredump records** — `Event`
- **Persistent Kernel Problems** — `Event`

### Network — 13 checks

- **Network Errors** — `Event`
- **RX errors** — `Event`
- **TX errors** — `Event`
- **RX drops** — `Event`
- **TX drops** — `Event`
- **RX missed errors** — `Event`
- **RX FIFO errors** — `Event`
- **TX FIFO errors** — `Event`
- **Frame errors** — `Event`
- **Carrier errors** — `Event`
- **Collisions** — `Event`
- **Conntrack near capacity** — `Threshold`
- **Conntrack exhausted** — `Limit`

### Packages — 2 checks

- **Interrupted dpkg/package configuration** — `Fault`
- **Native package database inconsistency** — `Fault`

### Power & Thermal — 5 checks

- **Hot thermal trip reached** — `Fault`
- **Critical thermal trip reached** — `Fault`
- **Battery health degraded** — `Fault`
- **Battery overheat** — `Fault`
- **Power-supply fault** — `Fault`

### Pressure & Memory — 12 checks

- **Explicit OOM-marker messages** — `Event`
- **PSI pressure records** — `Signal`
- **CPU some pressure** — `Threshold`
- **CPU full pressure** — `Threshold`
- **Memory some pressure** — `Threshold`
- **Memory full pressure** — `Threshold`
- **I/O some pressure** — `Threshold`
- **I/O full pressure** — `Threshold`
- **OOM kills** — `Event`
- **Swap near exhaustion** — `Threshold`
- **Commit-limit pressure** — `Threshold`
- **Huge-page pool exhausted** — `Limit`

### Processes — 6 checks

- **Zombie processes present** — `Signal`
- **Excessive zombie population** — `Threshold`
- **D-state tasks present** — `Signal`
- **Excessive D-state population** — `Threshold`
- **Processes near FD limit** — `Threshold`
- **Processes at FD limit** — `Limit`

### Resources & Allocation — 9 checks

- **File/inode allocation metrics** — `Signal`
- **File handles near limit** — `Threshold`
- **File handles exhausted** — `Limit`
- **Thread capacity near limit** — `Threshold`
- **Thread capacity exhausted** — `Limit`
- **PID-space pressure** — `Threshold`
- **AIO capacity pressure** — `Threshold`
- **Inotify watch pressure** — `Threshold`
- **Inotify instance pressure** — `Threshold`

### Services — 4 checks

- **Failed system units** — `Fault`
- **Failed current-user units** — `Fault`
- **Failed mount units** — `Fault`
- **System manager degraded** — `Fault`

### Storage — 6 checks

- **MD RAID degraded** — `Fault`
- **MD members missing** — `Fault`
- **MD members faulty** — `Fault`
- **MD recovery/resync failure** — `Fault`
- **Block devices offline** — `Fault`
- **NVMe controllers dead** — `Fault`

### Timekeeping — 1 check

- **Clock unsynchronized** — `Signal`

## Threshold conventions

Many Problem Finder checks rely on an **explicit kernel-reported condition or counter** rather than a LinSpectacles threshold. Where the applet does use generic local thresholds, 0.0.9 defines:

- **90%** for the common "near limit" capacity threshold.
- **95%** for swap-use near exhaustion.
- **PSI `avg10` ≥ 10%** for the PSI threshold checks.
- **10 tasks** for the "excessive" zombie and D-state population checks.

The check-specific Metadata Details note records the threshold or evidence rule actually used.

These thresholds are not a system-wide health policy and are not used to manufacture findings for unrelated checks.

## Data sources and acquisition

### System and service state

- `systemctl` system-manager and current-user-manager queries.
- `systemctl is-system-running`.
- failed system units, failed user units and failed mount units.

### Journal and retained records

- `journalctl` current-boot priority and kernel queries.
- `dmesg` fallback where implemented.
- `coredumpctl` retained-record inventory.
- `/sys/fs/pstore`.
- `/var/lib/systemd/pstore`.

High-priority journal and kernel checks retain their actual boot scope. Coredump records are retained records and are not silently reclassified as current-boot events.

### Pressure, memory and global allocation

- `/proc/pressure/{cpu,memory,io}`.
- `/proc/meminfo`.
- `/proc/vmstat`.
- `/proc/sys/fs/file-nr`.
- `/proc/sys/fs/file-max`.
- `/proc/sys/fs/inode-nr`.
- `/proc/sys/fs/aio-*`.
- `/proc/sys/fs/inotify/max_user_*`.
- `/proc/loadavg`.
- `/proc/sys/kernel/threads-max`.
- `/proc/sys/kernel/pid_max`.
- visible `/proc/<pid>/...` state, limits, FD and FD-info data.

### Network

- `/sys/class/net/*/statistics/*`.
- `/proc/sys/net/netfilter/nf_conntrack_count`.
- `/proc/sys/net/netfilter/nf_conntrack_max`.

Network error/drop counters are cumulative kernel/interface statistics; they are not claimed to be events that occurred during the current Scan.

### Filesystems and storage

- `/proc/self/mountinfo`.
- `statvfs()` filesystem capacity/inode information.
- `/sys/fs/ext4/*/errors_count`.
- XFS health/sick-state interfaces where exposed.
- Btrfs device-stat error counters.
- MD RAID sysfs state.
- block-device state under sysfs.
- NVMe controller state under sysfs.

Problem Finder deliberately does **not** call an ordinary read-only mount a fault. The error-forced read-only check counts only explicit kernel emergency/error evidence; ambiguous read-only native filesystems are reported without being guessed into a finding.

Normal MD resync/recovery activity is not itself treated as a failure, and transient NVMe reset/connecting states are not labelled dead.

### Hardware / RAS and power

- EDAC memory-controller counters.
- PCIe AER counters exposed by sysfs.
- `/sys/class/thermal/thermal_zone*`.
- `/sys/class/power_supply/*/health`.

Thermal checks compare reported temperatures with reported trip points; the applet does not invent its own universal CPU/GPU temperature limit.

### Processes

- `/proc/<pid>/stat`.
- `/proc/<pid>/fd`.
- `/proc/<pid>/limits`.
- `/proc/<pid>/comm`.

Process scans tolerate disappearing or unreadable processes and report partial visibility instead of silently treating inaccessible state as clean.

### Cgroups

- cgroup v2 hierarchy under `/sys/fs/cgroup`.
- `memory.events`.
- `pids.events`.
- CPU throttling/stat evidence where exposed.

A cgroup-v2 hierarchy must actually be exposed for these checks; the applet does not simulate cgroup data on an incompatible system.

### IPC

- `/proc/sysvipc/sem`.
- `/proc/sysvipc/shm`.
- `/proc/sysvipc/msg`.
- `/proc/sys/kernel/sem`.
- `/proc/sys/kernel/shmmni`.
- `/proc/sys/kernel/msgmni`.
- `/dev/mqueue`.
- `/proc/sys/fs/mqueue/queues_max`.

### Timekeeping, boot and packages

- `timedatectl` for synchronisation state where available.
- conventional `/boot` initramfs/initrd filenames for the running kernel.
- `dpkg --audit`.
- `rpm --verifydb`.
- `pacman -Dk`.

The initramfs check does not infer unified or other non-conventional boot layouts as missing. Package checks use whichever supported native audit path is actually available.

## Interface

Problem Finder follows the LinSpectacles inventory + **Metadata Details** pattern, but with an explicit global-scan workflow.

The top-right action order is:

**Scan / Scan Again → Privileged → Options...**

The Category selector contains:

**Favourites → All Categories → the 15 real categories A–Z**

A separate Status selector provides:

**All Status, Not scanned, Observed, Restricted, Unavailable, Failed**

Search, Category, Status, Favourites and **Show only checks with findings** only filter the current inventory. They never trigger another acquisition. **Configuration → Checks** is the explicit persistent control for reducing or restoring the Scan scope; all 90 checks are enabled by default.

Clicking the Favourite star or its context-menu action changes the saved Favourite set only. It does not enable/disable a check.

Under **Options... → Configuration**, **Show only checks with findings** can be toggled persistently or with `Ctrl+F`. The immediately following **Checks** tab mirrors the Hub Applets enable/disable pattern for the 90 Problem Finder checks and provides **Enable All** / **Disable All** controls.

## Privileged inspection

Problem Finder remains fully usable without privileged access.

The optional helper follows the LinSpectacles in-place ephemeral helper model:

- **Privileged: Off**
- **Privileged: Authorizing…**
- **Privileged: On**

The GUI itself never runs as root. The separately installed helper is root-owned, hash-verified against the manifest, read-only, and accepts only one fixed `problem_checks` operation. It exposes no arbitrary command execution, arbitrary path reader, write operation or persistent service.

Helper management is available under **Options → Helper**, including install/update/repair and removal through PolicyKit for the fixed helper path.

Privilege automatically ends when the applet is deactivated/hidden or shut down.

Changing privilege state clears the current dataset; the user then presses the same global **Scan** action again.

### The nine privilege-sensitive checks

Only these checks can consult the helper:

1. High-priority journal entries.
2. Kernel warnings/errors.
3. Explicit OOM-marker messages.
4. Coredump records.
5. Persistent Kernel Problems.
6. Inotify watch pressure.
7. Inotify instance pressure.
8. Processes near FD limit.
9. Processes at FD limit.

The other **81 checks never consult the helper**, even while Privileged is On.

### Per-check provenance and reconciliation

Gold/amber treatment is **per check**, not global. A row and its Metadata Details use the privileged treatment only when the helper actually participated in that check during the current scan.

Helper participation and displayed-result source are deliberately separate:

- if ordinary acquisition is restricted/unavailable/failed and the helper succeeds, the helper result becomes authoritative.
- if ordinary acquisition succeeds and the helper fails, the ordinary result is retained.
- if both succeed, the helper may replace the ordinary result only when it preserves or increases the confirmed Findings count.
- if the helper reports fewer Findings, the ordinary observation is retained and the comparison is recorded in Metadata Details.
- empty helper metadata cannot erase useful ordinary scope/provenance fields.
- when ordinary data is retained after helper participation, Metadata Details reports **Result Source: Ordinary acquisition** while the check remains gold/amber to show that the helper was consulted.

This prevents privileged acquisition from accidentally erasing a positive ordinary observation.

## Read-only and scope boundaries

Problem Finder is diagnostic, not corrective.

It does not:

- fix or restart failed services.
- clear logs, pstore records or coredumps.
- change memory, PSI, file-handle, PID, AIO, inotify or IPC limits.
- remount filesystems or run filesystem repair.
- repair RAID/Btrfs/XFS/ext4 state.
- reset block or NVMe devices.
- modify thermal, battery or power state.
- kill processes or change process limits.
- alter cgroups.
- synchronize the clock.
- create/rebuild initramfs images.
- repair package databases.
- produce an overall "healthy/unhealthy" verdict.

A finding means only that the defined condition matched the evidence collected by that check.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Scan / Scan Again | `Shift+F5` |
| Toggle findings-only presentation | `Ctrl+F` |
| Toggle Horizontal / Vertical details | `Ctrl+L` |
| Show / hide Metadata Details | `F3` |
| Options | `Ctrl+/` |

## Running from source

The supplied source is directly runnable on Linux. The Python-side requirements are:

- Python 3.
- PyQt6 for the graphical interface.

Create a local virtual environment if you do not already have the required Python packages in the environment you want to use:

The standalone launcher imports the `linspectacles_problem_finder` package. If your extracted source folder has a different name (for example, `problem-finder-main` after downloading from GitHub), rename it to `linspectacles_problem_finder` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_problem_finder/standalone.py
```

Problem Finder also uses Linux commands and procfs/sysfs/system interfaces listed under **Data sources and acquisition**. Missing optional commands or subsystem interfaces are reflected through the check's **Unavailable**, **Restricted**, or **Failed** status rather than being replaced with invented results.

Privileged inspection is optional. Ordinary scans do not require the helper.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The supplied 0.0.9 source is contained in:

```text
linspectacles_problem_finder/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── problem_finder/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── collector.py
    ├── icon.png
    ├── privilege.py
    ├── PRIVILEGED-HELPER-CONTRACT-v1.md
    ├── PRIVILEGED.md
    ├── README.md
    └── privileged/
        ├── install-helper.sh
        └── linspectacles-problem-finder-helper
```

`collector.py` contains the fixed 90-check registry and ordinary read-only acquisition paths. `privilege.py` manages the optional verified helper lifecycle without elevating the GUI. `applet.json` declares both the applet identity and the helper contract.

## Configuration

Problem Finder persists implemented presentation state including Favourites, deliberate inventory sorting, Metadata Details visibility/layout, and table presentation settings.

Favourites and filters never alter acquisition. No persisted UI setting grants more system access or changes a checked subsystem.

## Scope

Problem Finder is intentionally a **cross-subsystem diagnostic catalogue**, not a replacement for the specialist LinSpectacles applets.

When a check points toward a subsystem, the corresponding specialist inspector remains the place for deeper exploration—for example **Systemd Inspector**, **Journal Inspector**, **Kernel Pressure**, **File Handles**, **Mounted Filesystems**, **Block Devices**, **Power and Thermal Inspector**, **Cgroups Inspector**, **IPC Inspector**, **Timekeeping Inspector**, **Initramfs Inspector**, **Coredumps Inspector**, and **Resource Monitor**.

Problem Finder answers:

> **Which catalogue conditions currently have evidence worth investigating?**

The specialist applets answer:

> **What exactly is happening inside that subsystem?**

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/problem-finder>
- Issues: <https://github.com/linspectacles/problem-finder/issues>

<p align="center">
  <a href="https://github.com/linspectacles/problem-finder">
    <img
      src="problem_finder/icon.png"
      alt="Problem Finder"
      width="256"
    >
  </a>
</p>
