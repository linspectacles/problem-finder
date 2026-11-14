#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspector Suite
# Problem Finder collector
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

"""Read-only problem-check catalogue for the Problem Finder applet.

The applet performs one explicit global scan across the complete registry.
No check runs automatically, and no overall health score is inferred.
"""

from __future__ import annotations

import ctypes
import fcntl
import json
import os
import platform
import re
import shutil
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

NEAR_LIMIT_PERCENT = 90.0
SWAP_LIMIT_PERCENT = 95.0
PSI_AVG10_PERCENT = 10.0
EXCESSIVE_TASK_COUNT = 10

_RESTRICTED_RE = re.compile(
    r"permission denied|operation not permitted|access denied|insufficient permissions|not permitted",
    re.I,
)
_SYSTEMD_UNAVAILABLE_RE = re.compile(
    r"not been booted with systemd|failed to connect to bus|systemd.*not.*running",
    re.I,
)
_OOM_RE = re.compile(
    r"out of memory|oom-kill|killed process|memory cgroup out of memory",
    re.I,
)

NETWORK_COUNTERS = (
    "rx_errors", "tx_errors", "rx_dropped", "tx_dropped",
    "rx_missed_errors", "rx_fifo_errors", "tx_fifo_errors", "rx_frame_errors",
    "tx_carrier_errors", "collisions",
)


@dataclass(frozen=True)
class CheckDefinition:
    id: str
    category: str
    label: str
    collector: str
    default: bool = False
    result_class: str = "Fault"
    description: str = ""


class ScanContext:
    """Per-scan cache. Nothing is retained between scans."""

    def __init__(self):
        self._text = {}
        self._commands = {}
        self._mounts = None
        self._process_states = None
        self._tasks_total = None
        self._cgroup_dirs = None

    def read_text(self, path):
        path = Path(path)
        key = str(path)
        if key in self._text:
            return self._text[key]
        try:
            value = ("observed", path.read_text(encoding="utf-8", errors="replace"), "")
        except FileNotFoundError:
            value = ("unavailable", None, f"{path} is not available.")
        except PermissionError as exc:
            value = ("failed", None, f"Access restricted: {exc}")
        except OSError as exc:
            value = ("failed", None, str(exc))
        self._text[key] = value
        return value

    def run(self, args, timeout=12):
        key = (tuple(args), int(timeout))
        if key in self._commands:
            return self._commands[key]
        if not args or shutil.which(args[0]) is None:
            result = {
                "state": "unavailable", "returncode": None, "stdout": "", "stderr": "",
                "note": f"Command not available: {args[0] if args else 'unknown'}",
            }
            self._commands[key] = result
            return result
        try:
            completed = subprocess.run(
                list(args), capture_output=True, text=True, check=False, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            result = {
                "state": "failed", "returncode": None, "stdout": "", "stderr": "",
                "note": f"Command timed out after {timeout} seconds.",
            }
        except Exception as exc:
            result = {
                "state": "failed", "returncode": None, "stdout": "", "stderr": "",
                "note": f"Command failed: {exc}",
            }
        else:
            stderr = (completed.stderr or "").strip()
            combined = f"{completed.stdout or ''}\n{stderr}"
            state = "observed"
            note = ""
            if _RESTRICTED_RE.search(combined):
                state = "failed"
                note = stderr or "Access was restricted."
            elif _SYSTEMD_UNAVAILABLE_RE.search(combined):
                state = "unavailable"
                note = stderr or "systemd manager unavailable."
            result = {
                "state": state,
                "returncode": completed.returncode,
                "stdout": completed.stdout or "",
                "stderr": completed.stderr or "",
                "note": note,
            }
        self._commands[key] = result
        return result

    def mounts(self):
        if self._mounts is not None:
            return self._mounts
        state, text, note = self.read_text("/proc/self/mountinfo")
        if state != "observed":
            self._mounts = (state, [], note)
            return self._mounts
        mounts = []
        for line in text.splitlines():
            if " - " not in line:
                continue
            left, right = line.split(" - ", 1)
            lp = left.split()
            rp = right.split()
            if len(lp) < 6 or len(rp) < 2:
                continue
            def unescape(value):
                return (value.replace("\\040", " ").replace("\\011", "\t")
                             .replace("\\012", "\n").replace("\\134", "\\"))
            mounts.append({
                "mount_point": unescape(lp[4]),
                "mount_options": lp[5],
                "fs_type": rp[0],
                "source": unescape(rp[1]),
                "super_options": rp[2] if len(rp) > 2 else "",
            })
        self._mounts = ("observed", mounts, "")
        return self._mounts

    def process_states(self):
        if self._process_states is not None:
            return self._process_states
        states = []
        proc = Path("/proc")
        try:
            entries = list(proc.iterdir())
        except OSError as exc:
            self._process_states = ("failed", [], str(exc))
            return self._process_states
        restricted = 0
        for entry in entries:
            if not entry.name.isdigit():
                continue
            state, text, _note = self.read_text(entry / "stat")
            if state != "observed" or not text:
                restricted += 1
                continue
            try:
                close = text.rfind(")")
                pid = int(text[:text.find(" ")])
                comm = text[text.find("(") + 1:close]
                rest = text[close + 2:].split()
                state_code = rest[0]
            except Exception:
                continue
            states.append((pid, comm, state_code))
        note = f"{restricted} process records could not be read." if restricted else ""
        self._process_states = ("observed", states, note)
        return self._process_states

    def tasks_total(self):
        if self._tasks_total is not None:
            return self._tasks_total
        state, text, note = self.read_text("/proc/loadavg")
        if state != "observed" or not text:
            self._tasks_total = (state, None, note)
            return self._tasks_total
        try:
            token = text.split()[3]
            total = int(token.split("/", 1)[1])
        except Exception as exc:
            self._tasks_total = ("failed", None, f"Could not parse /proc/loadavg task count: {exc}")
        else:
            self._tasks_total = ("observed", total, "")
        return self._tasks_total

    def cgroup_dirs(self):
        if self._cgroup_dirs is not None:
            return self._cgroup_dirs
        root = Path("/sys/fs/cgroup")
        if not (root / "cgroup.controllers").exists():
            self._cgroup_dirs = ("unavailable", [], "cgroup v2 unified hierarchy is not exposed.")
            return self._cgroup_dirs
        dirs = []
        try:
            for base, subdirs, _files in os.walk(root):
                dirs.append(Path(base))
                # Avoid pathological accidental recursion depth from malformed mounts.
                if len(dirs) >= 20000:
                    break
        except OSError as exc:
            self._cgroup_dirs = ("failed", [], str(exc))
        else:
            self._cgroup_dirs = ("observed", dirs, "")
        return self._cgroup_dirs


def _result(check, state="observed", *, value="0", issues=0, source="", evidence="", note="", scope="Current state"):
    return {
        "id": check.id,
        "category": check.category,
        "label": check.label,
        "class": check.result_class,
        "state": state,
        "value": str(value),
        "issues": int(issues or 0) if state == "observed" else 0,
        "source": source,
        "scope": scope,
        "evidence": evidence,
        "note": note,
        "description": check.description,
        "access": "Ordinary",
    }


def _unavailable(check, source, note):
    return _result(check, "unavailable", value="Unavailable", source=source, note=note)


def _failed(check, source, note):
    return _result(check, "failed", value="Failed", source=source, note=note)


def _json_objects(stdout):
    text = (stdout or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    records = []
    for line in text.splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
        elif isinstance(value, list):
            records.extend(item for item in value if isinstance(item, dict))
    return records


def _message_lines(stdout, limit=30):
    lines = []
    for obj in _json_objects(stdout):
        message = obj.get("MESSAGE", "")
        if isinstance(message, list):
            message = " ".join(str(v) for v in message)
        message = str(message).strip()
        if message:
            lines.append(message)
        if len(lines) >= limit:
            break
    return lines


def _command_problem_count(check, ctx, args, source, *, detail_mode="lines", timeout=12, nonzero_is_issue=False):
    r = ctx.run(args, timeout)
    if r["state"] == "unavailable":
        return _unavailable(check, source, r["note"])
    if r["state"] == "failed":
        return _failed(check, source, r["note"])
    if nonzero_is_issue:
        issues = 1 if r["returncode"] not in (0, None) else 0
        evidence = (r["stdout"] + "\n" + r["stderr"]).strip()
        return _result(check, value=str(issues), issues=issues, source=source, evidence=evidence,
                       note=f"Native command exit status: {r['returncode']}")
    lines = [line for line in r["stdout"].splitlines() if line.strip()]
    return _result(check, value=str(len(lines)), issues=len(lines), source=source,
                   evidence="\n".join(lines[:50]))


# ---- Established summary checks carried into Problem Finder ----

def collect_failed_system_units(check, ctx):
    source = "systemctl list-units --failed --all --no-legend --no-pager --plain"
    r = ctx.run(["systemctl", "list-units", "--failed", "--all", "--no-legend", "--no-pager", "--plain"], 10)
    if r["state"] == "unavailable": return _unavailable(check, source, r["note"])
    if r["state"] == "failed": return _failed(check, source, r["note"])
    lines = [line for line in r["stdout"].splitlines() if line.strip()]
    names = [line.split()[0] for line in lines if line.split()]
    return _result(check, value=str(len(lines)), issues=len(lines), source=source, evidence="\n".join(names))


def collect_failed_user_units(check, ctx):
    source = "systemctl --user list-units --failed --all --no-legend --no-pager --plain"
    r = ctx.run(["systemctl", "--user", "list-units", "--failed", "--all", "--no-legend", "--no-pager", "--plain"], 10)
    if r["state"] == "unavailable": return _unavailable(check, source, r["note"])
    if r["state"] == "failed": return _failed(check, source, r["note"])
    lines = [line for line in r["stdout"].splitlines() if line.strip()]
    names = [line.split()[0] for line in lines if line.split()]
    return _result(check, value=str(len(lines)), issues=len(lines), source=source, evidence="\n".join(names))


def collect_high_priority_journal(check, ctx):
    source = "journalctl -b 0 -p err..alert --no-pager -o json -n 200"
    r = ctx.run(["journalctl", "-b", "0", "-p", "err..alert", "--no-pager", "-o", "json", "-n", "200"], 12)
    if r["state"] == "unavailable": return _result(check, "unavailable", value="Unavailable", source=source, note=r["note"], scope="Current boot")
    if r["state"] == "failed": return _result(check, "failed", value="Failed", source=source, note=r["note"], scope="Current boot")
    if r["returncode"] != 0:
        note = (r.get("stderr") or r.get("note") or f"Exit status {r['returncode']}").strip()
        return _result(check, "failed", value="Failed", source=source, note=note, scope="Current boot")
    objects = _json_objects(r["stdout"])
    return _result(check, value=str(len(objects)), issues=len(objects), source=source,
                   evidence="\n".join(_message_lines(r["stdout"])), scope="Current boot")


def collect_kernel_warnings(check, ctx):
    source = "journalctl -k -b 0 -p warning..alert --no-pager -o json -n 200"
    r = ctx.run(["journalctl", "-k", "-b", "0", "-p", "warning..alert", "--no-pager", "-o", "json", "-n", "200"], 12)
    if r["state"] == "observed" and r["returncode"] == 0:
        objects = _json_objects(r["stdout"])
        return _result(check, value=str(len(objects)), issues=len(objects), source=source,
                       evidence="\n".join(_message_lines(r["stdout"])), scope="Current boot")
    fallback = "dmesg --level=warn,err,crit,alert,emerg --color=never --ctime"
    d = ctx.run(["dmesg", "--level=warn,err,crit,alert,emerg", "--color=never", "--ctime"], 8)
    if d["state"] == "observed" and d["returncode"] == 0:
        lines = [line for line in d["stdout"].splitlines() if line.strip()]
        return _result(check, value=str(len(lines)), issues=len(lines), source=fallback,
                       evidence="\n".join(lines[:30]), note="Kernel journal source was unavailable; dmesg fallback used.",
                       scope="Current ring buffer")
    state = "unavailable" if r["state"] == "unavailable" and d["state"] == "unavailable" else "failed"
    r_note = r.get("note", "") or (r.get("stderr", "").strip() if r.get("returncode") not in (0, None) else "")
    d_note = d.get("note", "") or (d.get("stderr", "").strip() if d.get("returncode") not in (0, None) else "")
    note = "; ".join(x for x in (r_note, d_note) if x)
    return _result(check, state, value="Unavailable" if state == "unavailable" else "Failed",
                   source=source + "; " + fallback, note=note, scope="Current boot")


def collect_oom_markers(check, ctx):
    source = "journalctl -k -b 0 -o json -n 5000; /proc/vmstat:oom_kill"
    r = ctx.run(["journalctl", "-k", "-b", "0", "--no-pager", "-o", "json", "-n", "5000"], 15)
    messages = []
    journal_ok = r["state"] == "observed" and r["returncode"] == 0
    if journal_ok:
        for obj in _json_objects(r["stdout"]):
            msg = obj.get("MESSAGE", "")
            if isinstance(msg, list): msg = " ".join(str(v) for v in msg)
            if _OOM_RE.search(str(msg)):
                messages.append(str(msg).strip())
    vm_state, vm_text, vm_note = ctx.read_text("/proc/vmstat")
    vm_count = None
    if vm_state == "observed":
        for line in vm_text.splitlines():
            p = line.split()
            if len(p) == 2 and p[0] == "oom_kill":
                try: vm_count = max(0, int(p[1]))
                except ValueError: pass
                break
    if journal_ok or vm_count is not None:
        count = max(len(messages) if journal_ok else 0, vm_count or 0)
        evidence = [f"Journal explicit OOM-marker messages: {len(messages) if journal_ok else 'Unavailable'}",
                    f"/proc/vmstat oom_kill: {vm_count if vm_count is not None else 'Unavailable'}"]
        evidence.extend(messages[:30])
        return _result(check, value=str(count), issues=count, source=source, evidence="\n".join(evidence), scope="Current boot")
    state = "unavailable" if r["state"] == "unavailable" and vm_state == "unavailable" else "failed"
    journal_note = r.get("note", "") or (r.get("stderr", "").strip() if r.get("returncode") not in (0, None) else "")
    return _result(check, state, value="Unavailable" if state == "unavailable" else "Failed", source=source,
                   note="; ".join(x for x in (journal_note, vm_note) if x), scope="Current boot")


def collect_coredumps(check, ctx):
    source = "coredumpctl --no-pager --json=short list"
    r = ctx.run(["coredumpctl", "--no-pager", "--json=short", "list"], 12)
    if r["state"] == "unavailable": return _result(check, "unavailable", value="Unavailable", source=source, note=r["note"], scope="Retained records")
    if r["state"] == "failed": return _result(check, "failed", value="Failed", source=source, note=r["note"], scope="Retained records")
    if r["returncode"] == 0:
        records = _json_objects(r["stdout"])
        if records:
            evidence = []
            for obj in records[:30]:
                parts = [f"{k}={obj.get(k)}" for k in ("time", "pid", "uid", "signal", "exe", "comm") if obj.get(k) not in (None, "")]
                if parts: evidence.append(" | ".join(parts))
            return _result(check, value=str(len(records)), issues=len(records), source=source, evidence="\n".join(evidence), scope="Retained records")
        if not (r["stdout"] or "").strip():
            return _result(check, value="0", issues=0, source=source, scope="Retained records")
    # Compatibility fallback from authoritative collector when JSON output is non-empty but not decodable, or the JSON command failed.
    fallback = ctx.run(["coredumpctl", "--no-pager", "--no-legend", "list"], 12)
    if fallback["state"] == "observed" and fallback["returncode"] == 0:
        lines = [line for line in fallback["stdout"].splitlines() if line.strip()]
        return _result(check, value=str(len(lines)), issues=len(lines), source="coredumpctl --no-pager --no-legend list",
                       evidence="\n".join(lines[:30]), scope="Retained records")
    return _result(check, "failed", value="Failed", source=source,
                   note=(r["stderr"] or r["note"] or f"Exit status {r['returncode']}").strip(),
                   scope="Retained records")


def collect_failed_mounts(check, ctx):
    source = "systemctl list-units --type=mount --failed --all --no-legend --no-pager --plain"
    r = ctx.run(["systemctl", "list-units", "--type=mount", "--failed", "--all", "--no-legend", "--no-pager", "--plain"], 10)
    if r["state"] == "unavailable": return _unavailable(check, source, r["note"])
    if r["state"] == "failed": return _failed(check, source, r["note"])
    lines = [line for line in r["stdout"].splitlines() if line.strip()]
    return _result(check, value=str(len(lines)), issues=len(lines), source=source,
                   evidence="\n".join(line.split()[0] for line in lines if line.split()))


def _psi_records(ctx):
    records, notes, found = {}, [], False
    for resource in ("cpu", "memory", "io"):
        state, text, note = ctx.read_text(f"/proc/pressure/{resource}")
        if state != "observed":
            notes.append(f"{resource}: {note}")
            continue
        found = True
        for line in text.splitlines():
            parts = line.split()
            if not parts: continue
            data = {"scope": parts[0]}
            for token in parts[1:]:
                if "=" in token:
                    k, v = token.split("=", 1); data[k] = v
            records[(resource, parts[0])] = data
    return records, notes, found


def collect_psi_records(check, ctx):
    records, notes, found = _psi_records(ctx)
    if not found:
        return _unavailable(check, "/proc/pressure/{cpu,memory,io}", "; ".join(notes) or "PSI is not available.")
    evidence = []
    for (resource, scope), data in records.items():
        evidence.append(resource + ": " + scope + " " + " ".join(f"{k}={v}" for k, v in data.items() if k != "scope"))
    # Compatibility signal: these are records, not six inferred problems.
    return _result(check, value=f"{len(records)} records", issues=0, source="/proc/pressure/{cpu,memory,io}",
                   evidence="\n".join(evidence), note="Informational compatibility check: record count is not treated as a problem count.")


def collect_allocation_metrics(check, ctx):
    source = "/proc/sys/fs/file-nr, file-max, inode-nr"
    details = []
    values = 0
    state, text, note = ctx.read_text("/proc/sys/fs/file-nr")
    if state == "observed":
        p = text.split()
        if len(p) >= 3:
            try:
                nums = [int(p[0]), int(p[1]), int(p[2])]
                details += [f"Allocated file handles: {nums[0]:,}", f"Unused allocated file handles: {nums[1]:,}",
                            f"Maximum file handles (file-nr field): {nums[2]:,}"]
                values += 3
            except ValueError: pass
    state2, text2, note2 = ctx.read_text("/proc/sys/fs/file-max")
    file_max = None
    if state2 == "observed":
        try:
            file_max = int(text2.strip()); details.append(f"System file-handle maximum: {file_max:,}"); values += 1
        except ValueError: pass
    if details and file_max:
        try:
            allocated = int(text.split()[0]); details.append(f"File-handle allocation: {allocated/file_max*100.0:.2f}%"); values += 1
        except Exception: pass
    state3, text3, note3 = ctx.read_text("/proc/sys/fs/inode-nr")
    if state3 == "observed":
        p = text3.split()
        if len(p) >= 2:
            try:
                nums = [int(p[0]), int(p[1])]
                details += [f"Allocated inode structures: {nums[0]:,}", f"Free inode structures: {nums[1]:,}"]
                values += 2
            except ValueError: pass
    if not details:
        states = {state, state2, state3}
        if states == {"unavailable"}:
            return _unavailable(check, source, "; ".join(x for x in (note, note2, note3) if x))
        return _failed(check, source, "; ".join(x for x in (note, note2, note3) if x) or "Allocation metrics could not be read.")
    return _result(check, value=f"{values} metrics", issues=0, source=source, evidence="\n".join(details),
                   note="Informational compatibility check: metric count is not treated as a problem count.")


def _network_counter_data(ctx):
    root = Path("/sys/class/net")
    if not root.is_dir():
        return "unavailable", {}, f"{root} unavailable"
    data = {}
    readable = 0
    notes = []
    try:
        interfaces = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        return "failed", {}, str(exc)
    for interface in interfaces:
        counters = {}
        for counter in NETWORK_COUNTERS:
            state, text, note = ctx.read_text(interface / "statistics" / counter)
            if state != "observed":
                if state == "failed": notes.append(f"{interface.name}/{counter}: {note}")
                continue
            try: counters[counter] = int(text.strip())
            except ValueError: notes.append(f"{interface.name}/{counter}: invalid value")
        if counters:
            readable += 1; data[interface.name] = counters
    if readable == 0:
        return "unavailable", {}, "; ".join(notes) or "No readable network statistics counters found."
    return "observed", data, "; ".join(notes)


def collect_network_errors(check, ctx):
    state, data, note = _network_counter_data(ctx)
    source = "/sys/class/net/*/statistics/{rx_errors,tx_errors,rx_dropped,tx_dropped,...}"
    if state == "unavailable": return _unavailable(check, source, note)
    if state == "failed": return _failed(check, source, note)
    affected = []
    for iface, counters in data.items():
        nonzero = {k: v for k, v in counters.items() if v > 0}
        if nonzero: affected.append((iface, nonzero))
    evidence = [f"{iface}: " + ", ".join(f"{k}={v}" for k, v in sorted(values.items())) for iface, values in affected]
    return _result(check, value=str(len(affected)), issues=len(affected), source=source, evidence="\n".join(evidence), note=note)


def collect_pstore(check, ctx):
    roots = (Path("/sys/fs/pstore"), Path("/var/lib/systemd/pstore"))
    records, notes, readable = [], [], 0
    for root in roots:
        if not root.exists():
            notes.append(f"{root}: not present"); continue
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name); readable += 1
        except PermissionError as exc:
            notes.append(f"{root}: access restricted: {exc}"); continue
        except OSError as exc:
            notes.append(f"{root}: {exc}"); continue
        for path in entries:
            try:
                if path.is_file(): records.append((str(path), path.stat().st_size))
            except OSError as exc:
                notes.append(f"{path}: {exc}")
    source = "/sys/fs/pstore; /var/lib/systemd/pstore"
    if readable == 0:
        return _result(check, "unavailable", value="Unavailable", source=source,
                       note="; ".join(notes) or "No readable pstore location is available.", scope="Retained records")
    return _result(check, value=str(len(records)), issues=len(records), source=source,
                   evidence="\n".join(f"{p} ({s:,} bytes)" for p, s in records[:50]), note="; ".join(notes), scope="Retained records")


# ---- Expanded Problem Finder checks ----

def collect_psi_threshold(check, ctx):
    # id format psi_<resource>_<scope>
    _, resource, scope = check.id.split("_", 2)
    records, notes, found = _psi_records(ctx)
    data = records.get((resource, scope))
    source = f"/proc/pressure/{resource} ({scope} avg10)"
    if data is None:
        return _unavailable(check, source, "; ".join(notes) or f"{scope} PSI record is not exposed.")
    try: avg10 = float(data.get("avg10", "0"))
    except ValueError: return _failed(check, source, "Invalid avg10 value.")
    issues = 1 if avg10 >= PSI_AVG10_PERCENT else 0
    evidence = " ".join(f"{k}={v}" for k, v in data.items() if k != "scope")
    return _result(check, value=f"{avg10:.2f}%", issues=issues, source=source, evidence=evidence,
                   note=f"LinSpectacles threshold: avg10 ≥ {PSI_AVG10_PERCENT:.0f}%.")


def collect_oom_kills(check, ctx):
    state, text, note = ctx.read_text("/proc/vmstat")
    source = "/proc/vmstat:oom_kill"
    if state == "unavailable": return _unavailable(check, source, note)
    if state == "failed": return _failed(check, source, note)
    for line in text.splitlines():
        p = line.split()
        if len(p) == 2 and p[0] == "oom_kill":
            try: value = max(0, int(p[1]))
            except ValueError: return _failed(check, source, "Invalid oom_kill value.")
            return _result(check, value=str(value), issues=value, source=source, evidence=line, scope="Since boot")
    return _unavailable(check, source, "oom_kill counter is not reported by this kernel.")


def _meminfo(ctx):
    state, text, note = ctx.read_text("/proc/meminfo")
    if state != "observed": return state, {}, note
    values = {}
    for line in text.splitlines():
        if ":" not in line: continue
        key, rest = line.split(":", 1)
        p = rest.split()
        try: value = int(p[0])
        except (ValueError, IndexError): continue
        if len(p) > 1 and p[1].lower() == "kb": value *= 1024
        values[key] = value
    return "observed", values, ""


def collect_swap_exhaustion(check, ctx):
    state, m, note = _meminfo(ctx); source = "/proc/meminfo:SwapTotal,SwapFree"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    total, free = m.get("SwapTotal", 0), m.get("SwapFree", 0)
    if total <= 0: return _unavailable(check, source, "No swap capacity is configured.")
    pct = (total-free)/total*100.0
    return _result(check, value=f"{pct:.1f}%", issues=1 if pct >= SWAP_LIMIT_PERCENT else 0, source=source,
                   evidence=f"SwapTotal={total}\nSwapFree={free}", note=f"LinSpectacles threshold: usage ≥ {SWAP_LIMIT_PERCENT:.0f}%.")


def collect_commit_pressure(check, ctx):
    state, m, note = _meminfo(ctx); source = "/proc/meminfo:Committed_AS,CommitLimit"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    limit, committed = m.get("CommitLimit", 0), m.get("Committed_AS", 0)
    if limit <= 0: return _unavailable(check, source, "CommitLimit is not available.")
    pct = committed/limit*100.0
    return _result(check, value=f"{pct:.1f}%", issues=1 if pct >= NEAR_LIMIT_PERCENT else 0, source=source,
                   evidence=f"Committed_AS={committed}\nCommitLimit={limit}", note=f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%.")


def collect_hugepage_pool_exhausted(check, ctx):
    state, m, note = _meminfo(ctx); source = "/proc/meminfo:HugePages_*"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    total, free = m.get("HugePages_Total", 0), m.get("HugePages_Free", 0)
    if total <= 0: return _unavailable(check, source, "No persistent huge-page pool is configured.")
    issues = 1 if free <= 0 else 0
    return _result(check, value=f"{free}/{total} free", issues=issues, source=source,
                   evidence=f"HugePages_Total={total}\nHugePages_Free={free}\nHugePages_Rsvd={m.get('HugePages_Rsvd', 0)}\nHugePages_Surp={m.get('HugePages_Surp', 0)}",
                   note="This reports an exhausted configured pool; it does not claim that an allocation has failed.")


def _read_int(ctx, path):
    state, text, note = ctx.read_text(path)
    if state != "observed": return state, None, note
    try: return "observed", int(text.strip()), ""
    except ValueError: return "failed", None, f"Invalid integer in {path}."


def collect_file_handles_limit(check, ctx):
    s1, allocated, n1 = _read_int(ctx, "/proc/sys/fs/file-nr")
    # file-nr is multi-field, so handle separately.
    state, text, note = ctx.read_text("/proc/sys/fs/file-nr")
    source = "/proc/sys/fs/file-nr; /proc/sys/fs/file-max"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    try: allocated = int(text.split()[0])
    except Exception: return _failed(check, source, "Could not parse allocated file handles.")
    state2, maximum, note2 = _read_int(ctx, "/proc/sys/fs/file-max")
    if state2 != "observed" or maximum is None or maximum <= 0:
        return _result(check, state2, value="Unavailable" if state2=="unavailable" else "Failed", source=source, note=note2)
    pct = allocated/maximum*100.0
    exhausted = check.id.endswith("exhausted")
    issue = allocated >= maximum if exhausted else pct >= NEAR_LIMIT_PERCENT
    value = f"{allocated:,}/{maximum:,}" if exhausted else f"{pct:.1f}%"
    return _result(check, value=value, issues=1 if issue else 0, source=source,
                   evidence=f"Allocated={allocated}\nMaximum={maximum}\nUsage={pct:.2f}%",
                   note=("Kernel capacity reached." if exhausted else f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%; an exhausted resource also satisfies this warning check."))


def collect_thread_limit(check, ctx):
    st, total, note = ctx.tasks_total(); source = "/proc/loadavg task count; /proc/sys/kernel/threads-max"
    if st != "observed": return _result(check, st, value="Unavailable" if st=="unavailable" else "Failed", source=source, note=note)
    st2, maximum, note2 = _read_int(ctx, "/proc/sys/kernel/threads-max")
    if st2 != "observed" or not maximum:
        return _result(check, st2, value="Unavailable" if st2=="unavailable" else "Failed", source=source, note=note2)
    pct = total/maximum*100.0
    exhausted = check.id.endswith("exhausted")
    issue = total >= maximum if exhausted else pct >= NEAR_LIMIT_PERCENT
    return _result(check, value=f"{total:,}/{maximum:,}" if exhausted else f"{pct:.1f}%", issues=1 if issue else 0,
                   source=source, evidence=f"Tasks={total}\nthreads-max={maximum}\nUsage={pct:.2f}%",
                   note=("Kernel capacity reached." if exhausted else f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%; an exhausted resource also satisfies this warning check."))


def collect_pid_pressure(check, ctx):
    st, total, note = ctx.tasks_total(); source = "/proc/loadavg task count; /proc/sys/kernel/pid_max"
    if st != "observed": return _result(check, st, value="Unavailable" if st=="unavailable" else "Failed", source=source, note=note)
    st2, maximum, note2 = _read_int(ctx, "/proc/sys/kernel/pid_max")
    if st2 != "observed" or not maximum:
        return _result(check, st2, value="Unavailable" if st2=="unavailable" else "Failed", source=source, note=note2)
    pct = total/maximum*100.0
    return _result(check, value=f"{pct:.1f}%", issues=1 if pct >= NEAR_LIMIT_PERCENT else 0, source=source,
                   evidence=f"Current task count={total}\npid_max={maximum}",
                   note=f"Approximate global task-to-PID-capacity comparison; threshold ≥ {NEAR_LIMIT_PERCENT:.0f}%.")


def collect_aio_pressure(check, ctx):
    s1, nr, n1 = _read_int(ctx, "/proc/sys/fs/aio-nr"); s2, mx, n2 = _read_int(ctx, "/proc/sys/fs/aio-max-nr")
    source = "/proc/sys/fs/aio-nr; /proc/sys/fs/aio-max-nr"
    if s1 != "observed" or s2 != "observed" or not mx:
        state = "unavailable" if "unavailable" in {s1, s2} else "failed"
        return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note="; ".join(x for x in (n1,n2) if x))
    pct = nr/mx*100.0
    return _result(check, value=f"{pct:.1f}%", issues=1 if pct >= NEAR_LIMIT_PERCENT else 0, source=source,
                   evidence=f"aio-nr={nr}\naio-max-nr={mx}", note=f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%.")


def _scan_inotify_usage(ctx):
    max_watch_state, max_watches, n1 = _read_int(ctx, "/proc/sys/fs/inotify/max_user_watches")
    max_inst_state, max_instances, n2 = _read_int(ctx, "/proc/sys/fs/inotify/max_user_instances")
    if max_watch_state != "observed" or max_inst_state != "observed":
        state = "unavailable" if "unavailable" in {max_watch_state, max_inst_state} else "failed"
        return state, {}, "; ".join(x for x in (n1,n2) if x)
    watches = defaultdict(int); instances = defaultdict(int); unreadable = 0
    for procdir in Path("/proc").iterdir():
        if not procdir.name.isdigit(): continue
        st, status, _ = ctx.read_text(procdir / "status")
        if st != "observed" or not status: continue
        uid = None
        for line in status.splitlines():
            if line.startswith("Uid:"):
                try: uid = int(line.split()[1])
                except Exception: pass
                break
        if uid is None: continue
        fdinfo = procdir / "fdinfo"
        try: entries = list(fdinfo.iterdir())
        except OSError:
            unreadable += 1; continue
        for info in entries:
            try: text = info.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            count = sum(1 for line in text.splitlines() if line.startswith("inotify "))
            if count:
                watches[uid] += count; instances[uid] += 1
    return "observed", {"watches": watches, "instances": instances, "max_watches": max_watches,
                        "max_instances": max_instances, "unreadable": unreadable}, ""


def collect_inotify_pressure(check, ctx):
    state, data, note = _scan_inotify_usage(ctx); source = "/proc/*/fdinfo/*; /proc/sys/fs/inotify/max_user_*"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    key = "watches" if check.id == "inotify_watch_pressure" else "instances"
    maximum = data["max_watches"] if key == "watches" else data["max_instances"]
    ratios = [(uid, count, count/maximum*100.0) for uid, count in data[key].items()] if maximum else []
    worst = max((r[2] for r in ratios), default=0.0)
    affected = [r for r in ratios if r[2] >= NEAR_LIMIT_PERCENT]
    evidence = "\n".join(f"UID {uid}: {count}/{maximum} ({pct:.2f}%)" for uid, count, pct in sorted(ratios, key=lambda r:r[2], reverse=True)[:30])
    return _result(check, value=f"{worst:.1f}% max", issues=len(affected), source=source, evidence=evidence,
                   note=f"Per-user LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%. Unreadable process fdinfo directories: {data['unreadable']}.")


def _filesystem_capacity(ctx, inode=False):
    state, mounts, note = ctx.mounts()
    if state != "observed": return state, [], note
    results, seen = [], set()
    for m in mounts:
        path = m["mount_point"]
        try:
            identity = os.stat(path).st_dev
            st = os.statvfs(path)
        except OSError:
            continue
        if identity in seen:
            continue
        seen.add(identity)
        if inode:
            total, avail = st.f_files, st.f_favail
        else:
            total, avail = st.f_blocks, st.f_bavail
        if total <= 0: continue
        used_pct = (total-avail)/total*100.0
        results.append((path, m["fs_type"], total, avail, used_pct))
    return "observed", results, ""


def collect_filesystem_capacity(check, ctx):
    inode = "inode" in check.id
    state, rows, note = _filesystem_capacity(ctx, inode=inode)
    source = "/proc/self/mountinfo + statvfs()"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    if not rows: return _unavailable(check, source, "No filesystem with applicable statvfs capacity was found.")
    exhausted = check.id.endswith("exhausted")
    affected = []
    for path, fs_type, total, avail, pct in rows:
        hit = avail <= 0 if exhausted else pct >= NEAR_LIMIT_PERCENT
        if hit: affected.append((path, fs_type, avail, total, pct))
    evidence = "\n".join(f"{p} [{fs}] available={a}/{t} used={pct:.2f}%" for p,fs,a,t,pct in affected[:50])
    note = "No arbitrary 'low free RAM' inference is involved. " + ("Exhausted means available capacity is zero." if exhausted else f"LinSpectacles threshold: used ≥ {NEAR_LIMIT_PERCENT:.0f}%; exhausted filesystems also satisfy this warning check.")
    return _result(check, value=str(len(affected)), issues=len(affected), source=source, evidence=evidence, note=note)


def collect_error_forced_readonly(check, ctx):
    """Report only filesystem read-only states explicitly identified by the kernel as emergency/error driven.

    A plain ``ro`` mount is never enough evidence: it may be intentional.  Newer ext4
    kernels can expose ``emergency_ro`` in the mounted filesystem options when the
    error-handling path has placed the filesystem into emergency read-only state.
    Older/other filesystems may be read-only without exposing the cause through
    mountinfo; those cases are reported as unavailable rather than guessed.
    """
    state, mounts, note = ctx.mounts()
    source = "/proc/self/mountinfo (explicit emergency_ro state)"
    if state != "observed":
        return _result(
            check, state,
            value="Unavailable" if state == "unavailable" else "Failed",
            source=source, note=note,
        )

    affected = []
    ambiguous = []
    for mount in mounts:
        mount_tokens = {part for part in str(mount.get("mount_options", "")).split(",") if part}
        super_tokens = {part for part in str(mount.get("super_options", "")).split(",") if part}
        tokens = mount_tokens | super_tokens
        path = mount.get("mount_point", "")
        fs_type = mount.get("fs_type", "")
        src = mount.get("source", "")

        if "emergency_ro" in tokens:
            affected.append((path, fs_type, src))
            continue

        # Do not reinterpret an ordinary read-only mount as an error.  For writable
        # native filesystems where the cause is not exposed, surface the uncertainty
        # instead of returning a false zero.
        if "ro" in mount_tokens and fs_type in {"ext4", "xfs", "btrfs"}:
            ambiguous.append((path, fs_type, src))

    if affected:
        evidence = "\n".join(
            f"{path} [{fs_type}] source={src} state=emergency_ro"
            for path, fs_type, src in affected
        )
        extra = ""
        if ambiguous:
            extra = f" {len(ambiguous)} additional read-only native filesystem(s) did not expose an authoritative error-forced marker and were not counted."
        return _result(
            check, value=str(len(affected)), issues=len(affected), source=source,
            evidence=evidence,
            note=(
                "Only explicit kernel emergency_ro state is counted; an ordinary ro mount is never treated as a fault."
                + extra
            ),
        )

    if ambiguous:
        evidence = "\n".join(
            f"{path} [{fs_type}] source={src} state=ro (cause not exposed)"
            for path, fs_type, src in ambiguous
        )
        return _unavailable(
            check, source,
            "One or more ext4/XFS/Btrfs filesystems are read-only, but mountinfo does not expose whether the cause was an error; Problem Finder will not guess.\n" + evidence,
        )

    return _result(
        check, value="0", issues=0, source=source,
        note="No explicit kernel emergency_ro filesystem state is present in the current mount namespace.",
    )


def collect_ext4_errors(check, ctx):
    roots = sorted(Path("/sys/fs/ext4").glob("*/errors_count"))
    source = "/sys/fs/ext4/*/errors_count"
    if not roots: return _unavailable(check, source, "No ext4 runtime error-counter source is exposed.")
    affected, readable = [], 0
    for path in roots:
        state, text, _ = ctx.read_text(path)
        if state != "observed": continue
        readable += 1
        try: count = int(text.strip())
        except ValueError: continue
        if count > 0: affected.append((path.parent.name, count))
    if readable == 0: return _failed(check, source, "ext4 error counters exist but could not be read.")
    return _result(check, value=str(len(affected)), issues=len(affected), source=source,
                   evidence="\n".join(f"{name}: errors_count={count}" for name,count in affected), scope="Kernel-reported runtime counters")



# Minimal XFS read-only geometry ABI, shared in meaning with Mounted Filesystems.
_IOC_NRBITS = 8
_IOC_TYPEBITS = 8
_IOC_SIZEBITS = 14
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
_IOC_WRITE = 1
_IOC_READ = 2


def _ioc(direction, type_value, nr, size):
    if isinstance(type_value, str):
        type_value = ord(type_value)
    return ((int(direction) << _IOC_DIRSHIFT) | (int(type_value) << _IOC_TYPESHIFT)
            | (int(nr) << _IOC_NRSHIFT) | (int(size) << _IOC_SIZESHIFT))


def _ior(type_value, nr, ctype):
    return _ioc(_IOC_READ, type_value, nr, ctypes.sizeof(ctype))


def _iowr(type_value, nr, ctype):
    return _ioc(_IOC_READ | _IOC_WRITE, type_value, nr, ctypes.sizeof(ctype))


class _XfsFsopGeom(ctypes.Structure):
    _fields_ = [
        ("blocksize", ctypes.c_uint32), ("rtextsize", ctypes.c_uint32),
        ("agblocks", ctypes.c_uint32), ("agcount", ctypes.c_uint32),
        ("logblocks", ctypes.c_uint32), ("sectsize", ctypes.c_uint32),
        ("inodesize", ctypes.c_uint32), ("imaxpct", ctypes.c_uint32),
        ("datablocks", ctypes.c_uint64), ("rtblocks", ctypes.c_uint64),
        ("rtextents", ctypes.c_uint64), ("logstart", ctypes.c_uint64),
        ("uuid", ctypes.c_ubyte * 16), ("sunit", ctypes.c_uint32),
        ("swidth", ctypes.c_uint32), ("version", ctypes.c_int32),
        ("flags", ctypes.c_uint32), ("logsectsize", ctypes.c_uint32),
        ("rtsectsize", ctypes.c_uint32), ("dirblocksize", ctypes.c_uint32),
        ("logsunit", ctypes.c_uint32), ("sick", ctypes.c_uint32),
        ("checked", ctypes.c_uint32), ("rgextents", ctypes.c_uint32),
        ("rgcount", ctypes.c_uint32), ("rtstart", ctypes.c_uint64),
        ("rtreserved", ctypes.c_uint64), ("reserved", ctypes.c_uint64 * 14),
    ]


class _XfsAgGeometry(ctypes.Structure):
    _fields_ = [
        ("ag_number", ctypes.c_uint32), ("ag_length", ctypes.c_uint32),
        ("ag_freeblks", ctypes.c_uint32), ("ag_icount", ctypes.c_uint32),
        ("ag_ifree", ctypes.c_uint32), ("ag_sick", ctypes.c_uint32),
        ("ag_checked", ctypes.c_uint32), ("ag_flags", ctypes.c_uint32),
        ("ag_reserved", ctypes.c_uint64 * 12),
    ]


_XFS_IOC_FSGEOMETRY = _ior("X", 126, _XfsFsopGeom)
_XFS_IOC_AG_GEOMETRY = _iowr("X", 61, _XfsAgGeometry)


def collect_xfs_sick(check, ctx):
    state, mounts, note = ctx.mounts()
    source = "XFS_IOC_FSGEOMETRY; XFS_IOC_AG_GEOMETRY on mounted XFS filesystems"
    if state != "observed":
        return _result(check, state, value="Unavailable" if state == "unavailable" else "Failed", source=source, note=note)
    targets = sorted({m["mount_point"] for m in mounts if m["fs_type"] == "xfs"})
    if not targets:
        return _unavailable(check, source, "No mounted XFS filesystem is present.")
    affected = []
    failures = []
    readable = 0
    for mount_point in targets:
        try:
            fd = os.open(mount_point, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            failures.append(f"{mount_point}: open failed: {exc}")
            continue
        try:
            raw = bytearray(ctypes.sizeof(_XfsFsopGeom))
            geom = _XfsFsopGeom.from_buffer(raw)
            fcntl.ioctl(fd, _XFS_IOC_FSGEOMETRY, raw, True)
            readable += 1
            if int(geom.sick):
                affected.append(f"{mount_point}: filesystem sick mask=0x{int(geom.sick):x}; checked=0x{int(geom.checked):x}")
            for agno in range(int(geom.agcount)):
                raw_ag = bytearray(ctypes.sizeof(_XfsAgGeometry))
                ag = _XfsAgGeometry.from_buffer(raw_ag)
                ag.ag_number = agno
                try:
                    fcntl.ioctl(fd, _XFS_IOC_AG_GEOMETRY, raw_ag, True)
                except OSError as exc:
                    failures.append(f"{mount_point}: AG {agno} unavailable: {exc}")
                    continue
                if int(ag.ag_sick):
                    affected.append(f"{mount_point}: AG {agno} sick mask=0x{int(ag.ag_sick):x}; checked=0x{int(ag.ag_checked):x}")
        except OSError as exc:
            failures.append(f"{mount_point}: XFS geometry unavailable: {exc}")
        finally:
            os.close(fd)
    if readable == 0:
        return _failed(check, source, "; ".join(failures) or "XFS geometry could not be read.")
    return _result(check, value=str(len(affected)), issues=len(affected), source=source,
                   evidence="\n".join(affected + (["Read notes:"] + failures[:30] if failures else [])),
                   note="Only non-zero kernel-reported XFS sick masks count. Unchecked components are not treated as healthy or faulty.")

def _btrfs_stats(ctx):
    state, mounts, note = ctx.mounts()
    if state != "observed": return state, {}, note
    btrfs = [m["mount_point"] for m in mounts if m["fs_type"] == "btrfs"]
    if not btrfs: return "unavailable", {}, "No Btrfs mount is present."
    if shutil.which("btrfs") is None: return "unavailable", {}, "btrfs userspace tool is not available."
    stats = defaultdict(list); any_ok = False; notes = []
    for mount in sorted(set(btrfs)):
        r = ctx.run(["btrfs", "device", "stats", mount], 15)
        if r["state"] != "observed" or r["returncode"] != 0:
            notes.append(f"{mount}: {(r['stderr'] or r['note'] or 'query failed').strip()}"); continue
        any_ok = True
        for line in r["stdout"].splitlines():
            m = re.search(r"\.(write_io_errs|read_io_errs|flush_io_errs|corruption_errs|generation_errs)\s+(\d+)\s*$", line)
            if m:
                stats[m.group(1)].append((mount, int(m.group(2)), line.strip()))
    if not any_ok:
        return "failed", {}, "; ".join(notes) or "Btrfs device statistics could not be read."
    return "observed", stats, "; ".join(notes)


def collect_btrfs_error(check, ctx):
    state, stats, note = _btrfs_stats(ctx)
    source = "btrfs device stats <mounted-btrfs> (read-only native query)"
    if state != "observed": return _result(check, state, value="Unavailable" if state=="unavailable" else "Failed", source=source, note=note)
    key_map = {
        "btrfs_read_errors": "read_io_errs",
        "btrfs_write_errors": "write_io_errs",
        "btrfs_flush_errors": "flush_io_errs",
        "btrfs_corruption_errors": "corruption_errs",
        "btrfs_generation_errors": "generation_errs",
    }
    key = key_map[check.id]
    rows = [(m,c,line) for m,c,line in stats.get(key, []) if c > 0]
    total = sum(c for _m,c,_line in rows)
    return _result(check, value=str(total), issues=total, source=source, evidence="\n".join(line for _m,_c,line in rows), note=note, scope="Btrfs-reported device counters")


def _md_arrays(ctx):
    roots = sorted(Path("/sys/block").glob("md*/md"))
    if not roots: return "unavailable", [], "No MD RAID arrays are exposed in /sys/block."
    return "observed", roots, ""


def collect_md_degraded(check, ctx):
    state, roots, note = _md_arrays(ctx); source = "/sys/block/md*/md/degraded"
    if state != "observed": return _unavailable(check, source, note)
    affected=[]
    for root in roots:
        st,text,_=ctx.read_text(root/"degraded")
        if st!="observed": continue
        try: n=int(text.strip())
        except ValueError: continue
        if n>0: affected.append((root.parent.name,n))
    return _result(check,value=str(len(affected)),issues=len(affected),source=source,evidence="\n".join(f"{n}: degraded={d}" for n,d in affected))


def collect_md_faulty(check, ctx):
    state, roots, note = _md_arrays(ctx); source = "/sys/block/md*/md/dev-*/state"
    if state != "observed": return _unavailable(check, source, note)
    rows=[]
    for root in roots:
        for path in root.glob("dev-*/state"):
            st,text,_=ctx.read_text(path)
            if st=="observed" and "faulty" in text.lower(): rows.append((root.parent.name,path.parent.name,text.strip()))
    return _result(check,value=str(len(rows)),issues=len(rows),source=source,evidence="\n".join(f"{a}/{d}: {s}" for a,d,s in rows))


def collect_md_missing(check, ctx):
    state, roots, note = _md_arrays(ctx); source = "/sys/block/md*/md/degraded"
    if state != "observed": return _unavailable(check, source, note)
    missing=[]
    for root in roots:
        st,text,_=ctx.read_text(root/"degraded")
        if st!="observed": continue
        try:n=int(text.strip())
        except ValueError:continue
        if n>0: missing.append((root.parent.name,n))
    total=sum(n for _a,n in missing)
    return _result(check,value=str(total),issues=total,source=source,evidence="\n".join(f"{a}: {n} degraded/missing member(s)" for a,n in missing),
                   note="Linux MD exposes the degraded member count here; this check does not infer a specific missing device identity.")


def collect_md_recovery_failure(check, ctx):
    state, roots, note = _md_arrays(ctx); source = "/sys/block/md*/md/sync_action; array_state"
    if state != "observed": return _unavailable(check, source, note)
    rows=[]
    for root in roots:
        s1,a,_=ctx.read_text(root/"sync_action"); s2,b,_=ctx.read_text(root/"array_state")
        action=(a or "").strip(); array=(b or "").strip()
        if action in {"frozen"} or array in {"broken"}: rows.append((root.parent.name, action, array))
    return _result(check,value=str(len(rows)),issues=len(rows),source=source,evidence="\n".join(f"{n}: sync_action={a}, array_state={s}" for n,a,s in rows),
                   note="Only explicit kernel states considered failure-like are counted; normal resync/recovery activity is not a problem.")


def collect_block_offline(check, ctx):
    paths = sorted(Path("/sys/class/block").glob("*/device/state")); source="/sys/class/block/*/device/state"
    if not paths: return _unavailable(check,source,"No block-device state files are exposed.")
    rows=[]; readable=0
    for path in paths:
        st,text,_=ctx.read_text(path)
        if st!="observed":continue
        readable+=1; value=text.strip().lower()
        if value in {"offline", "dead"}: rows.append((path.parts[-3],value))
    if not readable:return _failed(check,source,"Block-device state files could not be read.")
    return _result(check,value=str(len(rows)),issues=len(rows),source=source,evidence="\n".join(f"{d}: {s}" for d,s in rows))


def collect_nvme_dead(check, ctx):
    paths=sorted(Path("/sys/class/nvme").glob("nvme*/state")); source="/sys/class/nvme/nvme*/state"
    if not paths:return _unavailable(check,source,"No NVMe controller state is exposed.")
    rows=[]
    for path in paths:
        st,text,_=ctx.read_text(path)
        if st=="observed" and text.strip().lower() == "dead": rows.append((path.parent.name,text.strip()))
    return _result(check,value=str(len(rows)),issues=len(rows),source=source,evidence="\n".join(f"{n}: {s}" for n,s in rows),
                   note="Only explicit non-live terminal/removal states are counted; transient reset/connecting states are not.")


def collect_system_manager_degraded(check, ctx):
    source="systemctl is-system-running"
    r=ctx.run(["systemctl","is-system-running"],8)
    if r["state"]=="unavailable":return _unavailable(check,source,r["note"])
    if r["state"]=="failed":return _failed(check,source,r["note"])
    state=(r["stdout"] or "").strip().lower()
    if state=="degraded": return _result(check,value="Degraded",issues=1,source=source,evidence=state)
    if state in {"running","starting","maintenance","stopping","offline","unknown"}:
        # Only systemd's explicit 'degraded' is treated as this problem.
        return _result(check,value="0",issues=0,source=source,evidence=state,note=f"Manager state reported as {state or 'unknown'}; only 'degraded' counts for this check.")
    return _result(check,value="0",issues=0,source=source,evidence=state or f"exit={r['returncode']}")


def collect_network_counter(check, ctx):
    state,data,note=_network_counter_data(ctx); source=f"/sys/class/net/*/statistics/{check.id.replace('net_','')}"
    if state!="observed":return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note=note)
    counter=check.id.replace("net_","")
    rows=[(iface,vals.get(counter,0)) for iface,vals in data.items() if vals.get(counter,0)>0]
    total=sum(v for _i,v in rows)
    return _result(check,value=str(total),issues=total,source=source,evidence="\n".join(f"{i}: {v}" for i,v in rows),note="Counters are cumulative kernel/interface statistics, not events observed during this Scan.")


def collect_conntrack(check, ctx):
    s1,count,n1=_read_int(ctx,"/proc/sys/net/netfilter/nf_conntrack_count"); s2,mx,n2=_read_int(ctx,"/proc/sys/net/netfilter/nf_conntrack_max")
    source="/proc/sys/net/netfilter/nf_conntrack_{count,max}"
    if s1!="observed" or s2!="observed" or not mx:
        state="unavailable" if "unavailable" in {s1,s2} else "failed"
        return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note="; ".join(x for x in (n1,n2) if x))
    pct=count/mx*100.0; exhausted=check.id.endswith("exhausted")
    issue=count>=mx if exhausted else (count<mx and pct>=NEAR_LIMIT_PERCENT)
    return _result(check,value=f"{count:,}/{mx:,}" if exhausted else f"{pct:.1f}%",issues=1 if issue else 0,source=source,
                   evidence=f"count={count}\nmax={mx}\nusage={pct:.2f}%",note=("Configured table capacity reached." if exhausted else f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%."))


def _edac_counts(ctx, filename):
    paths=sorted(Path("/sys/devices/system/edac/mc").glob(f"mc*/{filename}"))
    if not paths:return "unavailable",[],"No EDAC memory-controller counters are exposed."
    rows=[]; readable=0
    for path in paths:
        st,text,_=ctx.read_text(path)
        if st!="observed":continue
        readable+=1
        try:value=int(text.strip())
        except ValueError:continue
        if value>0:rows.append((path.parent.name,value))
    if not readable:return "failed",[],"EDAC counters exist but could not be read."
    return "observed",rows,""


def collect_edac(check, ctx):
    filename="ce_count" if check.id=="edac_corrected" else "ue_count"; source=f"/sys/devices/system/edac/mc/mc*/{filename}"
    state,rows,note=_edac_counts(ctx,filename)
    if state!="observed":return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note=note)
    total=sum(v for _n,v in rows)
    return _result(check,value=str(total),issues=total,source=source,evidence="\n".join(f"{n}: {filename}={v}" for n,v in rows),scope="Kernel EDAC counters")


def _aer_total(ctx, filename, total_key):
    paths=sorted(Path("/sys/bus/pci/devices").glob(f"*/{filename}"))
    if not paths:return "unavailable",[],"No PCIe AER device statistics are exposed."
    rows=[]; readable=0
    for path in paths:
        st,text,_=ctx.read_text(path)
        if st!="observed":continue
        readable+=1; value=0; found=False
        for line in text.splitlines():
            if line.strip().startswith(total_key):
                nums=re.findall(r"\d+",line)
                if nums:value=int(nums[-1]);found=True;break
        if not found:
            # Older kernels may expose named per-error counters without TOTAL_ERR_*.
            vals=[]
            for line in text.splitlines():
                nums=re.findall(r"\d+",line)
                if nums: vals.append(int(nums[-1]))
            value=sum(vals)
        if value>0:rows.append((path.parent.name,value))
    if not readable:return "failed",[],"AER statistics files exist but could not be read."
    return "observed",rows,""


def collect_aer(check, ctx):
    mapping={"aer_corrected":("aer_dev_correctable","TOTAL_ERR_COR"),"aer_nonfatal":("aer_dev_nonfatal","TOTAL_ERR_NONFATAL"),"aer_fatal":("aer_dev_fatal","TOTAL_ERR_FATAL")}
    filename,key=mapping[check.id]; source=f"/sys/bus/pci/devices/*/{filename}"
    state,rows,note=_aer_total(ctx,filename,key)
    if state!="observed":return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note=note)
    total=sum(v for _d,v in rows)
    return _result(check,value=str(total),issues=total,source=source,evidence="\n".join(f"{d}: {v}" for d,v in rows),scope="PCIe AER cumulative counters")


def _thermal_zones(ctx):
    zones=sorted(Path("/sys/class/thermal").glob("thermal_zone*"))
    if not zones:return "unavailable",[],"No thermal zones are exposed."
    rows=[]
    for zone in zones:
        st,temp,_=ctx.read_text(zone/"temp")
        if st!="observed":continue
        try:t=int(temp.strip())/1000.0
        except ValueError:continue
        stt,typ,_=ctx.read_text(zone/"type"); label=typ.strip() if stt=="observed" else zone.name
        trips=[]
        for tp in zone.glob("trip_point_*_temp"):
            m=re.search(r"trip_point_(\d+)_temp",tp.name)
            if not m:continue
            idx=m.group(1); stv,val,_=ctx.read_text(tp)
            if stv!="observed":continue
            try:v=int(val.strip())/1000.0
            except ValueError:continue
            sts,kind,_=ctx.read_text(zone/f"trip_point_{idx}_type")
            trips.append((kind.strip().lower() if sts=="observed" else "unknown",v))
        rows.append((zone.name,label,t,trips))
    if not rows:return "failed",[],"Thermal zones exist but no temperatures could be read."
    return "observed",rows,""


def collect_thermal(check, ctx):
    state,rows,note=_thermal_zones(ctx); source="/sys/class/thermal/thermal_zone*/{temp,trip_point_*}"
    if state!="observed":return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note=note)
    target="critical" if check.id=="thermal_critical" else "hot"; affected=[]
    for name,label,temp,trips in rows:
        for kind,trip in trips:
            if kind==target and temp>=trip:affected.append((name,label,temp,trip));break
    return _result(check,value=str(len(affected)),issues=len(affected),source=source,
                   evidence="\n".join(f"{n} ({l}): {t:.1f}°C >= {target} {tr:.1f}°C" for n,l,t,tr in affected),
                   note="Only kernel-exposed trip points are used; LinSpectacles does not invent a temperature limit.")


def _power_health(ctx):
    roots=sorted(Path("/sys/class/power_supply").glob("*")); rows=[]; readable=0
    if not roots:return "unavailable",[],"No power-supply devices are exposed."
    for root in roots:
        st,h,_=ctx.read_text(root/"health")
        if st!="observed":continue
        readable+=1; rows.append((root.name,h.strip()))
    if not readable:return "unavailable",[],"No power-supply health attributes are exposed."
    return "observed",rows,""


def collect_power_health(check, ctx):
    state,rows,note=_power_health(ctx); source="/sys/class/power_supply/*/health"
    if state!="observed":return _unavailable(check,source,note)
    if check.id=="battery_overheat": affected=[r for r in rows if r[1].lower()=="overheat"]
    elif check.id=="power_supply_fault": affected=[r for r in rows if r[1].lower() in {"dead","over voltage","unspecified failure","safety timer expire","watchdog timer expire"}]
    else: affected=[r for r in rows if r[1].lower() not in {"good","unknown"}]
    return _result(check,value=str(len(affected)),issues=len(affected),source=source,evidence="\n".join(f"{n}: {h}" for n,h in affected))


def collect_process_state(check, ctx):
    state,rows,note=ctx.process_states(); source="/proc/<pid>/stat"
    if state!="observed":return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note=note)
    target="Z" if "zombie" in check.id else "D"
    matches=[r for r in rows if r[2]==target]
    excessive=check.id.startswith("excessive_")
    issues=1 if excessive and len(matches)>=EXCESSIVE_TASK_COUNT else (len(matches) if not excessive else 0)
    value=str(len(matches))
    return _result(check,value=value,issues=issues,source=source,evidence="\n".join(f"PID {p}: {c} [{s}]" for p,c,s in matches[:100]),note=(f"LinSpectacles threshold: count ≥ {EXCESSIVE_TASK_COUNT}." if excessive else "Snapshot presence check; transient states are possible."))


def _process_fd_limits(ctx):
    rows=[]; unreadable=0
    for procdir in Path("/proc").iterdir():
        if not procdir.name.isdigit():continue
        st,limits,_=ctx.read_text(procdir/"limits")
        if st!="observed" or not limits:unreadable+=1;continue
        soft=None
        for line in limits.splitlines():
            if line.startswith("Max open files"):
                tail=line[len("Max open files"):].split()
                if tail and tail[0]!="unlimited":
                    try:soft=int(tail[0])
                    except ValueError:pass
                break
        if not soft:continue
        try: count=len(list((procdir/"fd").iterdir()))
        except OSError:unreadable+=1;continue
        stc,comm,_=ctx.read_text(procdir/"comm"); name=comm.strip() if stc=="observed" else procdir.name
        rows.append((int(procdir.name),name,count,soft,count/soft*100.0))
    return rows,unreadable


def collect_process_fd_limit(check, ctx):
    source="/proc/<pid>/{fd,limits,comm}"
    try:rows,unreadable=_process_fd_limits(ctx)
    except OSError as exc:return _failed(check,source,str(exc))
    if not rows:return _unavailable(check,source,"No readable finite per-process file-descriptor limits were found.")
    exhausted=check.id.endswith("exhausted")
    affected=[r for r in rows if (r[2]>=r[3] if exhausted else (r[2]<r[3] and r[4]>=NEAR_LIMIT_PERCENT))]
    evidence="\n".join(f"PID {p} {n}: {c}/{m} ({pct:.2f}%)" for p,n,c,m,pct in sorted(affected,key=lambda r:r[4],reverse=True)[:100])
    return _result(check,value=str(len(affected)),issues=len(affected),source=source,evidence=evidence,
                   note=("Processes at or above their soft RLIMIT_NOFILE." if exhausted else f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}% of soft RLIMIT_NOFILE.")+f" Unreadable processes: {unreadable}.")


def _cgroup_event(ctx, filename, key):
    state,dirs,note=ctx.cgroup_dirs()
    if state!="observed":return state,[],note
    rows=[]; readable=0
    for d in dirs:
        path=d/filename
        if not path.exists():continue
        st,text,_=ctx.read_text(path)
        if st!="observed":continue
        readable+=1; values={}
        for line in text.splitlines():
            p=line.split()
            if len(p)==2:
                try:values[p[0]]=int(p[1])
                except ValueError:pass
        value=values.get(key,0)
        if value>0:rows.append((str(d),value))
    if readable==0:return "unavailable",[],f"No readable {filename} files were found."
    return "observed",rows,""


def collect_cgroup_event(check, ctx):
    mapping={
        "cgroup_memory_oom":("memory.events","oom"),"cgroup_memory_oom_kill":("memory.events","oom_kill"),
        "cgroup_memory_high":("memory.events","high"),"cgroup_memory_max":("memory.events","max"),
        "cgroup_pids_max":("pids.events","max"),"cgroup_cpu_throttled":("cpu.stat","nr_throttled"),
    }
    filename,key=mapping[check.id]; source=f"/sys/fs/cgroup/**/{filename}:{key}"
    state,rows,note=_cgroup_event(ctx,filename,key)
    if state!="observed":return _result(check,state,value="Unavailable" if state=="unavailable" else "Failed",source=source,note=note)
    affected = len(rows)
    return _result(check,value=str(affected),issues=affected,source=source,evidence="\n".join(f"{p}: {key}={v}" for p,v in rows[:100]),
                   note="Value is the number of cgroups with a non-zero cumulative counter. Counters are not summed because hierarchical cgroups can overlap.")


def _sysvipc_count(path):
    try: lines=[line for line in Path(path).read_text(encoding="utf-8",errors="replace").splitlines() if line.strip()]
    except FileNotFoundError:return "unavailable",0,f"{path} unavailable"
    except PermissionError as exc:return "failed",0,f"Access restricted: {exc}"
    except OSError as exc:return "failed",0,str(exc)
    return "observed",max(0,len(lines)-1),""


def collect_ipc_pressure(check, ctx):
    if check.id=="ipc_sem_pressure":
        state,count,note=_sysvipc_count("/proc/sysvipc/sem"); source="/proc/sysvipc/sem; /proc/sys/kernel/sem"
        st,text,n2=ctx.read_text("/proc/sys/kernel/sem")
        if state!="observed" or st!="observed":
            state2="unavailable" if "unavailable" in {state,st} else "failed"; return _result(check,state2,value="Unavailable" if state2=="unavailable" else "Failed",source=source,note="; ".join(x for x in (note,n2) if x))
        try:limit=int(text.split()[3])
        except Exception:return _failed(check,source,"Could not parse SEMMNI from /proc/sys/kernel/sem.")
    elif check.id=="ipc_shm_pressure":
        state,count,note=_sysvipc_count("/proc/sysvipc/shm"); source="/proc/sysvipc/shm; /proc/sys/kernel/shmmni"
        st,limit,n2=_read_int(ctx,"/proc/sys/kernel/shmmni")
        if state!="observed" or st!="observed":
            state2="unavailable" if "unavailable" in {state,st} else "failed";return _result(check,state2,value="Unavailable" if state2=="unavailable" else "Failed",source=source,note="; ".join(x for x in (note,n2) if x))
    else:
        state,count,note=_sysvipc_count("/proc/sysvipc/msg"); source="/proc/sysvipc/msg; /proc/sys/kernel/msgmni"
        st,limit,n2=_read_int(ctx,"/proc/sys/kernel/msgmni")
        if state!="observed" or st!="observed":
            state2="unavailable" if "unavailable" in {state,st} else "failed";return _result(check,state2,value="Unavailable" if state2=="unavailable" else "Failed",source=source,note="; ".join(x for x in (note,n2) if x))
    if not limit:return _unavailable(check,source,"Configured object limit is zero or unavailable.")
    pct=count/limit*100.0
    return _result(check,value=f"{pct:.1f}%",issues=1 if pct>=NEAR_LIMIT_PERCENT else 0,source=source,evidence=f"Objects={count}\nLimit={limit}",note=f"Object-count threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%.")


def collect_posix_mqueue_pressure(check, ctx):
    source="/dev/mqueue; /proc/sys/fs/mqueue/queues_max"
    st,limit,note=_read_int(ctx,"/proc/sys/fs/mqueue/queues_max")
    root=Path("/dev/mqueue")
    if st!="observed":return _result(check,st,value="Unavailable" if st=="unavailable" else "Failed",source=source,note=note)
    if not root.is_dir():return _unavailable(check,source,"/dev/mqueue is not mounted/exposed.")
    try:count=len(list(root.iterdir()))
    except PermissionError as exc:return _failed(check,source,f"Access restricted: {exc}")
    except OSError as exc:return _failed(check,source,str(exc))
    if not limit:return _unavailable(check,source,"queues_max is zero/unavailable.")
    pct=count/limit*100.0
    return _result(check,value=f"{pct:.1f}%",issues=1 if pct>=NEAR_LIMIT_PERCENT else 0,source=source,evidence=f"Queues={count}\nqueues_max={limit}",note=f"LinSpectacles threshold: usage ≥ {NEAR_LIMIT_PERCENT:.0f}%.")


def collect_clock_unsync(check, ctx):
    source="timedatectl show -p NTPSynchronized --value"
    r=ctx.run(["timedatectl","show","-p","NTPSynchronized","--value"],8)
    if r["state"]=="unavailable":return _unavailable(check,source,r["note"])
    if r["state"]=="failed":return _failed(check,source,r["note"])
    value=r["stdout"].strip().lower()
    if value in {"yes","true","1"}:return _result(check,value="0",issues=0,source=source,evidence="NTPSynchronized=yes")
    if value in {"no","false","0"}:return _result(check,value="Unsynchronized",issues=1,source=source,evidence="NTPSynchronized=no",note="Policy-sensitive check; an unsynchronized clock may be intentional on isolated/offline systems.")
    return _unavailable(check,source,f"Synchronization state was not reported ({value or 'empty'}).")


def collect_initramfs_missing(check, ctx):
    source="/boot conventional initramfs/initrd filenames for the running kernel"
    release=platform.release(); boot=Path("/boot")
    if not boot.is_dir():return _unavailable(check,source,"/boot is not available.")
    conventions=list(boot.glob("initramfs-*"))+list(boot.glob("initrd.img-*"))+list(boot.glob("initrd-*"))
    if not conventions:return _unavailable(check,source,"No conventional separate initramfs/initrd layout is present; unified/other boot layouts are not inferred.")
    candidates=[boot/f"initramfs-{release}.img",boot/f"initrd.img-{release}",boot/f"initrd-{release}"]
    present=[str(p) for p in candidates if p.exists()]
    issue=0 if present else 1
    return _result(check,value=str(issue),issues=issue,source=source,evidence="Running kernel: "+release+"\nCandidates:\n"+"\n".join(str(p) for p in candidates),
                   note="Only conventional separate-initramfs layouts are assessed; other layouts return Unavailable rather than a false problem." if present else "No matching conventional initramfs/initrd filename was found for the running kernel.")


def collect_dpkg_audit(check, ctx):
    source="dpkg --audit"
    r=ctx.run(["dpkg","--audit"],20)
    if r["state"]=="unavailable":return _unavailable(check,source,r["note"])
    if r["state"]=="failed":return _failed(check,source,r["note"])
    lines=[line for line in r["stdout"].splitlines() if line.strip()]
    issues = len(lines) if lines else (1 if r["returncode"] not in (0, None) else 0)
    evidence = (r["stdout"] + "\n" + r["stderr"]).strip()
    return _result(check,value=str(issues),issues=issues,source=source,evidence=evidence[:12000],note=f"Native exit status: {r['returncode']}")


def collect_package_db(check, ctx):
    if shutil.which("rpm"):
        args=["rpm","--verifydb"]; source="rpm --verifydb"
    elif shutil.which("pacman"):
        args=["pacman","-Dk"]; source="pacman -Dk"
    elif shutil.which("dpkg"):
        # dpkg --audit is the native consistency/incomplete-install query available here.
        args=["dpkg","--audit"]; source="dpkg --audit"
    else:
        return _unavailable(check,"native package manager","No supported RPM, pacman, or dpkg native audit command is available.")
    r=ctx.run(args,30)
    if r["state"]=="unavailable":return _unavailable(check,source,r["note"])
    if r["state"]=="failed":return _failed(check,source,r["note"])
    text=(r["stdout"]+"\n"+r["stderr"]).strip()
    issue=1 if r["returncode"] not in (0,None) or bool(text and args[0]=="dpkg") else 0
    # For pacman/rpm, nonzero is authoritative; informational stdout with zero is retained but not treated as a problem.
    return _result(check,value=str(issue),issues=issue,source=source,evidence=text[:12000],note=f"Native exit status: {r['returncode']}. No package-file integrity verification is performed by this check.")


# Registry ordering also controls Options and Dashboard order.
CHECKS = (
    # Existing summary signals retained in the Problem Finder catalogue.
    CheckDefinition("failed_system_units", "Services", "Failed system units", "collect_failed_system_units", True, "Fault"),
    CheckDefinition("failed_user_units", "Services", "Failed current-user units", "collect_failed_user_units", True, "Fault"),
    CheckDefinition("high_priority_journal", "Kernel & Records", "High-priority journal entries", "collect_high_priority_journal", True, "Event"),
    CheckDefinition("kernel_warnings", "Kernel & Records", "Kernel warnings/errors", "collect_kernel_warnings", False, "Event"),
    CheckDefinition("oom_markers", "Pressure & Memory", "Explicit OOM-marker messages", "collect_oom_markers", False, "Event"),
    CheckDefinition("coredump_records", "Kernel & Records", "Coredump records", "collect_coredumps", False, "Event"),
    CheckDefinition("failed_mounts", "Services", "Failed mount units", "collect_failed_mounts", False, "Fault"),
    CheckDefinition("psi_records", "Pressure & Memory", "PSI pressure records", "collect_psi_records", False, "Signal"),
    CheckDefinition("allocation_metrics", "Resources & Allocation", "File/inode allocation metrics", "collect_allocation_metrics", False, "Signal"),
    CheckDefinition("persistent_kernel_problems", "Kernel & Records", "Persistent Kernel Problems", "collect_pstore", False, "Event"),

    # Pressure and memory.
    CheckDefinition("psi_cpu_some", "Pressure & Memory", "CPU some pressure", "collect_psi_threshold", False, "Threshold"),
    CheckDefinition("psi_cpu_full", "Pressure & Memory", "CPU full pressure", "collect_psi_threshold", False, "Threshold"),
    CheckDefinition("psi_memory_some", "Pressure & Memory", "Memory some pressure", "collect_psi_threshold", False, "Threshold"),
    CheckDefinition("psi_memory_full", "Pressure & Memory", "Memory full pressure", "collect_psi_threshold", False, "Threshold"),
    CheckDefinition("psi_io_some", "Pressure & Memory", "I/O some pressure", "collect_psi_threshold", False, "Threshold"),
    CheckDefinition("psi_io_full", "Pressure & Memory", "I/O full pressure", "collect_psi_threshold", False, "Threshold"),
    CheckDefinition("oom_kills", "Pressure & Memory", "OOM kills", "collect_oom_kills", True, "Event"),
    CheckDefinition("network_errors", "Network", "Network Errors", "collect_network_errors", True, "Event"),
    CheckDefinition("swap_exhaustion", "Pressure & Memory", "Swap near exhaustion", "collect_swap_exhaustion", False, "Threshold"),
    CheckDefinition("commit_pressure", "Pressure & Memory", "Commit-limit pressure", "collect_commit_pressure", False, "Threshold"),
    CheckDefinition("hugepage_pool_exhausted", "Pressure & Memory", "Huge-page pool exhausted", "collect_hugepage_pool_exhausted", False, "Limit"),

    # Global resource capacity.
    CheckDefinition("file_handles_near", "Resources & Allocation", "File handles near limit", "collect_file_handles_limit", True, "Threshold"),
    CheckDefinition("file_handles_exhausted", "Resources & Allocation", "File handles exhausted", "collect_file_handles_limit", False, "Limit"),
    CheckDefinition("threads_near", "Resources & Allocation", "Thread capacity near limit", "collect_thread_limit", True, "Threshold"),
    CheckDefinition("threads_exhausted", "Resources & Allocation", "Thread capacity exhausted", "collect_thread_limit", False, "Limit"),
    CheckDefinition("pid_pressure", "Resources & Allocation", "PID-space pressure", "collect_pid_pressure", False, "Threshold"),
    CheckDefinition("aio_pressure", "Resources & Allocation", "AIO capacity pressure", "collect_aio_pressure", False, "Threshold"),
    CheckDefinition("inotify_watch_pressure", "Resources & Allocation", "Inotify watch pressure", "collect_inotify_pressure", False, "Threshold"),
    CheckDefinition("inotify_instance_pressure", "Resources & Allocation", "Inotify instance pressure", "collect_inotify_pressure", False, "Threshold"),

    # Filesystems/storage.
    CheckDefinition("filesystem_space_near", "Filesystems", "Filesystem space near full", "collect_filesystem_capacity", True, "Threshold"),
    CheckDefinition("filesystem_space_exhausted", "Filesystems", "Filesystem space exhausted", "collect_filesystem_capacity", False, "Limit"),
    CheckDefinition("filesystem_inode_near", "Filesystems", "Filesystem inodes near full", "collect_filesystem_capacity", True, "Threshold"),
    CheckDefinition("filesystem_inode_exhausted", "Filesystems", "Filesystem inodes exhausted", "collect_filesystem_capacity", False, "Limit"),
    CheckDefinition("error_forced_readonly", "Filesystems", "Error-forced read-only filesystems", "collect_error_forced_readonly", False, "Fault", "Counts only explicit kernel emergency read-only state; intentional read-only mounts are never flagged."),
    CheckDefinition("ext4_errors", "Filesystems", "ext4 reported errors", "collect_ext4_errors", False, "Fault"),
    CheckDefinition("xfs_sick", "Filesystems", "XFS reported sick structures", "collect_xfs_sick", False, "Fault"),
    CheckDefinition("btrfs_read_errors", "Filesystems", "Btrfs read errors", "collect_btrfs_error", False, "Event"),
    CheckDefinition("btrfs_write_errors", "Filesystems", "Btrfs write errors", "collect_btrfs_error", False, "Event"),
    CheckDefinition("btrfs_flush_errors", "Filesystems", "Btrfs flush errors", "collect_btrfs_error", False, "Event"),
    CheckDefinition("btrfs_corruption_errors", "Filesystems", "Btrfs corruption errors", "collect_btrfs_error", False, "Fault"),
    CheckDefinition("btrfs_generation_errors", "Filesystems", "Btrfs generation errors", "collect_btrfs_error", False, "Fault"),
    CheckDefinition("md_degraded", "Storage", "MD RAID degraded", "collect_md_degraded", False, "Fault"),
    CheckDefinition("md_missing", "Storage", "MD members missing", "collect_md_missing", False, "Fault"),
    CheckDefinition("md_faulty", "Storage", "MD members faulty", "collect_md_faulty", False, "Fault"),
    CheckDefinition("md_recovery_failure", "Storage", "MD recovery/resync failure", "collect_md_recovery_failure", False, "Fault"),
    CheckDefinition("block_offline", "Storage", "Block devices offline", "collect_block_offline", False, "Fault"),
    CheckDefinition("nvme_dead", "Storage", "NVMe controllers dead", "collect_nvme_dead", False, "Fault"),

    # Service manager / network.
    CheckDefinition("system_manager_degraded", "Services", "System manager degraded", "collect_system_manager_degraded", False, "Fault"),
    CheckDefinition("net_rx_errors", "Network", "RX errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_tx_errors", "Network", "TX errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_rx_dropped", "Network", "RX drops", "collect_network_counter", False, "Event"),
    CheckDefinition("net_tx_dropped", "Network", "TX drops", "collect_network_counter", False, "Event"),
    CheckDefinition("net_rx_missed_errors", "Network", "RX missed errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_rx_fifo_errors", "Network", "RX FIFO errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_tx_fifo_errors", "Network", "TX FIFO errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_rx_frame_errors", "Network", "Frame errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_tx_carrier_errors", "Network", "Carrier errors", "collect_network_counter", False, "Event"),
    CheckDefinition("net_collisions", "Network", "Collisions", "collect_network_counter", False, "Event"),
    CheckDefinition("conntrack_near", "Network", "Conntrack near capacity", "collect_conntrack", False, "Threshold"),
    CheckDefinition("conntrack_exhausted", "Network", "Conntrack exhausted", "collect_conntrack", False, "Limit"),

    # Hardware/RAS and power/thermal.
    CheckDefinition("edac_corrected", "Hardware / RAS", "Corrected ECC errors", "collect_edac", False, "Event"),
    CheckDefinition("edac_uncorrected", "Hardware / RAS", "Uncorrectable ECC errors", "collect_edac", False, "Fault"),
    CheckDefinition("aer_corrected", "Hardware / RAS", "PCIe corrected AER errors", "collect_aer", False, "Event"),
    CheckDefinition("aer_nonfatal", "Hardware / RAS", "PCIe uncorrectable non-fatal errors", "collect_aer", False, "Fault"),
    CheckDefinition("aer_fatal", "Hardware / RAS", "PCIe fatal errors", "collect_aer", False, "Fault"),
    CheckDefinition("thermal_hot", "Power & Thermal", "Hot thermal trip reached", "collect_thermal", False, "Fault"),
    CheckDefinition("thermal_critical", "Power & Thermal", "Critical thermal trip reached", "collect_thermal", False, "Fault"),
    CheckDefinition("battery_health", "Power & Thermal", "Battery health degraded", "collect_power_health", False, "Fault"),
    CheckDefinition("battery_overheat", "Power & Thermal", "Battery overheat", "collect_power_health", False, "Fault"),
    CheckDefinition("power_supply_fault", "Power & Thermal", "Power-supply fault", "collect_power_health", False, "Fault"),

    # Processes/cgroups/IPC.
    CheckDefinition("zombie_processes", "Processes", "Zombie processes present", "collect_process_state", False, "Signal"),
    CheckDefinition("excessive_zombies", "Processes", "Excessive zombie population", "collect_process_state", False, "Threshold"),
    CheckDefinition("dstate_processes", "Processes", "D-state tasks present", "collect_process_state", False, "Signal"),
    CheckDefinition("excessive_dstate", "Processes", "Excessive D-state population", "collect_process_state", False, "Threshold"),
    CheckDefinition("process_fd_near", "Processes", "Processes near FD limit", "collect_process_fd_limit", False, "Threshold"),
    CheckDefinition("process_fd_exhausted", "Processes", "Processes at FD limit", "collect_process_fd_limit", False, "Limit"),
    CheckDefinition("cgroup_memory_oom", "Cgroups", "Cgroup memory OOM events", "collect_cgroup_event", False, "Event"),
    CheckDefinition("cgroup_memory_oom_kill", "Cgroups", "Cgroup OOM kills", "collect_cgroup_event", False, "Event"),
    CheckDefinition("cgroup_memory_high", "Cgroups", "Cgroup memory.high events", "collect_cgroup_event", False, "Event"),
    CheckDefinition("cgroup_memory_max", "Cgroups", "Cgroup memory.max events", "collect_cgroup_event", False, "Event"),
    CheckDefinition("cgroup_pids_max", "Cgroups", "Cgroup pids.max events", "collect_cgroup_event", False, "Event"),
    CheckDefinition("cgroup_cpu_throttled", "Cgroups", "Cgroup CPU throttling reported", "collect_cgroup_event", False, "Event"),
    CheckDefinition("ipc_sem_pressure", "IPC", "SysV semaphore limit pressure", "collect_ipc_pressure", False, "Threshold"),
    CheckDefinition("ipc_shm_pressure", "IPC", "SysV shared-memory limit pressure", "collect_ipc_pressure", False, "Threshold"),
    CheckDefinition("ipc_msg_pressure", "IPC", "SysV message-queue limit pressure", "collect_ipc_pressure", False, "Threshold"),
    CheckDefinition("posix_mqueue_pressure", "IPC", "POSIX message-queue pressure", "collect_posix_mqueue_pressure", False, "Threshold"),

    # Policy-sensitive / distro-specific checks are prepared but off by default.
    CheckDefinition("clock_unsynchronized", "Timekeeping", "Clock unsynchronized", "collect_clock_unsync", False, "Signal"),
    CheckDefinition("initramfs_missing", "Boot", "Missing current-kernel initramfs", "collect_initramfs_missing", False, "Fault"),
    CheckDefinition("dpkg_audit", "Packages", "Interrupted dpkg/package configuration", "collect_dpkg_audit", False, "Fault"),
    CheckDefinition("package_db", "Packages", "Native package database inconsistency", "collect_package_db", False, "Fault"),
)

CHECK_BY_ID = {check.id: check for check in CHECKS}
DEFAULT_CHECK_IDS = tuple(check.id for check in CHECKS if check.default)
CATEGORIES = tuple(dict.fromkeys(check.category for check in CHECKS))


PRIVILEGED_CHECK_IDS = frozenset({
    "high_priority_journal",
    "kernel_warnings",
    "oom_markers",
    "coredump_records",
    "persistent_kernel_problems",
    "inotify_watch_pressure",
    "inotify_instance_pressure",
    "process_fd_near",
    "process_fd_exhausted",
})


def _normalize_result(record, *, access="Ordinary"):
    record = dict(record or {})
    note = str(record.get("note") or "")
    state = str(record.get("state") or "failed").lower()
    if state in {"failed", "unavailable"} and (
        _RESTRICTED_RE.search(note) or "access restricted" in note.lower()
    ):
        record["state"] = "restricted"
        record["value"] = "Restricted"
        record["issues"] = 0
    record["access"] = access
    return record


def collect_selected(check_ids, *, access="Ordinary"):
    """Run exactly the requested checks, in registry order."""
    wanted = set(check_ids or ())
    ctx = ScanContext()
    results = []
    for check in CHECKS:
        if check.id not in wanted:
            continue
        collector = globals().get(check.collector)
        if collector is None:
            record = _failed(check, "Problem Finder collector", f"Collector {check.collector} is not available.")
        else:
            try:
                record = collector(check, ctx)
            except Exception as exc:
                record = _failed(check, "Problem Finder collector", f"Unexpected collector error: {exc}")
        results.append(_normalize_result(record, access=access))
    return results


def collect_all():
    """Run the complete Problem Finder catalogue in registry order."""
    return collect_selected((check.id for check in CHECKS), access="Ordinary")
