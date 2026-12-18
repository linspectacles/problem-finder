#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspector Suite
# Problem Finder applet
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

import json
import math
import sys
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QPointF, QSettings, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import (
    QColor,
    QBrush,
    QIcon,
    QKeySequence,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QShortcut,
    QTextCharFormat,
    QTextCursor,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ._support import BaseInspectorTab, MetadataHighlighter, export_records_dialog, metadata_font_qss
from .collector import CHECKS, CHECK_BY_ID, PRIVILEGED_CHECK_IDS, collect_selected
from .privilege import (
    HELPER_PATH,
    PrivilegeClient,
    helper_status_details,
    install_or_update_helper,
    remove_helper,
)

APPLET_ID = "linspectacles-problem-finder"
APPLET_NAME = "Problem Finder"
APPLET_VERSION = "0.0.9"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"
APPLET_PUBLISHER = "brunonlinespace"
APPLET_ORGANIZATION_ID = "linspectacles"
APPLET_ORGANIZATION_URL = "https://github.com/linspectacles/"
APPLET_REPOSITORY = "https://github.com/linspectacles/problem-finder"
# Preserve the established QSettings namespace so existing Problem Finder settings survive the identity rebrand.
ORG_NAME = "brunonlinespace"
SETTINGS_NAME = "Problem Finder"

REAL_CATEGORIES = tuple(sorted({check.category for check in CHECKS}, key=str.casefold))


STATUS_LABELS = {
    "not_scanned": "Not scanned",
    "scanning": "Scanning...",
    "observed": "Observed",
    "restricted": "Restricted",
    "unavailable": "Unavailable",
    "failed": "Failed",
}
STATUS_RANK = {
    "restricted": 0,
    "failed": 1,
    "unavailable": 2,
    "observed": 3,
    "not_scanned": 4,
    "scanning": 5,
}


def _now_text():
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def _status_text(record):
    return STATUS_LABELS.get(str(record.get("state") or "failed").lower(), "Failed")


def _result_text(record):
    state = str(record.get("state") or "failed").lower()
    if state == "not_scanned":
        return "—"
    if state == "scanning":
        return "—"
    if state == "restricted":
        return "Restricted"
    if state == "unavailable":
        return "Unavailable"
    if state == "failed":
        return "Failed"
    return str(record.get("value", "0"))


def _findings_text(record):
    return str(int(record.get("issues", 0) or 0)) if record.get("state") == "observed" else "—"


def _metadata_details_plain(record, snapshot):
    state = str(record.get("state") or "not_scanned")
    lines = [
        "--- Check ---",
        f"Check: {record.get('label', 'Not reported')}",
        f"Category: {record.get('category', 'Not reported')}",
        f"Class: {record.get('class', 'Not reported')}",
        f"Status: {_status_text(record)}",
        f"Result: {_result_text(record)}",
        f"Findings: {_findings_text(record)}",
        f"Access: {record.get('access') or 'Not reported'}",
        f"Result Source: {record.get('result_source') or 'Not reported'}",
        "",
        "--- Scope ---",
        f"Scope: {record.get('scope') or 'Not reported'}",
    ]
    description = str(record.get("description") or "").strip()
    if description:
        lines += ["", "--- Definition ---", description]
    evidence = str(record.get("evidence") or "").strip()
    if evidence:
        lines += ["", "--- Evidence ---", evidence]
    source = str(record.get("source") or "").strip()
    if source:
        lines += ["", "--- Source ---", f"Source: {source}"]
    note = str(record.get("note") or "").strip()
    if note:
        lines += ["", "--- Note ---", f"Note: {note}"]
    lines += ["", "--- Snapshot ---", f"Scan Snapshot: {snapshot or 'Not scanned'}"]
    return "\n".join(lines)


def _sources_text():
    return """Problem Finder sources

System/service state
  systemctl system and current-user manager queries
  systemctl is-system-running

Journal and retained records
  journalctl current-boot priority/kernel queries
  dmesg fallback where applicable
  coredumpctl retained records
  /sys/fs/pstore
  /var/lib/systemd/pstore

Pressure, memory, and allocation
  /proc/pressure/{cpu,memory,io}
  /proc/meminfo
  /proc/vmstat
  /proc/sys/fs/* allocation and capacity interfaces
  /proc/loadavg
  /proc/* process state, limits, fd, and fdinfo interfaces

Network
  /sys/class/net/*/statistics/*
  /proc/sys/net/netfilter/nf_conntrack_*

Filesystems and storage
  /proc/self/mountinfo
  statvfs/statfs filesystem capacity information
  ext4, XFS, Btrfs, MD RAID, block, and NVMe kernel interfaces where exposed

Hardware / RAS and power
  EDAC sysfs counters
  PCIe AER sysfs counters
  thermal-zone sysfs
  power-supply sysfs

Cgroups and IPC
  cgroup v2 event/stat files under /sys/fs/cgroup
  SysV IPC proc interfaces
  POSIX message-queue proc/sys interfaces

Timekeeping, boot, and packages
  kernel/system timekeeping state exposed by the running system
  conventional current-kernel initramfs locations
  native package-manager consistency/audit commands where supported

Privilege
  Ordinary Scan always runs first and remains the normal acquisition path.
  Privileged mode follows the Kernel Ring Buffer in-place helper lifecycle.
  When Privileged is On, the configured Scan routes only enabled privilege-sensitive checks through the verified helper.
  The Problem Finder GUI is never elevated and the helper accepts no arbitrary command or path.

Problem Finder is read-only. Scan assesses the enabled check set; presentation filters and favourites never change which checks are assessed.
"""


def _star_icon(filled: bool, size=16):
    """Draw a monochrome application icon; no text/emoji glyphs are used."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    color = QColor("#dcdcdc")
    pen = QPen(color)
    pen.setWidthF(1.25)
    painter.setPen(pen)
    painter.setBrush(QBrush(color) if filled else Qt.BrushStyle.NoBrush)

    cx = cy = size / 2.0
    outer = size * 0.42
    inner = outer * 0.44
    path = QPainterPath()
    for i in range(10):
        angle = -math.pi / 2 + i * math.pi / 5
        radius = outer if i % 2 == 0 else inner
        point = QPointF(cx + math.cos(angle) * radius, cy + math.sin(angle) * radius)
        if i == 0:
            path.moveTo(point)
        else:
            path.lineTo(point)
    path.closeSubpath()
    painter.drawPath(path)
    painter.end()
    return QIcon(pix)


def _record_issue_count(record):
    try:
        return max(0, int(record.get("issues", 0) or 0))
    except (TypeError, ValueError):
        return 0


def _append_note(record, text):
    text = str(text or "").strip()
    if not text:
        return
    existing = str(record.get("note") or "").strip()
    record["note"] = f"{existing} {text}".strip() if existing else text


def _overlay_nonempty(base, update):
    """Overlay helper fields without erasing useful ordinary metadata with blanks."""
    result = dict(base)
    for key, value in dict(update or {}).items():
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        result[key] = value
    return result


def _reconcile_privileged_record(ordinary, privileged):
    """Reconcile one privilege-capable check while preserving helper provenance.

    Gold/provenance is about helper participation, not merely which acquisition
    supplies the displayed value.  Once a per-check helper record exists, the
    resulting record is marked helper_consulted even if the ordinary observation
    remains authoritative.
    """
    ordinary = dict(ordinary or {})
    privileged = dict(privileged or {})
    ordinary_state = str(ordinary.get("state") or "failed").lower()
    privileged_state = str(privileged.get("state") or "failed").lower()
    ordinary_issues = _record_issue_count(ordinary)
    privileged_issues = _record_issue_count(privileged)

    def mark_helper(record, source, access):
        record = dict(record)
        record["helper_consulted"] = True
        record["result_source"] = source
        record["access"] = access
        return record

    # A successful helper acquisition improves a restricted/unavailable/failed
    # ordinary result and therefore becomes authoritative.
    if ordinary_state != "observed" and privileged_state == "observed":
        merged = _overlay_nonempty(ordinary, privileged)
        if "note" in privileged:
            merged["note"] = str(privileged.get("note") or "")
        return mark_helper(merged, "Privileged Helper", "Privileged Helper")

    # Never degrade a successful ordinary acquisition because the helper could
    # not acquire the same check.  The check remains gold because the helper was
    # actually consulted; Metadata Details says that ordinary data won.
    if ordinary_state == "observed" and privileged_state != "observed":
        kept = mark_helper(ordinary, "Ordinary acquisition", "Privileged Helper consulted")
        _append_note(
            kept,
            "Privileged helper did not produce a successful replacement; the ordinary observation was retained.",
        )
        return kept

    if ordinary_state == "observed" and privileged_state == "observed":
        if privileged_issues >= ordinary_issues:
            merged = _overlay_nonempty(ordinary, privileged)
            if "note" in privileged:
                merged["note"] = str(privileged.get("note") or "")
            return mark_helper(merged, "Privileged Helper", "Privileged Helper")

        kept = mark_helper(ordinary, "Ordinary acquisition", "Privileged Helper consulted")
        helper_value = str(privileged.get("value") or "Not reported")
        _append_note(
            kept,
            "Privileged helper reported fewer findings "
            f"({privileged_issues}; result {helper_value}) than ordinary acquisition "
            f"({ordinary_issues}; result {ordinary.get('value', 'Not reported')}). "
            "The confirmed ordinary observation was retained.",
        )
        return kept

    # Neither acquisition succeeded.  Keep the ordinary state so a helper
    # failure cannot obscure the original reason; provenance remains explicit.
    kept = mark_helper(ordinary, "Ordinary acquisition", "Privileged Helper consulted")
    helper_note = str(privileged.get("note") or "").strip()
    if helper_note:
        _append_note(kept, f"Privileged helper: {helper_note}")
    return kept


class ScanWorker(QThread):
    complete = pyqtSignal(object, object, object)

    def __init__(self, check_ids, privilege=None, parent=None):
        super().__init__(parent)
        self.check_ids = tuple(check_ids or ())
        self.privilege = privilege

    def run(self):
        privileged_error = None
        try:
            rows = collect_selected(self.check_ids, access="Ordinary")
            for record in rows:
                record["helper_consulted"] = False
                record["result_source"] = "Ordinary acquisition"
            helper_ids = sorted(PRIVILEGED_CHECK_IDS.intersection(self.check_ids))
            if self.privilege is not None and self.privilege.enabled and helper_ids:
                response = self.privilege.request(
                    "problem_checks", timeout=45.0, ids=helper_ids
                )
                if not response or response.get("ok") is not True:
                    privileged_error = (
                        str((response or {}).get("error") or self.privilege.message)
                        or "Privileged helper request failed."
                    )
                else:
                    replacements = {
                        str(record.get("id")): dict(record)
                        for record in (response.get("records") or [])
                        if isinstance(record, dict) and record.get("id") in PRIVILEGED_CHECK_IDS
                    }
                    rows = [
                        _reconcile_privileged_record(
                            record, replacements.get(str(record.get("id")))
                        )
                        if str(record.get("id")) in replacements else record
                        for record in rows
                    ]
        except Exception as exc:
            self.complete.emit([], str(exc), privileged_error)
        else:
            self.complete.emit(rows, None, privileged_error)


class ProblemFinderOptionsDialog(QDialog):
    def __init__(self, owner, initial_tab=0):
        super().__init__(owner)
        self.owner = owner
        self.checks_changed = False
        self.setWindowTitle("Options — Problem Finder")
        self.resize(980, 720)

        root = QVBoxLayout(self)
        tabs = QTabWidget()
        root.addWidget(tabs, 1)

        # Configuration — existing display controls plus the findings-only presentation filter.
        appearance_page = QWidget()
        appearance_layout = QVBoxLayout(appearance_page)
        appearance_layout.setContentsMargins(12, 12, 12, 12)
        appearance_layout.setSpacing(10)

        appearance_heading = QLabel("Metadata display")
        f = appearance_heading.font(); f.setBold(True); appearance_heading.setFont(f)
        appearance_layout.addWidget(appearance_heading)

        appearance_note = QLabel(
            "Choose how the Problem Finder inventory and Metadata Details panes are arranged. "
            "Shortcuts: Shift+F5 runs Scan/Scan Again, Ctrl+F toggles findings-only presentation, "
            "Ctrl+L toggles Horizontal/Vertical, F3 shows or hides Metadata Details, and Ctrl+/ opens Options. "
            "These Problem Finder settings are remembered."
        )
        appearance_note.setWordWrap(True)
        appearance_layout.addWidget(appearance_note)

        layout_row = QHBoxLayout()
        layout_row.addWidget(QLabel("View layout:"))
        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["Horizontal", "Vertical"])
        self.layout_combo.setCurrentText("Vertical" if owner.details_orientation == "vertical" else "Horizontal")
        self.layout_combo.currentTextChanged.connect(self._layout_changed)
        layout_row.addWidget(self.layout_combo)
        layout_row.addStretch(1)
        appearance_layout.addLayout(layout_row)

        self.metadata_checkbox = QCheckBox("Show Metadata Details")
        self.metadata_checkbox.setChecked(owner.details_visible)
        self.metadata_checkbox.toggled.connect(self._metadata_visibility_changed)
        appearance_layout.addWidget(self.metadata_checkbox)

        self.findings_only_checkbox = QCheckBox("Show only checks with findings")
        self.findings_only_checkbox.setChecked(owner.show_findings_only)
        self.findings_only_checkbox.toggled.connect(self._findings_only_changed)
        appearance_layout.addWidget(self.findings_only_checkbox)

        inventory_heading = QLabel("Inventory meanings")
        ihf = inventory_heading.font(); ihf.setBold(True); inventory_heading.setFont(ihf)
        appearance_layout.addWidget(inventory_heading)
        inventory_note = QLabel(
            "Status describes whether the check could be assessed: Observed means it completed; "
            "Restricted means access prevented a complete assessment; Unavailable means the source is not present; "
            "Failed means the check did not complete; Not scanned means there is no current scan result. "
            "Result is the value reported by the source, including 0. Findings is the number of items that matched "
            "that check's problem condition; 0 means the check ran and found none. A non-zero Result can therefore "
            "legitimately have 0 Findings."
        )
        inventory_note.setWordWrap(True)
        appearance_layout.addWidget(inventory_note)

        appearance_layout.addStretch(1)
        tabs.addTab(appearance_page, "Configuration")

        # Checks — adapted from Hub Configuration -> Applets enable/disable treatment.
        checks_page = QWidget()
        checks_layout = QVBoxLayout(checks_page)
        checks_layout.setContentsMargins(12, 12, 12, 12)
        checks_layout.setSpacing(10)

        checks_heading = QLabel("Problem Finder Checks")
        checks_heading_font = checks_heading.font()
        checks_heading_font.setBold(True)
        checks_heading.setFont(checks_heading_font)
        checks_layout.addWidget(checks_heading)

        checks_note = QLabel(
            "Enable or disable individual Problem Finder checks. Disabled checks are not scanned and do not appear "
            "in the main inventory. All 90 checks are enabled by default. This selection is remembered."
        )
        checks_note.setWordWrap(True)
        checks_layout.addWidget(checks_note)

        self.check_filter = QLineEdit()
        self.check_filter.setPlaceholderText("Search checks...")
        self.check_filter.setClearButtonEnabled(True)
        self.check_filter.textChanged.connect(self._refresh_checks_table)
        checks_layout.addWidget(self.check_filter)

        self.checks_table = QTableWidget(0, 4)
        self.checks_table.setHorizontalHeaderLabels(["Check", "Enabled", "Category", "Class"])
        self.checks_table.verticalHeader().setVisible(False)
        self.checks_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.checks_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.checks_table.setEditTriggers(
            QAbstractItemView.EditTrigger.DoubleClicked | QAbstractItemView.EditTrigger.EditKeyPressed
        )
        self.checks_table.itemChanged.connect(self._check_item_changed)
        checks_header = self.checks_table.horizontalHeader()
        checks_header.setStretchLastSection(False)
        checks_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in range(1, 4):
            checks_header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        checks_layout.addWidget(self.checks_table, 1)

        checks_controls = QHBoxLayout()
        enable_all_btn = QPushButton("Enable All")
        enable_all_btn.clicked.connect(lambda: self._set_all_checks_enabled(True))
        checks_controls.addWidget(enable_all_btn)
        disable_all_btn = QPushButton("Disable All")
        disable_all_btn.clicked.connect(lambda: self._set_all_checks_enabled(False))
        checks_controls.addWidget(disable_all_btn)
        self.checks_status_label = QLabel()
        checks_controls.addWidget(self.checks_status_label)
        checks_controls.addStretch(1)
        checks_layout.addLayout(checks_controls)

        tabs.addTab(checks_page, "Checks")
        self._refresh_checks_table()

        # Helper — copy the Kernel Ring Buffer privileged-helper treatment.
        helper_page = QWidget()
        helper_layout = QVBoxLayout(helper_page)
        helper_layout.setContentsMargins(12, 12, 12, 12)
        helper_layout.setSpacing(10)

        helper_heading = QLabel("Privileged Helper")
        helper_heading_font = helper_heading.font()
        helper_heading_font.setBold(True)
        helper_heading_font.setPointSize(max(helper_heading_font.pointSize(), 11))
        helper_heading.setFont(helper_heading_font)
        helper_layout.addWidget(helper_heading)

        helper_note = QLabel(
            "Problem Finder remains usable with ordinary access. The optional helper is a separately "
            "installed, root-owned, read-only collector for the fixed privilege-sensitive Problem Finder "
            "checks; the GUI itself is never elevated. Install/update/repair and removal use PolicyKit "
            "only for the fixed helper path."
        )
        helper_note.setWordWrap(True)
        helper_layout.addWidget(helper_note)

        helper_provenance_note = QLabel(
            "Privileged read-only Problem Finder access · amber data = helper-sourced"
        )
        helper_provenance_note.setWordWrap(True)
        helper_provenance_note.setStyleSheet("color: #f2d18b; font-weight: bold;")
        helper_layout.addWidget(helper_provenance_note)

        self.helper_status_label = QLabel()
        self.helper_status_label.setWordWrap(True)
        self.helper_status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        helper_layout.addWidget(self.helper_status_label)

        self.helper_path_label = QLabel(f"System location: {HELPER_PATH}")
        self.helper_path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        helper_layout.addWidget(self.helper_path_label)

        self.helper_access_label = QLabel()
        self.helper_access_label.setWordWrap(True)
        helper_layout.addWidget(self.helper_access_label)

        helper_actions = QHBoxLayout()
        self.install_helper_button = QPushButton("Install or Update/Repair Helper...")
        self.install_helper_button.clicked.connect(self._install_or_update_helper)
        helper_actions.addWidget(self.install_helper_button)
        self.remove_helper_button = QPushButton("Remove Helper...")
        self.remove_helper_button.clicked.connect(self._remove_helper)
        helper_actions.addWidget(self.remove_helper_button)
        helper_actions.addStretch(1)
        helper_layout.addLayout(helper_actions)
        helper_layout.addStretch(1)
        tabs.addTab(helper_page, "Helper")

        # Sources — established blue specialist-dialog convention.
        sources_page = QWidget()
        sources_layout = QVBoxLayout(sources_page)
        sources_layout.setContentsMargins(12, 12, 12, 12)
        sources_layout.setSpacing(10)
        sources_heading = QLabel("Data Sources")
        sf = sources_heading.font(); sf.setBold(True); sf.setPointSize(max(sf.pointSize(), 11)); sources_heading.setFont(sf)
        sources_layout.addWidget(sources_heading)
        sources_note = QLabel("Commands and Linux interfaces used by this read-only Problem Finder applet.")
        sources_note.setWordWrap(True)
        sources_layout.addWidget(sources_note)

        sources_canvas = QTextEdit()
        sources_canvas.setReadOnly(True)
        chosen_font = getattr(owner, "_metadata_font", None)
        if chosen_font is not None:
            sources_canvas.setFont(chosen_font)
            sources_canvas.document().setDefaultFont(chosen_font)
            sources_canvas.setCurrentFont(chosen_font)
            font_rule = metadata_font_qss(chosen_font)
        else:
            font_rule = ""
        sources_canvas.setStyleSheet(
            "QTextEdit { " + font_rule + " background-color:#151719; color:#dcdcdc; border:1px solid #333333; }"
        )
        key_fmt = QTextCharFormat(); key_fmt.setForeground(QColor("#9cdcfe")); key_fmt.setFontWeight(600)
        val_fmt = QTextCharFormat(); val_fmt.setForeground(QColor("#dcdcdc"))
        cursor = sources_canvas.textCursor()
        for line in _sources_text().splitlines():
            if line and not line.startswith(" ") and not line.startswith("Problem Finder is read-only"):
                cursor.insertText(line + "\n", key_fmt)
            else:
                cursor.insertText(line + "\n", val_fmt)
        sources_canvas.setTextCursor(cursor)
        sources_canvas.moveCursor(QTextCursor.MoveOperation.Start)
        sources_layout.addWidget(sources_canvas, 1)
        tabs.addTab(sources_page, "Sources")

        # Export remains inside Options, per the established applet contract.
        export_page = QWidget()
        export_layout = QVBoxLayout(export_page)
        export_layout.setContentsMargins(12, 12, 12, 12)
        export_layout.setSpacing(10)
        export_heading = QLabel("Export details")
        ef = export_heading.font(); ef.setBold(True); export_heading.setFont(ef)
        export_layout.addWidget(export_heading)
        export_note = QLabel("Select the Problem Finder details to include in the export.")
        export_note.setWordWrap(True)
        export_layout.addWidget(export_note)
        self.export_boxes = {}
        for key, label, checked in (
            ("label", "Check", True),
            ("category", "Category", True),
            ("status", "Status", True),
            ("result", "Result", True),
            ("findings", "Findings", True),
            ("class", "Class", True),
            ("source", "Source", False),
            ("metadata_details", "Metadata Details", False),
        ):
            box = QCheckBox(label); box.setChecked(checked); self.export_boxes[key] = box; export_layout.addWidget(box)
        export_layout.addStretch(1)
        export_row = QHBoxLayout(); export_row.addStretch(1)
        export_btn = QPushButton("Export..."); export_btn.clicked.connect(self._export_selected); export_row.addWidget(export_btn)
        export_layout.addLayout(export_row)
        tabs.addTab(export_page, "Export")

        # About — LinSpectacles identity treatment; layout remains unchanged.
        about_page = QWidget()
        about_layout = QVBoxLayout(about_page)
        about_layout.setContentsMargins(24, 20, 24, 18)
        about_layout.setSpacing(8)
        icon_label = QLabel(); icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter); icon_label.setFixedSize(112, 112)
        icon_path = Path(__file__).resolve().parent / "icon.png"
        if icon_path.is_file():
            pix = QPixmap(str(icon_path))
            if not pix.isNull():
                icon_label.setPixmap(pix.scaled(112,112,Qt.AspectRatioMode.KeepAspectRatio,Qt.TransformationMode.SmoothTransformation))
        about_layout.addWidget(icon_label, alignment=Qt.AlignmentFlag.AlignHCenter)
        name = QLabel("<h2 style='margin:0'>Problem Finder</h2>"); name.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(name)
        version = QLabel(f"Version {APPLET_VERSION}"); version.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(version)
        slogan = QLabel("<b>Expose. Explore. Explain.</b>"); slogan.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(slogan)
        description = QLabel("A read-only LinSpectacles applet for explicitly scanning the Problem Finder catalogue without inferring an overall health score.")
        description.setWordWrap(True); description.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(description)
        details = QLabel(
            f"<b>Build:</b> Standalone LinSpectacles applet<br>"
            "<b>Organisation ID:</b> "
            f"<a href='{APPLET_ORGANIZATION_URL}'>{APPLET_ORGANIZATION_ID}</a><br>"
            f"<b>Applet ID:</b> {APPLET_ID}"
        )
        details.setWordWrap(True)
        details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
            | Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details.setOpenExternalLinks(True)
        details.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(details)
        copyright_label = QLabel("Copyright © 2026 <a href='https://github.com/brunonlinespace'>brunonlinespace</a>")
        copyright_label.setOpenExternalLinks(True); copyright_label.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(copyright_label)
        license_label = QLabel("Licensed under GNU GPLv3 or later."); license_label.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(license_label)
        from PyQt6.QtCore import QUrl
        readme_url = QUrl.fromLocalFile(str(Path(__file__).resolve().parent.parent / "README.md")).toString()
        license_url = QUrl.fromLocalFile(str(Path(__file__).resolve().parent.parent / "LICENSE")).toString()
        links = QLabel(f"<a href='{readme_url}'>README</a> &nbsp;·&nbsp; " + f"<a href='{license_url}'>License</a> &nbsp;·&nbsp; " + f"<a href='{APPLET_REPOSITORY}'>Repository</a>")
        links.setOpenExternalLinks(True); links.setAlignment(Qt.AlignmentFlag.AlignCenter); about_layout.addWidget(links)
        about_layout.addStretch(1)
        tabs.addTab(about_page, "About")

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

        tabs.setCurrentIndex(max(0, min(int(initial_tab), tabs.count() - 1)))
        self._refresh_helper_ui()

    def _findings_only_changed(self, checked):
        self.owner.set_findings_only(bool(checked), persist=True)

    def _refresh_checks_table(self, *_):
        query = self.check_filter.text().strip().casefold() if hasattr(self, "check_filter") else ""
        checks = sorted(CHECKS, key=lambda check: check.label.casefold())
        if query:
            checks = [
                check for check in checks
                if query in " ".join((check.label, check.category, check.result_class, check.id)).casefold()
            ]
        self.checks_table.blockSignals(True)
        try:
            self.checks_table.setRowCount(len(checks))
            for row, check in enumerate(checks):
                name_item = QTableWidgetItem(check.label)
                name_item.setData(Qt.ItemDataRole.UserRole, check.id)
                self.checks_table.setItem(row, 0, name_item)

                enabled_item = QTableWidgetItem("")
                enabled_item.setFlags(
                    (enabled_item.flags() | Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                    & ~Qt.ItemFlag.ItemIsEditable
                )
                enabled_item.setCheckState(
                    Qt.CheckState.Checked if self.owner.check_enabled(check.id) else Qt.CheckState.Unchecked
                )
                enabled_item.setData(Qt.ItemDataRole.UserRole, check.id)
                self.checks_table.setItem(row, 1, enabled_item)

                self.checks_table.setItem(row, 2, QTableWidgetItem(check.category))
                self.checks_table.setItem(row, 3, QTableWidgetItem(check.result_class))
        finally:
            self.checks_table.blockSignals(False)
        enabled_count = len(self.owner.enabled_check_ids())
        self.checks_status_label.setText(f"{enabled_count} of {len(CHECKS)} checks enabled")

    def _check_item_changed(self, item):
        if item is None or item.column() != 1:
            return
        check_id = str(item.data(Qt.ItemDataRole.UserRole) or "")
        if check_id not in CHECK_BY_ID:
            return
        enabled = item.checkState() == Qt.CheckState.Checked
        if self.owner.set_check_enabled(check_id, enabled, persist=True):
            self.checks_changed = True
        self.checks_status_label.setText(f"{len(self.owner.enabled_check_ids())} of {len(CHECKS)} checks enabled")

    def _set_all_checks_enabled(self, enabled):
        if self.owner.set_all_checks_enabled(bool(enabled), persist=True):
            self.checks_changed = True
        self._refresh_checks_table()

    def _layout_changed(self, text):
        self.owner.set_details_orientation(str(text).strip().lower(), persist=True)

    def _metadata_visibility_changed(self, checked):
        self.owner.set_details_visible(bool(checked), persist=True)

    def _export_selected(self):
        selected = []
        specs = {
            "label": ("label", "Check", 240, "left"),
            "category": ("category", "Category", 160, "left"),
            "status": ("status", "Status", 110, "left"),
            "result": ("result", "Result", 120, "left"),
            "findings": ("findings", "Findings", 90, "right"),
            "class": ("class", "Class", 100, "left"),
            "source": ("source", "Source", 260, "left"),
            "metadata_details": ("metadata_details", "Metadata Details", 520, "left"),
        }
        for key, box in self.export_boxes.items():
            if box.isChecked():
                selected.append(specs[key])
        if not selected:
            QMessageBox.information(self, "Export", "Select at least one detail to export.")
            return
        rows = []
        for record in self.owner.modules_data:
            row = dict(record)
            row["status"] = _status_text(record)
            row["result"] = _result_text(record)
            row["findings"] = _findings_text(record)
            row["metadata_details"] = _metadata_details_plain(record, self.owner.scanned_at)
            rows.append(row)
        path = export_records_dialog(self, APPLET_NAME, rows, columns=selected)
        if path is not None:
            self.owner.set_status(f"Exported data to {path}")


    def _refresh_helper_ui(self):
        details = helper_status_details()
        state = str(details.get("state") or "unknown")
        state_text = {
            "ready": "Installed and ready",
            "not_installed": "Not installed",
            "outdated": "Update or repair required",
            "invalid": "Installed helper is not trusted/usable",
        }.get(state, state.replace("_", " ").title())
        self.helper_status_label.setText(
            f"Status: {state_text}\n{details.get('message', '')}\n"
            f"Required helper version: {details.get('required_version', 'unknown')}"
        )
        active = bool(self.owner.privilege.enabled or self.owner.privilege.state == "connecting")
        self.install_helper_button.setEnabled(not active)
        self.remove_helper_button.setEnabled(bool(details.get("installed")) and not active)
        if self.owner.privilege.enabled:
            self.helper_access_label.setText(
                "Privileged session: Active — helper management is disabled until privileged access ends."
            )
        elif self.owner.privilege.state == "connecting":
            self.helper_access_label.setText(
                "Privileged session: Authorizing… — helper management is temporarily disabled."
            )
        else:
            available, why = self.owner.privilege.availability()
            self.helper_access_label.setText(
                "Privileged access: Ready" if available else f"Privileged access: Unavailable — {why}"
            )

    def _install_or_update_helper(self):
        answer = QMessageBox.question(
            self,
            "Problem Finder Privileged Helper",
            "Install, update, or repair the optional root-owned Problem Finder helper?\n\n"
            "PolicyKit will request administrator authorization. The helper exposes only the fixed "
            "read-only Problem Finder acquisition operations declared by this applet. The GUI itself is not elevated.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.install_helper_button.setEnabled(False)
        QApplication.processEvents()
        ok, message = install_or_update_helper()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Problem Finder Privileged Helper", message)
        self.owner._update_privilege_ui(force=True)
        self._refresh_helper_ui()

    def _remove_helper(self):
        answer = QMessageBox.question(
            self,
            "Remove Problem Finder Privileged Helper",
            "Remove the optional root-owned Problem Finder helper?\n\n"
            "Ordinary-user Problem Finder inspection remains available. PolicyKit will request administrator "
            "authorization for removal.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        ok, message = remove_helper()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Problem Finder Privileged Helper", message)
        self.owner._update_privilege_ui(force=True)
        self._refresh_helper_ui()


class ProblemFinder(BaseInspectorTab):
    """One-inventory Problem Finder built on the established Inspector shell."""

    NUMERIC_COLUMNS = {"findings"}
    PRIVILEGED_ACCENT = "#d6a23d"
    PRIVILEGED_ACCENT_LIGHT = "#f2d18b"
    PRIVILEGED_DATA = "#e5bd70"
    PRIVILEGED_DEEP = "#6a4b0c"
    PRIVILEGE_ACTIVE_QSS = (
        "QPushButton { background: #6a4b0c; color: #fff4d2; "
        "border: 1px solid #d6a23d; border-radius: 4px; "
        "padding: 5px 10px; font-weight: 600; } "
        "QPushButton:hover { border-color: #f2c96d; }"
    )

    def __init__(self, parent=None):
        columns = [
            ("favourite", "Favourite", 82, "left"),
            ("label", "Check", 280, "left"),
            ("category", "Category", 170, "left"),
            ("status", "Status", 110, "left"),
            ("result", "Result", 125, "left"),
            ("findings", "Findings", 90, "right"),
            ("class", "Class", 105, "left"),
        ]
        # Base combo is replaced below so separators can be inserted deliberately.
        super().__init__("Problem Checks", columns, ["All Categories"], parent)
        self.export_title = APPLET_NAME
        self.scanned_at = None
        self.worker = None
        self._scan_in_progress = False
        self._last_visible_ids = []
        self.privilege = PrivilegeClient()
        self._last_priv_state = self.privilege.state
        self._shutting_down = False
        self._applet_active = True

        self._settings_obj = QSettings(ORG_NAME, SETTINGS_NAME)
        self.disabled_checks = self._load_disabled_checks()
        self.show_findings_only = self._load_findings_only()
        self.favourites = self._load_favourites()
        self.user_sort_column, self.user_sort_order = self._load_sort()

        # Exact agreed top-right action order: Scan -> Privileged -> Options.
        self.refresh_btn.setText("Scan")
        self.refresh_btn.setToolTip("Run the enabled Problem Finder checks.")
        self.privileged_btn = QPushButton("Privileged: Off")
        self.privileged_btn.setToolTip(
            "Start or end the optional in-place privileged read-only Problem Finder collector. "
            "The Problem Finder GUI itself never runs as root."
        )
        self.privileged_btn.clicked.connect(self.toggle_privileged)
        self.dash_layout.insertWidget(self.dash_layout.indexOf(self.export_btn), self.privileged_btn)

        self.export_btn.setText("Options...")
        try:
            self.export_btn.clicked.disconnect()
        except TypeError:
            pass
        self.export_btn.clicked.connect(self.show_options)
        self.export_btn.setEnabled(True)

        # Category filter: Favourites, separator, All Categories, separator, then real categories A-Z.
        self.category_dropdown.blockSignals(True)
        self.category_dropdown.clear()
        self.category_dropdown.addItem("Favourites")
        self.category_dropdown.insertSeparator(self.category_dropdown.count())
        self.category_dropdown.addItem("All Categories")
        self.category_dropdown.insertSeparator(self.category_dropdown.count())
        for category in REAL_CATEGORIES:
            self.category_dropdown.addItem(category)
        self.category_dropdown.setCurrentText("All Categories")
        self.category_dropdown.blockSignals(False)

        # Add Status filtering without changing the established filter-row grammar.
        # BaseInspectorTab's second root item is the established filter row.
        item = self.layout().itemAt(1)
        filter_layout = item.layout() if item is not None else None
        self.status_filter_label = QLabel("Status:")
        self.status_filter_label.setStyleSheet("font-weight: 600;")
        self.status_dropdown = QComboBox()
        self.status_dropdown.addItems(["All Status", "Not scanned", "Observed", "Restricted", "Unavailable", "Failed"])
        self.status_dropdown.setMinimumWidth(135)
        self.status_dropdown.currentTextChanged.connect(self.filter_modules)
        if filter_layout is not None:
            # Insert before the filter-status label and stretch.
            idx = filter_layout.indexOf(self.filter_status_lbl)
            if idx < 0:
                idx = filter_layout.count() - 1
            filter_layout.insertWidget(idx, self.status_filter_label)
            filter_layout.insertWidget(idx + 1, self.status_dropdown)

        self.search_entry.setPlaceholderText("Search checks...")
        self.table.itemClicked.connect(self._table_item_clicked)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_table_context_menu)

        # Explain the three result columns directly where users encounter them.
        header_tips = {
            "status": "Whether the check completed: Observed, Restricted, Unavailable, Failed, or Not scanned.",
            "result": "The value reported by the source. A reported 0 is a valid completed result.",
            "findings": "Number of items that matched this check's problem condition. 0 means none were found.",
        }
        for section, (column_id, _label, _width, _alignment) in enumerate(self.columns):
            header_item = self.table.horizontalHeaderItem(section)
            if header_item is not None and column_id in header_tips:
                header_item.setToolTip(header_tips[column_id])

        # Metadata Details: exact Kernel Modules colour convention.
        self._text_bg = "#1e1e1e"
        self._text_fg = "#dcdcdc"
        self._key_color = QColor("#4ec9b0")
        self._value_color = QColor("#ce9178")
        self.metadata_highlighter.set_colors("#4ec9b0", "#ce9178", "#dcdcdc")
        self._update_info_style()

        self.metadata_panel = self.splitter.widget(1)
        self.details_orientation = "horizontal"
        self.details_visible = True
        self._load_details_orientation()
        self._load_details_visibility()
        self._install_shortcuts()

        self.modules_data = [self._not_scanned_record(check) for check in self.enabled_checks()]
        self.stats_label.setText("Findings: Not scanned")
        self.stats_label.setToolTip("Number of checks in the current scan whose Findings value is greater than 0.")
        self.status_lbl.setText(f"Not scanned. Press Scan to assess the {len(self.modules_data)} enabled Problem Finder checks.")
        self._priv_timer = QTimer(self)
        self._priv_timer.setInterval(300)
        self._priv_timer.timeout.connect(self._update_privilege_ui)
        self._priv_timer.start()
        self._update_privilege_ui(force=True)
        self.filter_modules()

    @staticmethod
    def _not_scanned_record(check):
        return {
            "id": check.id,
            "label": check.label,
            "category": check.category,
            "class": check.result_class,
            "state": "not_scanned",
            "value": "—",
            "issues": None,
            "source": "",
            "scope": "Not scanned",
            "evidence": "",
            "note": "No Scan has assessed this check yet.",
            "description": check.description,
            "access": "Not reported",
            "helper_consulted": False,
            "result_source": "Not reported",
        }

    def _settings(self):
        return QSettings(ORG_NAME, SETTINGS_NAME)

    def _load_disabled_checks(self):
        raw = self._settings_obj.value("disabled_checks", "", type=str)
        if not raw:
            return set()
        try:
            parsed = json.loads(raw)
        except Exception:
            return set()
        known = {check.id for check in CHECKS}
        return {check_id for check_id in parsed if check_id in known} if isinstance(parsed, list) else set()

    def _save_disabled_checks(self):
        settings = self._settings()
        settings.setValue("disabled_checks", json.dumps(sorted(self.disabled_checks)))
        settings.sync()

    def check_enabled(self, check_id):
        return str(check_id) in CHECK_BY_ID and str(check_id) not in self.disabled_checks

    def enabled_checks(self):
        return [check for check in CHECKS if check.id not in self.disabled_checks]

    def enabled_check_ids(self):
        return [check.id for check in self.enabled_checks()]

    def set_check_enabled(self, check_id, enabled, *, persist=True):
        check_id = str(check_id)
        if check_id not in CHECK_BY_ID:
            return False
        before = set(self.disabled_checks)
        if enabled:
            self.disabled_checks.discard(check_id)
        else:
            self.disabled_checks.add(check_id)
        changed = self.disabled_checks != before
        if changed and persist:
            self._save_disabled_checks()
        return changed

    def set_all_checks_enabled(self, enabled, *, persist=True):
        target = set() if enabled else {check.id for check in CHECKS}
        changed = target != self.disabled_checks
        if changed:
            self.disabled_checks = target
            if persist:
                self._save_disabled_checks()
        return changed

    def _load_findings_only(self):
        value = self._settings_obj.value("show_findings_only", False)
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)

    def set_findings_only(self, enabled, *, persist=True):
        self.show_findings_only = bool(enabled)
        if persist:
            settings = self._settings()
            settings.setValue("show_findings_only", self.show_findings_only)
            settings.sync()
        self.filter_modules(preserve_id=self._selected_id())

    def toggle_findings_only(self):
        self.set_findings_only(not self.show_findings_only, persist=True)
        self.set_status(
            "Findings-only filter enabled." if self.show_findings_only else "Findings-only filter disabled."
        )

    def _load_favourites(self):
        raw = self._settings_obj.value("favourite_checks", "", type=str)
        if not raw:
            # One-time migration: only a genuinely customised old module selection becomes favourites.
            legacy = self._settings_obj.value("selected_checks", "", type=str)
            if legacy:
                try:
                    parsed = json.loads(legacy)
                except Exception:
                    parsed = None
                if isinstance(parsed, list):
                    known = {c.id for c in CHECKS}
                    ids = {x for x in parsed if x in known}
                    default_ids = {c.id for c in CHECKS if c.default}
                    if ids and ids != default_ids:
                        return ids
            return set()
        try:
            parsed = json.loads(raw)
        except Exception:
            return set()
        known = {c.id for c in CHECKS}
        return {x for x in parsed if x in known} if isinstance(parsed, list) else set()

    def _save_favourites(self):
        settings = self._settings()
        settings.setValue("favourite_checks", json.dumps(sorted(self.favourites)))
        settings.sync()

    def _load_sort(self):
        # exp2-r2 establishes global Check A→Z as the canonical starting order.
        # Reset older experimental sort state once; subsequent deliberate user sorts persist.
        schema = int(self._settings_obj.value("sort_schema", 0) or 0)
        if schema < 2:
            self._settings_obj.setValue("sort_schema", 2)
            self._settings_obj.remove("sort_column")
            self._settings_obj.remove("sort_order")
            self._settings_obj.sync()
            return "", "asc"
        column = str(self._settings_obj.value("sort_column", "") or "")
        order = str(self._settings_obj.value("sort_order", "asc") or "asc").lower()
        valid = {c[0] for c in self.columns}
        if column not in valid:
            column = ""
        if order not in {"asc", "desc"}:
            order = "asc"
        return column, order

    def _save_sort(self):
        settings = self._settings()
        settings.setValue("sort_column", self.user_sort_column)
        settings.setValue("sort_order", self.user_sort_order)
        settings.sync()

    def _install_shortcuts(self):
        self._shortcuts = []
        for sequence, callback in (
            ("Shift+F5", self._trigger_scan_shortcut),
            ("Ctrl+F", self.toggle_findings_only),
            ("Ctrl+L", self.toggle_details_orientation),
            ("F3", self.toggle_details_visibility),
            ("Ctrl+/", self.show_options),
        ):
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(callback)
            self._shortcuts.append(shortcut)

    def _trigger_scan_shortcut(self):
        if self.refresh_btn.isEnabled():
            self.load_modules()

    def _load_details_orientation(self):
        orientation = str(self._settings().value("details_orientation", "horizontal") or "horizontal").lower()
        if orientation not in {"horizontal", "vertical"}:
            orientation = "horizontal"
        self.set_details_orientation(orientation, persist=False)

    def _load_details_visibility(self):
        value = self._settings().value("details_visible", True)
        if isinstance(value, str):
            visible = value.strip().lower() not in {"0", "false", "no", "off"}
        else:
            visible = bool(value)
        self.set_details_visible(visible, persist=False)

    def set_details_visible(self, visible, *, persist=True):
        self.details_visible = bool(visible)
        self.metadata_panel.setVisible(self.details_visible)
        if self.details_visible:
            self.set_details_orientation(self.details_orientation, persist=False)
        if persist:
            settings = self._settings(); settings.setValue("details_visible", self.details_visible); settings.sync()

    def toggle_details_visibility(self):
        self.set_details_visible(not self.details_visible, persist=True)
        self.set_status("Metadata Details shown." if self.details_visible else "Metadata Details hidden.")

    def set_details_orientation(self, orientation, *, persist=True):
        orientation = str(orientation or "horizontal").lower()
        if orientation not in {"horizontal", "vertical"}:
            orientation = "horizontal"
        self.details_orientation = orientation
        panel = self.splitter.widget(1)
        panel_layout = panel.layout() if panel is not None else None
        if orientation == "vertical":
            self.splitter.setOrientation(Qt.Orientation.Vertical)
            if panel_layout is not None:
                panel_layout.setContentsMargins(0, 8, 0, 0)
            self.splitter.setSizes([430, 330])
        else:
            self.splitter.setOrientation(Qt.Orientation.Horizontal)
            if panel_layout is not None:
                panel_layout.setContentsMargins(8, 0, 0, 0)
            self.splitter.setSizes([600, 580])
        if persist:
            settings = self._settings(); settings.setValue("details_orientation", orientation); settings.sync()

    def toggle_details_orientation(self):
        target = "vertical" if self.details_orientation == "horizontal" else "horizontal"
        self.set_details_orientation(target, persist=True)
        self.set_status("Layout changed to Vertical." if target == "vertical" else "Layout changed to Horizontal.")

    def show_options(self, initial_tab=0):
        dialog = ProblemFinderOptionsDialog(self, initial_tab=initial_tab)
        dialog.exec()
        if dialog.checks_changed:
            self._invalidate_for_check_configuration_change()
        self._update_privilege_ui(force=True)

    def _toggle_favourite(self, check_id):
        if check_id not in CHECK_BY_ID:
            return
        if check_id in self.favourites:
            self.favourites.remove(check_id)
        else:
            self.favourites.add(check_id)
        self._save_favourites()
        self.filter_modules(preserve_id=check_id)

    def _table_item_clicked(self, item):
        if item is None or item.column() != 0:
            return
        record = item.data(Qt.ItemDataRole.UserRole)
        if record:
            self._toggle_favourite(record.get("id"))

    def _show_table_context_menu(self, pos):
        item = self.table.itemAt(pos)
        if item is None:
            return
        record = self.table.item(item.row(), 0).data(Qt.ItemDataRole.UserRole)
        if not record:
            return
        check_id = record.get("id")
        menu = QMenu(self.table)
        label = "Remove from Favourites" if check_id in self.favourites else "Add to Favourites"
        action = menu.addAction(label)
        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen == action:
            self._toggle_favourite(check_id)

    def _selected_id(self):
        record = self.current_record()
        return record.get("id") if record else None

    def _matches_filter(self, record, query, selected_category, selected_status):
        if self.show_findings_only:
            if record.get("state") != "observed" or int(record.get("issues", 0) or 0) <= 0:
                return False

        if selected_category == "Favourites":
            if record.get("id") not in self.favourites:
                return False
        elif selected_category != "All Categories" and selected_category:
            if record.get("category") != selected_category:
                return False

        status = _status_text(record)
        if selected_status != "All Status" and status != selected_status:
            return False

        if not query:
            return True
        haystack = " ".join(
            str(record.get(key, ""))
            for key in ("label", "category", "class", "state", "value", "source", "scope", "evidence", "note", "description")
        ).lower()
        return query in haystack

    @staticmethod
    def _numeric_or_text(value):
        text = str(value or "").strip()
        cleaned = text.replace(",", "").rstrip("%")
        try:
            return (0, float(cleaned))
        except ValueError:
            return (1, text.casefold())

    def _sort_matches(self, records, selected_category):
        if not self.user_sort_column:
            return sorted(records, key=lambda r: str(r.get("label", "")).casefold())

        column = self.user_sort_column
        reverse = self.user_sort_order == "desc"
        if column == "favourite":
            key = lambda r: (0 if r.get("id") in self.favourites else 1, str(r.get("label", "")).casefold())
        elif column == "status":
            key = lambda r: (STATUS_RANK.get(str(r.get("state") or "failed"), 99), str(r.get("label", "")).casefold())
        elif column == "result":
            key = lambda r: (self._numeric_or_text(_result_text(r)), str(r.get("label", "")).casefold())
        elif column == "findings":
            key = lambda r: ((int(r.get("issues", 0) or 0) if r.get("state") == "observed" else 10**18), str(r.get("label", "")).casefold())
        elif column == "label":
            key = lambda r: str(r.get("label", "")).casefold()
        elif column == "category":
            key = lambda r: (str(r.get("category", "")).casefold(), str(r.get("label", "")).casefold())
        elif column == "class":
            key = lambda r: (str(r.get("class", "")).casefold(), str(r.get("label", "")).casefold())
        else:
            key = lambda r: str(r.get(column, "")).casefold()
        return sorted(records, key=key, reverse=reverse)

    def sort_by_section(self, section):
        if not (0 <= section < len(self.columns)):
            return
        column = self.columns[section][0]
        if self.user_sort_column == column:
            self.user_sort_order = "desc" if self.user_sort_order == "asc" else "asc"
        else:
            self.user_sort_column = column
            self.user_sort_order = "asc"
        self._save_sort()
        self.filter_modules(preserve_id=self._selected_id())

    def _update_sort_indicator(self):
        header = self.table.horizontalHeader()
        if not self.user_sort_column:
            header.setSortIndicatorShown(False)
            return
        try:
            section = [c[0] for c in self.columns].index(self.user_sort_column)
        except ValueError:
            header.setSortIndicatorShown(False)
            return
        header.setSortIndicatorShown(True)
        order = Qt.SortOrder.AscendingOrder if self.user_sort_order == "asc" else Qt.SortOrder.DescendingOrder
        header.setSortIndicator(section, order)

    def filter_modules(self, *_, preserve_id=None):
        if not hasattr(self, "status_dropdown"):
            return
        if preserve_id is None:
            preserve_id = self._selected_id()
        query = self.search_entry.text().strip().lower()
        selected_category = self.category_dropdown.currentText() or "All Categories"
        selected_status = self.status_dropdown.currentText() or "All Status"
        matches = [r for r in self.modules_data if self._matches_filter(r, query, selected_category, selected_status)]
        matches = self._sort_matches(matches, selected_category)
        self._last_visible_ids = [r.get("id") for r in matches]

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(matches))
        fav_icon = _star_icon(True)
        unfav_icon = _star_icon(False)
        for row, record in enumerate(matches):
            values = {
                "favourite": "",
                "label": record.get("label", ""),
                "category": record.get("category", ""),
                "status": _status_text(record),
                "result": _result_text(record),
                "findings": _findings_text(record),
                "class": record.get("class", ""),
            }
            for col, (column_id, _label, _width, alignment) in enumerate(self.columns):
                item = QTableWidgetItem(str(values[column_id]))
                if column_id == "favourite":
                    item.setIcon(fav_icon if record.get("id") in self.favourites else unfav_icon)
                    item.setToolTip("Remove from Favourites" if record.get("id") in self.favourites else "Add to Favourites")
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, record)
                if alignment == "right":
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                else:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
                self.style_table_item(item, column_id, record)
                self.table.setItem(row, col, item)

        self._update_sort_indicator()
        filtered = bool(
            query or selected_category != "All Categories" or selected_status != "All Status" or self.show_findings_only
        )
        self.filter_status_lbl.setText(f"(Showing {len(matches)} of {len(self.modules_data)} checks)" if filtered else "")

        # Correct selection -> visible inventory -> Metadata Details linkage.
        target_row = -1
        if preserve_id:
            for row, record in enumerate(matches):
                if record.get("id") == preserve_id:
                    target_row = row; break
        if target_row < 0 and matches:
            target_row = 0
        if target_row >= 0:
            self.table.selectRow(target_row)
            self.table.setCurrentCell(target_row, 1)
            self.on_module_select()
        else:
            self.table.clearSelection()
            self.clear_info()

    def style_table_item(self, item, column_id, record):
        # Gold is reserved exclusively for per-check privileged-helper participation.
        if bool(record.get("helper_consulted")):
            item.setForeground(QBrush(QColor(self.PRIVILEGED_DATA)))

    def on_module_select(self):
        record = self.current_record()
        if not record:
            self.clear_info(); return
        # Metadata Details follows the selected record's provenance, not the global
        # privilege-session state.  Clear through the shared host-font-aware path
        # before applying the selected record's normal/gold provenance colours.
        self.clear_info()
        if bool(record.get("helper_consulted")):
            self.metadata_highlighter.set_colors("#f2d18b", "#e5bd70", "#dcdcdc")
        else:
            self.metadata_highlighter.set_colors("#4ec9b0", "#ce9178", "#dcdcdc")
        self.append_info(_metadata_details_plain(record, self.scanned_at))
        cursor = self.info_text.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.Start); self.info_text.setTextCursor(cursor)
        self.info_text.verticalScrollBar().setValue(0)

    def clear_info(self):
        self.metadata_highlighter.set_colors("#4ec9b0", "#ce9178", "#dcdcdc")
        super().clear_info()

    def _scanning_records(self):
        rows = []
        for check in self.enabled_checks():
            r = self._not_scanned_record(check)
            r["state"] = "scanning"
            r["scope"] = "Current scan"
            r["note"] = "Problem Finder scan is in progress."
            rows.append(r)
        return rows

    def load_modules(self):
        if self.worker is not None and self.worker.isRunning():
            return
        self._scan_in_progress = True
        self.scanned_at = None
        self.modules_data = self._scanning_records()
        self.refresh_btn.setText("Scanning...")
        self.refresh_btn.setEnabled(False)
        self.stats_label.setText("Findings: …")
        self.privileged_btn.setEnabled(False)
        self.export_btn.setEnabled(False)
        check_ids = self.enabled_check_ids()
        self.set_status(f"Scanning {len(check_ids)} enabled Problem Finder checks...")
        self.filter_modules(preserve_id=None)
        self.worker = ScanWorker(check_ids, self.privilege if self.privilege.enabled else None, self)
        self.worker.complete.connect(self._scan_finished)
        self.worker.finished.connect(self._worker_finished)
        self.worker.start()

    def _worker_finished(self):
        if self.worker is not None:
            self.worker.deleteLater(); self.worker = None

    def _scan_finished(self, rows, error, privileged_error):
        self._scan_in_progress = False
        self.refresh_btn.setText("Scan Again")
        self.refresh_btn.setEnabled(True)
        self.export_btn.setEnabled(True)
        if error:
            self.modules_data = [self._not_scanned_record(check) for check in self.enabled_checks()]
            self.scanned_at = None
            self.stats_label.setText("Findings: Not scanned")
            self.set_status(f"Scan failed: {error}")
            self._update_privilege_ui(force=True); self.filter_modules(); return

        by_id = {r.get("id"): dict(r) for r in rows}
        self.modules_data = [
            by_id.get(check.id, self._not_scanned_record(check)) for check in self.enabled_checks()
        ]
        self.scanned_at = _now_text()
        observed = sum(1 for r in self.modules_data if r.get("state") == "observed")
        restricted = sum(1 for r in self.modules_data if r.get("state") == "restricted")
        unavailable = sum(1 for r in self.modules_data if r.get("state") == "unavailable")
        failed = sum(1 for r in self.modules_data if r.get("state") == "failed")
        findings = sum(1 for r in self.modules_data if r.get("state") == "observed" and int(r.get("issues", 0) or 0) > 0)
        self.stats_label.setText(f"Findings: {findings}")
        parts = [f"Scan complete: {observed} observed", f"{findings} checks report findings"]
        if restricted: parts.append(f"{restricted} restricted")
        if unavailable: parts.append(f"{unavailable} unavailable")
        if failed: parts.append(f"{failed} failed")
        if privileged_error:
            parts.append(f"privileged helper: {privileged_error}")
        self.set_status(" · ".join(parts) + ".")
        self._update_privilege_ui(force=True)
        self.filter_modules()

    def _invalidate_for_access_change(self, message):
        self.scanned_at = None
        self.modules_data = [self._not_scanned_record(check) for check in self.enabled_checks()]
        self.stats_label.setText("Findings: Not scanned")
        self.refresh_btn.setText("Scan")
        self.clear_info()
        self.filter_modules(preserve_id=None)
        self.set_status(message)

    def _invalidate_for_check_configuration_change(self):
        self._invalidate_for_access_change(
            f"Check configuration changed — current dataset cleared. Press Scan to assess the {len(self.enabled_check_ids())} enabled checks."
        )

    def _apply_access_theme(self):
        # Match the established Kernel Ring Buffer / Initramfs access-status palette
        # without making Metadata Details globally privileged.  Metadata provenance
        # remains per-record: only helper-consulted checks use the amber highlighter.
        if self.privilege.enabled:
            status_bg = "#3a2d13"
            status_fg = "#f2d18b"
        else:
            status_bg = "#252526"
            status_fg = "#dcdcdc"

        self.status_lbl.setStyleSheet(
            f"QLabel {{ background: {status_bg}; color: {status_fg}; padding: 4px; }}"
        )


    def toggle_privileged(self):
        if self.privilege.state == "on":
            self.privilege.stop()
            self._update_privilege_ui(force=True)
            return
        if self.privilege.state == "connecting":
            return
        ok, why = self.privilege.availability()
        if not ok:
            self._update_privilege_ui(force=True)
            dialog = ProblemFinderOptionsDialog(self, initial_tab=2)
            dialog.helper_access_label.setText(f"Privileged access: Unavailable — {why}")
            dialog.exec()
            if dialog.checks_changed:
                self._invalidate_for_check_configuration_change()
            self._update_privilege_ui(force=True)
            return
        self.privilege.start_async()
        self._update_privilege_ui(force=True)

    def _update_privilege_ui(self, force=False):
        state = self.privilege.state
        changed = force or state != self._last_priv_state
        if changed:
            previous = self._last_priv_state
            self._last_priv_state = state
            self._apply_access_theme()
            if state == "on" and self.privilege.enabled and previous != "on":
                self._invalidate_for_access_change(
                    "Privileged access active — current dataset cleared. Press Scan to run the catalogue with helper-backed privilege-sensitive checks."
                )
            elif previous == "on" and state != "on":
                self._invalidate_for_access_change(
                    "Privileged access ended — privileged dataset cleared. Press Scan for ordinary Problem Finder access."
                )
        if self._scan_in_progress:
            self.privileged_btn.setEnabled(False)
            return
        if state == "on" and self.privilege.enabled:
            self.privileged_btn.setText("Privileged: On")
            self.privileged_btn.setEnabled(True)
            self.privileged_btn.setStyleSheet(self.PRIVILEGE_ACTIVE_QSS)
        elif state == "connecting":
            self.privileged_btn.setText("Privileged: Authorizing…")
            self.privileged_btn.setEnabled(False)
            self.privileged_btn.setStyleSheet("")
        elif state == "error":
            self.privileged_btn.setText("Privileged: Off")
            self.privileged_btn.setEnabled(True)
            self.privileged_btn.setStyleSheet("")
        else:
            self.privileged_btn.setText("Privileged: Off")
            self.privileged_btn.setEnabled(True)
            self.privileged_btn.setStyleSheet("")

    def _end_privileged_for_deactivation(self, reason):
        active_or_connecting = bool(
            self.privilege.enabled or self.privilege.state in {"on", "connecting"}
        )
        if not active_or_connecting:
            return
        self.privilege.stop()
        self._update_privilege_ui(force=True)
        self.set_status(str(reason))

    def set_applet_active(self, active):
        self._applet_active = bool(active)
        if not self._applet_active:
            self._end_privileged_for_deactivation(
                "Privileged access ended because Problem Finder is no longer the active applet."
            )
        else:
            self._update_privilege_ui(force=True)

    def hideEvent(self, event):
        if not self._shutting_down:
            self._end_privileged_for_deactivation(
                "Privileged access ended because Problem Finder is no longer visible."
            )
        super().hideEvent(event)

    def shutdown(self):
        self._shutting_down = True
        if hasattr(self, "_priv_timer"):
            self._priv_timer.stop()
        self.privilege.stop()


def create_applet(parent=None):
    return ProblemFinder(parent=parent)


def run_standalone():
    app = QApplication(sys.argv)
    app.setApplicationName(APPLET_NAME)
    app.setOrganizationName(APPLET_ORGANIZATION_ID)
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QMainWindow
    from ._support import STANDALONE_STYLESHEET
    icon_path = Path(__file__).resolve().parent / "icon.png"
    if icon_path.is_file():
        app.setWindowIcon(QIcon(str(icon_path)))
    app.setStyleSheet(STANDALONE_STYLESHEET)
    window = QMainWindow()
    if icon_path.is_file():
        window.setWindowIcon(QIcon(str(icon_path)))
    window.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet")
    window.resize(1280, 820)
    window.setCentralWidget(create_applet())
    window.show()
    return app.exec()
