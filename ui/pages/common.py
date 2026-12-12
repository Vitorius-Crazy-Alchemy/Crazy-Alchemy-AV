"""
Vitorius Firewall Win - Windows 11 Pages
Implements all 8 navigation views with identical workflow and layout to the Linux version:
Dashboard, Antivirus, Rules, Monitor (with TrapNet, ChainGuard, AppPrint tabs),
Apps, Profiles, Logs, and Settings.
"""

import os
import sys
import logging
import threading
import time
import json
from pathlib import Path
from typing import Optional, List, Dict, Any

logger = logging.getLogger('vitorius.win.pages')
from ui.taskbar_win import TBPF_NORMAL, TBPF_ERROR, TBPF_PAUSED, TBPF_NOPROGRESS
from backend.honeypot import DECOY_CATALOG, DECEPTION_PRESETS, is_port_in_use, DEFAULT_TRAP_PORTS
from backend.browser_shield import BrowserDetector, ExtensionDeployer
from backend.time_utils import format_timestamp_local, format_time_only_local, local_now_iso

try:
    from PyQt6.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QSizePolicy, QLabel, QPushButton,
        QScrollArea, QFrame, QListWidget, QListWidgetItem, QTableWidget,
        QTableWidgetItem, QHeaderView, QLineEdit, QTextEdit, QComboBox, QProgressBar,
        QSpinBox, QFileDialog, QMessageBox, QTabWidget, QDialog, QCheckBox, QInputDialog,
        QApplication
    )
    from PyQt6.QtCore import Qt, pyqtSignal, QTimer, QObject
    from PyQt6.QtGui import QIcon, QColor
    HAS_PYQT6 = True
except ImportError:
    HAS_PYQT6 = False
    # Mock classes for linting/compilation verification outside Windows
    class QWidget: pass
    class QScrollArea: pass
    class QFrame: pass
    class QObject: pass
    class QColor: pass
    class QSpinBox: pass
    def pyqtSignal(*args): return None


def repolish_widget(widget: Any, class_name: str):
    """Updates a Qt widget's dynamic 'class' property and forces QSS repolish if changed."""
    if not HAS_PYQT6 or widget is None:
        return
    if widget.property("class") != class_name:
        widget.setProperty("class", class_name)
        st = widget.style()
        if st:
            st.unpolish(widget)
            st.polish(widget)
        widget.update()


def create_antivirus_option_row(icon_text: str, title: str, subtitle: str, control_widget=None) -> Any:
    """
    Constructs an Adwaita ActionRow / Windows Antivirus style option card.
    Contains icon on left, title + description stacked in center, and action control on right.
    """
    if not HAS_PYQT6:
        return None

    row = QFrame()
    row.setProperty("class", "setting-row")
    lay = QHBoxLayout(row)
    lay.setContentsMargins(14, 8, 14, 8)
    lay.setSpacing(12)

    # Leading Icon
    icon_lbl = QLabel(icon_text)
    icon_lbl.setStyleSheet("font-size: 22px;")
    icon_lbl.setFixedWidth(32)
    icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lay.addWidget(icon_lbl)

    # Title & Subtitle Stack
    t_box = QVBoxLayout()
    t_box.setSpacing(3)
    lbl_title = QLabel(title)
    lbl_title.setObjectName("RowTitle")
    lbl_title.setStyleSheet("font-size: 13px; font-weight: bold;")
    lbl_sub = QLabel(subtitle)
    lbl_sub.setObjectName("RowSubtitle")
    lbl_sub.setStyleSheet("font-size: 11px;")
    lbl_sub.setWordWrap(True)
    t_box.addWidget(lbl_title)
    t_box.addWidget(lbl_sub)
    lay.addLayout(t_box, stretch=1)

    # Trailing Control Widget
    if control_widget is not None:
        lay.addWidget(control_widget)

    return row


def set_text_if_changed(widget, text: str) -> bool:
    """Updates widget text only when changed to avoid unnecessary relayout/repaint."""
    if not HAS_PYQT6 or widget is None:
        return False
    if widget.text() == text:
        return False
    widget.setText(text)
    return True


def bind_debounced_search(line_edit, callback, delay_ms: int = 160):
    """Connects a search input textChanged signal through a single-shot debounce timer."""
    if not HAS_PYQT6 or line_edit is None:
        return None
    timer = QTimer(line_edit)
    timer.setSingleShot(True)
    timer.setInterval(max(40, int(delay_ms)))
    timer.timeout.connect(lambda: callback())
    line_edit.textChanged.connect(lambda _txt="": timer.start())
    if hasattr(line_edit, "returnPressed"):
        line_edit.returnPressed.connect(lambda: (timer.stop(), callback()))
    return timer


def get_loaded_page(main_win, page_id: str):
    """Returns page widget only if already instantiated in a lazy/dict page registry."""
    pages = getattr(main_win, "pages", None) if main_win is not None else None
    if not isinstance(pages, dict):
        return None
    getter = getattr(pages, "get_if_loaded", None)
    if callable(getter):
        return getter(page_id)
    return pages.get(page_id)
