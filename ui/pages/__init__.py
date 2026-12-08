"""Modularized UI pages for Crazy Alchemy."""

from ui.pages.common import HAS_PYQT6, create_antivirus_option_row
from ui.pages.dashboard import DashboardPage
from ui.pages.cyber_map import CyberMapPage
from ui.pages.antivirus import AntivirusPage
from ui.pages.rules import RulesPage
from ui.pages.monitor import MonitorPage
from ui.pages.apps import AppsPage
from ui.pages.profiles import ProfilesPage
from ui.pages.logs import LogsPage
from ui.pages.settings import SettingsPage
from ui.pages.audit_enterprise import AuditEnterprisePage
from ui.pages.plugins import PluginsPage

__all__ = [
    'HAS_PYQT6',
    'create_antivirus_option_row',
    'DashboardPage',
    'CyberMapPage',
    'AntivirusPage',
    'RulesPage',
    'MonitorPage',
    'AppsPage',
    'ProfilesPage',
    'LogsPage',
    'SettingsPage',
    'AuditEnterprisePage',
    'PluginsPage',
]
