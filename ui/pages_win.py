"""
Backward-compatible re-export shim for Crazy Alchemy UI pages.
All page implementations now live in modular files under ui/pages/.
"""

from ui.pages import (
    HAS_PYQT6,
    create_antivirus_option_row,
    DashboardPage,
    CyberMapPage,
    AegisMindPage,
    AntivirusPage,
    RulesPage,
    MonitorPage,
    AppsPage,
    ProfilesPage,
    LogsPage,
    SettingsPage,
    AuditEnterprisePage,
    PluginsPage,
    FleetPage,
    DeviceOptionsPage,
)

__all__ = [
    'HAS_PYQT6',
    'create_antivirus_option_row',
    'DashboardPage',
    'CyberMapPage',
    'AegisMindPage',
    'AntivirusPage',
    'RulesPage',
    'MonitorPage',
    'AppsPage',
    'ProfilesPage',
    'LogsPage',
    'SettingsPage',
    'AuditEnterprisePage',
    'PluginsPage',
    'FleetPage',
    'DeviceOptionsPage',
]
