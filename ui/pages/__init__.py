"""Modularized UI pages for Crazy Alchemy (lazy-imported for fast startup)."""

import importlib

from ui.pages.common import HAS_PYQT6, create_antivirus_option_row

_LAZY_PAGE_MODULES = {
    'DashboardPage': 'ui.pages.dashboard',
    'CyberMapPage': 'ui.pages.cyber_map',
    'AegisMindPage': 'ui.pages.aegismind',
    'AntivirusPage': 'ui.pages.antivirus',
    'RulesPage': 'ui.pages.rules',
    'MonitorPage': 'ui.pages.monitor',
    'AppsPage': 'ui.pages.apps',
    'ProfilesPage': 'ui.pages.profiles',
    'LogsPage': 'ui.pages.logs',
    'SettingsPage': 'ui.pages.settings',
    'AuditEnterprisePage': 'ui.pages.audit_enterprise',
    'PluginsPage': 'ui.pages.plugins',
    'FleetPage': 'ui.pages.fleet',
    'DeviceOptionsPage': 'ui.pages.device_options',
}


def __getattr__(name: str):
    mod_path = _LAZY_PAGE_MODULES.get(name)
    if mod_path:
        mod = importlib.import_module(mod_path)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module 'ui.pages' has no attribute {name!r}")


def __dir__():
    return sorted(__all__)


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
