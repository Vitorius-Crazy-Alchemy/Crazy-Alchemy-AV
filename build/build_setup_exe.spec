# -*- mode: python ; coding: utf-8 -*-
# PyInstaller Build Specification for Standalone setup.exe (Zero VBScript / Windows 11 Native Installer)

from pathlib import Path

block_cipher = None

_root_dir = Path('..').resolve()
_datas = [
    ('../main_win.py', '.'),
    ('../backend', 'backend'),
    ('../ui', 'ui'),
    ('../service', 'service'),
    ('../plugins', 'plugins'),
    ('../data/icons/crazyalchemy.ico', 'data/icons'),
    ('../data/icons/crazyalchemy-panic.ico', 'data/icons'),
    ('../data/icons/*.png', 'data/icons'),
    ('../data/icons/browsers/*.png', 'data/icons/browsers'),
    ('../build/setup_win.py', 'build'),
    ('../data/signatures', 'data/signatures'),
    ('../data/browser_extension', 'data/browser_extension'),
    ('../data/default_config_win.json', 'data'),
    ('../requirements.txt', '.'),
    ('../CrazyAlchemy.bat', '.'),
    ('../setup.bat', '.'),
    ('../update.bat', '.'),
    ('../uninstall.bat', '.'),
]
if (_root_dir / 'crazy_alchemy.jpg').exists():
    _datas.append(('../crazy_alchemy.jpg', '.'))
if (_root_dir / 'CrazyAlchemy.exe').exists():
    _datas.append(('../CrazyAlchemy.exe', '.'))
_prereq_dir = _root_dir / 'prerequisites'
if _prereq_dir.exists():
    for _ext in ('*.py', '*.txt', '*.bat'):
        if any(_prereq_dir.glob(_ext)):
            _datas.append((f'../prerequisites/{_ext}', 'prerequisites'))
    _wheels_dir = _prereq_dir / 'wheels'
    if _wheels_dir.exists() and any(_wheels_dir.glob('*.whl')):
        _datas.append(('../prerequisites/wheels/*.whl', 'prerequisites/wheels'))

a = Analysis(
    ['setup_win.py'],
    pathex=['.', '..'],
    binaries=[],
    datas=_datas,
    hiddenimports=[
        'winreg',
        'ctypes',
        'ctypes.wintypes',
        'importlib.metadata',
        'shutil',
        'subprocess',
        'backend.uninstaller',
        'backend.updater',
        'backend.elevation_win',
        'backend.admin_auth',
        'backend.paths',
        'backend.profiles_win',
        'backend.defender_manager',
        'backend.exploit_shield',
        'backend.network_safeguards',
        'backend.core_win',
        'backend.time_utils',
        'backend.gui_ipc',
        'backend.fleet',
        'backend.fleet.config',
        'backend.fleet.crypto',
        'backend.fleet.protocol',
        'backend.fleet.merkle',
        'backend.fleet.discovery',
        'backend.fleet.server_db',
        'backend.fleet.server',
        'backend.fleet.client',
        'backend.fleet.relay',
        'backend.fleet.policy',
        'backend.fleet.herdpulse',
        'backend.fleet.sync_adapters',
        'cryptography',
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'scipy'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='setup',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,  # Shows real-time installation progress and terminal status
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='../data/icons/crazyalchemy.ico',
    uac_admin=True  # Requests native Administrator UAC elevation prompt on launch
)
