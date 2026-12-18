# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
import sys

ROOT = Path.cwd()
entry = ROOT / "packaging" / "ident_ssh_signer_entry.py"

a = Analysis(
    [str(entry)],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[(str(ROOT / "ident" / "gtk_dialog_helper.py"), "ident")],
    hiddenimports=["tkinter", "tkinter.ttk", "tkinter.messagebox"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="ident-ssh-signer",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=sys.platform == "darwin",
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name="Ident SSH Signer.app",
        icon=None,
        bundle_identifier="org.ident.ssh-signer",
        info_plist={
            "CFBundleDisplayName": "Ident SSH Signer",
            "CFBundleName": "Ident SSH Signer",
            "CFBundleURLTypes": [
                {
                    "CFBundleURLName": "Ident SSH authentication",
                    "CFBundleURLSchemes": ["ident-ssh", "org.mutualmind.ssh-sign"],
                }
            ],
            "LSBackgroundOnly": False,
            "NSHighResolutionCapable": True,
        },
    )
