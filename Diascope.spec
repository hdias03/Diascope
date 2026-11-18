# -*- mode: python ; coding: utf-8 -*-

import os
from pathlib import Path


# Dá prioridade às DLL do Windows na pesquisa de dependências do empacotamento.
# Evita incluir uma icuuc.dll incompatível de outras ferramentas presentes no PATH.
# Esta alteração só afeta o processo de compilação, não o PATH do sistema.
system_directory = Path(os.environ['SystemRoot']) / 'System32'
os.environ['PATH'] = os.pathsep.join(
    [str(system_directory), os.environ.get('PATH', '')]
)


a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('assets', 'assets')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Diascope',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    # Abre apenas a janela da aplicação, sem uma consola adicional.
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['assets/Diascope_iconeaplicacaopc.png'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Diascope',
)
