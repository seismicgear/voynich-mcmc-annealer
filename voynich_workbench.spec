# PyInstaller spec — builds the one-file VoynichWorkbench executable.
# Run from the repository root: pyinstaller voynich_workbench.spec
import importlib.util
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, copy_metadata

ROOT = Path(SPECPATH).absolute()
helper_spec = importlib.util.spec_from_file_location(
    "_voynich_build_preparation", ROOT / "tools" / "prepare_build.py")
if helper_spec is None or helper_spec.loader is None:
    raise RuntimeError("The build identity preparation source is unavailable")
helper = importlib.util.module_from_spec(helper_spec)
helper_spec.loader.exec_module(helper)
identity = helper.validate_identity(ROOT, environment=True)

datas = []
destinations = {}


def retain(source, destination):
    source = Path(source)
    destination = Path(destination)
    target = (destination / source.name).as_posix()
    previous = destinations.get(target)
    if previous is not None:
        if previous != source:
            raise RuntimeError("Packaged source paths collide")
        return
    destinations[target] = source
    datas.append((str(source), str(destination)))


# Every selected original source is retained separately from compiled modules.
# No live corpus, private record, recovery key, or generated result is selected.
for item in identity["sources"]:
    relative = Path(item["path"])
    source = ROOT / relative
    retain(source, Path("research-source") / relative.parent)
    if item["path"].startswith("voynich/") and (
            relative.suffix == ".py"
            or item["path"] in {"voynich/corpus-manifest.json", "voynich/public_transport.mjs", "voynich/node-LICENSE.txt"}
            or item["path"].startswith("voynich/webapp/templates/")
            or item["path"].startswith("voynich/webapp/static/")):
        retain(source, relative.parent)

for relative in (
    "LICENSE.md", "DATA-NOTICES.md", "pyproject.toml", "requirements.txt",
    "requirements.lock", "build-requirements.lock", "electron/package-lock.json",
    "native/custody/Cargo.lock", "native/custody/rust-toolchain.toml",
    "data/corpus-manifest.json",
):
    path = Path(relative)
    retain(ROOT / path, path.parent)

retain(ROOT / "voynich" / "build_identity.json", Path("voynich"))
# Retain exact runtime bytes as data: binary processing can rewrite Mach-O
# signatures. The transport bridge admits their recorded digests before execution.
retain(helper.node_executable_for(identity), Path("voynich/runtime"))

# Corpus normalization records exact pypinyin source/dictionaries and its
# installed metadata. Keep both available through importlib.resources/metadata.
datas += collect_data_files(
    "pypinyin", include_py_files=True,
    excludes=["**/__pycache__/**", "**/*.pyc", "**/*.pyo"],
)
datas += copy_metadata("pypinyin")

a = Analysis(
    [str(ROOT / "desktop.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "voynich.webapp.app",
        "voynich.corpus_provenance",
        "voynich.evidence_crypto",
        "voynich.custody",
        "voynich.public_transport",
        "cryptography.hazmat.primitives.ciphers.aead",
        "cryptography.hazmat.primitives.kdf.hkdf",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["matplotlib", "tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="VoynichWorkbench",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=None,
)
