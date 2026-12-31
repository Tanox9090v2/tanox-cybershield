"""Build both packages from the same Windows executables and starter rules."""
from pathlib import Path
import sys
import zipfile


def package(release: Path, output: Path) -> None:
    rules = Path("rules")
    if not (rules / "manifest.json").is_file() or not list(rules.glob("yara/*.yar")):
        raise SystemExit("Starter rules missing")
    output.mkdir(parents=True, exist_ok=True)
    portable = output / "TanoxCyberShield-Windows-x64-Portable.zip"
    payload = release.parent / "payload.zip"
    with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as setup, \
            zipfile.ZipFile(portable, "w", zipfile.ZIP_DEFLATED) as archive:
        files = [release / "tanox-cybershield-svc.exe", release / "TanoxCyberShield.exe"]
        files.extend(p for p in sorted(rules.rglob("*")) if p.is_file())
        for source in files:
            name = source.name if source.parent == release else source.as_posix()
            setup.write(source, name)
            archive.write(source, "TanoxCyberShield/" + name)
        for doc in ("README.md", "README.fr.md", "LICENSE", "THIRD_PARTY_LICENSES.md"):
            archive.write(doc, "TanoxCyberShield/" + doc)


if __name__ == "__main__":
    package(Path(sys.argv[1]), Path(sys.argv[2]))
