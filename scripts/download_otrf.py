"""Télécharge un dataset OTRF (zip JSON hôte) dans data/raw."""

from __future__ import annotations

import argparse
import sys
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import OTRF_BASE, RAW_DIR, SCENARIO_SOURCES, ensure_directories


def download_zip(url: str, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    response = requests.get(url, timeout=120)
    response.raise_for_status()
    with ZipFile(BytesIO(response.content)) as archive:
        names = [name for name in archive.namelist() if name.lower().endswith(".json")]
        if not names:
            raise RuntimeError(f"Aucun JSON dans {url}")
        extracted = dest_dir / Path(names[0]).name
        extracted.write_bytes(archive.read(names[0]))
        return extracted


def main() -> None:
    parser = argparse.ArgumentParser(description="Télécharger un dataset OTRF")
    parser.add_argument(
        "--scenario",
        choices=list(SCENARIO_SOURCES),
        help="Scénario prédéfini du projet",
    )
    parser.add_argument("--url", help="URL zip OTRF personnalisée")
    parser.add_argument(
        "--relative",
        help="Chemin relatif sous datasets/, ex: atomic/windows/discovery/host/....zip",
    )
    args = parser.parse_args()
    ensure_directories()

    if args.scenario:
        url = SCENARIO_SOURCES[args.scenario]["url"]
        dest = RAW_DIR / args.scenario
    elif args.url:
        url = args.url
        dest = RAW_DIR / "custom"
    elif args.relative:
        url = f"{OTRF_BASE}/{args.relative.lstrip('/')}"
        dest = RAW_DIR / "custom"
    else:
        parser.error("Indiquez --scenario, --url ou --relative")
        return

    path = download_zip(url, dest)
    print(f"Dataset extrait : {path}")


if __name__ == "__main__":
    main()
