#!/usr/bin/env python3
"""Publie les pages TP3 à TP7 et vérifie que les TP1 et TP2 sont préservés."""

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request


REPOSITORY = "https://github.com/GraindeRiz/Admin-2.wiki.git"
SOURCE = "https://github.com/Boureym0/S-curit-des-r-seaux.wiki.git"
SOURCE_REVISION = "b7328a8bd902d06b9f812eefb6331158d8a97289"
EXPECTED_BASE = "68306b5ce5677580788ce25b2d58232749efe09a"
EXPECTED_TP2 = "83053f5f84824d8a2f730c630212b318b5f5df5d7864ba3cb6e2753691890aff"


def git(directory, *arguments, authenticated=False):
    command = ["git"]
    if authenticated:
        credential = base64.b64encode(("x-access-token:" + os.environ["GH_TOKEN"]).encode()).decode()
        command.extend(["-c", "http.extraHeader=AUTHORIZATION: basic " + credential])
    command.extend(["-C", str(directory), *arguments])
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


def fingerprints(directory):
    return {
        path.relative_to(directory).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in directory.rglob("*")
        if path.is_file() and ".git" not in path.relative_to(directory).parts
    }


def is_protected(path):
    return bool(re.match(r"^TP[\s_\-‐–—]*[12](?!\d)", Path(path).name, re.I))


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "Admin2-Wiki-Publication/1.0"})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read(12 * 1024 * 1024)


def main():
    root = Path(__file__).resolve().parents[1]
    pages = root / "wiki-pages"
    assets = json.loads((root / "wiki-assets.json").read_text())
    with tempfile.TemporaryDirectory() as temporary:
        temporary = Path(temporary)
        target = temporary / "wiki"
        subprocess.run(["git", "clone", "--depth=1", REPOSITORY, str(target)], check=True, capture_output=True, text=True)
        before_revision = git(target, "rev-parse", "HEAD")
        if before_revision != EXPECTED_BASE:
            raise RuntimeError("Le wiki a changé depuis la préparation : aucune page n'a été écrasée")
        branch = git(target, "branch", "--show-current")
        before = fingerprints(target)
        protected_before = {key: value for key, value in before.items() if is_protected(key)}
        if EXPECTED_TP2 not in protected_before.values():
            raise RuntimeError("La référence du TP2 diffère de la version examinée")

        allowed = set()
        for source in pages.rglob("*"):
            if not source.is_file():
                continue
            relative = source.relative_to(pages)
            if is_protected(relative.as_posix()):
                raise RuntimeError("Une modification de TP1 ou TP2 a été proposée")
            destination = target / relative
            if destination.exists() and relative.name not in {"Home.md", "_Sidebar.md"}:
                raise RuntimeError("Une page nouvelle existe déjà : " + relative.as_posix())
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            allowed.add(relative.as_posix())

        source_wiki = temporary / "source"
        subprocess.run(["git", "clone", "--depth=1", SOURCE, str(source_wiki)], check=True, capture_output=True, text=True)
        if git(source_wiki, "rev-parse", "HEAD") != SOURCE_REVISION:
            git(source_wiki, "fetch", "--depth=1", "origin", SOURCE_REVISION)
            git(source_wiki, "checkout", "--detach", "FETCH_HEAD")
        for asset in assets:
            reference = asset["reference"]
            if reference.startswith("https://github.com/user-attachments/assets/"):
                payload = download(reference)
            else:
                candidate = (source_wiki / reference).resolve()
                candidate.relative_to(source_wiki.resolve())
                payload = candidate.read_bytes()
            if len(payload) != asset["bytes"] or hashlib.sha256(payload).hexdigest() != asset["sha256"]:
                raise RuntimeError("L'image ne correspond pas à la référence : " + asset["id"])
            relative = "images/" + asset["id"] + ".png"
            destination = target / relative
            if destination.exists():
                raise RuntimeError("Un fichier image cible existe déjà : " + relative)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)
            allowed.add(relative)

        capture = temporary / "capture.pcapng"
        capture.write_bytes(download("https://raw.githubusercontent.com/xavierdubruille/secu_tp/main/TP7-blueteam-detection-forensic/ressources/capture.pcapng"))
        analyser = target / "preuves/tp7/analyser_capture.py"
        spec = importlib.util.spec_from_file_location("analyse_tp7", analyser)
        module = importlib.util.module_from_spec(spec)
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
        summary = module.analyse(capture, target / "preuves/tp7")
        expected = {
            "tcp_packets": 2011, "syn_probes": 1994, "reply_packets": 17,
            "distinct_ports": 1000, "last_probe_frame": 2005,
            "probe_duration_seconds": 5.141571, "capture_duration_seconds": 23.085343,
            "syn_ack_packets": 12, "rst_packets": 5,
            "ports_with_syn_ack": [22, 53, 80], "ports_with_rst": [25, 70, 113, 31337],
            "ports_without_visible_reply": 993, "application_payload_bytes": 0,
        }
        for key, value in expected.items():
            if summary[key] != value:
                raise RuntimeError("Résultat TP7 différent de la page : " + key)
        first = summary["first_packet"]
        if (first["source"], first["destination"], first["sport"], first["dport"]) != ("172.16.0.8", "64.13.134.52", 36050, 443):
            raise RuntimeError("Première trame différente de la page")
        allowed.update({"preuves/tp7/synthese.json", "preuves/tp7/paquets.csv"})

        for page in target.glob("TP[3-7]-*.md"):
            for link in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", page.read_text()):
                if link.startswith("https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/"):
                    link = link.split("/Admin-2/", 1)[1]
                if not (target / link).is_file():
                    raise RuntimeError("Image absente dans " + page.name + ": " + link)
        after = fingerprints(target)
        protected_after = {key: value for key, value in after.items() if is_protected(key)}
        if protected_before != protected_after:
            raise RuntimeError("Les TP1 et TP2 ne sont pas strictement identiques")
        changed = {path for path in set(before) | set(after) if before.get(path) != after.get(path)}
        if not changed <= allowed:
            raise RuntimeError("Modification hors périmètre : " + repr(sorted(changed - allowed)))
        git(target, "config", "user.name", "GraindeRiz")
        git(target, "config", "user.email", "33895349+GraindeRiz@users.noreply.github.com")
        git(target, "add", "--", *sorted(allowed))
        git(target, "commit", "-m", "Document TP3 to TP7 with attributed illustrations and verified TP7 analysis")
        new_revision = git(target, "rev-parse", "HEAD")
        git(target, "push", "origin", "HEAD:" + branch, authenticated=True)
        git(target, "fetch", "origin", branch)
        if git(target, "rev-parse", "FETCH_HEAD") != new_revision:
            raise RuntimeError("Le commit publié ne correspond pas au commit préparé")
        final = fingerprints(target)
        if {key: value for key, value in final.items() if is_protected(key)} != protected_before:
            raise RuntimeError("La vérification finale des TP1 et TP2 a échoué")
        print("WIKI_PUBLICATION " + json.dumps({
            "before": before_revision, "after": new_revision, "branch": branch,
            "changed_files": sorted(changed), "images": len(assets),
            "protected_files": protected_before,
            "tp7_verified": {key: summary[key] for key in expected},
        }, ensure_ascii=True), flush=True)


if __name__ == "__main__":
    main()
