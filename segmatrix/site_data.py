"""Writes site/data.js and copies the raw evidence next to the page.
The page displays only what is in results/*.json and evidence/; nothing is typed by hand here."""
import json, pathlib, shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "https://github.com/fred1433/vpc-segmentation-matrix"
SITE = ROOT / "site"

def served(name):
    """Name the raw file is served under: .json and .txt as they are, anything else gets .txt so it opens as text."""
    return name if name.endswith((".json", ".txt")) else name + ".txt"

def main():
    m = json.loads((ROOT / "results/matrix.json").read_text())
    aws = json.loads((ROOT / "results/aws_analysis.json").read_text())
    ev = SITE / "evidence"
    if ev.exists(): shutil.rmtree(ev)
    for f in (ROOT / "evidence").rglob("*"):
        if f.is_file():
            dst = ev / f.relative_to(ROOT / "evidence")
            dst = dst.with_name(served(dst.name))
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(f, dst)
    for r in m["results"]:
        links = []
        for name in r["evidence"]["files"]:
            p = (pathlib.PurePosixPath(r["evidence"]["dir"]) / name)
            parts = []
            for part in p.parts:
                if part == "..": parts.pop()
                else: parts.append(part)
            rel = "/".join(parts)
            links.append({"name": name.replace("../", ""), "href": served(rel)})
        r["evidence"]["links"] = links
    raw = SITE / "data"
    raw.mkdir(exist_ok=True)
    for n in ("matrix.json", "aws_analysis.json", "trials.json"):
        shutil.copy(ROOT / "results" / n, raw / n)
    for n in ("policy.json", "findings.json"):
        shutil.copy(ROOT / "lab" / n, raw / n)
    for n in ("fw_v1.rules", "fw_v2.rules"):
        shutil.copy(ROOT / "lab/config" / n, raw / (n + ".txt"))
    (SITE / "data.js").write_text("window.SEG = " + json.dumps({"matrix": m, "aws": aws}, indent=0) + ";\nwindow.SEG_REPO = " + json.dumps(REPO) + ";\n")
    print("site/data.js written;", sum(1 for _ in ev.rglob("*") if _.is_file()), "evidence files copied")

if __name__ == "__main__":
    main()
