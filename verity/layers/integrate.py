"""Install the offline reporting gate into an extracted, matching V3 copy."""
import argparse
import hashlib
from pathlib import Path
import shutil
import tempfile

EXPECTED="b0056bdfd2c294a16690d5ec2eb8f9dc6babd08f59d60fbd8d9e0a03be146ae6"
WRAPPER='''
def render(duel_log, run_dir, lang="ar"):
    from pathlib import Path
    import json
    from .audit import audit
    from .offline_report import render as page
    root = Path(run_dir)
    result = audit(duel_log, root)
    output = root / ("review-" + ("ar" if lang=="ar" else "en") + ".html")
    with output.open("x",encoding="utf-8") as stream:
        stream.write(page(result, "ar" if lang=="ar" else "en"))
    return str(output)
'''
def install(source,destination):
    source=source.resolve()
    destination=destination.resolve()
    if destination.is_relative_to(source) or destination.exists():
        raise ValueError("Choose a new directory outside the source")
    original=source/"verity"/"report.py"
    if hashlib.sha256(original.read_bytes()).hexdigest()!=EXPECTED:
        raise ValueError("Expected the supplied V3 report.py")
    for path in source.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("Unsupported source entry")
    here=Path(__file__).resolve().parent/"verity"
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        work=Path(tmp)/"copy"
        shutil.copytree(source,work,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        pkg=work/"verity"
        for name,target in [("audit.py","audit.py"),("report.py","offline_report.py")]:
            with (pkg/target).open("xb") as out:
                out.write((here/name).read_bytes())
        (pkg/"report.py").write_text(WRAPPER,encoding="utf-8")
        (work/"REPORT-CHANGES.md").write_text((here.parent/"REPORTS.md").read_text(encoding="utf-8"),encoding="utf-8")
        work.rename(destination)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("source",type=Path)
    parser.add_argument("destination",type=Path)
    args=parser.parse_args()
    install(args.source,args.destination)
