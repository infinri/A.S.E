"""Export two harmless real profile runs on the same deployment plus an unsupported case."""

import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile, ZipInfo


def build(output):
    output.mkdir(exist_ok=True, parents=True)
    app = output / "app.py"
    app.write_text("import sys\nimport ase_fixture\ndef dispatch():\n"
                   "    return ase_fixture.selected() if sys.argv[1] == 'call' else 1\ndispatch()\n")
    wheel = output / "ase_fixture-1.0.0-py3-none-any.whl"
    info = "ase_fixture-1.0.0.dist-info"
    files = {"ase_fixture.py": b"def selected():\n    return 1\n",
             f"{info}/METADATA": b"Metadata-Version: 2.1\nName: ase-fixture\nVersion: 1.0.0\n",
             f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    record = io.StringIO()
    rows = csv.writer(record)
    for name, data in files.items():
        hashed = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        rows.writerow([name, "sha256=" + hashed, len(data)])
    rows.writerow([f"{info}/RECORD", "", ""])
    files[f"{info}/RECORD"] = record.getvalue().encode()
    with ZipFile(wheel, "w") as archive:
        for name, data in files.items():
            archive.writestr(ZipInfo(name), data)
    for case, symbol, status in [("call", "ase_fixture:selected", "observed"),
                                 ("unrelated", "ase_fixture:selected", "unknown"),
                                 ("missing", "absent:selected", "unsupported")]:
        destination = output / case
        subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("runtime_python.py")),
                        str(app), str(wheel), symbol, str(destination), case], check=True)
        report = json.loads((destination / "report.json").read_bytes())
        assert report["status"] == status, report
        assert report["report_sha256"] == hashlib.sha256((destination / "raw.json").read_bytes()).hexdigest()
        if status == "observed":
            assert report["path"] == ["app.py:<module>", "__main__:dispatch", symbol], report

    altered = output / "altered" / wheel.name
    altered.parent.mkdir(exist_ok=True)
    with ZipFile(wheel) as original, ZipFile(altered, "w") as changed:
        for name in original.namelist():
            data = original.read(name)
            changed.writestr(name, data + b"\n" if name == "ase_fixture.py" else data)
    refused = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("runtime_python.py")),
                              str(app), str(altered), "ase_fixture:selected", str(output / "tampered"), "call"],
                             capture_output=True)
    assert refused.returncode != 0 and b"RECORD entry" in refused.stderr


if __name__ == "__main__":
    build(Path(sys.argv[1]))
