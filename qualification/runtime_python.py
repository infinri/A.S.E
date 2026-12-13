"""Collect one trusted, single-thread CPython invocation with a deployed pure Python wheel."""

import argparse
import base64
import hashlib
from email.parser import Parser
import importlib.metadata
import io
import json
from pathlib import Path
import platform
import re
import sys
import zipfile
import zipimport


def digest(data):
    return hashlib.sha256(data).hexdigest()


def collect(options):
    app = options.application.resolve(strict=True)
    wheel = options.library.resolve(strict=True)
    application = app.read_bytes()
    library = wheel.read_bytes()
    module, separator, qualname = options.symbol.partition(":")
    if not separator or not all(s.isidentifier() for s in (module + "." + qualname).split(".")):
        raise ValueError("symbol requires module:qualified.function")
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("invoke this collector with python -I -B")
    with zipfile.ZipFile(io.BytesIO(library)) as archive:
        members = archive.namelist()
        distributions = list(importlib.metadata.Distribution.discover(path=[str(wheel)]))
        if len(distributions) != 1 or len(members) != len(set(members)):
            raise ValueError("ambiguous wheel contents")
        dist = distributions[0]
        name = re.sub(r"[-_.]+", "-", dist.metadata["Name"]).lower()
        version = dist.version
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.]*", version):
            raise ValueError("unsupported package coordinates")
        source_files = {module.replace(".", "/") + suffix for suffix in (".py", "/__init__.py")}
        installed = {str(entry): entry for entry in (dist.files or [])}
        for source in source_files.intersection(members):
            entry = installed.get(source)
            data = archive.read(source)
            hashed = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            if not entry or not entry.hash or entry.hash.mode != "sha256" or entry.hash.value != hashed or entry.size != len(data):
                raise ValueError("target source differs from the distribution's RECORD entry")
        metadata = Parser().parsestr(dist.read_text("WHEEL") or "")
        supported = (platform.python_implementation() == "CPython" and sys.version_info >= (3, 11)
                     and metadata.get("Root-Is-Purelib", "").lower() == "true"
                     and not any(m.endswith((".pyc", ".so", ".pyd")) for m in members)
                     and bool(source_files.intersection(members)))
    root = compile(application, str(app), "exec")
    entrypoint = app.name + ":<module>"
    observed = []
    events = []

    def profile(frame, event, arg):
        if event != "call" or observed or frame.f_globals.get("__name__") != module:
            return
        code = frame.f_code
        loader = frame.f_globals.get("__loader__")
        if (code.co_qualname != qualname or not isinstance(loader, zipimport.zipimporter)
                or Path(loader.archive) != wheel
                or code.co_filename not in {str(wheel / f) for f in source_files}):
            return
        cursor = frame
        trace = []
        while cursor:
            active = cursor.f_code
            trace.append({"module": cursor.f_globals.get("__name__"), "function": active.co_qualname,
                          "file": active.co_filename, "line": cursor.f_lineno})
            if active is root:
                trace.reverse()
                events.extend(trace)
                observed.extend([entrypoint, *[f"{f['module']}:{f['function']}" for f in trace[1:]]])
                return
            cursor = cursor.f_back

    if supported:
        sys.path.insert(0, str(wheel))
        sys.argv = [str(app), *options.arguments]
        sys.setprofile(profile)
        try:
            exec(root, {"__name__": "__main__", "__file__": str(app)})
        finally:
            sys.setprofile(None)
    if wheel.read_bytes() != library or app.read_bytes() != application:
        raise ValueError("artifact changed during observation")
    options.output.mkdir(parents=True, exist_ok=True)
    raw = json.dumps({"event": "call", "stack": events}, sort_keys=True).encode()
    (options.output / "raw.json").write_bytes(raw)
    observation = {
        "provider": "cpython-sys.setprofile", "provider_version": platform.python_version(),
        "invocation": sys.orig_argv,
        "entrypoint": entrypoint, "symbol": options.symbol,
        "status": "observed" if observed else ("unknown" if supported else "unsupported"),
        "path": observed, "scope": "single trusted application invocation, main thread, pure Python wheel",
        "report_sha256": digest(raw), "application_sha256": digest(application),
        "library_sha256": digest(library), "purl": f"pkg:pypi/{name}@{version}",
    }
    (options.output / "report.json").write_text(json.dumps(observation, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=Path)
    parser.add_argument("library", type=Path)
    parser.add_argument("symbol")
    parser.add_argument("output", type=Path)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    collect(parser.parse_args())
