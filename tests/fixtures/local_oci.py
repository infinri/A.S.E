#!/usr/bin/env python3
"""Create a metadata-only dpkg rootfs and OCI archive for provider smoke tests."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile


def pack(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for path, data in sorted(files.items()):
            entry = tarfile.TarInfo(path)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


def encode(document):
    return json.dumps(document, separators=(",", ":")).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--openssl-version", default="3.0.11-1~deb12u2")
    parser.add_argument("--distro", choices=("debian-12", "ubuntu-22.04", "ubuntu-24.04"), default="debian-12")
    parser.add_argument("--repeat-layer", action="store_true")
    args = parser.parse_args()
    if not args.openssl_version or not all(
        char.isascii() and (char.isalnum() or char in ".+~:-")
        for char in args.openssl_version
    ):
        parser.error("invalid package version")
    args.output.mkdir()

    releases = {
        "debian-12": b'ID=debian\nVERSION_ID="12"\nNAME="Debian GNU/Linux"\n',
        "ubuntu-24.04": b'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\nNAME="Ubuntu"\n',
        "ubuntu-22.04": b'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="22.04"\nNAME="Ubuntu"\n',
    }
    metadata = {
        "etc/os-release": releases[args.distro],
        "var/lib/dpkg/status": (
            "Package: ca-certificates\nStatus: install ok installed\n"
            "Architecture: all\nVersion: 20230311\nDescription: Fixture CA certificates\n\n"
            "Package: openssl\nStatus: install ok installed\n"
            f"Architecture: amd64\nVersion: {args.openssl_version}\n"
            "Description: Fixture OpenSSL metadata\n\n"
        ).encode(),
    }
    for path, data in metadata.items():
        file = args.output / "rootfs" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)

    image = {"oci-layout": encode({"imageLayoutVersion": "1.0.0"})}

    def blob(media_type, data):
        digest = hashlib.sha256(data).hexdigest()
        image[f"blobs/sha256/{digest}"] = data
        return {"mediaType": f"application/vnd.oci.image.{media_type}", "digest": f"sha256:{digest}", "size": len(data)}

    layer = blob("layer.v1.tar", pack(metadata))
    layers = [layer, layer] if args.repeat_layer else [layer]
    config = blob("config.v1+json", encode({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [entry["digest"] for entry in layers]},
    }))
    manifest = blob("manifest.v1+json", encode({
        "schemaVersion": 2,
        "config": config,
        "layers": layers,
    }))
    image["index.json"] = encode({"schemaVersion": 2, "manifests": [manifest]})
    (args.output / "fixture.oci.tar").write_bytes(pack(image))


if __name__ == "__main__":
    main()
