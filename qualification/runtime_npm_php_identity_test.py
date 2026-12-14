"""Regression cases for conflicting installed metadata and additional executable package files."""

import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import unittest
from zipfile import ZipFile

from artifact_integrity import digest
from runtime_npm_php_deployment import verify_composer, verify_npm


class PackageIdentity(unittest.TestCase):
    def test_release_mapping_and_installed_tree_must_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            installed = root / "vendor/test/lib"
            installed.mkdir(parents=True)
            files = {"composer.json": b'{"name":"test/lib"}', "Library.php": b"<?php class Library {}"}
            archive = root / "release.zip"
            revision = "a" * 40
            with ZipFile(archive, "w") as package:
                package.comment = revision.encode()
                for name, data in files.items():
                    package.writestr("component/" + name, data)
                    (installed / name).write_bytes(data)
            url = "https://example.invalid/test/lib/zipball/" + revision
            dist = {"url": url, "type": "zip", "reference": revision}
            record = {"name": "test/lib", "version": "v1", "install-path": "vendor/test/lib", "dist": dist}
            metadata = root / "installed.json"
            metadata.write_text(json.dumps({"packages": [record]}))
            index = root / "release-index.json"
            release = {"name": "test/lib", "version": "1", "archive_sha256": digest(archive),
                       "dist_reference": revision, "dist_url": url}
            index.write_text(json.dumps({"schema": "ase.packagist-release-index.v1",
                                         "source": "https://repo.packagist.org/p2/test/lib.json", "source_sha256": "1" * 64,
                                         "releases": [release, {**release, "version": "2", "archive_sha256": "b" * 64}]}))
            pin = digest(index)
            def inspect():
                return verify_composer(archive, installed, PurePosixPath("Library.php"), metadata, index, pin)
            self.assertEqual(inspect(), "pkg:composer/test/lib@1")
            for altered in ({**record, "version": "v2"}, {**record, "dist": {**dist, "reference": "b" * 40}}):
                metadata.write_text(json.dumps({"packages": [altered]}))
                with self.assertRaisesRegex(ValueError, "identity disagree"):
                    inspect()
            metadata.write_text(json.dumps({"packages": [record]}))
            (installed / "extra.php").write_text("<?php")
            with self.assertRaisesRegex(ValueError, "file set"):
                inspect()
            index.write_bytes(index.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "independent pin"):
                inspect()

    def test_npm_rejects_unlisted_javascript_and_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            installed = root / "fixture"
            installed.mkdir()
            archive = root / "fixture.tgz"
            with tarfile.open(archive, "w:gz") as package:
                for name, body in {"package.json": b'{"name":"test-package","version":"1.0.0"}',
                                   "main.js": b"module.exports = 1"}.items():
                    item = tarfile.TarInfo("package/" + name)
                    item.size = len(body)
                    package.addfile(item, io.BytesIO(body))
                    (installed / name).write_bytes(body)
            marker = PurePosixPath("main.js")
            self.assertEqual(verify_npm(archive, installed, marker), "pkg:npm/test-package@1.0.0")
            (installed / "extra.js").write_bytes(b"export default 2;")
            with self.assertRaisesRegex(ValueError, "file set"):
                verify_npm(archive, installed, marker)
            (installed / "link").symlink_to(installed / "main.js")
            with self.assertRaisesRegex(ValueError, "link"):
                verify_npm(archive, installed, marker)


if __name__ == "__main__":
    unittest.main()
