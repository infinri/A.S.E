"""Regression cases for conflicting installed metadata and additional executable package files."""

import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import unittest
from zipfile import ZipFile

from artifact_integrity import digest, write_evidence
from runtime_npm_php_deployment import verify_composer, verify_npm


class PackageIdentity(unittest.TestCase):
    def test_evidence_is_published_only_for_the_original_deployment_digests(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            application, library = output / "app.js", output / "library.tgz"
            application.write_bytes(b"application")
            library.write_bytes(b"library")
            (output / "report.raw").write_bytes(b"fixture report")
            analysis = output / "analysis.json"
            original = digest(application), digest(library)

            def publish():
                return write_evidence(output, application, library, provider="fixture", version="1",
                                      invocation=[], purl="pkg:npm/test-package@1.0.0", entrypoint="app.js",
                                      symbol="main.js", path=[], scope="fixture", expected_digests=original)

            for artifact in (application, library):
                with self.subTest(artifact=artifact.name):
                    before = artifact.read_bytes()
                    artifact.write_bytes(before + b" changed")
                    with self.assertRaisesRegex(ValueError, "deployment changed during observation"):
                        publish()
                    self.assertFalse(analysis.exists())
                    artifact.write_bytes(before)

            record = publish()
            self.assertEqual((record["application_sha256"], record["library_sha256"]), original)
            self.assertEqual(record, json.loads(analysis.read_bytes()))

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
