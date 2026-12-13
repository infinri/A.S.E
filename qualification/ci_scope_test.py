"""Protect the CI tier boundaries for docs, ordinary changes and release inputs."""
import unittest

from ci_scope import FULL_RUNNERS, PR_RUNNERS, classify, matrix_for


class CoverageTiers(unittest.TestCase):
    def test_docs_require_only_packaging_preflight(self):
        self.assertEqual(classify("pull_request", [b"README.md", b"docs/assets/banner.webp"]), "docs")
        self.assertEqual(classify("pull_request", [b"docs/example.sh"]), "standard")

    def test_ordinary_code_includes_apple_silicon(self):
        self.assertEqual(classify("pull_request", [b"rust/src/api.rs", b"docs/README.md"]), "standard")
        runners = matrix_for("standard")["include"]
        self.assertEqual(tuple(row["os"] for row in runners), PR_RUNNERS)
        self.assertEqual(
            [row["runner"] for row in runners],
            ["ubuntu-24.04", "windows-latest", "macos-15"],
        )

    def test_release_qualification_is_explicit(self):
        for path in [b"Cargo.lock", b"rust/migrations/mysql/0001.sql", b"rust/packaging/unit",
                     b"rust/qualification/signed_upgrade.py", b".github/workflows/rust-rebuild.yml"]:
            with self.subTest(path=path):
                self.assertEqual(classify("pull_request", [b"README.md", path]), "standard")
        self.assertEqual(classify("pull_request", []), "standard")
        self.assertEqual(classify("push", [b"README.md"]), "docs")
        self.assertEqual(classify("workflow_dispatch", []), "full")
        runners = matrix_for("full")["include"]
        self.assertEqual(tuple(row["os"] for row in runners), FULL_RUNNERS)
        self.assertEqual(
            [row["runner"] for row in runners],
            ["ubuntu-24.04", "windows-latest", "macos-15", "ubuntu-24.04-arm"],
        )


if __name__ == "__main__":
    unittest.main()
