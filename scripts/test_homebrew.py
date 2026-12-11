"""Publishing invariants without network access or GitHub credentials."""

import base64
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import homebrew


class HomebrewTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name)
        self.metadata = {
            "version": "1.2.0",
            "url": "https://github.com/lucianweber/agenix-portable/archive/refs/tags/v1.2.0.tar.gz",
            "sha256": "a" * 64,
        }
        (self.output / "release.json").write_text(json.dumps(self.metadata))
        self.content = homebrew.render(self.metadata)
        (self.output / "agenix-portable.rb").write_text(self.content)
        self.env = patch.dict(os.environ, {"HOMEBREW_TAP_TOKEN": "test-token"}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def current(self, content):
        return {"sha": "current-sha", "content": base64.b64encode(content.encode()).decode()}

    def error(self, code, reason):
        error = HTTPError("https://api.github.com", code, reason, {}, io.BytesIO())
        self.addCleanup(error.close)
        return error

    def test_same_version_is_idempotent(self):
        with patch.object(homebrew, "api", return_value=self.current(self.content)) as api:
            homebrew.publish(self.output)
        self.assertEqual(api.call_count, 1)

    def test_old_release_cannot_downgrade(self):
        newer = self.content.replace('/v1.2.0.tar.gz', '/v1.10.0.tar.gz')
        with patch.object(homebrew, "api", return_value=self.current(newer)) as api:
            homebrew.publish(self.output)
        self.assertEqual(api.call_count, 1)

    def test_missing_token_fails_before_network(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(homebrew, "api") as api:
            with self.assertRaisesRegex(ValueError, "HOMEBREW_TAP_TOKEN"):
                homebrew.publish(self.output)
        api.assert_not_called()

    def test_api_failure_is_not_treated_as_missing_formula(self):
        error = self.error(403, "Forbidden")
        with patch.object(homebrew, "api", side_effect=error):
            with self.assertRaises(HTTPError):
                homebrew.publish(self.output)

    def test_first_publication_creates_formula_only(self):
        missing = self.error(404, "Not Found")
        with patch.object(homebrew, "api", side_effect=[missing, {}]) as api:
            homebrew.publish(self.output)
        path, token, payload = api.call_args.args
        self.assertTrue(path.endswith("/contents/Formula/agenix-portable.rb"))
        self.assertEqual(token, "test-token")
        self.assertNotIn("sha", payload)
        self.assertEqual(payload["branch"], "main")
        self.assertEqual(base64.b64decode(payload["content"]).decode(), self.content)

    def test_update_uses_existing_blob_sha(self):
        previous = self.content.replace('/v1.2.0.tar.gz', '/v1.1.0.tar.gz')
        with patch.object(homebrew, "api", side_effect=[self.current(previous), {}]) as api:
            homebrew.publish(self.output)
        self.assertEqual(api.call_args.args[2]["sha"], "current-sha")

    def test_concurrent_newer_update_is_preserved(self):
        previous = self.content.replace('/v1.2.0.tar.gz', '/v1.1.0.tar.gz')
        newer = self.content.replace('/v1.2.0.tar.gz', '/v2.0.0.tar.gz')
        conflict = self.error(409, "Conflict")
        with patch.object(homebrew, "api", side_effect=[self.current(previous), conflict,
                                                       self.current(newer)]) as api:
            homebrew.publish(self.output)
        self.assertEqual(api.call_count, 3)

    def test_modified_candidate_cannot_be_published(self):
        (self.output / "agenix-portable.rb").write_text("unexpected content")
        with patch.object(homebrew, "api") as api:
            with self.assertRaisesRegex(ValueError, "does not match"):
                homebrew.publish(self.output)
        api.assert_not_called()

    def test_prerelease_does_not_prepare_formula(self):
        (self.output / "agenix-portable.rb").unlink()
        with patch.object(homebrew, "api", return_value={"draft": False, "prerelease": True}), \
                patch.object(homebrew.urllib.request, "urlopen") as download:
            homebrew.prepare("v1.2.0", self.output)
        download.assert_not_called()
        self.assertFalse((self.output / "agenix-portable.rb").exists())

    def test_prepare_hashes_actual_download_and_sets_ready(self):
        release = {"draft": False, "prerelease": False, "tag_name": "v1.2.0"}
        output_file = self.output / "outputs"
        with patch.object(homebrew, "api", return_value=release), \
                patch.object(homebrew.urllib.request, "urlopen", return_value=io.BytesIO(b"archive")), \
                patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}):
            homebrew.prepare("v1.2.0", self.output)
        prepared = json.loads((self.output / "release.json").read_text())
        self.assertEqual(prepared["sha256"], homebrew.hashlib.sha256(b"archive").hexdigest())
        self.assertEqual(output_file.read_text(), "ready=true\n")


if __name__ == "__main__":
    unittest.main()
