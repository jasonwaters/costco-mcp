"""Tests for Costco MCP /session and /session/status endpoints."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import bcrypt
from starlette.testclient import TestClient

import costco_mcp_server.auth as auth_mod
import costco_mcp_server.server as server_mod

SECRET = "costco-test-secret"
SECRET_HASH = bcrypt.hashpw(SECRET.encode("utf-8"), bcrypt.gensalt(rounds=4)).decode("utf-8")
AUTH_HEADERS = {"Authorization": f"Bearer {SECRET}"}


class TestCostcoSessionUpload(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self._patches = [
            patch.object(auth_mod, "BASE_DIR", self.base_dir),
            patch.object(auth_mod, "ACCOUNTS_DIR", self.base_dir / "accounts"),
            patch.object(auth_mod, "CONFIG_FILE", self.base_dir / "config.json"),
            patch.object(auth_mod, "LEGACY_AUTH_FILE", self.base_dir / "auth.json"),
            patch.dict(os.environ, {"PASSWORD_HASH": SECRET_HASH}),
        ]
        for p in self._patches:
            p.start()
        server_mod._apis.clear()
        self.client = TestClient(server_mod.mcp.streamable_http_app())

    def tearDown(self) -> None:
        server_mod._apis.clear()
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def test_rejects_missing_auth_header(self) -> None:
        res = self.client.post("/session", json={"refresh_token": "tok"})
        self.assertEqual(401, res.status_code)

    def test_rejects_wrong_bearer_token(self) -> None:
        res = self.client.post(
            "/session",
            headers={"Authorization": "Bearer wrong"},
            json={"refresh_token": "tok"},
        )
        self.assertEqual(401, res.status_code)

    def test_rejects_missing_refresh_token(self) -> None:
        res = self.client.post("/session", headers=AUTH_HEADERS, json={})
        self.assertEqual(400, res.status_code)

    def test_rejects_invalid_account_name(self) -> None:
        res = self.client.post(
            "/session",
            headers=AUTH_HEADERS,
            json={"account": "../bad", "refresh_token": "tok"},
        )
        self.assertEqual(400, res.status_code)

    def test_verifies_refresh_token_by_default_persists_rotated_tokens_and_evicts_cache(self) -> None:
        server_mod._apis["jason"] = MagicMock()

        with patch.object(
            auth_mod,
            "_refresh_tokens",
            return_value={"id_token": "fresh-id-token", "refresh_token": "rotated-rt"},
        ) as mock_refresh:
            res = self.client.post(
                "/session",
                headers=AUTH_HEADERS,
                json={"account": "jason", "refresh_token": "browser-rt"},
            )

        self.assertEqual(200, res.status_code, res.text)
        self.assertEqual({"account": "jason", "verified": True}, res.json())
        mock_refresh.assert_called_once_with("browser-rt")
        self.assertNotIn("jason", server_mod._apis)

        saved = json.loads((self.base_dir / "accounts" / "jason" / "auth.json").read_text())
        self.assertEqual("fresh-id-token", saved["id_token"])
        self.assertEqual("rotated-rt", saved["refresh_token"])

    def test_refuses_bad_refresh_token_with_422_and_preserves_existing_auth(self) -> None:
        auth = auth_mod.CostcoAuth("jason")
        auth.save_refresh_token("working-rt")
        auth_file = self.base_dir / "accounts" / "jason" / "auth.json"
        original = auth_file.read_text()

        with patch.object(auth_mod, "_refresh_tokens", side_effect=RuntimeError("400 invalid_grant")):
            res = self.client.post(
                "/session",
                headers=AUTH_HEADERS,
                json={"account": "jason", "refresh_token": "expired-rt"},
            )

        self.assertEqual(422, res.status_code, res.text)
        self.assertEqual(original, auth_file.read_text())

    def test_refuses_bad_refresh_token_without_creating_file_for_new_account(self) -> None:
        with patch.object(auth_mod, "_refresh_tokens", side_effect=RuntimeError("400 invalid_grant")):
            res = self.client.post(
                "/session",
                headers=AUTH_HEADERS,
                json={"account": "spouse", "refresh_token": "expired-rt"},
            )

        self.assertEqual(422, res.status_code, res.text)
        self.assertFalse((self.base_dir / "accounts" / "spouse" / "auth.json").exists())

    def test_verify_false_skips_costco_call_saves_token_and_evicts_cache(self) -> None:
        server_mod._apis["jason"] = MagicMock()

        with patch.object(auth_mod, "_refresh_tokens") as mock_refresh:
            res = self.client.post(
                "/session",
                headers=AUTH_HEADERS,
                json={"account": "jason", "refresh_token": "unverified-rt", "verify": False},
            )

        self.assertEqual(200, res.status_code, res.text)
        self.assertEqual({"account": "jason", "verified": False}, res.json())
        mock_refresh.assert_not_called()
        self.assertNotIn("jason", server_mod._apis)

        saved = json.loads((self.base_dir / "accounts" / "jason" / "auth.json").read_text())
        self.assertEqual("unverified-rt", saved["refresh_token"])

    def test_session_status_lists_saved_accounts(self) -> None:
        auth_mod.CostcoAuth("jason").save_refresh_token("rt")

        res_unauth = self.client.get("/session/status")
        res_ok = self.client.get("/session/status", headers=AUTH_HEADERS)

        self.assertEqual(401, res_unauth.status_code)
        self.assertEqual(200, res_ok.status_code)
        self.assertEqual({"accounts": [{"account": "jason"}]}, res_ok.json())


if __name__ == "__main__":
    unittest.main()
