import os
import unittest

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
import app as app_module


class CoolMasterAppTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()

    def test_status_endpoint(self):
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")

    def test_register_target(self):
        response = self.client.post(
            "/targets",
            data={
                "name": "CoolMaster Lab",
                "url": "https://coolmaster.local",
                "permitted_ports": "443",
                "authorization_ref": "Instructor approval",
                "module_boundaries": "Booking and inventory",
            },
        )
        self.assertEqual(response.status_code, 302)

    def test_redaction(self):
        value = app_module.redact("password=secret test@example.com 09123456789")
        self.assertIn("[REDACTED_CREDENTIAL]", value)
        self.assertIn("[REDACTED_EMAIL]", value)
        self.assertIn("[REDACTED_PHONE]", value)

    def test_ai_draft_is_advisory(self):
        response = self.client.post(
            "/ai/draft",
            json={"title": "Missing security header", "evidence": "X-XSS absent", "category": "Security Configuration"},
        )
        self.assertIn("human assessor", response.get_json()["disclaimer"])


if __name__ == "__main__":
    unittest.main()
