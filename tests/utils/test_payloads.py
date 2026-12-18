from unittest.mock import patch
from django.test import SimpleTestCase
from zentral.utils.payloads import get_payload_identifier


class PayloadIdentifierTestCase(SimpleTestCase):
    @patch("zentral.utils.payloads.settings", {"api": {"fqdn": "mdm.example.test"}})
    def test_payload_identifier(self):
        self.assertEqual(get_payload_identifier("mdm", 1), "test.example.mdm.mdm.1")

    @patch("zentral.utils.payloads.settings", {"api": {"fqdn": "mdm.example.test:8443"}})
    def test_payload_identifier_fqdn_with_port(self):
        self.assertEqual(get_payload_identifier("mdm"), "test.example.mdm.mdm")
