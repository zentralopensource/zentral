import json
from unittest.mock import patch, Mock
from django.core import mail
from django.test import TestCase
from django.utils.crypto import get_random_string
from accounts.models import User
from accounts.password_reset import (get_password_reset_handler,
                                     EmailPasswordResetHandler,
                                     AWSSQSPasswordResetHandler,
                                     GCPPubSubPasswordResetHandler)
from zentral.core.exceptions import ImproperlyConfigured
from zentral.conf.config import ConfigDict


class PasswordResetTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(get_random_string(12),
                                            "{}@zentral.io".format(get_random_string(12)),
                                            get_random_string(12))

    @patch("accounts.password_reset.settings.get")
    def test_get_default_backend_handler(self, settings_get):
        settings_get.return_value = {}
        self.assertIsInstance(get_password_reset_handler(), EmailPasswordResetHandler)

    @patch("accounts.password_reset.settings.get")
    def test_get_email_password_reset_handler(self, settings_get):
        settings_get.return_value = {"backend": "accounts.password_reset.EmailPasswordResetHandler"}
        self.assertIsInstance(get_password_reset_handler(), EmailPasswordResetHandler)

    @patch("accounts.password_reset.settings.get")
    def test_get_email_password_reset_handler_default_context_not_a_dict(self, settings_get):
        settings_get.return_value = {"backend": "accounts.password_reset.EmailPasswordResetHandler",
                                     "default_context": 123}
        with self.assertRaises(ImproperlyConfigured) as cm:
            get_password_reset_handler()
        self.assertEqual(cm.exception.args[0], "Default context is not a dict")

    @patch("accounts.password_reset.settings.get")
    def test_get_email_password_reset_handler_default_context_not_json_serializable(self, settings_get):
        settings_get.return_value = {"backend": "accounts.password_reset.EmailPasswordResetHandler",
                                     "default_context": {"y": object()}}
        with self.assertRaises(ImproperlyConfigured) as cm:
            get_password_reset_handler()
        self.assertEqual(cm.exception.args[0], "Default context is not JSON serializable")

    def test_email_send_password_reset(self):
        handler = EmailPasswordResetHandler({})
        handler.send_password_reset(self.user)
        self.assertEqual(len(mail.outbox), 1)
        email = mail.outbox[0]
        self.assertEqual(email.subject, "Password reset for Zentral")
        self.assertIn(f"Your username, just in case: {self.user.username}", email.body)

    def test_email_send_invitation(self):
        handler = EmailPasswordResetHandler({})
        handler.send_password_reset(self.user, invitation=True)
        self.assertEqual(len(mail.outbox), 1)
        email = mail.outbox[0]
        self.assertEqual(email.subject, "Invitation to Zentral")
        self.assertIn(f"Your username: {self.user.username}", email.body)

    @patch("accounts.password_reset.settings.get")
    def test_get_aws_sqs_password_reset_handler(self, settings_get):
        settings_get.return_value = {
            "backend": "accounts.password_reset.AWSSQSPasswordResetHandler",
            "queue_url": "https://sqs.eu-central-1.amazonaws.com/000000000000/PasswordReset"
        }
        handler = get_password_reset_handler()
        self.assertIsInstance(handler, AWSSQSPasswordResetHandler)
        self.assertEqual(handler.queue_url, "https://sqs.eu-central-1.amazonaws.com/000000000000/PasswordReset")
        self.assertEqual(handler.region_name, "eu-central-1")

    @patch("boto3.client")
    def test_aws_sqs_send_password_reset(self, bc):
        client = Mock()
        bc.return_value = client
        handler = AWSSQSPasswordResetHandler(
            {"queue_url": "https://sqs.eu-central-1.amazonaws.com/000000000000/PasswordReset",
             "default_context": ConfigDict({"fqdn": "yolo",  "un": 1})}
        )
        handler.send_password_reset(self.user)
        self.assertEqual(len(client.send_message.call_args_list), 1)
        kwargs = client.send_message.call_args_list[0][1]
        self.assertEqual(kwargs["QueueUrl"], "https://sqs.eu-central-1.amazonaws.com/000000000000/PasswordReset")
        json_payload = kwargs["MessageBody"]
        payload = json.loads(json_payload)
        reset_url = payload.pop("reset_url")
        self.assertEqual(
            payload,
            {"email": self.user.email,
             "username": self.user.username,
             "fqdn": "zentral",
             "invitation": False,
             "un": 1}
        )
        self.assertTrue(reset_url.startswith("https://"))

    @patch("accounts.password_reset.settings.get")
    def test_get_gcp_pub_sub_password_reset_handler(self, settings_get):
        settings_get.return_value = {
            "backend": "accounts.password_reset.GCPPubSubPasswordResetHandler",
            "topic": "projects/the-project/topics/password-reset",
        }
        handler = get_password_reset_handler()
        self.assertIsInstance(handler, GCPPubSubPasswordResetHandler)
        self.assertEqual(handler.topic, "projects/the-project/topics/password-reset")

    @patch("google.cloud.pubsub_v1.PublisherClient")
    def test_gcp_pub_sub_send_password_reset(self, pc):
        client = Mock()
        pc.return_value = client
        handler = GCPPubSubPasswordResetHandler({"topic": "yolo"})
        with self.assertLogs("zentral.accounts.password_reset", level="INFO") as cm:
            handler.send_password_reset(self.user)
        self.assertEqual(len(client.publish.call_args_list), 1)
        topic, json_payload = client.publish.call_args_list[0][0]
        self.assertEqual(topic, "yolo")
        payload = json.loads(json_payload)
        reset_url = payload.pop("reset_url")
        self.assertEqual(
            payload,
            {"email": self.user.email,
             "username": self.user.username,
             "fqdn": "zentral",
             "invitation": False}
        )
        self.assertTrue(reset_url.startswith("https://"))
        # the handler waits for the message to be sent
        client.publish.return_value.result.assert_called_once_with(timeout=10)
        self.assertEqual(
            cm.output,
            [f"INFO:zentral.accounts.password_reset:GCPPubSubPasswordResetHandler: "
             f"password reset sent to user {self.user.pk}"]
        )

    @patch("google.cloud.pubsub_v1.PublisherClient")
    def test_gcp_pub_sub_send_invitation_publish_error(self, pc):
        client = Mock()
        client.publish.return_value.result.side_effect = Exception("permission denied")
        pc.return_value = client
        handler = GCPPubSubPasswordResetHandler({"topic": "yolo"})
        with self.assertLogs("zentral.accounts.password_reset", level="INFO") as cm:
            handler.send_password_reset(self.user, invitation=True)
        self.assertEqual(len(client.publish.call_args_list), 1)
        client.publish.return_value.result.assert_called_once_with(timeout=10)
        self.assertEqual(len(cm.records), 1)
        record = cm.records[0]
        self.assertEqual(record.levelname, "ERROR")
        self.assertEqual(
            record.getMessage(),
            f"GCPPubSubPasswordResetHandler: could not send invitation to user {self.user.pk}"
        )
        self.assertEqual(str(record.exc_info[1]), "permission denied")
