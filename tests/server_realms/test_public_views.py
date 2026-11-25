
import base64
import zlib
from unittest.mock import MagicMock, patch

from django.contrib.sessions.middleware import SessionMiddleware
from django.core.exceptions import PermissionDenied
from django.test import RequestFactory, TestCase, override_settings
from django.utils.crypto import get_random_string
from realms.backends.saml import SAMLRealmBackend, public_views
from realms.models import Realm, RealmAuthenticationSession
from saml2 import BINDING_HTTP_POST
from saml2.response import AuthnResponse

from zentral.utils.time import naive_utcfromtimestamp, parse_naive_datetime

from .utils import SAML2_IDP_METADATA_TEST_STRING, force_realm_user


SAML_RESPONSE_XML = b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1"/>'
# the deflated value is a small fraction of the inflated size, under the request body limits of the tests
LARGE_SAML_RESPONSE_XML = SAML_RESPONSE_XML.replace(b"/>", b">" + b" " * 4096 + b"</samlp:Response>")


def encode(xml, deflate=False):
    if deflate:
        compressor = zlib.compressobj(wbits=-15)
        xml = compressor.compress(xml) + compressor.flush()
    return base64.b64encode(xml).decode("ascii")


class SamlPublicViewsTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.saml_realm = Realm.objects.create(
            name=get_random_string(12),
            backend="saml",
            username_claim="username",
            config={"idp_metadata": SAML2_IDP_METADATA_TEST_STRING},
            enabled_for_login=True,
            user_portal=True,
        )

    def create_mock_authn_response(self, request_id=None, realm_user=None, not_on_or_after=None):
        """Create a mock SAML2 AuthnResponse."""

        mock_response = MagicMock(spec=AuthnResponse)

        session_info = {
            'username': realm_user.username,
            'ava': {
                'username': realm_user.username,
                'email': [realm_user.email],
                'firstName': ['John'],
                'lastName': ['Doe'],
                'displayName': ['John Doe'],
            }
        }
        if not_on_or_after is not None:
            session_info['not_on_or_after'] = not_on_or_after
        mock_response.session_info.return_value = session_info

        mock_subject_confirmation_data = MagicMock()
        mock_subject_confirmation_data.subject_confirmation_data.in_response_to = request_id

        mock_assertion = MagicMock()
        mock_assertion.subject = MagicMock()
        mock_assertion.subject.subject_confirmation = [mock_subject_confirmation_data]

        mock_response.assertions = [mock_assertion]
        return mock_response

    def add_session(self, request):
        """Add session object to request by using SessionMiddleware."""
        middleware = SessionMiddleware(request)
        middleware.process_request(request)
        request.session.save()

    def post_acs(self, data, mock_saml2_client):
        with patch.object(SAMLRealmBackend, 'get_saml2_client', return_value=mock_saml2_client):
            view = public_views.AssertionConsumerServiceView()
            request = RequestFactory().post(self.saml_realm.backend_instance.acs_url(), data)
            self.add_session(request)
            return view.dispatch(request, uuid=self.saml_realm.uuid)

    def assert_refused(self, data, message, log_message, exc_info=False):
        mock_saml2_client = MagicMock()
        with self.assertLogs("zentral.realms.backends.saml.views", level="WARNING") as cm:
            with self.assertRaises(PermissionDenied) as ctx:
                self.post_acs(data, mock_saml2_client)
        self.assertEqual(str(ctx.exception), message)
        self.assertEqual(len(cm.records), 1)
        record = cm.records[0]
        self.assertEqual(record.levelname, "WARNING")
        self.assertEqual(record.getMessage(), log_message)
        self.assertEqual(record.exc_info is not None, exc_info)
        mock_saml2_client.parse_authn_request_response.assert_not_called()

    def _run_acs_with_nooa(self, not_on_or_after=None, saml_response=None):
        """Drive AssertionConsumerServiceView.post once and return the refreshed RealmAuthenticationSession."""
        request_id = get_random_string(12)
        _, realm_user = force_realm_user(realm=self.saml_realm)
        ras = RealmAuthenticationSession.objects.create(
            realm=self.saml_realm,
            callback="realms.up_views.login_callback",
            backend_state={'request_id': request_id},
        )
        mock_authn_response = self.create_mock_authn_response(
            request_id=request_id,
            realm_user=realm_user,
            not_on_or_after=not_on_or_after,
        )
        mock_saml2_client = MagicMock()
        mock_saml2_client.parse_authn_request_response.return_value = mock_authn_response

        if saml_response is None:
            saml_response = encode(SAML_RESPONSE_XML)
        response = self.post_acs({'SAMLResponse': saml_response, 'RelayState': ras.pk}, mock_saml2_client)

        self.assertEqual(302, response.status_code)
        mock_saml2_client.parse_authn_request_response.assert_called_once_with(saml_response, BINDING_HTTP_POST)
        ras.refresh_from_db()
        return ras

    def test_saml_acs_expires_at_int(self):
        ts = 1_780_000_000  # 2026-05-28 ~16:26:40 UTC
        ras = self._run_acs_with_nooa(ts)
        self.assertEqual(ras.expires_at, naive_utcfromtimestamp(ts))

    def test_saml_acs_expires_at_str(self):
        nooa = '2026-05-01T12:34:56Z'
        ras = self._run_acs_with_nooa(nooa)
        self.assertEqual(ras.expires_at, parse_naive_datetime(nooa))

    def test_saml_acs_expires_at_invalid(self):
        # Unparseable string: the view should swallow the parser error and leave expires_at unset.
        ras = self._run_acs_with_nooa('2026-05-01-yolodate')
        self.assertIsNone(ras.expires_at)

    def test_saml_acs_deflated_response(self):
        ras = self._run_acs_with_nooa(saml_response=encode(SAML_RESPONSE_XML, deflate=True))
        self.assertIsNotNone(ras.user)

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=len(LARGE_SAML_RESPONSE_XML))
    def test_saml_acs_deflated_response_max_size(self):
        ras = self._run_acs_with_nooa(saml_response=encode(LARGE_SAML_RESPONSE_XML, deflate=True))
        self.assertIsNotNone(ras.user)

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=None)
    def test_saml_acs_deflated_response_no_max_size(self):
        ras = self._run_acs_with_nooa(saml_response=encode(SAML_RESPONSE_XML, deflate=True))
        self.assertIsNotNone(ras.user)

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=len(LARGE_SAML_RESPONSE_XML) - 1)
    def test_saml_acs_deflated_response_too_large(self):
        self.assert_refused(
            {"SAMLResponse": encode(LARGE_SAML_RESPONSE_XML, deflate=True)},
            "SAML response too large",
            "SAML response too large",
        )

    def test_saml_acs_truncated_deflated_response(self):
        # like pysaml2, a stream that does not end is not inflated, and the bytes are parsed as they are
        compressor = zlib.compressobj(wbits=-15)
        data = compressor.compress(SAML_RESPONSE_XML) + compressor.flush()
        self.assert_refused(
            {"SAMLResponse": base64.b64encode(data[:-1]).decode("ascii")},
            "Malformed SAML response",
            "Malformed SAML response",
            exc_info=True,
        )

    def test_saml_acs_missing_response(self):
        self.assert_refused({"RelayState": "yolo"}, "Missing SAML response", "Missing SAML response")

    def test_saml_acs_empty_response(self):
        self.assert_refused({"SAMLResponse": ""}, "Missing SAML response", "Missing SAML response")

    def test_saml_acs_doctype_attlist(self):
        xml = b'<!DOCTYPE samlp:Response [<!ATTLIST samlp:Response ID ID #IMPLIED>]>' + SAML_RESPONSE_XML
        self.assert_refused(
            {"SAMLResponse": encode(xml)},
            "DOCTYPE not allowed in SAML response",
            "SAML response with a DOCTYPE",
        )

    def test_saml_acs_doctype_entity(self):
        xml = (b'<!DOCTYPE samlp:Response [<!ENTITY e "yolo">]>'
               b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="&e;"/>')
        self.assert_refused(
            {"SAMLResponse": encode(xml)},
            "DOCTYPE not allowed in SAML response",
            "SAML response with a DOCTYPE",
        )

    def test_saml_acs_deflated_doctype(self):
        xml = b'<!DOCTYPE samlp:Response [<!ATTLIST samlp:Response ID ID #IMPLIED>]>' + SAML_RESPONSE_XML
        self.assert_refused(
            {"SAMLResponse": encode(xml, deflate=True)},
            "DOCTYPE not allowed in SAML response",
            "SAML response with a DOCTYPE",
        )

    def test_saml_acs_not_base64(self):
        self.assert_refused(
            {"SAMLResponse": "yolo!"},
            "Malformed SAML response",
            "Malformed SAML response",
            exc_info=True,
        )

    def test_saml_acs_not_xml(self):
        self.assert_refused(
            {"SAMLResponse": encode(b"yolo")},
            "Malformed SAML response",
            "Malformed SAML response",
            exc_info=True,
        )
