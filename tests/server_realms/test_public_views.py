import base64
import os
import re
import shutil
import tempfile
import zlib
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.contrib.sessions.middleware import SessionMiddleware
from django.core.exceptions import PermissionDenied
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils.crypto import get_random_string
from realms.backends.saml import SAMLRealmBackend, public_views
from realms.models import Realm, RealmAuthenticationSession
from saml2 import BINDING_HTTP_POST
from saml2.client import Saml2Client
from saml2.response import AuthnResponse
from saml2.sigver import CryptoBackendXmlSec1, get_xmlsec_binary

from zentral.utils.time import naive_utcfromtimestamp, parse_naive_datetime

from .utils import SAML2_IDP_METADATA_TEST_STRING, force_realm_user


SAML_RESPONSE_TEMPLATE = (
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1">{}</samlp:Response>'
)
SAML_ASSERTION_XML = '<saml:Assertion ID="_2"/>'
SAML_RESPONSE_XML = SAML_RESPONSE_TEMPLATE.format(SAML_ASSERTION_XML).encode("utf-8")
# the deflated value is a small fraction of the inflated size, under the request body limits of the tests
LARGE_SAML_RESPONSE_XML = SAML_RESPONSE_TEMPLATE.format(SAML_ASSERTION_XML + " " * 4096).encode("utf-8")

IDP_ENTITY_ID = "https://idp.example.com/metadata"

IDP_METADATA_TEMPLATE = """<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                            Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"""

SIGNATURE_TEMPLATE = (
    '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    "<ds:SignedInfo>"
    '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
    '<ds:Reference URI="#{assertion_id}">'
    "<ds:Transforms>"
    '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
    '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    "</ds:Transforms>"
    '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
    "<ds:DigestValue/>"
    "</ds:Reference>"
    "</ds:SignedInfo>"
    "<ds:SignatureValue/>"
    "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
    "</ds:Signature>"
)

ASSERTION_TEMPLATE = (
    '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
    'ID="{assertion_id}" Version="2.0" IssueInstant="{now}">'
    "<saml:Issuer>{issuer}</saml:Issuer>"
    "{signature}"
    "<saml:Subject>"
    '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{username}</saml:NameID>'
    '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
    '<saml:SubjectConfirmationData InResponseTo="{request_id}" NotOnOrAfter="{later}" Recipient="{acs_url}"/>'
    "</saml:SubjectConfirmation>"
    "</saml:Subject>"
    '<saml:Conditions NotBefore="{before}" NotOnOrAfter="{later}">'
    "<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
    "</saml:Conditions>"
    '<saml:AuthnStatement AuthnInstant="{now}" SessionIndex="{assertion_id}" SessionNotOnOrAfter="{later}">'
    "<saml:AuthnContext>"
    "<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    "</saml:AuthnContextClassRef>"
    "</saml:AuthnContext>"
    "</saml:AuthnStatement>"
    "<saml:AttributeStatement>"
    '<saml:Attribute Name="username"><saml:AttributeValue>{username}</saml:AttributeValue></saml:Attribute>'
    "</saml:AttributeStatement>"
    "</saml:Assertion>"
)

SIGNED_RESPONSE_TEMPLATE = (
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
    'ID="{response_id}" Version="2.0" IssueInstant="{now}" Destination="{acs_url}" InResponseTo="{request_id}">'
    "<saml:Issuer>{issuer}</saml:Issuer>"
    "{extensions}"
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
    "{assertions}"
    "</samlp:Response>"
)


def saml_datetime(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_saml_id():
    return "id-" + get_random_string(32)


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
        mock_assertion.id = "_2"
        mock_assertion.issuer.text = " https://idp.example.com/metadata "
        mock_assertion.subject = MagicMock()
        mock_assertion.subject.subject_confirmation = [mock_subject_confirmation_data]

        mock_response.assertion = mock_assertion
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

    def _run_acs_with_nooa(self, not_on_or_after=None, saml_response=None, change_authn_response=None):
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
        if change_authn_response is not None:
            change_authn_response(mock_authn_response)
        mock_saml2_client = MagicMock()
        mock_saml2_client.parse_authn_request_response.return_value = mock_authn_response

        if saml_response is None:
            saml_response = encode(SAML_RESPONSE_XML)
        response = self.post_acs({'SAMLResponse': saml_response, 'RelayState': ras.pk}, mock_saml2_client)

        self.assertEqual(302, response.status_code)
        mock_saml2_client.parse_authn_request_response.assert_called_once_with(saml_response, BINDING_HTTP_POST)
        ras.refresh_from_db()
        self.assertEqual(ras.user.claims["issuer"], "https://idp.example.com/metadata")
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

    def test_saml_acs_not_a_response(self):
        self.assert_refused(
            {"SAMLResponse": encode(b'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_2"/>')},
            "SAML response root element is not a Response",
            "SAML response root element is not a Response",
        )

    def test_saml_acs_encrypted_assertion(self):
        xml = SAML_RESPONSE_TEMPLATE.format(
            SAML_ASSERTION_XML + f"<saml:EncryptedAssertion>{SAML_ASSERTION_XML.replace('_2', '_3')}"
            "</saml:EncryptedAssertion>"
        )
        self.assert_refused(
            {"SAMLResponse": encode(xml.encode("utf-8"))},
            "Encrypted assertion in SAML response",
            "Encrypted assertion in SAML response",
        )

    def test_saml_acs_no_assertion(self):
        self.assert_refused(
            {"SAMLResponse": encode(SAML_RESPONSE_TEMPLATE.format("").encode("utf-8"))},
            "SAML response without a single assertion child",
            "SAML response without a single assertion child",
        )

    def test_saml_acs_two_assertions(self):
        xml = SAML_RESPONSE_TEMPLATE.format(SAML_ASSERTION_XML + SAML_ASSERTION_XML.replace("_2", "_3"))
        self.assert_refused(
            {"SAMLResponse": encode(xml.encode("utf-8"))},
            "SAML response without a single assertion child",
            "SAML response without a single assertion child",
        )

    def test_saml_acs_nested_assertion(self):
        xml = SAML_RESPONSE_TEMPLATE.format(f"<samlp:Extensions>{SAML_ASSERTION_XML}</samlp:Extensions>")
        self.assert_refused(
            {"SAMLResponse": encode(xml.encode("utf-8"))},
            "SAML response without a single assertion child",
            "SAML response without a single assertion child",
        )

    def test_saml_acs_assertion_without_id(self):
        self.assert_refused(
            {"SAMLResponse": encode(SAML_RESPONSE_TEMPLATE.format("<saml:Assertion/>").encode("utf-8"))},
            "SAML assertion without a unique ID",
            "SAML assertion without a unique ID",
        )

    def test_saml_acs_assertion_id_on_the_response(self):
        xml = SAML_RESPONSE_TEMPLATE.format(SAML_ASSERTION_XML.replace("_2", "_1"))
        self.assert_refused(
            {"SAMLResponse": encode(xml.encode("utf-8"))},
            "SAML assertion without a unique ID",
            "SAML assertion without a unique ID",
        )

    def test_saml_acs_assertion_id_as_xml_id(self):
        xml = SAML_RESPONSE_TEMPLATE.format('<samlp:Extensions xml:id="_2"/>' + SAML_ASSERTION_XML)
        self.assert_refused(
            {"SAMLResponse": encode(xml.encode("utf-8"))},
            "SAML assertion without a unique ID",
            "SAML assertion without a unique ID",
        )

    def assert_parsed_assertion_refused(self, change_authn_response, log_message):
        with self.assertLogs("zentral.realms.backends.saml.views", level="ERROR") as cm:
            with self.assertRaises(PermissionDenied) as ctx:
                self._run_acs_with_nooa(change_authn_response=change_authn_response)
        self.assertEqual(str(ctx.exception), "Invalid SAML assertion")
        self.assertEqual(cm.output, [f"ERROR:zentral.realms.backends.saml.views:{log_message}"])

    def test_saml_acs_parsed_assertion_not_the_checked_one(self):
        self.assert_parsed_assertion_refused(
            lambda r: setattr(r.assertion, "id", "_3"),
            "The parsed SAML assertion is not the signed assertion",
        )

    def test_saml_acs_two_parsed_assertions(self):
        self.assert_parsed_assertion_refused(
            lambda r: r.assertions.append(MagicMock(id="_2")),
            "The parsed SAML assertion is not the signed assertion",
        )

    def test_saml_acs_parsed_assertion_not_in_the_assertions(self):
        self.assert_parsed_assertion_refused(
            lambda r: setattr(r, "assertions", [MagicMock(id="_2")]),
            "The parsed SAML assertion is not the signed assertion",
        )

    def test_saml_acs_parsed_assertion_without_signature(self):
        self.assert_parsed_assertion_refused(
            lambda r: setattr(r.assertion, "signature", None),
            "The parsed SAML assertion is not the signed assertion",
        )

    def test_saml_acs_parsed_assertion_without_issuer(self):
        self.assert_parsed_assertion_refused(
            lambda r: setattr(r.assertion, "issuer", None),
            "SAML assertion without issuer",
        )

    def test_saml_acs_parsed_assertion_without_issuer_text(self):
        for text in (None, "", " \n "):
            with self.subTest(text=text):
                self.assert_parsed_assertion_refused(
                    lambda r: setattr(r.assertion.issuer, "text", text),
                    "SAML assertion without issuer",
                )


class SamlSignedResponseTestCase(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        tmp_dir = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, tmp_dir)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.idp_key_file = os.path.join(tmp_dir, "idp.key")
        with open(cls.idp_key_file, "wb") as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Zentral test IdP")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        cls.idp_cert = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
        cls.crypto = CryptoBackendXmlSec1(get_xmlsec_binary())
        cls.saml_realm = Realm.objects.create(
            name=get_random_string(12),
            backend="saml",
            username_claim="username",
            config={"idp_metadata": IDP_METADATA_TEMPLATE.format(entity_id=IDP_ENTITY_ID, cert=cls.idp_cert)},
            enabled_for_login=True,
            user_portal=True,
        )

    # utils

    def force_ras(self):
        request_id = new_saml_id()
        ras = RealmAuthenticationSession.objects.create(
            realm=self.saml_realm,
            callback="realms.utils.test_callback",
            backend_state={"request_id": request_id},
        )
        return ras, request_id

    def build_assertion(self, request_id, username, assertion_id=None, signature=None, sign=True):
        if assertion_id is None:
            assertion_id = new_saml_id()
        if signature is None and sign:
            signature = SIGNATURE_TEMPLATE.format(assertion_id=assertion_id, cert=self.idp_cert)
            sign_template = True
        else:
            sign_template = False
        now = datetime.now(timezone.utc)
        backend_instance = self.saml_realm.backend_instance
        assertion = ASSERTION_TEMPLATE.format(
            assertion_id=assertion_id,
            issuer=IDP_ENTITY_ID,
            signature=signature or "",
            username=username,
            request_id=request_id,
            acs_url=backend_instance.acs_url(),
            audience=backend_instance.entity_id(),
            now=saml_datetime(now),
            before=saml_datetime(now - timedelta(minutes=5)),
            later=saml_datetime(now + timedelta(minutes=5)),
        )
        if sign_template:
            assertion = self.crypto.sign_statement(
                assertion,
                "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
                self.idp_key_file,
                assertion_id,
            )
            assertion = re.sub(r"^<\?xml[^>]*\?>\s*", "", assertion)
        return assertion

    def build_response(self, request_id, assertions, extensions="", issuer=IDP_ENTITY_ID):
        return SIGNED_RESPONSE_TEMPLATE.format(
            response_id=new_saml_id(),
            now=saml_datetime(datetime.now(timezone.utc)),
            acs_url=self.saml_realm.backend_instance.acs_url(),
            request_id=request_id,
            issuer=issuer,
            extensions=extensions,
            assertions="".join(assertions),
        )

    def post_response(self, response_xml, relay_state):
        return self.client.post(
            self.saml_realm.backend_instance.acs_url(),
            {"SAMLResponse": base64.b64encode(response_xml.encode("utf-8")).decode("ascii"),
             "RelayState": relay_state},
        )

    def assertRefused(self, response, ras):
        self.assertEqual(response.status_code, 403)
        ras.refresh_from_db()
        self.assertIsNone(ras.user)

    # signed assertions

    def test_signed_assertion(self):
        ras, request_id = self.force_ras()
        username = get_random_string(12)
        response = self.post_response(
            self.build_response(request_id, [self.build_assertion(request_id, username)]),
            ras.pk,
        )
        ras.refresh_from_db()
        self.assertRedirects(
            response,
            reverse("realms:authentication_session", args=(self.saml_realm.pk, ras.pk)),
            fetch_redirect_response=False,
        )
        self.assertEqual(ras.user.username, username)
        self.assertEqual(ras.user.claims["issuer"], IDP_ENTITY_ID)
        self.assertIsNotNone(ras.expires_at)

    def test_signed_assertion_unsigned_response_issuer(self):
        ras, request_id = self.force_ras()
        response = self.post_response(
            self.build_response(
                request_id,
                [self.build_assertion(request_id, get_random_string(12))],
                issuer="https://attacker.example.com/metadata",
            ),
            ras.pk,
        )
        self.assertEqual(response.status_code, 302)
        ras.refresh_from_db()
        self.assertEqual(ras.user.claims["issuer"], IDP_ENTITY_ID)

    def test_unsigned_assertion(self):
        ras, request_id = self.force_ras()
        with self.assertLogs("saml2", level="ERROR") as cm:
            response = self.post_response(
                self.build_response(request_id, [self.build_assertion(request_id, "honest", sign=False)]),
                ras.pk,
            )
        self.assertRefused(response, ras)
        self.assertEqual(cm.output, [
            "ERROR:saml2.entity:Signature Error: Signature missing for assertion",
            "ERROR:saml2.client_base:XML parse error: Signature missing for assertion",
        ])

    def test_tampered_assertion(self):
        ras, request_id = self.force_ras()
        assertion = self.build_assertion(request_id, "honest")
        with self.assertLogs("saml2", level="ERROR") as cm:
            response = self.post_response(
                self.build_response(request_id, [assertion.replace("honest", "attacker")]),
                ras.pk,
            )
        self.assertRefused(response, ras)
        xmlsec1_output, check_sig_output, *other_output = cm.output
        self.assertIn("SignedInfo References (ok/all): 0/1", xmlsec1_output)
        self.assertTrue(check_sig_output.startswith("ERROR:saml2.sigver:check_sig: "))
        self.assertEqual(other_output, [
            "ERROR:saml2.response:The signature on the assertion cannot be verified.",
            "ERROR:saml2.entity:Signature Error: Failed to verify signature",
            "ERROR:saml2.client_base:XML parse error: Failed to verify signature",
        ])

    def test_signature_wrapping(self):
        ras, request_id = self.force_ras()
        assertion_id = new_saml_id()
        signed_assertion = self.build_assertion(request_id, "honest", assertion_id=assertion_id)
        forged_assertion = self.build_assertion(
            request_id, "attacker",
            assertion_id=assertion_id,
            signature=re.search(r"<ds:Signature.*</ds:Signature>", signed_assertion, re.DOTALL).group(0),
        )
        with (
            patch.object(Saml2Client, "parse_authn_request_response") as parse_authn_request_response,
            self.assertLogs("zentral.realms.backends.saml.views", level="WARNING") as cm,
        ):
            response = self.post_response(
                self.build_response(
                    request_id,
                    [forged_assertion],
                    extensions=f"<samlp:Extensions>{signed_assertion}</samlp:Extensions>",
                ),
                ras.pk,
            )
        self.assertRefused(response, ras)
        self.assertEqual(cm.output, ["WARNING:zentral.realms.backends.saml.views:"
                                     "SAML response without a single assertion child"])
        parse_authn_request_response.assert_not_called()
        self.assertFalse(self.saml_realm.realmuser_set.filter(username="attacker").exists())
