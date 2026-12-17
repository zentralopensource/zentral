from urllib.parse import urlencode

from django.test import Client, TestCase
from django.urls import reverse
from django.utils.crypto import get_random_string

from accounts.models import User


class CSRFFailureTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user("godzilla", "godzilla@zentral.io", get_random_string(12))

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)

    def post_with_stale_token(self, **headers):
        self.client.cookies["csrftoken"] = get_random_string(32)
        return self.client.post(reverse("base:index"), {"csrfmiddlewaretoken": get_random_string(32)}, headers=headers)

    def test_stale_token_same_host_referer(self):
        self.client.force_login(self.user)
        with self.assertLogs("django.security.csrf", "WARNING") as cm:
            response = self.post_with_stale_token(referer="http://testserver/inventory/")
        self.assertEqual(response.status_code, 403)
        self.assertTemplateUsed(response, "csrf_failure.html")
        self.assertContains(response, "Page out of date", status_code=403)
        self.assertContains(response, '<a class="btn btn-primary" href="http://testserver/inventory/">'
                                      'Reload the page</a>', status_code=403)
        self.assertEqual(len(cm.output), 1)
        self.assertIn("CSRF token from POST incorrect.", cm.output[0])

    def test_no_csrf_cookie_no_referer(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("base:index"), {"csrfmiddlewaretoken": get_random_string(32)})
        self.assertTemplateUsed(response, "csrf_failure.html")
        self.assertContains(response, '<a class="btn btn-primary" href="/">Go to the home page</a>', status_code=403)

    def test_stale_token_foreign_referer(self):
        self.client.force_login(self.user)
        response = self.post_with_stale_token(referer="https://evil.example.com/inventory/")
        self.assertTemplateUsed(response, "csrf_failure.html")
        self.assertNotContains(response, "evil.example.com", status_code=403)
        self.assertContains(response, '<a class="btn btn-primary" href="/">Go to the home page</a>', status_code=403)

    def test_stale_token_anonymous(self):
        response = self.post_with_stale_token(referer="http://testserver/inventory/")
        self.assertTemplateUsed(response, "csrf_failure.html")
        login_url = "{}?{}".format(reverse("login"), urlencode({"next": "http://testserver/inventory/"}))
        self.assertEqual(response.context["next_url"], login_url)
        self.assertContains(response, ">Log in</a>", status_code=403)

    def test_bad_origin(self):
        self.client.force_login(self.user)
        response = self.post_with_stale_token(origin="https://evil.example.com")
        self.assertEqual(response.status_code, 403)
        self.assertTemplateUsed(response, "403.html")
        self.assertTemplateNotUsed(response, "csrf_failure.html")
        self.assertNotContains(response, "Page out of date", status_code=403)
