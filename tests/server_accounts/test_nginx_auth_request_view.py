from unittest.mock import patch

from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from django.utils.crypto import get_random_string
from accounts.models import User
from zentral.conf import settings
from zentral.conf.extra_links import get_user_extra_links, is_user_authorized_for_extra_links


class NginxAuthRequestViewTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.pwd = "yo"
        cls.user = User.objects.create_user("yo", "yo@zentral.io", cls.pwd)
        cls.group = Group.objects.create(name=get_random_string(12))
        cls.user.groups.set([cls.group])
        cls.superuser = User.objects.create_user("su", "su@zentral.io", cls.pwd, is_superuser=True)
        cls.group2 = Group.objects.create(name=get_random_string(12))
        cls.char_group = Group.objects.create(name=get_random_string(1))
        # force the extra links we need for this test
        cls.extra_links = [
            # external link
            {"anchor_text": "_ELTEST1_",
             "url": "https://eltest1.example.com",
             "authorized_groups": [cls.group.name]},
            # proxied resource for the group members
            {"anchor_text": "_ELTEST2_",
             "url": "/eltest2/un/",
             "authorized_groups": [cls.group.name]},
            # proxied resource without authorized groups, for the superusers
            {"anchor_text": "_ELTEST3_",
             "url": "/eltest3/un/deux/"},
            # proxied resource for the group2 members
            {"anchor_text": "_ELTEST4_",
             "url": "/eltest4/un/deux/trois",
             "authorized_groups": [cls.group2.name]},
            # proxied resource for the group members, sharing its first path element with the group2 one
            {"anchor_text": "_ELTEST5_",
             "url": "/eltest4/cinq/",
             "authorized_groups": [cls.group.name]},
            # link without URL
            {"anchor_text": "_ELTEST6_",
             "authorized_groups": [cls.group.name]},
            # proxied resource with empty authorized groups, for the superusers
            {"anchor_text": "_ELTEST7_",
             "url": "/eltest7/",
             "authorized_groups": []},
            # proxied resource for the group members, with a query on its first path element
            {"anchor_text": "_ELTEST8_",
             "url": "/eltest8?orgId=1",
             "authorized_groups": [cls.group.name]},
            # proxied resource with a string as authorized groups, for the superusers
            {"anchor_text": "_ELTEST9_",
             "url": "/eltest9/",
             "authorized_groups": cls.char_group.name + cls.group.name},
            # proxied resource for the group members, with "_" and "-" in its first path element
            {"anchor_text": "_ELTEST10_",
             "url": "/el_test-10/dix/?orgId=1",
             "authorized_groups": [cls.group.name]},
            # relative URLs that nginx would change, never shown
            {"anchor_text": "_ELTEST11_",
             "url": "/eltest.11/",
             "authorized_groups": [cls.group.name]},
            {"anchor_text": "_ELTEST12_",
             "url": "eltest12/",
             "authorized_groups": [cls.group.name]},
            {"anchor_text": "_ELTEST13_",
             "url": "//[eltest13/",
             "authorized_groups": [cls.group.name]},
        ]
        cls.enterClassContext(patch.dict(settings._collection, {"extra_links": cls.extra_links}))

    # utility method

    def _make_request(self, original_uri, logged_in=False, superuser=False, **headers):
        if logged_in:
            self.client.force_login(self.superuser if superuser else self.user)
        kwargs = {}
        if original_uri is not None:
            kwargs["HTTP_X_ORIGINAL_URI"] = original_uri
        kwargs.update(headers)
        return self.client.get(reverse("accounts:nginx_auth_request"), **kwargs)

    # tests

    def test_not_extra_link_not_logged_in_401(self):
        response = self._make_request("/godzilla")
        self.assertEqual(response.status_code, 401)

    def test_not_extra_link_not_logged_in_ajax_403(self):
        response = self._make_request("/godzilla", HTTP_X_REQUESTED_WITH="Godzilla")
        self.assertEqual(response.status_code, 401)
        response = self._make_request("/godzilla", HTTP_X_REQUESTED_WITH="XMLHttpRequest")
        self.assertEqual(response.status_code, 403)

    def test_not_extra_link_not_logged_in_accept_json_403(self):
        response = self._make_request("/godzilla", HTTP_ACCEPT="text/html")
        self.assertEqual(response.status_code, 401)
        response = self._make_request("/godzilla", HTTP_ACCEPT="application/json;text/html")
        self.assertEqual(response.status_code, 403)

    def _assert_unknown_path_403(self, original_uri, superuser=False):
        with self.assertLogs("zentral.accounts.views.auth", level="WARNING") as cm:
            response = self._make_request(original_uri, logged_in=True, superuser=superuser)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(cm.output, [f"WARNING:zentral.accounts.views.auth:"
                                     f"Nginx auth request for an unknown path: {original_uri!r}"])

    def test_not_extra_link_logged_in_403(self):
        self._assert_unknown_path_403("/godzilla")

    def test_not_extra_link_superuser_403(self):
        self._assert_unknown_path_403("/godzilla", superuser=True)

    def test_no_original_uri_logged_in_403(self):
        self._assert_unknown_path_403(None)

    def test_root_original_uri_logged_in_403(self):
        self._assert_unknown_path_403("/")

    def test_absolute_extra_link_logged_in_403(self):
        self._assert_unknown_path_403("/eltest1.example.com")

    def test_encoded_restricted_extra_link_logged_in_403(self):
        for original_uri in ("/%2Feltest4/un/deux/trois",
                             "/%65ltest4/un/deux/trois",
                             "/./eltest4/un/deux/trois",
                             "/godzilla/../eltest4/un/deux/trois"):
            with self.subTest(original_uri=original_uri):
                self._assert_unknown_path_403(original_uri)

    def test_original_uri_outside_allowlist_logged_in_403(self):
        for original_uri in ("https://zentral/eltest2/un/",
                             "//eltest2/un/",
                             "//[eltest2/un/",
                             "?/eltest2/un/",
                             "eltest2/un/",
                             "/eltest2?un",
                             "/eltest2#un",
                             "/eltest2/un.js",
                             "/eltest2/%75n/",
                             "/eltest2/./un/",
                             "/eltest2/../eltest2/",
                             "/eltest2//un/",
                             "/eltest2/un/\n",
                             "/eltest2/ un/",
                             "/\u00e9ltest2/",
                             "/eltest.11/"):
            with self.subTest(original_uri=original_uri):
                self._assert_unknown_path_403(original_uri)

    def test_original_uri_underscore_hyphen_logged_in_200(self):
        response = self._make_request("/el_test-10/", logged_in=True)
        self.assertEqual(response.status_code, 200)

    def test_extra_link_without_groups_not_logged_in_401(self):
        response = self._make_request("/eltest3/un/deux/")
        self.assertEqual(response.status_code, 401)

    def test_extra_link_without_groups_logged_in_403(self):
        for original_uri in ("/eltest3/un/deux/", "/eltest7/"):
            with self.subTest(original_uri=original_uri):
                response = self._make_request(original_uri, logged_in=True)
                self.assertEqual(response.status_code, 403)

    def test_extra_link_without_groups_superuser_200(self):
        for original_uri in ("/eltest3/un/deux/", "/eltest7/"):
            with self.subTest(original_uri=original_uri):
                response = self._make_request(original_uri, logged_in=True, superuser=True)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get("X-Zentral-Username"), self.superuser.username)

    def test_restricted_extra_link_not_logged_in_401(self):
        response = self._make_request("/eltest2/un/")
        self.assertEqual(response.status_code, 401)

    def test_restricted_extra_link_logged_in_200(self):
        response = self._make_request("/eltest2/un/", logged_in=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get("X-Zentral-Username"), self.user.username)
        self.assertEqual(response.get("X-Zentral-Email"), self.user.email)

    def test_unauthorized_restricted_extra_link_not_logged_in_401(self):
        response = self._make_request("/eltest4/un/deux/trois")
        self.assertEqual(response.status_code, 401)

    def test_unauthorized_restricted_extra_link_logged_in_403(self):
        response = self._make_request("/eltest4/un/deux/trois", logged_in=True)
        self.assertEqual(response.status_code, 403)

    def test_unauthorized_restricted_extra_link_shared_first_elem_logged_in_403(self):
        response = self._make_request("/eltest4/cinq/", logged_in=True)
        self.assertEqual(response.status_code, 403)

    def test_restricted_extra_links_shared_first_elem_all_groups_logged_in_200(self):
        self.user.groups.add(self.group2)
        for original_uri in ("/eltest4/cinq/", "/eltest4/un/deux/trois"):
            with self.subTest(original_uri=original_uri):
                response = self._make_request(original_uri, logged_in=True)
                self.assertEqual(response.status_code, 200)

    def test_unauthorized_restricted_extra_link_superuser_200(self):
        response = self._make_request("/eltest4/un/deux/trois", logged_in=True, superuser=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get("X-Zentral-Username"), self.superuser.username)

    def test_restricted_extra_link_with_query_logged_in_200(self):
        response = self._make_request("/eltest8/", logged_in=True)
        self.assertEqual(response.status_code, 200)

    def test_invalid_extra_links_never_shown(self):
        self.user.groups.add(self.group2)
        for user in (User.objects.get(pk=self.user.pk), self.superuser):
            shown_anchor_texts = {link["anchor_text"] for link in get_user_extra_links(user)}
            for anchor_text in ("_ELTEST6_", "_ELTEST11_", "_ELTEST12_", "_ELTEST13_"):
                with self.subTest(username=user.username, anchor_text=anchor_text):
                    self.assertNotIn(anchor_text, shown_anchor_texts)
            self.assertIn("_ELTEST10_", shown_anchor_texts)

    def test_no_extra_links_superuser_not_authorized(self):
        self.assertFalse(is_user_authorized_for_extra_links(self.superuser, []))

    def test_string_authorized_groups_logged_in_403(self):
        self.user.groups.add(self.char_group)
        response = self._make_request("/eltest9/", logged_in=True)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(self.extra_links[8], get_user_extra_links(User.objects.get(pk=self.user.pk)))

    def test_string_authorized_groups_superuser_200(self):
        response = self._make_request("/eltest9/", logged_in=True, superuser=True)
        self.assertEqual(response.status_code, 200)

    def test_shown_extra_links_open(self):
        for groups, superuser in (([], False),
                                  ([self.group], False),
                                  ([self.group2], False),
                                  ([self.group, self.group2], False),
                                  ([], True)):
            user = self.superuser if superuser else self.user
            user.groups.set(groups)
            user = User.objects.get(pk=user.pk)
            shown_links = get_user_extra_links(user)
            for link in self.extra_links:
                url = link.get("url")
                if not url or not url.startswith("/"):
                    continue
                # nginx sends the prefix of the location
                original_uri = "/{}/".format(url.strip("/").split("/")[0].split("?")[0])
                with self.subTest(groups=groups, superuser=superuser, anchor_text=link["anchor_text"]):
                    response = self._make_request(original_uri, logged_in=True, superuser=superuser)
                    self.assertEqual(response.status_code, 200 if link in shown_links else 403)
