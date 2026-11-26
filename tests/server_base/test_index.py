from unittest.mock import patch

from django.apps import apps
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from django.utils.crypto import get_random_string

from accounts.models import User
from tests.zentral_test_utils.login_case import LoginCase
from zentral.conf import settings
from zentral.utils.provisioning import provision


class BaseViewsTestCase(TestCase, LoginCase):
    @classmethod
    def setUpTestData(cls):
        provision()  # provision the stores
        cls.user = User.objects.create_user("godzilla", "godzilla@zentral.io", get_random_string(12))
        cls.group = Group.objects.create(name=get_random_string(12))
        cls.user.groups.set([cls.group])
        cls.group2 = Group.objects.create(name=get_random_string(12))
        # force the extra links we need for this test
        cls.extra_links = [
            # external link for the group members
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
            # proxied resource with empty authorized groups, for the superusers
            {"anchor_text": "_ELTEST5_",
             "url": "/eltest5/",
             "authorized_groups": []},
            # proxied resource for the group members, sharing its first path element with the group2 one
            {"anchor_text": "_ELTEST6_",
             "url": "/eltest4/six/",
             "authorized_groups": [cls.group.name]},
        ]
        cls.enterClassContext(patch.dict(settings._collection, {"extra_links": cls.extra_links}))

    # LoginCase implementation

    def _get_user(self):
        return self.user

    def _get_group(self):
        return self.group

    def _get_url_namespace(self):
        return "base"

    # create index

    def test_index_get(self):
        self.login()
        response = self.client.get(reverse("base:index"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "base/index.html")
        self.assertIn(";object-src 'none';", response["Content-Security-Policy"])
        self.assertIn(";script-src 'self' 'nonce-", response["Content-Security-Policy"])
        self.assertNotIn("unsafe-eval", response["Content-Security-Policy"])

    # user menu

    def test_index_roles_link(self):
        self.login("auth.view_group")
        response = self.client.get(reverse("base:index"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, reverse("accounts:groups"))

    def test_index_no_roles_link(self):
        self.login()
        response = self.client.get(reverse("base:index"))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, reverse("accounts:groups"))

    # app histograms

    def test_index_no_perms(self):
        self.login()
        response = self.client.get(reverse("base:index"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "base/index.html")
        self.assertNotContains(response, 'canvas class="chart"')
        self.assertEqual(len(response.context["apps"]), 0)
        for app_name in apps.app_configs:
            self.assertNotContains(response, 'data-app="{{ app_name }}"')

    def test_index_some_perms(self):
        self.login("compliance_checks.add_compliancecheck", "osquery.view_configuration")
        response = self.client.get(reverse("base:index"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "base/index.html")
        # No compliance checks because no all events search dict
        self.assertEqual(response.context["apps"], ["osquery"])

    def test_hist_data_unknown_app(self):
        self.login()
        response = self.client.get(reverse("base:app_hist_data", args=("yolo", "day", 14)))
        self.assertEqual(response.status_code, 404)

    def test_hist_data_permission_denied(self):
        self.login("santa.view_configuration")
        for app_name in apps.app_configs:
            response = self.client.get(reverse("base:app_hist_data", args=(app_name, "day", 14)))
            if app_name == "santa":
                self.assertEqual(response.status_code, 200)
            elif response.status_code != 404:
                self.assertEqual(response.status_code, 403)

    def test_index_santa_perms(self):
        self.login("santa.view_configuration", "osquery.view_enrollment")
        response = self.client.get(reverse("base:index"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "base/index.html")
        self.assertContains(response, 'canvas class="chart"')
        self.assertContains(response, 'data-app="osquery"')
        self.assertContains(response, 'data-app="santa"')
        for app_name in apps.app_configs:
            if app_name in ("osquery", "santa"):
                continue
            self.assertNotContains(response, 'data-app="{{ app_name }}"')

    # extra links

    def _assert_extra_links(self, response, *anchor_texts):
        expected_links = [link for link in self.extra_links if link["anchor_text"] in anchor_texts]
        self.assertEqual(len(expected_links), len(anchor_texts))
        self.assertEqual(response.context.get("zentral_extra_links", []), expected_links)
        # the user menu is rendered twice, in the navbar and in the offcanvas sidebar
        self.assertContains(response, "bi-box-arrow-up-right", count=2 * len(expected_links))
        for link in self.extra_links:
            if link in expected_links:
                self.assertContains(response, link["anchor_text"])
                self.assertContains(response, link["url"])
            else:
                self.assertNotContains(response, link["anchor_text"])
                self.assertNotContains(response, link["url"])

    def test_index_not_logged_in_no_extra_links(self):
        response = self.client.get(reverse("base:index"), follow=True)
        self.assertNotIn("zentral_extra_links", response.context)
        self._assert_extra_links(response)

    def test_index_users_extra_links(self):
        self.login()
        response = self.client.get(reverse("base:index"))
        self._assert_extra_links(response, "_ELTEST1_", "_ELTEST2_")

    def test_index_user_without_group_extra_links(self):
        self.user.groups.clear()
        self.login()
        response = self.client.get(reverse("base:index"))
        self._assert_extra_links(response)

    def test_index_users_all_extra_links(self):
        self.login()
        self.user.groups.add(self.group2)
        response = self.client.get(reverse("base:index"))
        self._assert_extra_links(response, "_ELTEST1_", "_ELTEST2_", "_ELTEST4_", "_ELTEST6_")

    def test_index_superuser_without_group_all_extra_links(self):
        self.user.groups.clear()
        self.user.is_superuser = True
        self.user.save()
        self.login()
        response = self.client.get(reverse("base:index"))
        self._assert_extra_links(
            response, "_ELTEST1_", "_ELTEST2_", "_ELTEST3_", "_ELTEST4_", "_ELTEST5_", "_ELTEST6_"
        )
