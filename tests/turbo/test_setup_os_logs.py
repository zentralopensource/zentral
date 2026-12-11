from django.urls import reverse
from zentral.contrib.turbo.command_backends import CommandBackend
from .utils import (VIEW_ONE_TIME_JOB_ACTION, VIEW_RECURRING_JOB_ACTION, TurboSetupTestCase, force_command,
                    force_configuration, force_one_time_job, turbo_policy)


class TurboSetupOSLogsTestCase(TurboSetupTestCase):
    def _force_os_log(self, backend_kwargs=None):
        if backend_kwargs is None:
            backend_kwargs = {"predicate": 'subsystem == "com.apple.TimeMachine"',
                              "start": None,
                              "end": None,
                              "last": None,
                              "level": "info",
                              "max_size": 52428800}
        return force_command(backend=CommandBackend.OS_LOG, backend_kwargs=backend_kwargs)

    # list

    def test_os_logs_permission_denied(self):
        self.login("turbo.view_sysdiagnose")
        response = self.client.get(reverse("turbo:os_logs"))
        self.assertEqual(response.status_code, 403)

    def test_os_logs(self):
        os_log = self._force_os_log()
        force_command(backend=CommandBackend.SYSDIAGNOSE)
        self.login("turbo.view_oslog")
        response = self.client.get(reverse("turbo:os_logs"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "turbo/oslog_list.html")
        self.assertEqual(list(response.context["object_list"]), [os_log])
        self.assertContains(response, "OS log (1)")
        self.assertContains(response, os_log.get_absolute_url())

    def test_os_logs_search_by_configuration(self):
        configuration = force_configuration()
        scheduled = self._force_os_log()
        force_one_time_job(configuration=configuration, job=scheduled.job)
        self._force_os_log()
        self.login_with_policy(turbo_policy(self.group, "turbo.view_oslog", "turbo.view_configuration",
                                            actions=(VIEW_ONE_TIME_JOB_ACTION, VIEW_RECURRING_JOB_ACTION)))
        response = self.client.get(reverse("turbo:os_logs"), {"configuration": configuration.pk})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(list(response.context["object_list"]), [scheduled])

    # detail

    def test_os_log_permission_denied(self):
        os_log = self._force_os_log()
        self.login("turbo.view_sysdiagnose")
        response = self.client.get(reverse("turbo:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 403)

    def test_os_log_detail(self):
        os_log = self._force_os_log()
        self.login("turbo.view_oslog")
        response = self.client.get(reverse("turbo:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "turbo/oslog_detail.html")
        self.assertEqual(response.context["options"],
                         {"predicate": 'subsystem == "com.apple.TimeMachine"',
                          "start": None,
                          "end": None,
                          "last": None,
                          "level": "info",
                          "max_size": 52428800})
        self.assertEqual([a.name for a in response.context["artifacts"]], ["archive"])
        self.assertContains(response, "<code>subsystem == &quot;com.apple.TimeMachine&quot;</code>", html=False)
        self.assertContains(response, "<td>Maximum uncompressed size</td><td>50.0\xa0MB (52428800 bytes)</td>",
                            html=False)
        self.assertContains(response, "<td>Start</td><td>-</td>", html=False)
        self.assertContains(response, "<td>info</td>", html=False)

    def test_os_log_detail_start_and_end(self):
        os_log = self._force_os_log(backend_kwargs={"predicate": None, "start": "2026-07-31T14:00:00",
                                                    "end": "2026-07-31T15:00:00", "last": None,
                                                    "level": "default", "max_size": 1073741824})
        self.login("turbo.view_oslog")
        response = self.client.get(reverse("turbo:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "<code>", html=False)
        self.assertContains(response, "<td>Start</td><td>2026-07-31T14:00:00 UTC</td>", html=False)
        self.assertContains(response, "<td>End</td><td>2026-07-31T15:00:00 UTC</td>", html=False)
        self.assertContains(response, "1.0\xa0GB (1073741824 bytes)")

    def test_os_log_detail_last(self):
        os_log = self._force_os_log(backend_kwargs={"predicate": None, "start": None, "end": None, "last": "boot",
                                                    "level": "default", "max_size": 1073741824})
        self.login("turbo.view_oslog")
        response = self.client.get(reverse("turbo:os_log", args=(os_log.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "<code>boot</code>", html=False)

    # menu

    def test_menu_shown_with_the_permission(self):
        self.login("turbo.view_oslog")
        response = self.client.get(reverse("turbo:os_logs"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, reverse("turbo:os_logs"))
        self.assertNotContains(response, reverse("turbo:sysdiagnoses"))
