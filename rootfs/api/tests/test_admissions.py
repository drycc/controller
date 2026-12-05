import os
import json
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import OperationalError
from rest_framework.test import APIRequestFactory
from api.models.app import App
from api import admissions
from api.tests import adapter, TEST_ROOT, DryccTransactionTestCase
from api.views.admission import AdmissionWebhookViewSet
import requests_mock

User = get_user_model()

SCALE_TEST_CASES = (
    ("deployment_scale.json", (admissions.DeploymentsScaleHandler, "web", 2)),
    ("job_status_create_ok.json", (admissions.JobsStatusHandler, "run", 1)),
    ("job_status_succeeded.json", (admissions.JobsStatusHandler, "run", 0)),
    ("job_status_create_ok.json", (admissions.JobsStatusHandler, "run", 1)),
    ("job_status_failed.json", (admissions.JobsStatusHandler, "run", 0)),
)


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AdmissionsTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)

    def tearDown(self):
        # make sure every test has a clean slate for k8s mocking
        cache.clear()

    def test_handle_rejects_malformed_admission_review(self, requests_mock):
        invalid_bodies = (
            b'',
            b'{',
            b'\xff',
            b'{}',
            b'{"request": {}}',
            b'[]',
            b'{"request": []}',
        )
        view = AdmissionWebhookViewSet.as_view({'post': 'handle'})

        for body in invalid_bodies:
            with self.subTest(body=body):
                request = APIRequestFactory().post(
                    '/mutate/invalid', data=body, content_type='application/json')
                response = view(request, key='invalid')
                self.assertEqual(response.status_code, 400, response.data)
                self.assertEqual(response.data['error']['code'], 'VALIDATION_ERROR')

    def test_admissions_scale(self, requests_mock):
        app_id = self.create_app("myapp")
        for case, (admission_class, ptype, scale) in SCALE_TEST_CASES:
            with open(os.path.join(TEST_ROOT, "admissions", case)) as f:
                request = json.loads(f.read())["request"]
                handler = admission_class()
                self.assertEqual(handler.detect(request), True)
                self.assertEqual(handler.handle(request), True)
                app = App.objects.get(id=app_id)
                self.assertEqual(app.structure.get(ptype, 0), scale)

    def test_database_failure_does_not_block_admission(self, requests_mock):
        cases = (
            ("deployment_scale.json", admissions.DeploymentsScaleHandler),
            ("job_status_create_ok.json", admissions.JobsStatusHandler),
        )
        for case, admission_class in cases:
            with self.subTest(case=case), open(
                    os.path.join(TEST_ROOT, "admissions", case)) as fixture:
                request = json.loads(fixture.read())["request"]
                with mock.patch(
                        'api.admissions.models.app.App.objects.filter') as app_filter:
                    app_filter.return_value.update.side_effect = OperationalError('db down')
                    self.assertTrue(admission_class().handle(request))

    def test_dry_run_does_not_write(self, requests_mock):
        cases = (
            ("deployment_scale.json", admissions.DeploymentsScaleHandler),
            ("job_status_create_ok.json", admissions.JobsStatusHandler),
        )
        for case, admission_class in cases:
            with self.subTest(case=case), open(
                    os.path.join(TEST_ROOT, "admissions", case)) as fixture:
                request = json.loads(fixture.read())["request"]
                request['dryRun'] = True
                with mock.patch(
                        'api.admissions.models.app.App.objects.filter') as app_filter:
                    self.assertTrue(admission_class().handle(request))
                    app_filter.assert_not_called()

    def test_scale_handler_ignores_missing_selector(self, requests_mock):
        app_id = self.create_app("myapp")
        before = App.objects.get(id=app_id).structure
        with open(os.path.join(TEST_ROOT, "admissions", "deployment_scale.json")) as f:
            request = json.loads(f.read())["request"]
        request["object"].pop("status", None)
        request["oldObject"].pop("status", None)
        handler = admissions.DeploymentsScaleHandler()
        self.assertTrue(handler.detect(request))
        self.assertTrue(handler.handle(request))
        self.assertEqual(App.objects.get(id=app_id).structure, before)

    def test_scale_handler_uses_old_object_selector(self, requests_mock):
        app_id = self.create_app("myapp")
        with open(os.path.join(TEST_ROOT, "admissions", "deployment_scale.json")) as f:
            request = json.loads(f.read())["request"]
        request["object"].pop("status", None)
        handler = admissions.DeploymentsScaleHandler()
        self.assertTrue(handler.handle(request))
        self.assertEqual(App.objects.get(id=app_id).structure.get("web"), 2)
