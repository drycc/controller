import json
import time
import copy
import logging
from datetime import datetime, timedelta, timezone
from scheduler.resources import Resource
from scheduler.exceptions import KubeException, KubeHTTPException


class Deployment(Resource):
    api_prefix = 'apis'
    api_version = 'apps/v1'

    def manifest(self, namespace, name, **kwargs):
        manifest = self._base_manifest(namespace, name, **kwargs)
        self._apply_rollout_strategy(manifest, kwargs)
        manifest['spec']['template'] = self._build_pod_template(namespace, name, **kwargs)
        return manifest

    def _base_manifest(self, namespace, name, **kwargs):
        labels = copy.deepcopy(kwargs.get('labels', {}))
        labels.update({
            'app': namespace,
            'type': kwargs.get('app_type'),
            'heritage': 'drycc',
        })
        manifest = {
            'kind': 'Deployment',
            'apiVersion': self.api_version,
            'metadata': {
                'name': name,
                'labels': labels,
                'annotations': {
                    'kubernetes.io/change-cause': kwargs.get('release_summary', '')
                }
            },
            'spec': {
                'replicas': kwargs.get('replicas', 0),
                'selector': {
                    'matchLabels': labels
                },
            }
        }
        if "resource_version" in kwargs:
            manifest["metadata"]["resourceVersion"] = kwargs.get("resource_version")
        return manifest

    def _apply_rollout_strategy(self, manifest, kwargs):
        replicas = kwargs.get('replicas', 0)
        maxSurge = self._get_deploy_steps(
            kwargs.get('deploy_batches', None), kwargs.get('tags', {}))
        if replicas > 0 and replicas < maxSurge:
            maxSurge = replicas
        manifest['spec']['strategy'] = {
            'rollingUpdate': {
                'maxSurge': maxSurge,
                'maxUnavailable': 0
            },
            'type': 'RollingUpdate',
        }
        if kwargs.get('deployment_revision_history_limit', None) is not None:
            manifest['spec']['revisionHistoryLimit'] = int(
                kwargs.get('deployment_revision_history_limit')
            )

    def _build_pod_template(self, namespace, name, **kwargs):
        pod_kwargs = {k: v for k, v in kwargs.items() if k not in ('image', 'command', 'args')}
        pod_kwargs['command'] = kwargs.get('command')
        pod_kwargs['args'] = kwargs.get('args')
        template = self.pod.manifest(
            namespace, name, kwargs.get('image'), **pod_kwargs)
        template['metadata']['annotations'] = kwargs.get('spec_annotations', {})
        template['spec']['automountServiceAccountToken'] = False
        annotations = kwargs.get('annotations', {})
        if annotations:
            template['metadata']['annotations'].update(annotations)
        return template

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        manifest = self.manifest(namespace, name, **kwargs)

        url = self._resource_url(namespace, 'deployments')
        response = self.http_post(url, json=manifest)
        if self.unhealthy(response.status_code):
            self.log(
                namespace, 'template: {}'.format(json.dumps(manifest, indent=4)), logging.DEBUG)
            self._raise_for_status(
                response, ignore_exception,
                'create Deployment "{}" in Namespace "{}"', name, namespace)
        else:
            self.wait_until_updated(namespace, name)
            self.wait_until_ready(namespace, name, **kwargs)
        return response

    def update(self, namespace, name, **kwargs):
        manifest = self.manifest(namespace, name, **kwargs)

        url = self.api("/namespaces/{}/deployments/{}", namespace, name)
        response = self.http_put(url, json=manifest)
        if self.unhealthy(response.status_code):
            self.log(
                namespace, 'template: {}'.format(json.dumps(manifest, indent=4)), logging.DEBUG)
            if not kwargs.get('ignore_exception', False):
                raise KubeHTTPException(response, 'update Deployment "{}"', name)
        else:
            self.wait_until_updated(namespace, name)
            self.wait_until_ready(namespace, name, **kwargs)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        manifest = kwargs.pop('manifest', None)
        wait = kwargs.pop('wait', True)
        if manifest is None:
            manifest = self.manifest(namespace, name, **kwargs)

        url = self._resource_url(namespace, 'deployments', name)
        response = self._merge_patch(
            url, manifest, ignore_exception, 'patch Deployment "{}"', name,
            log_namespace=namespace)
        if wait and not self.unhealthy(response.status_code):
            self.wait_until_updated(namespace, name)
            self.wait_until_ready(namespace, name, **kwargs)
        return response

    def scale(self, namespace, name, **kwargs):
        """
        A convenience wrapper around Deployment update that does a little bit of introspection
        to determine if scale level is already where it needs to be
        """
        deployment = self.deployment.get(namespace, name).json()
        desired = int(kwargs.get('replicas'))
        current = int(deployment['spec']['replicas'])
        if desired == current:
            self.log(namespace, "Not scaling Deployment {} to {} replicas. Already at desired replicas".format(name, desired))  # noqa
            return
        elif desired != current:
            self.log(namespace, "scaling Deployment {} from {} to {} replicas".format(name, current, desired))  # noqa
            self.scales.update(namespace, name, desired, deployment)

            # wait until scaling is done
            self.wait_until_updated(namespace, name)
            # set the previous replicas count so the wait logic can deal with terminating pods
            kwargs['previous_replicas'] = current
            self.wait_until_ready(namespace, name, **kwargs)

    def restart(self, namespace, name, ignore_exception=False):
        url = self.api(
            "/namespaces/{}/deployments/{}?fieldManager=kubectl-rollout&pretty=true",
            namespace, name
        )
        restartedAt = "%sZ" % (timedelta(seconds=3) + datetime.now(timezone.utc)).isoformat("T")
        response = self.http_patch(
            url,
            data=json.dumps({
                "spec": {
                    "template": {
                        "metadata": {
                            "annotations": {
                                "kubectl.kubernetes.io/restartedAt": restartedAt,
                            }
                        }
                    }
                }
            }),
            headers={"Content-Type": "application/merge-patch+json"},
        )
        if self.unhealthy(response.status_code) and not ignore_exception:
            raise KubeHTTPException(
                response,
                'restart Deployment "{}" in Namespace "{}"', name, namespace
            )
        return response

    def in_progress(self, namespace, name, timeout, batches, replicas, tags):
        """
        Determine if a Deployment has a deploy in progress

        First is a very basic check to see if replicas are ready.

        If they are not ready then it is time to see if there are problems with any of the pods
        such as image pull issues or similar.

        And then if that is still all okay then it is time to see if the deploy has
        been in progress for longer than the allocated deploy time. Reason to do this
        check is if a client has had a dropped connection.

        Returns 2 booleans, first one is for if the Deployment is in progress or not, second
        one is or if a rollback action is advised while leaving the rollback up to the caller
        """
        self.log(namespace, 'Checking if Deployment {} is in progress'.format(name), level=logging.DEBUG)  # noqa
        try:
            ready, _ = self.are_replicas_ready(namespace, name)
            if ready:
                self.log(namespace, 'All replicas for Deployment {} are ready'.format(name), level=logging.DEBUG)  # noqa
                return False, False
        except KubeHTTPException as e:
            if e.response.status_code == 404:
                self.log(namespace, 'Deployment {} does not exist yet'.format(name), level=logging.DEBUG)  # noqa
                return False, False

        labels, containers = self._load_rollout_context(namespace, name)
        try:
            timeout = self._calculate_rollout_timeout(
                namespace, labels, containers, timeout, batches, replicas, tags)
        except KubeException as e:
            self.log(
                namespace,
                'Deployment {} had stalled due an error and will be rolled back. {}'.format(
                    name, str(e)),
                level=logging.DEBUG
            )
            return False, True

        replica = self._get_latest_replicaset(namespace, labels)
        return self._rollout_decision(namespace, name, labels, replica, timeout)

    def _load_rollout_context(self, namespace, name):
        deployment = self.deployment.get(namespace, name).json()
        template = deployment['spec']['template']
        return template['metadata']['labels'], template['spec']['containers']

    def _calculate_rollout_timeout(
            self, namespace, labels, containers, timeout, batches, replicas, tags):
        deploy_timeout = self.pod.deploy_probe_timeout(timeout, namespace, labels, containers)
        steps = self._get_deploy_steps(batches, tags)
        batches = self._get_deploy_batches(steps, replicas)
        timeout = len(batches) * deploy_timeout
        return timeout + self.pod._handle_pending_pods(namespace, labels)

    def _get_latest_replicaset(self, namespace, labels):
        replicasets = self.rs.get(namespace, labels=labels).json()['items']
        if replicasets and len(replicasets) != 1:
            replicasets.sort(key=lambda x: x['metadata']['creationTimestamp'], reverse=True)
        return replicasets.pop()

    def _rollout_decision(self, namespace, name, labels, replica, timeout):
        start = self.parse_date(replica['metadata']['creationTimestamp'])
        if (start + timedelta(seconds=timeout)) < datetime.now(timezone.utc):
            self.log(
                namespace,
                'Deploy operation for Deployment {} in has expired. '
                'Rolling back to last good known release'.format(name),
                level=logging.DEBUG,
            )
            return False, True
        try:
            self._check_for_failed_events(namespace, labels=labels)
        except KubeException as e:
            self.log(namespace, e)
            return False, True
        return True, False

    def are_replicas_ready(self, namespace, name):
        """
        Verify the status of a Deployment and if it is fully deployed
        """
        deployment = self.get(namespace, name).json()
        desired = deployment['spec']['replicas']
        status = deployment['status']

        # right now updateReplicas is where it is at
        # availableReplicas mean nothing until minReadySeconds is used
        pods = status['updatedReplicas'] if 'updatedReplicas' in status else 0

        # spec/replicas of 0 is a special case as other fields get removed from status
        if desired == 0 and ('replicas' not in status or status['replicas'] == 0):
            return True, pods

        if (
            'unavailableReplicas' in status or
            ('replicas' not in status or status['replicas'] is not desired) or
            ('updatedReplicas' not in status or status['updatedReplicas'] is not desired) or
            ('availableReplicas' not in status or status['availableReplicas'] is not desired)
        ):
            return False, pods

        return True, pods

    def wait_until_updated(self, namespace, name):
        """
        Looks at status/observedGeneration and metadata/generation and
        waits for observedGeneration >= generation to happen

        http://kubernetes.io/docs/user-guide/deployments/#the-status-of-a-deployment
        More information is also available at:
        https://github.com/kubernetes/kubernetes/blob/master/docs/devel/api-conventions.md#metadata
        """
        self.log(namespace, "waiting for Deployment {} to get a newer generation (30s timeout)".format(name), logging.DEBUG)  # noqa
        for _ in range(30):
            try:
                deploy = self.deployment.get(namespace, name).json()
                if (
                    'observedGeneration' in deploy['status'] and
                    deploy['status']['observedGeneration'] >= deploy['metadata']['generation']
                ):
                    self.log(namespace, "A newer generation was found for Deployment {}".format(name), logging.DEBUG)  # noqa
                    break

                time.sleep(1)
            except KubeHTTPException as e:
                if e.response.status_code == 404:
                    time.sleep(1)

    def wait_until_ready(self, namespace, name, **kwargs):
        """
        Wait until the Deployment object has all the replicas ready
        and other factors that play in

        Deals with the wait time, timesout and more
        """
        replicas = int(kwargs.get('replicas', 0))
        if replicas == 0:
            return

        current, batches, labels, containers = self._prepare_wait_context(
            namespace, name, replicas, kwargs)
        if self._wait_for_scale_down(namespace, labels, current, replicas):
            return

        deploy_timeout = self.pod.deploy_probe_timeout(
            kwargs.get('deploy_timeout', 120), namespace, labels, containers)
        timeout = len(batches) * deploy_timeout
        self.log(namespace, 'This deployments overall timeout is {}s - batch timeout is {}s and there are {} batches to deploy with a total of {} pods'.format(timeout, deploy_timeout, len(batches), replicas))  # noqa
        self._check_for_failed_events(namespace, labels=labels)
        self._poll_replicas(namespace, name, labels, timeout)

        ready, _ = self.are_replicas_ready(namespace, name)
        if not ready:
            self.pod._handle_not_ready_pods(namespace, labels)

    def _prepare_wait_context(self, namespace, name, replicas, kwargs):
        current = int(kwargs.get('previous_replicas', 0))
        steps = self._get_deploy_steps(
            kwargs.get('deploy_batches', None), kwargs.get('tags', {}))
        batches = self._get_deploy_batches(steps, replicas)
        deployment = self.get(namespace, name).json()
        template = deployment['spec']['template']
        labels = template['metadata']['labels']
        containers = template['spec']['containers']
        return current, batches, labels, containers

    def _wait_for_scale_down(self, namespace, labels, current, replicas):
        if replicas >= current:
            return False
        self.pods.wait_until_terminated(namespace, labels, current, replicas)
        return True

    def _poll_replicas(self, namespace, name, labels, timeout):
        waited = 0
        while waited < timeout:
            ready, availablePods = self.are_replicas_ready(namespace, name)
            if ready:
                break
            if waited > 0 and (waited % 10) == 0:
                timeout += self._extend_for_pending_pods(namespace, labels, waited)
                self.log(namespace, "waited {}s and {} pods are in service".format(waited, availablePods))  # noqa
            waited += 1
            time.sleep(1)

    def _extend_for_pending_pods(self, namespace, labels, waited):
        additional_timeout = self.pod._handle_pending_pods(namespace, labels)
        if not additional_timeout:
            return 0
        self.log(namespace, 'Kubernetes has been pulling the image for {}s'.format(waited))  # noqa
        self.log(namespace, 'Increasing timeout by {}s to allow a pull image operation to finish for pods'.format(additional_timeout))  # noqa
        return additional_timeout

    def _check_for_failed_events(self, namespace, labels):
        """
        Request for new ReplicaSet of Deployment and search for failed events involved by that RS
        Raises: KubeException when RS have events with FailedCreate reason
        """
        response = self.rs.get(namespace, labels=labels)
        data = response.json()
        fields = {
            'regarding.kind': 'ReplicaSet',
            'regarding.name': data['items'][0]['metadata']['name'],
            'regarding.namespace': namespace,
            'regarding.uid': data['items'][0]['metadata']['uid'],
        }
        events_list = self.ev.get(namespace, fields=fields).json()
        events = events_list.get('items', [])
        if events is not None and len(events) != 0:
            for event in events:
                if event['reason'] == 'FailedCreate':
                    log = self._get_formatted_messages(events)
                    self.log(namespace, log)
                    raise KubeException(log)

    @staticmethod
    def _get_formatted_messages(events):
        """
        Format each event by string and join all events to one string
        """
        message_format = 'Message: {note}, creationTimestamp: {creation_timestamp}, reason: {reason}'  # noqa
        output = []
        for event in events:
            creation_timestamp = event["metadata"]["creationTimestamp"]
            output.append(message_format.format(creation_timestamp=creation_timestamp, **event))
        return '\n'.join(output)

    def _get_deploy_steps(self, batches, tags):
        # if there is no batch information available default to available nodes for app
        if not batches:
            # figure out how many nodes the application can go on
            nodes = self.node.get(labels=tags).json()['items']
            steps = len(nodes) if nodes else 0
        else:
            steps = int(batches)

        return steps

    def _get_deploy_batches(self, steps, desired):
        # figure out what kind of batches the deploy is done in - 1 in, 1 out or higher
        if desired < steps:
            # do it all in one go
            batches = [desired]
        else:
            # figure out the stepped deploy count and then see if there is a leftover
            batches = [steps for n in set(range(1, (desired + 1))) if n % steps == 0]
            if desired - sum(batches) > 0:
                batches.append(desired - sum(batches))

        return batches

    def deploy_release(self, namespace, name, image, command, args, **kwargs):
        """Deploy or update a Deployment, handling create/update logic."""
        app_type = kwargs.get('app_type')
        version = kwargs.get('version')
        spec_annotations = kwargs.get('spec_annotations', {})

        try:
            rc_name = '{}-{}-{}'.format(namespace, version, app_type)
            self.rc.get(namespace, rc_name)
            self.log(namespace, 'RC {} already exists. Stopping deploy'.format(rc_name))
            return
        except KubeHTTPException:
            pass

        try:
            labels = {
                'app': namespace,
                'version': version,
                'type': app_type,
                'heritage': 'drycc',
            }
            deployment = self.get(namespace, name).json()
            if 'annotations' in deployment['spec']['template']['metadata']:
                spec_annotations = deployment['spec']['template']['metadata']['annotations']
            if deployment['spec']['template']['metadata']['labels'] == labels:
                self.log(namespace, 'Deployment {} with release {} '
                         'already exists. Stopping deploy'.format(name, version))
                return
        except KubeException:
            self.create(namespace, name, image=image, command=command, args=args,
                        spec_annotations=spec_annotations, **kwargs)
        else:
            try:
                self.update(namespace, name, image=image, command=command, args=args,
                            spec_annotations=spec_annotations, **kwargs)
            except KubeException as e:
                raise KubeException(
                    'There was a problem while deploying {} of {}-{}. '
                    "Additional information:\n{}".format(version, namespace, app_type, str(e))
                ) from e

    def scale_with_fallback(self, namespace, name, image, command, args, **kwargs):
        """Scale a Deployment, creating it if it doesn't exist."""
        try:
            self.get(namespace, name)
        except KubeHTTPException as e:
            if e.response.status_code != 404:
                raise
            self._create_missing_deployment(namespace, name, image, command, args, kwargs)
        self.scale(namespace, name, **kwargs)

    def _create_missing_deployment(self, namespace, name, image, command, args, kwargs):
        try:
            spec_annotations = kwargs.get('spec_annotations', {})
            self.create(namespace, name, image=image, command=command, args=args,
                        spec_annotations=spec_annotations, **kwargs)
        except KubeException:
            self._cleanup_failed_create(namespace, name)
            raise

    def _cleanup_failed_create(self, namespace, name):
        try:
            self.get(namespace, name)
        except KubeHTTPException as e:
            if e.response.status_code != 404:
                self.delete(namespace, name)
