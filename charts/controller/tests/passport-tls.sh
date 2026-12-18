#!/usr/bin/env bash
# Render gate for the platform TLS wiring in the Controller chart.
#
# Every Controller workload that calls Passport over its external hostname
# (the API and Celery) must trust the platform certificate when the chart runs
# with the self-signed issuer; the ACME issuer is publicly trusted and needs no
# injection. The Passport URL is https in both modes.
set -euo pipefail

chart_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
cp -R "$chart_dir" "$workdir/controller"

helm dependency build "$workdir/controller" > /dev/null

render() {
  helm template test "$workdir/controller" \
    --set global.platformDomain=example.test "$@"
}

default_render="$(render)"

grep -q 'value: https://drycc-passport.example.test' <<<"$default_render" \
  || { echo "DRYCC_PASSPORT_URL must be https in self-signed mode" >&2; exit 1; }

ca_env_count="$(grep -c 'name: REQUESTS_CA_BUNDLE' <<<"$default_render" || true)"
[ "$ca_env_count" -eq 5 ] \
  || { echo "expected REQUESTS_CA_BUNDLE on the API, three Celery workers, and the usage upload CronJob, found $ca_env_count" >&2; exit 1; }
grep -q 'value: /ca-bundle/drycc-ca.crt' <<<"$default_render" \
  || { echo "REQUESTS_CA_BUNDLE must point at the merged bundle" >&2; exit 1; }

mount_count="$(grep -c 'mountPath: /ca-bundle' <<<"$default_render" || true)"
[ "$mount_count" -eq 8 ] \
  || { echo "expected the ca-bundle mount on the API, three Celery workers, two init containers, and the usage upload CronJob (container + init), found $mount_count" >&2; exit 1; }

grep -q 'name: drycc-controller-ca-bundle' <<<"$default_render" \
  || { echo "missing the CA bundle init container" >&2; exit 1; }
grep -q 'secretName: drycc-tls' <<<"$default_render" \
  || { echo "missing the drycc-tls certificate secret volume" >&2; exit 1; }
grep -q 'cat /etc/ssl/certs/ca-certificates.crt /certs/tls.crt' <<<"$default_render" \
  || { echo "the CA init container must merge the system bundle with the platform certificate" >&2; exit 1; }
grep -q 'name: DRYCC_CERTIFICATE_ISSUER' <<<"$default_render" \
  || { echo "missing DRYCC_CERTIFICATE_ISSUER env" >&2; exit 1; }
grep -q 'value: "selfSigned"' <<<"$default_render" \
  || { echo "expected the self-signed issuer env value" >&2; exit 1; }

cronjob_render="$(helm template test "$workdir/controller" \
  --set global.platformDomain=example.test \
  --set global.certificateIssuer=selfSigned \
  --show-only templates/controller-cronjob-quarter.yaml)"
grep -q 'name: REQUESTS_CA_BUNDLE' <<<"$cronjob_render" \
  || { echo "the usage upload CronJob must trust the platform certificate" >&2; exit 1; }
grep -q 'name: drycc-controller-ca-bundle' <<<"$cronjob_render" \
  || { echo "the usage upload CronJob is missing the CA init container" >&2; exit 1; }
grep -q 'mountPath: /ca-bundle' <<<"$cronjob_render" \
  || { echo "the usage upload CronJob is missing the CA mount" >&2; exit 1; }
grep -q 'secretName: drycc-tls' <<<"$cronjob_render" \
  || { echo "the usage upload CronJob is missing the certificate volume" >&2; exit 1; }

acme_render="$(render --set global.certificateIssuer=acme)"

grep -q 'value: https://drycc-passport.example.test' <<<"$acme_render" \
  || { echo "DRYCC_PASSPORT_URL must be https in ACME mode" >&2; exit 1; }
if grep -q 'REQUESTS_CA_BUNDLE' <<<"$acme_render"; then
  echo "ACME mode must not inject a CA bundle" >&2
  exit 1
fi
if grep -q 'secretName: drycc-tls' <<<"$acme_render"; then
  echo "ACME mode must not mount the platform certificate" >&2
  exit 1
fi

external_render="$(render --set passport.enabled=false --set global.certificateIssuer=external)"
grep -q 'name: DRYCC_CERTIFICATE_ISSUER' <<<"$external_render" \
  || { echo "issuer mode must be set without the Passport subchart" >&2; exit 1; }
grep -q 'value: "external"' <<<"$external_render" \
  || { echo "expected the external issuer env value" >&2; exit 1; }

echo "passport TLS render gate passed"
