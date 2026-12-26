#!/bin/bash
# Checks a built EventLens image before it is deployed: starts it with the limits of production and without network,
# sends the public qualification log through the API, scans it for high and critical vulnerabilities and writes an SBOM.
# CI runs this where a Docker daemon is available; run it by hand on a host that builds its own image.
#
# Usage: scripts/check-image.sh IMAGE REVISION [SBOM_PATH]
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 IMAGE REVISION [SBOM_PATH]" >&2
  exit 2
fi
image="$1"
revision="$2"
sbom_path="${3:-}"

fixture_url="https://raw.githubusercontent.com/omerbenamram/evtx/v0.12.2/samples/Security_short_selected.evtx"
fixture_sha256="50c87926d2dfed9776906ffbcc77e61577940910a71fb1c1871860a4e2213456"
alpine="alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
trivy="aquasec/trivy@sha256:a8ca29078522f30393bdb34225e4c0994d38f37083be81a42da3a2a7e1488e9e"

name="eventlens-check-$$-${RANDOM}"
work="$(mktemp -d)"
cleanup() {
  status=$?
  if [[ "${status}" -ne 0 ]]; then
    echo "EventLens image check failed for ${image}" >&2
    docker logs --tail 40 "${name}" >&2 2>/dev/null || true
  fi
  docker rm --force "${name}" >/dev/null 2>&1 || true
  docker volume rm "${name}" >/dev/null 2>&1 || true
  rm -rf "${work}"
  exit "${status}"
}
trap cleanup EXIT

curl --fail --silent --show-error --location --retry 5 --retry-all-errors "${fixture_url}" --output "${work}/security.evtx"
echo "${fixture_sha256}  ${work}/security.evtx" | sha256sum --check --status

docker run --detach --name "${name}" --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=128m --cap-drop=ALL --security-opt=no-new-privileges \
  --memory 1g --memory-swap 1g --cpus 2 --pids-limit 128 "${image}" >/dev/null

# Runs inside the container; the log arrives on standard input.
probe='
import json, sys, time, urllib.request
from app.parser import native_normalizer_active

base = "http://127.0.0.1:8000"
get = lambda path: urllib.request.urlopen(base + path, timeout=5).read()
for attempt in range(60):
    try:
        health = json.loads(get("/health"))
        break
    except OSError:
        time.sleep(1)
else:
    sys.exit("the service did not start within a minute")
if health["status"] != "ok" or health["revision"] != sys.argv[1]:
    sys.exit(f"unexpected health: {health}")
if b"bundled-demo" not in get("/api/demo"):
    sys.exit("the demo is missing")
for asset in ("favicon.svg", "favicon.ico", "apple-touch-icon.png", "eventlens-icon-192.png", "eventlens-icon-512.png", "site.webmanifest"):
    get("/" + asset)
if not native_normalizer_active():
    sys.exit("the native normalizer is missing from the image")
boundary = "eventlens-check"
head = f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"security.evtx\"\r\nContent-Type: application/octet-stream\r\n\r\n"
body = head.encode() + sys.stdin.buffer.read() + f"\r\n--{boundary}--\r\n".encode()
request = urllib.request.Request(base + "/api/analyze", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
parse = json.loads(urllib.request.urlopen(request, timeout=60).read())["parse"]
if (parse["status"], parse["parsed_events"]) != ("complete", 7):
    sys.exit(f"unexpected analysis: {parse}")
'
docker exec --interactive --workdir /app/backend "${name}" python -c "${probe}" "${revision}" < "${work}/security.evtx"
changed="$(docker diff "${name}")"
if [[ -n "${changed}" ]]; then
  printf 'The container wrote outside /tmp:\n%s\n' "${changed}" >&2
  exit 1
fi
echo "Runtime check passed (revision ${revision}, 7 of 7 events)."

# Through a volume, because a path of this shell need not exist on the host of a nested Docker daemon.
docker volume create "${name}" >/dev/null
docker save "${image}" | docker run --rm --interactive --volume "${name}:/scan" "${alpine}" sh -c 'cat > /scan/image.tar'
docker run --rm --volume "${name}:/scan:ro" "${trivy}" \
  image --input /scan/image.tar --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --no-progress --quiet
echo "Vulnerability scan passed (no high or critical findings)."

if [[ -n "${sbom_path}" ]]; then
  mkdir -p "$(dirname "${sbom_path}")"
  docker run --rm --volume "${name}:/scan:ro" "${trivy}" \
    image --input /scan/image.tar --format cyclonedx --quiet --output /dev/stdout > "${sbom_path}"
  test -s "${sbom_path}"
  echo "SBOM written to ${sbom_path}."
fi
