from __future__ import annotations

import re

from detbench.errors import DetbenchError, SensorError
from detbench.falcon import TAG_PREFIX, FalconClient
from detbench.models import LabInstance
from detbench.sensors.base import CleanupResult, ScriptRunner, SensorAdapter

CID_PATTERN = re.compile(r"^[0-9A-Fa-f]{32}-[0-9A-Fa-f]{2}$")
AID_PATTERN = re.compile(r"aid=\"?([0-9a-f]{32})\"?", re.IGNORECASE)
WINDOWS_AID_KEY = (
    r"HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}"
    r"\{16e0423f-7058-48c9-a204-725362b67639}\Default"
)

LINUX_BOOTSTRAP = """set -e
installer={installer}
case "$installer" in
  *.deb) dpkg -i "$installer" || {{ apt-get update && apt-get install -f -y; }} ;;
  *.rpm) if command -v dnf >/dev/null; then dnf install -y "$installer"; else yum install -y "$installer"; fi ;;
  *) echo "expected a .deb or .rpm falcon-sensor package" >&2; exit 2 ;;
esac
/opt/CrowdStrike/falconctl -s -f --cid={cid} --tags={tags}
if command -v systemctl >/dev/null; then systemctl start falcon-sensor; else service falcon-sensor start; fi
rm -f "$installer"
"""

WINDOWS_BOOTSTRAP = """$ErrorActionPreference = 'Stop'
$arguments = '/install /quiet /norestart CID={cid} GROUPING_TAGS="{tags}"'
$process = Start-Process -FilePath '{installer}' -ArgumentList $arguments -Wait -PassThru
if ($process.ExitCode -ne 0) {{ throw "WindowsSensor.exe exited with $($process.ExitCode)" }}
Remove-Item -LiteralPath '{installer}' -Force
"""

LINUX_HEALTHCHECK = """pgrep falcon-sensor >/dev/null || { echo "falcon-sensor is not running" >&2; exit 1; }
/opt/CrowdStrike/falconctl -g --aid
/opt/CrowdStrike/falconctl -g --aid | grep -Eq '[0-9a-f]{32}'
"""

WINDOWS_HEALTHCHECK = f"""$ErrorActionPreference = 'Stop'
if ((Get-Service -Name CSFalconService).Status -ne 'Running') {{ throw 'CSFalconService is not running' }}
$bytes = (Get-ItemProperty -Path '{WINDOWS_AID_KEY}' -Name AG).AG
'aid=' + (($bytes | ForEach-Object {{ $_.ToString('x2') }}) -join '')
"""


class CrowdStrikeSensor(SensorAdapter):
    def _cid(self) -> str:
        cid = self.env.get(self.config.cid_env, "").strip()
        if not cid:
            raise SensorError(
                f"{self.config.cid_env} is not set",
                "Copy the CID with checksum from Falcon: Host setup and management > Deploy > Sensor downloads.",
            )
        if not CID_PATTERN.fullmatch(cid):
            raise SensorError(
                f"{self.config.cid_env} is not a CID with checksum",
                "Expected 32 hex characters, a dash and 2 more, for example 0123...CDEF-01.",
            )
        return cid

    def _tags(self) -> str:
        tags = self.config.grouping_tag.strip()
        if not tags:
            raise SensorError("a Falcon lab host must have a grouping tag")
        return tags

    def render_bootstrap(self) -> str:
        if not self.config.installer_path:
            raise SensorError(
                "sensor.installer_path is not set and the base image has no running Falcon sensor",
                "Download the sensor from your Falcon console and set sensor.installer_path.",
            )
        template = WINDOWS_BOOTSTRAP if self.is_windows else LINUX_BOOTSTRAP
        return template.format(cid=self._cid(), tags=self._tags(), installer=self.installer_destination())

    def render_healthcheck(self) -> str:
        return WINDOWS_HEALTHCHECK if self.is_windows else LINUX_HEALTHCHECK

    def parse_host_id(self, output: str) -> str | None:
        match = AID_PATTERN.search(output)
        return match.group(1).lower() if match else None

    def required_env(self) -> list[str]:
        return [self.config.cid_env]

    def cleanup_on_nuke(self, lab: LabInstance, run_script: ScriptRunner | None = None) -> CleanupResult | None:
        if not self.config.cleanup_on_nuke:
            return CleanupResult(True, "Falcon host cleanup is turned off for this profile.")
        if not lab.metadata.get("sensor_installed_by_detbench"):
            return CleanupResult(True, "Falcon host kept: the sensor came with the base image and will be reused.")
        hostname = str(lab.metadata.get("hostname", ""))
        described = f"host {hostname!r} (aid {lab.sensor_host_id or 'unknown'})"
        try:
            client = FalconClient.from_env(self.env, self.transport)
            if client is None:
                return CleanupResult(
                    False,
                    f"Falcon {described} was not hidden: set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET, "
                    "or hide it by hand in Host management.",
                )
            return self._hide(client, lab, hostname, described)
        except DetbenchError as error:
            return CleanupResult(False, f"Falcon {described} was not hidden: {error.message}")

    def _hide(self, client: FalconClient, lab: LabInstance, hostname: str, described: str) -> CleanupResult:
        tag = self._tags().split(",")[0]
        host_id = lab.sensor_host_id
        if not host_id:
            found = client.find_host_ids(hostname, tag)
            if len(found) != 1:
                return CleanupResult(False, f"Falcon {described} was not hidden: {len(found)} tagged hosts match.")
            host_id = found[0]
        if f"{TAG_PREFIX}{tag}" not in client.host_tags(host_id):
            return CleanupResult(
                False, f"Falcon {described} was not hidden: it does not carry the grouping tag {tag!r}."
            )
        client.hide_host(host_id)
        return CleanupResult(True, f"Falcon host {host_id} is hidden.")

    def setup_instructions(self) -> list[str]:
        package = "WindowsSensor.exe" if self.is_windows else "falcon-sensor .deb or .rpm for the guest distro"
        return [
            "Get permission from your Falcon admin to enroll lab hosts in the tenant.",
            f"In Falcon open Host setup and management > Deploy > Sensor downloads and download the {package}.",
            f"Set sensor.installer_path to that file, and put the CID with checksum in {self.config.cid_env}.",
            f"Create a host group with the assignment rule: Grouping Tags include {self.config.grouping_tag}. "
            "Give it a lab-only prevention policy.",
            "Optional: create an API client with Hosts read and write, then set FALCON_CLIENT_ID and "
            "FALCON_CLIENT_SECRET so that nuke hides the lab host.",
            "Use a VM driver. The host sensor loads into a kernel, so it does not work in a plain Linux container.",
        ]
