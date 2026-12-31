from __future__ import annotations

from detbench.models import TelemetryEvent
from detbench.normalize import parse_sysmon_xml
from detbench.sensors.base import SensorAdapter

WINDOWS_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

CONFIG_TEMPLATE = """<Sysmon schemaversion="{schema}">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or"><ProcessCreate onmatch="exclude"/></RuleGroup>
    <RuleGroup name="" groupRelation="or"><NetworkConnect onmatch="exclude"/></RuleGroup>
    <RuleGroup name="" groupRelation="or"><FileCreate onmatch="exclude"/></RuleGroup>
  </EventFiltering>
</Sysmon>"""

LINUX_BOOTSTRAP = """set -e
if ! command -v sysmon >/dev/null; then
  if [ -f {installer} ]; then
    case {installer} in *.rpm) rpm -Uvh {installer} ;; *) dpkg -i {installer} ;; esac
  else
    echo "sysmon is not installed and no installer_path was given" >&2; exit 2
  fi
fi
cat > /tmp/detbench-sysmon.xml <<'DETBENCH_XML'
{config}
DETBENCH_XML
sysmon -accepteula -i /tmp/detbench-sysmon.xml || sysmon -c /tmp/detbench-sysmon.xml
"""

WINDOWS_BOOTSTRAP = """$ErrorActionPreference = 'Stop'
$config = 'C:\\Windows\\Temp\\detbench-sysmon.xml'
Set-Content -LiteralPath $config -Encoding ascii -Value '{config}'
$process = Start-Process -FilePath '{installer}' -ArgumentList "-accepteula -i $config" -Wait -PassThru
if ($process.ExitCode -ne 0) {{ throw "Sysmon exited with $($process.ExitCode)" }}
"""


class SysmonSensor(SensorAdapter):
    replaces_derived_events = True

    def render_config(self) -> str:
        return CONFIG_TEMPLATE.format(schema="4.90" if self.is_windows else "4.81")

    def render_bootstrap(self) -> str:
        template = WINDOWS_BOOTSTRAP if self.is_windows else LINUX_BOOTSTRAP
        return template.format(installer=self.installer_destination(), config=self.render_config())

    def render_healthcheck(self) -> str:
        if self.is_windows:
            return (
                "$ErrorActionPreference = 'Stop'\n"
                "if (-not (Get-Service -Name 'Sysmon*' | Where-Object Status -eq 'Running')) "
                "{ throw 'Sysmon is not running' }\n"
                f"Get-WinEvent -ListLog '{WINDOWS_CHANNEL}' | Out-Null"
            )
        return "systemctl is-active sysmon"

    def render_cursor(self) -> str:
        if self.is_windows:
            return f"(Get-WinEvent -LogName '{WINDOWS_CHANNEL}' -MaxEvents 1).RecordId"
        return "journalctl -q -n 1 --show-cursor | sed -n 's/^-- cursor: //p'"

    def render_collect(self, cursor: str) -> str:
        if self.is_windows:
            seen = int(cursor) if cursor.strip().isdigit() else 0
            return (
                "Start-Sleep -Seconds 2\n"
                f"Get-WinEvent -LogName '{WINDOWS_CHANNEL}' -FilterXPath '*[System[EventRecordID > {seen}]]' "
                "-Oldest -ErrorAction SilentlyContinue | ForEach-Object { $_.ToXml() }"
            )
        safe_cursor = "".join(char for char in cursor.strip() if char.isalnum() or char in "=;-_")
        after = f" --after-cursor='{safe_cursor}'" if safe_cursor else ""
        return f"sleep 2; journalctl -q -t sysmon -o cat{after}"

    def parse_collected(self, output: str, host: str) -> list[TelemetryEvent]:
        return parse_sysmon_xml(output, self.os, host)

    def setup_instructions(self) -> list[str]:
        if self.is_windows:
            return [
                "Download Sysmon from Microsoft Sysinternals and unpack it.",
                "Set sensor.installer_path to Sysmon64.exe.",
                "detbench installs it with a config that logs process, network and file events.",
            ]
        return [
            "Add the Microsoft package repository for your distro inside the base image.",
            "Install sysmonforlinux there, or set sensor.installer_path to its .deb or .rpm.",
            "Use a VM driver: Sysmon for Linux needs systemd and eBPF, so it does not work in a plain container.",
        ]
