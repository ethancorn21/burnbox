from __future__ import annotations

import json

import pytest
from conftest import FAKE_AID, FAKE_CID, FakeHttp
from pydantic import ValidationError

from detbench.errors import SensorError
from detbench.falcon import FalconClient
from detbench.models import LabInstance, LabProfile, OSKind, SensorConfig
from detbench.normalize import parse_sysmon_xml
from detbench.procs import CommandResult
from detbench.sensors import build_sensor

API_ENV = {"FALCON_CLIENT_ID": "client-id", "FALCON_CLIENT_SECRET": "client-secret"}
TAG = "FalconGroupingTags/detbench-ephemeral"


def make_sensor(kind: str, os_kind: str = "linux", env=None, http=None, base_dir=None, **config):
    profile = LabProfile(
        name="p", os=os_kind, driver="docker", image_or_vm="x", sensor=SensorConfig(kind=kind, **config)
    )
    return build_sensor(profile, env or {}, http or FakeHttp(), base_dir)


def falcon_lab(aid: str | None = FAKE_AID, installed: bool = True) -> LabInstance:
    metadata = {"hostname": "detbench-host", "sensor_installed_by_detbench": installed}
    return LabInstance(
        lab_id="lab-0123456789", profile_name="p", driver="qemu", os="linux", sensor_host_id=aid, metadata=metadata
    )


def falcon_http(tags=(TAG,)) -> FakeHttp:
    http = FakeHttp()
    http.on("POST", "/oauth2/token", 201, '{"access_token":"tok"}')
    http.on("GET", "/devices/entities/devices/v2", 200, json.dumps({"resources": [{"tags": list(tags)}]}))
    http.on("POST", "/devices/entities/devices-actions/v2", 202, '{"resources":[{"id":"x"}]}')
    return http


class TestFalcon:
    def test_linux_bootstrap(self):
        script = make_sensor(
            "crowdstrike-falcon", env={"FALCON_CID": FAKE_CID}, installer_path="falcon.deb"
        ).render_bootstrap()
        assert f"falconctl -s -f --cid={FAKE_CID} --tags=detbench-ephemeral" in script
        assert "installer=/tmp/detbench-sensor.deb" in script
        assert 'dpkg -i "$installer"' in script
        assert "systemctl start falcon-sensor" in script

    def test_windows_bootstrap(self):
        script = make_sensor(
            "crowdstrike-falcon",
            "windows",
            {"FALCON_CID": FAKE_CID},
            installer_path="WindowsSensor.exe",
            grouping_tag="lab/a,lab/b",
        ).render_bootstrap()
        assert f'/install /quiet /norestart CID={FAKE_CID} GROUPING_TAGS="lab/a,lab/b"' in script
        assert r"C:\Windows\Temp\detbench-sensor.exe" in script

    @pytest.mark.parametrize("tag", ["", "   ", "a b", "x;reboot", '"', "a,,b"])
    def test_bad_grouping_tags_are_refused(self, tag):
        with pytest.raises(ValidationError):
            SensorConfig(kind="crowdstrike-falcon", grouping_tag=tag)

    def test_grouping_tag_default(self):
        assert SensorConfig(kind="crowdstrike-falcon").grouping_tag == "detbench-ephemeral"

    def test_a_tag_that_was_emptied_later_is_refused(self):
        sensor = make_sensor("crowdstrike-falcon", env={"FALCON_CID": FAKE_CID}, installer_path="a.deb")
        sensor.config = sensor.config.model_copy(update={"grouping_tag": " "})
        with pytest.raises(SensorError, match="grouping tag"):
            sensor.render_bootstrap()

    @pytest.mark.parametrize("cid", ["", "short", f"{FAKE_CID}; rm -rf /"])
    def test_bad_cids_are_refused(self, cid):
        sensor = make_sensor("crowdstrike-falcon", env={"FALCON_CID": cid}, installer_path="a.deb")
        with pytest.raises(SensorError, match="FALCON_CID"):
            sensor.render_bootstrap()

    def test_cid_value_is_refused_as_a_variable_name(self):
        with pytest.raises(ValidationError):
            SensorConfig(cid_env=FAKE_CID)

    def test_missing_installer(self):
        with pytest.raises(SensorError, match="installer_path"):
            make_sensor("crowdstrike-falcon", env={"FALCON_CID": FAKE_CID}).render_bootstrap()

    def test_host_id_is_read_from_the_healthcheck(self):
        sensor = make_sensor("crowdstrike-falcon")
        assert sensor.parse_host_id(f'aid="{FAKE_AID}".') == FAKE_AID
        assert sensor.parse_host_id("aid is not set.") is None

    def test_setup_instructions_cover_the_essentials(self):
        text = " ".join(make_sensor("crowdstrike-falcon", "windows").setup_instructions())
        for part in (
            "Sensor downloads",
            "FALCON_CID",
            "detbench-ephemeral",
            "WindowsSensor.exe",
            "Hosts read and write",
        ):
            assert part in text

    def test_nuke_hides_the_host(self):
        http = falcon_http()
        result = make_sensor("crowdstrike-falcon", env=API_ENV, http=http).cleanup_on_nuke(falcon_lab())
        assert result.ok
        action = http.requests[-1]
        assert action["url"].endswith("/devices/entities/devices-actions/v2?action_name=hide_host")
        assert action["json"] == {"ids": [FAKE_AID]}
        assert action["headers"]["Authorization"] == "Bearer tok"
        assert http.requests[0]["form"] == {"client_id": "client-id", "client_secret": "client-secret"}

    def test_nuke_never_hides_a_host_without_the_tag(self):
        http = falcon_http(tags=["FalconGroupingTags/production"])
        result = make_sensor("crowdstrike-falcon", env=API_ENV, http=http).cleanup_on_nuke(falcon_lab())
        assert not result.ok
        assert "does not carry the grouping tag" in result.message
        assert not any("devices-actions" in request["url"] for request in http.requests)

    def test_nuke_finds_the_host_by_name_and_tag(self):
        http = falcon_http().on("GET", "/devices/queries/devices/v1", 200, json.dumps({"resources": [FAKE_AID]}))
        result = make_sensor("crowdstrike-falcon", env=API_ENV, http=http).cleanup_on_nuke(falcon_lab(aid=None))
        assert result.ok
        query = next(request["url"] for request in http.requests if "queries" in request["url"])
        assert "detbench-host" in query and "detbench-ephemeral" in query

    def test_nuke_hides_nothing_when_several_hosts_match(self):
        http = falcon_http().on("GET", "/devices/queries/devices/v1", 200, '{"resources":["a","b"]}')
        result = make_sensor("crowdstrike-falcon", env=API_ENV, http=http).cleanup_on_nuke(falcon_lab(aid=None))
        assert not result.ok
        assert "2 tagged hosts" in result.message

    def test_nuke_without_api_credentials_explains_itself(self):
        http = FakeHttp()
        result = make_sensor("crowdstrike-falcon", http=http).cleanup_on_nuke(falcon_lab())
        assert not result.ok
        assert "FALCON_CLIENT_ID" in result.message
        assert http.requests == []

    def test_nuke_keeps_a_sensor_that_came_with_the_image(self):
        http = FakeHttp()
        lab = falcon_lab(installed=False)
        result = make_sensor("crowdstrike-falcon", env=API_ENV, http=http).cleanup_on_nuke(lab)
        assert result.ok
        assert http.requests == []

    def test_nuke_cleanup_can_be_turned_off(self):
        http = FakeHttp()
        sensor = make_sensor("crowdstrike-falcon", env=API_ENV, http=http, cleanup_on_nuke=False)
        assert sensor.cleanup_on_nuke(falcon_lab()).ok
        assert http.requests == []

    def test_api_login_failure_is_reported(self):
        http = FakeHttp().on("POST", "/oauth2/token", 403, "{}")
        result = make_sensor("crowdstrike-falcon", env=API_ENV, http=http).cleanup_on_nuke(falcon_lab())
        assert not result.ok
        assert "login failed" in result.message

    def test_api_url_must_be_https(self):
        with pytest.raises(SensorError, match="https"):
            FalconClient("a", "b", "http://api.example")

    def test_other_clouds(self):
        http = falcon_http()
        env = {**API_ENV, "FALCON_BASE_URL": "https://api.eu-1.crowdstrike.com/"}
        FalconClient.from_env(env, http).token()
        assert http.requests[0]["url"] == "https://api.eu-1.crowdstrike.com/oauth2/token"


class TestSysmon:
    XML = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>1</EventID>"
        "<Computer>WIN1</Computer></System><EventData>"
        "<Data Name='UtcTime'>2026-01-02 03:04:05.678</Data><Data Name='Image'>C:\\a.exe</Data>"
        "<Data Name='CommandLine'>a.exe &amp; b</Data><Data Name='OriginalFileName'>PowerShell.EXE</Data>"
        "</EventData></Event>\r\n"
        "<Event><System><EventID>3</EventID></System><EventData><Data Name='DestinationPort'>443</Data>"
        "<Data Name='DestinationIp'>10.0.0.1</Data></EventData></Event><Event><broken></Event>"
    )

    def test_xml_becomes_events(self):
        process, network, broken = parse_sysmon_xml(self.XML, OSKind.windows, "fallback")
        assert (process.event_type, process.host, process.image) == ("process_creation", "WIN1", "C:\\a.exe")
        assert process.command_line == "a.exe & b"
        assert process.raw["OriginalFileName"] == "PowerShell.EXE"
        assert process.timestamp.isoformat() == "2026-01-02T03:04:05.678000+00:00"
        assert (network.event_type, network.host, network.dest_port) == ("network_connection", "fallback", 443)
        assert broken.event_type == "unparsed"

    def test_windows_bootstrap_and_collection(self):
        sensor = make_sensor("sysmon", "windows", installer_path="Sysmon64.exe")
        assert "-accepteula -i" in sensor.render_bootstrap()
        assert "<ProcessCreate" in sensor.render_bootstrap()
        assert "EventRecordID > 77" in sensor.render_collect("77")

    def test_linux_bootstrap_and_collection(self):
        sensor = make_sensor("sysmon")
        assert "sysmon -accepteula -i" in sensor.render_bootstrap()
        assert "--after-cursor='s=ab;i=1'" in sensor.render_collect("s=ab;i=1\n")
        assert "$(" not in sensor.render_collect("$(id)'`id`")


class TestCustom:
    def test_scripts_come_from_files_next_to_the_config(self, tmp_path):
        (tmp_path / "install.sh").write_text("echo install")
        sensor = make_sensor("custom", base_dir=tmp_path, custom_install_script="install.sh")
        assert sensor.render_bootstrap() == "echo install"

    def test_missing_scripts(self, tmp_path):
        with pytest.raises(SensorError, match="is required"):
            make_sensor("custom").render_bootstrap()
        with pytest.raises(SensorError, match="not found"):
            make_sensor("custom", base_dir=tmp_path, custom_install_script="no.sh").render_bootstrap()

    def test_cleanup_runs_in_the_lab(self):
        ran = []

        def run(script):
            ran.append(script)
            return CommandResult(0)

        sensor = make_sensor("custom", custom_cleanup_script="echo bye\n")
        assert sensor.cleanup_on_nuke(falcon_lab(), run).ok
        assert ran == ["echo bye\n"]
        assert not sensor.cleanup_on_nuke(falcon_lab(), lambda script: CommandResult(2, "", "no")).ok


@pytest.mark.parametrize("kind", ["local-telemetry", "sysmon", "crowdstrike-falcon", "custom"])
@pytest.mark.parametrize("os_kind", ["linux", "windows"])
def test_every_sensor_has_instructions(kind, os_kind):
    assert make_sensor(kind, os_kind).setup_instructions()
