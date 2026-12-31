from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from Evtx.Evtx import Evtx

from src.schema import ForensicArtifact

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def extract_event_data(event_xml: str):
    """Parses EVTX XML string and extracts EventID, Timestamp, Computer, Channel, and EventData."""
    try:
        root = ET.fromstring(event_xml)
        system = root.find(f"{NS}System")
        event_id_el = system.find(f"{NS}EventID") if system is not None else None
        event_id = event_id_el.text if event_id_el is not None else None

        time_created = system.find(f"{NS}TimeCreated") if system is not None else None
        timestamp = (
            time_created.attrib.get("SystemTime")
            if time_created is not None
            else datetime.now(timezone.utc).isoformat()
        )

        comp_el = system.find(f"{NS}Computer") if system is not None else None
        computer = comp_el.text if comp_el is not None else "UNKNOWN"

        chan_el = system.find(f"{NS}Channel") if system is not None else None
        channel = (chan_el.text or "") if chan_el is not None else ""

        event_data = root.find(f"{NS}EventData")
        data_dict: dict[str, str] = {}
        if event_data is not None:
            for data in event_data.findall(f"{NS}Data"):
                name = data.attrib.get("Name")
                if name:
                    data_dict[name] = data.text or ""

        return event_id, timestamp, computer, data_dict, channel
    except Exception:
        return None, None, None, {}, ""


def parse_evtx(file_path: str) -> list[ForensicArtifact]:
    """Parses Windows Security/System/PowerShell/Sysmon EVTX records into normalized artifacts."""
    target_windows_ids = {"4688", "4624", "4625", "7045", "4104", "1102", "104", "4698", "4648", "4720", "4732"}
    target_sysmon_ids = {"1", "3", "11", "22"}

    artifacts: list[ForensicArtifact] = []
    try:
        with Evtx(file_path) as evtx_file:
            for record in evtx_file.records():
                event_xml = record.xml()
                extracted = extract_event_data(event_xml)
                if len(extracted) == 4:
                    event_id, timestamp, computer, data_dict = extracted  # type: ignore[misc]
                    channel = ""
                else:
                    event_id, timestamp, computer, data_dict, channel = extracted

                is_sysmon = "sysmon" in (channel or "").lower() or any(
                    k in data_dict for k in ("Image", "DestinationIp", "QueryName", "TargetFilename")
                )

                if is_sysmon and event_id in target_sysmon_ids:
                    user = data_dict.get("User", "SYSTEM")
                    image = data_dict.get("Image", "")
                    details = ""
                    ioc = None
                    if event_id == "1":
                        cmdline = data_dict.get("CommandLine", "")
                        parent = data_dict.get("ParentImage", "")
                        details = f"Sysmon ProcessCreate: {image} | Cmdline: {cmdline} | Parent: {parent}"
                    elif event_id == "3":
                        dst_ip = data_dict.get("DestinationIp", "")
                        dst_port = data_dict.get("DestinationPort", "")
                        details = f"Sysmon NetworkConnect: {image} -> {dst_ip}:{dst_port}"
                        ioc = dst_ip if dst_ip and dst_ip not in ("127.0.0.1", "::1") else None
                    elif event_id == "11":
                        tf = data_dict.get("TargetFilename", "")
                        details = f"Sysmon FileCreate: {image} wrote {tf}"
                    elif event_id == "22":
                        qname = data_dict.get("QueryName", "")
                        qres = data_dict.get("QueryResults", "")
                        details = f"Sysmon DNS Query: {image} resolved {qname} ({qres[:100]})"
                        ioc = qname if len(qname) > 55 else None
                    artifacts.append(
                        ForensicArtifact(
                            timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
                            source_type=f"EVTX_SYSMON_{event_id}",
                            host=computer,
                            user=user,
                            details=details,
                            ioc_detected=ioc,
                        )
                    )
                    continue

                if event_id in target_windows_ids:
                    details = ""
                    user = data_dict.get("SubjectUserName") or "UNKNOWN"
                    ioc = None

                    if event_id == "4688":
                        cmdline = data_dict.get("CommandLine", "")
                        proc = data_dict.get("NewProcessName", "")
                        details = f"Process: {proc} | Cmdline: {cmdline}"
                    elif event_id in ("4624", "4625"):
                        logon_type = data_dict.get("LogonType", "")
                        ip = data_dict.get("IpAddress", "")
                        user = data_dict.get("TargetUserName") or user
                        details = f"Logon Type: {logon_type} | IP: {ip}"
                        ioc = ip if ip and ip not in ("-", "::1", "127.0.0.1") else None
                    elif event_id == "4648":
                        target_srv = data_dict.get("TargetServerName", "")
                        target_user = data_dict.get("TargetUserName", "")
                        ip = data_dict.get("IpAddress", "")
                        details = f"Explicit Credentials Logon -> {target_user}@{target_srv} from {ip} (MITRE: T1078)"
                        ioc = ip if ip and ip != "-" else None
                    elif event_id == "7045":
                        svc_name = data_dict.get("ServiceName", "")
                        img_path = data_dict.get("ImagePath", "")
                        details = f"Service: {svc_name} | Path: {img_path}"
                    elif event_id == "4104":
                        script_block = data_dict.get("ScriptBlockText", "")
                        details = f"PowerShell Script: {script_block[:250]}..."
                    elif event_id in ("1102", "104"):
                        details = f"Audit/Event Log Cleared by {user} (Event {event_id}) (MITRE: T1070.001)"
                        ioc = "event_log_cleared"
                    elif event_id == "4698":
                        task = data_dict.get("TaskName", "")
                        tcontent = data_dict.get("TaskContent", "")[:140]
                        details = f"Scheduled Task Created: {task} {tcontent} (MITRE: T1053.005)"
                    elif event_id == "4720":
                        new_user = data_dict.get("TargetUserName", "")
                        details = f"Local/Domain Account Created: {new_user} by {user} (MITRE: T1136.001)"
                    elif event_id == "4732":
                        member = data_dict.get("MemberName") or data_dict.get("MemberSid") or ""
                        grp = data_dict.get("TargetUserName", "")
                        details = f"Member Added to Security Group '{grp}': {member} (MITRE: T1098)"

                    artifacts.append(
                        ForensicArtifact(
                            timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
                            source_type=f"EVTX_{event_id}",
                            host=computer,
                            user=user,
                            details=details,
                            ioc_detected=ioc,
                        )
                    )
    except Exception as e:
        print(f"Error parsing EVTX {file_path}: {e}")

    return artifacts
