from unittest.mock import MagicMock, patch

from src.parsers.evtx_parser import parse_evtx

MOCK_XML_4688 = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4688</EventID>
    <TimeCreated SystemTime="2026-08-19T10:15:30.000000Z" />
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">Admin</Data>
    <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c powershell -enc JABz...=</Data>
  </EventData>
</Event>
"""

MOCK_XML_4624 = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <TimeCreated SystemTime="2026-08-19T10:10:00.000000Z" />
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">Admin</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="IpAddress">10.0.0.50</Data>
  </EventData>
</Event>
"""

@patch('src.parsers.evtx_parser.Evtx')
def test_parse_evtx(mock_evtx_class):
    # Setup mock EVTX records
    mock_log = MagicMock()
    
    mock_record_1 = MagicMock()
    mock_record_1.xml.return_value = MOCK_XML_4688
    
    mock_record_2 = MagicMock()
    mock_record_2.xml.return_value = MOCK_XML_4624
    
    mock_log.records.return_value = [mock_record_1, mock_record_2]
    
    # Evtx is used as a context manager: with Evtx(...) as log:
    mock_evtx_class.return_value.__enter__.return_value = mock_log
    
    artifacts = parse_evtx("dummy.evtx")
    
    assert len(artifacts) == 2
    
    art1 = artifacts[0]
    assert art1.source_type == "EVTX_4688"
    assert art1.host == "WORKSTATION-01"
    assert art1.user == "Admin"
    assert "cmd.exe /c powershell" in art1.details
    
    art2 = artifacts[1]
    assert art2.source_type == "EVTX_4624"
    assert art2.ioc_detected == "10.0.0.50"
    assert "Logon Type: 3" in art2.details


@patch('src.parsers.evtx_parser.Evtx')
def test_parse_evtx_extended_and_sysmon(mock_evtx_class):
    xml_1102 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1102</EventID><TimeCreated SystemTime="2026-08-19T10:20:00Z"/><Computer>DC01</Computer><Channel>Security</Channel></System><EventData><Data Name="SubjectUserName">evil_admin</Data></EventData></Event>"""
    xml_sysmon1 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID><TimeCreated SystemTime="2026-08-19T10:21:00Z"/><Computer>DC01</Computer><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="User">CORP\\alice</Data><Data Name="Image">C:\\Temp\\beacon.exe</Data><Data Name="CommandLine">beacon.exe -c 198.51.100.1</Data><Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>"""
    xml_sysmon3 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>3</EventID><TimeCreated SystemTime="2026-08-19T10:22:00Z"/><Computer>DC01</Computer><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="User">CORP\\alice</Data><Data Name="Image">C:\\Temp\\beacon.exe</Data><Data Name="DestinationIp">198.51.100.90</Data><Data Name="DestinationPort">8443</Data></EventData></Event>"""

    mock_log = MagicMock()
    mock_log.records.return_value = [
        MagicMock(xml=MagicMock(return_value=xml_1102)),
        MagicMock(xml=MagicMock(return_value=xml_sysmon1)),
        MagicMock(xml=MagicMock(return_value=xml_sysmon3)),
    ]
    mock_evtx_class.return_value.__enter__.return_value = mock_log

    arts = parse_evtx("sysmon.evtx")
    assert [a.source_type for a in arts] == ["EVTX_1102", "EVTX_SYSMON_1", "EVTX_SYSMON_3"]
    assert arts[0].ioc_detected == "event_log_cleared"
    assert arts[2].ioc_detected == "198.51.100.90"
