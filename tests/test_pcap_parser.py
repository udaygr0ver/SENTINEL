from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw, wrpcap

from src.parsers.pcap_parser import parse_pcap


def test_parse_pcap_success(tmp_path):
    pcap_file = tmp_path / "mock.cap"
    
    pkt1 = IP(src='192.168.1.100', dst='10.0.0.5')/TCP(sport=12345, dport=80)/Raw(load='GET /login HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n')
    pkt2 = IP(src='10.0.0.5', dst='192.168.1.100')/TCP(sport=80, dport=12345)/Raw(load='HTTP/1.1 200 OK\r\n\r\n')
    
    wrpcap(str(pcap_file), [pkt1, pkt2])
    
    artifacts = parse_pcap(str(pcap_file))
    assert len(artifacts) == 2
    
def test_parse_pcap_dns_tunneling(tmp_path):
    pcap_file = tmp_path / "dns_tunnel.cap"
    
    # Very high entropy / long string typical of Iodine/DNSCat2
    long_subdomain = "xksjdfhsjdkfhsjkdhfjshdfjksdhfjksdhfjsdhfjksdhfjsdhfjsdhfjsdf.evil.com"
    
    pkt_dns = IP(src='192.168.1.100', dst='8.8.8.8')/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname=long_subdomain))
    
    wrpcap(str(pcap_file), [pkt_dns])
    
    artifacts = parse_pcap(str(pcap_file))
    
    assert len(artifacts) == 1
    art = artifacts[0]
    assert art.source_type == "PCAP_DNS_TUNNEL"
    assert "ANOMALY DETECTED" in art.details

def test_parse_pcap_c2_beacon(tmp_path):
    pcap_file = tmp_path / "c2_beacon.cap"
    
    # Generate 6 packets to the same destination
    pkts = []
    for _ in range(6):
        pkts.append(IP(src='192.168.1.50', dst='103.45.67.89')/TCP(sport=50000, dport=443))
        
    wrpcap(str(pcap_file), pkts)
    
    artifacts = parse_pcap(str(pcap_file))
    
    # We expect 1 C2 beacon artifact (no HTTP artifacts because no payload)
    assert len(artifacts) == 1
    art = artifacts[0]
    assert art.source_type == "PCAP_C2_BEACON"
    assert "103.45.67.89:443" in art.details
    assert "6 connections" in art.details
    
def test_parse_pcap_invalid_file():
    artifacts = parse_pcap("non_existent_file.cap")
    assert artifacts == []


def test_parse_pcap_tls_sni_ja3_and_lateral_movement(tmp_path):
    import struct

    pcap_file = tmp_path / "tls_lat.pcap"
    # Minimal valid TLS 1.2 ClientHello with SNI=c2-panel.bad.org
    sni_bytes = b"c2-panel.bad.org"
    sni_ext = struct.pack("!HHBHH", 0x0000, len(sni_bytes) + 5, 0x00, len(sni_bytes), len(sni_bytes))
    # Fix SNI extension layout cleanly: list_len(2) + type(1=0) + name_len(2) + name
    sni_payload = struct.pack("!HBH", len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes
    sni_ext = struct.pack("!HH", 0x0000, len(sni_payload)) + sni_payload
    hs_body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + struct.pack("!BB", 1, 0)
        + struct.pack("!H", len(sni_ext))
        + sni_ext
    )
    hs = b"\x01" + len(hs_body).to_bytes(3, "big") + hs_body
    tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    p_tls = IP(src="10.0.0.5", dst="198.51.100.77") / TCP(sport=51000, dport=443) / Raw(load=tls_rec)
    p_smb = IP(src="10.0.0.5", dst="10.0.0.25") / TCP(sport=51001, dport=445)
    wrpcap(str(pcap_file), [p_tls, p_smb])

    arts = parse_pcap(str(pcap_file))
    types = {a.source_type: a for a in arts}
    assert "PCAP_TLS_SNI" in types
    assert types["PCAP_TLS_SNI"].ioc_detected == "c2-panel.bad.org"
    assert "JA3:" in types["PCAP_TLS_SNI"].details
    assert "PCAP_LATERAL" in types
    assert "SMB" in types["PCAP_LATERAL"].details and types["PCAP_LATERAL"].ioc_detected == "10.0.0.25"
