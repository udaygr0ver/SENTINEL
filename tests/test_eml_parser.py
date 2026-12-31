from src.parsers.eml_parser import parse_eml


def test_parse_eml_phishing(tmp_path):
    eml_file = tmp_path / "test_phish.eml"
    
    eml_content = (
        b"From: attacker@evil-corp.com\r\n"
        b"To: victim@company.com\r\n"
        b"Subject: Action Required: Reset Your Password\r\n"
        b"Date: Mon, 12 Oct 2026 10:00:00 +0000\r\n"
        b"Authentication-Results: spf=fail dkim=fail\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please click here to verify: https://evil-c2-server.com/reset-password\r\n"
    )
    
    eml_file.write_bytes(eml_content)
    
    artifacts = parse_eml(str(eml_file))
    
    assert len(artifacts) >= 2
    types = [a.source_type for a in artifacts]
    assert "EML_HEADER" in types
    assert "EML_URL" in types
    
    # Check URL artifact
    url_art = next(a for a in artifacts if a.source_type == "EML_URL")
    assert url_art.ioc_detected == "https://evil-c2-server.com/reset-password"
    assert url_art.user == "victim@company.com"


def test_parse_eml_spoofing_html_links_and_sha256_attachment(tmp_path):
    eml_file = tmp_path / "spoof_phish.eml"
    eml_content = (
        b"From: IT Helpdesk <admin@company.com>\r\n"
        b"Reply-To: harvest@evil-lookalike.org\r\n"
        b"To: finance@company.com\r\n"
        b"Subject: Invoice Attachment\r\n"
        b"Date: Mon, 12 Oct 2026 11:00:00 +0000\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n"
        b"--B1\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Verify at <a href="https://steal-creds.ru/login">https://company.com/sso</a></p>\r\n'
        b"--B1\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b'Content-Disposition: attachment; filename="payload.ps1"\r\n\r\n'
        b"powershell -enc SQBFAFgA\r\n"
        b"--B1--\r\n"
    )
    eml_file.write_bytes(eml_content)
    arts = parse_eml(str(eml_file))
    by_type = {a.source_type: a for a in arts}
    assert "EML_SPOOF" in by_type and by_type["EML_SPOOF"].ioc_detected == "evil-lookalike.org"
    assert "EML_PHISH_LINK" in by_type and "steal-creds.ru" in by_type["EML_PHISH_LINK"].details
    assert "EML_ATTACHMENT" in by_type and "SHA256:" in by_type["EML_ATTACHMENT"].details
