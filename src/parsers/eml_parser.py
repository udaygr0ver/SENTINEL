from __future__ import annotations

import email
import hashlib
import re
from datetime import timezone
from email import policy
from email.utils import parseaddr, parsedate_to_datetime
from urllib.parse import urlparse

from src.schema import ForensicArtifact, utc_now_iso

_HTML_LINK_RE = re.compile(r'<a[^>]+href=["\'](https?://[^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)


def _parse_email_timestamp(raw_date: str | None) -> str:
    if raw_date:
        try:
            dt = parsedate_to_datetime(raw_date)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            pass
    return utc_now_iso()


def _extract_domain(addr_header: str | None) -> str:
    _, email_addr = parseaddr(addr_header or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].lower().strip("> ")
    return ""


def parse_eml(file_path: str) -> list[ForensicArtifact]:
    """Parse RFC 5322 email headers, spoofing indicators, URLs, HTML deceptive links, and SHA-256/MD5 attachments."""
    artifacts: list[ForensicArtifact] = []

    try:
        with open(file_path, "rb") as f:
            msg = email.message_from_binary_file(f, policy=policy.default)

        subject = msg.get("Subject", "No Subject")
        sender = msg.get("From", "Unknown Sender")
        recipient = msg.get("To", "Unknown Recipient")
        reply_to = msg.get("Reply-To")
        return_path = msg.get("Return-Path")
        event_ts = _parse_email_timestamp(msg.get("Date"))

        auth_results = msg.get("Authentication-Results", "None")
        header_details = f"Subject: {subject}\nSender: {sender}\nRecipient: {recipient}\nAuth: {auth_results}"
        artifacts.append(
            ForensicArtifact(
                timestamp=event_ts,
                source_type="EML_HEADER",
                host="EMAIL_SERVER",
                user=recipient,
                details=header_details,
                ioc_detected=None,
            )
        )

        # Check From vs Reply-To / Return-Path domain spoofing
        from_dom = _extract_domain(sender)
        for label, other_hdr in (("Reply-To", reply_to), ("Return-Path", return_path)):
            other_dom = _extract_domain(other_hdr)
            if from_dom and other_dom and from_dom != other_dom:
                artifacts.append(
                    ForensicArtifact(
                        timestamp=event_ts,
                        source_type="EML_SPOOF",
                        host="EMAIL_SERVER",
                        user=recipient,
                        details=f"Sender Spoofing Mismatch: From domain '{from_dom}' != {label} domain '{other_dom}' (MITRE: T1566)",
                        ioc_detected=other_dom,
                    )
                )

        seen_urls: set[str] = set()
        body = msg.get_body(preferencelist=("plain", "html"))
        if body:
            body_content = str(body.get_content() or "")
            for url in re.findall(r"(https?://[^\s<>\"']+)", body_content):
                clean = url.strip("\"'.,;>)")
                if clean not in seen_urls:
                    seen_urls.add(clean)
                    artifacts.append(
                        ForensicArtifact(
                            timestamp=event_ts,
                            source_type="EML_URL",
                            host="EMAIL_SERVER",
                            user=recipient,
                            details=f"URL Found in Body: {clean}",
                            ioc_detected=clean,
                        )
                    )

        # Inspect HTML parts explicitly for deceptive <a href="...">displayed-url</a> spoofing
        for part in msg.walk():
            if part.get_content_type() == "text/html":
                html_txt = str(part.get_content() or "")
                for href, anchor_txt in _HTML_LINK_RE.findall(html_txt):
                    clean_anchor = re.sub(r"<[^>]+>", "", anchor_txt).strip()
                    clean_href = href.strip()
                    if clean_href not in seen_urls:
                        seen_urls.add(clean_href)
                        artifacts.append(
                            ForensicArtifact(
                                timestamp=event_ts,
                                source_type="EML_URL",
                                host="EMAIL_SERVER",
                                user=recipient,
                                details=f"HTML Link Found: {clean_href}",
                                ioc_detected=clean_href,
                            )
                        )
                    if clean_anchor.startswith(("http://", "https://")):
                        href_host = (urlparse(clean_href).hostname or "").lower()
                        disp_host = (urlparse(clean_anchor).hostname or "").lower()
                        if href_host and disp_host and href_host != disp_host:
                            artifacts.append(
                                ForensicArtifact(
                                    timestamp=event_ts,
                                    source_type="EML_PHISH_LINK",
                                    host="EMAIL_SERVER",
                                    user=recipient,
                                    details=f"Deceptive Link Mismatch: Displayed '{disp_host}' -> Actual href '{clean_href}' (MITRE: T1566.002)",
                                    ioc_detected=clean_href,
                                )
                            )

        for part in msg.iter_attachments():
            filename = part.get_filename()
            if filename:
                payload = part.get_payload(decode=True)
                md5_hash = hashlib.md5(payload).hexdigest() if payload else "unknown"
                sha256_hash = hashlib.sha256(payload).hexdigest() if payload else "unknown"
                artifacts.append(
                    ForensicArtifact(
                        timestamp=event_ts,
                        source_type="EML_ATTACHMENT",
                        host="EMAIL_SERVER",
                        user=recipient,
                        details=f"Attachment: {filename} (MD5: {md5_hash}, SHA256: {sha256_hash})",
                        ioc_detected=sha256_hash if payload else md5_hash,
                    )
                )

    except Exception as e:
        print(f"Error parsing EML {file_path}: {e}")

    return artifacts
