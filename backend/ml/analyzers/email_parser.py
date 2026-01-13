"""
Email Parser - Handles parsing of raw emails and .eml/.msg files
"""

import re
import email
from email import policy
from email.parser import BytesParser, Parser
from typing import Dict, Optional, List, Tuple
import logging

logger = logging.getLogger(__name__)


class EmailParser:
    """Parse emails from various formats."""
    
    def __init__(self):
        self.url_pattern = re.compile(
            r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
        )
    
    def parse_raw(self, raw_email: str) -> Dict:
        """
        Parse a raw email string (with or without headers).
        """
        result = {
            "sender": "",
            "sender_name": "",
            "reply_to": "",
            "to": "",
            "subject": "",
            "body": "",
            "html_body": "",
            "headers": {},
            "urls": [],
            "has_headers": False
        }
        
        try:
            # Check if this looks like a complete email with headers
            if self._has_email_headers(raw_email):
                msg = email.message_from_string(raw_email, policy=policy.default)
                result = self._extract_from_message(msg)
                result["has_headers"] = True
            else:
                # Just body text
                result["body"] = raw_email
                result["urls"] = self._extract_urls(raw_email)
        except Exception as e:
            logger.warning(f"Failed to parse email: {e}")
            result["body"] = raw_email
            result["urls"] = self._extract_urls(raw_email)
        
        return result
    
    def parse_file(self, contents: bytes, filename: str) -> Dict:
        """
        Parse an email file (.eml or .msg).
        """
        if filename.endswith('.eml'):
            return self._parse_eml(contents)
        elif filename.endswith('.msg'):
            return self._parse_msg(contents)
        else:
            raise ValueError(f"Unsupported file type: {filename}")
    
    def _parse_eml(self, contents: bytes) -> Dict:
        """Parse .eml file format."""
        try:
            msg = BytesParser(policy=policy.default).parsebytes(contents)
            result = self._extract_from_message(msg)
            result["has_headers"] = True
            return result
        except Exception as e:
            logger.error(f"Failed to parse .eml file: {e}")
            # Try as plain text
            text = contents.decode('utf-8', errors='ignore')
            return self.parse_raw(text)
    
    def _parse_msg(self, contents: bytes) -> Dict:
        """
        Parse .msg file format (Outlook).
        Note: Full .msg support requires additional libraries.
        For now, attempt basic extraction.
        """
        # Try to extract text content
        try:
            text = contents.decode('utf-8', errors='ignore')
            return self.parse_raw(text)
        except Exception as e:
            logger.error(f"Failed to parse .msg file: {e}")
            return {
                "sender": "",
                "sender_name": "",
                "reply_to": "",
                "to": "",
                "subject": "",
                "body": "",
                "html_body": "",
                "headers": {},
                "urls": [],
                "has_headers": False
            }
    
    def _extract_from_message(self, msg: email.message.Message) -> Dict:
        """Extract data from an email Message object."""
        result = {
            "sender": "",
            "sender_name": "",
            "reply_to": "",
            "to": "",
            "subject": "",
            "body": "",
            "html_body": "",
            "headers": {},
            "urls": [],
            "has_headers": True
        }
        
        # Extract headers
        result["sender"] = str(msg.get("From", ""))
        result["reply_to"] = str(msg.get("Reply-To", ""))
        result["to"] = str(msg.get("To", ""))
        result["subject"] = str(msg.get("Subject", ""))
        
        # Parse sender name and email
        if result["sender"]:
            name, addr = email.utils.parseaddr(result["sender"])
            result["sender_name"] = name
            result["sender"] = addr if addr else result["sender"]
        
        # Store important headers
        for header in ["Received", "X-Originating-IP", "Authentication-Results", 
                       "DKIM-Signature", "SPF"]:
            if msg.get(header):
                result["headers"][header] = str(msg.get(header))
        
        # Extract body
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                if content_type == "text/plain":
                    try:
                        result["body"] = part.get_content()
                    except:
                        result["body"] = str(part.get_payload(decode=True))
                elif content_type == "text/html":
                    try:
                        result["html_body"] = part.get_content()
                    except:
                        result["html_body"] = str(part.get_payload(decode=True))
        else:
            content_type = msg.get_content_type()
            try:
                content = msg.get_content()
            except:
                content = str(msg.get_payload(decode=True))
            
            if content_type == "text/html":
                result["html_body"] = content
                result["body"] = self._strip_html(content)
            else:
                result["body"] = content
        
        # Extract URLs from body and HTML
        all_text = f"{result['body']} {result['html_body']}"
        result["urls"] = self._extract_urls(all_text)
        
        return result
    
    def _has_email_headers(self, text: str) -> bool:
        """Check if text appears to have email headers."""
        header_patterns = [
            r'^From:\s*',
            r'^To:\s*',
            r'^Subject:\s*',
            r'^Date:\s*',
            r'^Received:\s*',
        ]
        for pattern in header_patterns:
            if re.search(pattern, text, re.MULTILINE | re.IGNORECASE):
                return True
        return False
    
    def _extract_urls(self, text: str) -> List[str]:
        """Extract all URLs from text."""
        urls = self.url_pattern.findall(text)
        # Clean up URLs
        cleaned = []
        for url in urls:
            # Remove trailing punctuation
            url = re.sub(r'[.,;:!?\'">\])\}]+$', '', url)
            if url and url not in cleaned:
                cleaned.append(url)
        return cleaned
    
    def _strip_html(self, html: str) -> str:
        """Remove HTML tags from text."""
        # Simple HTML stripping
        text = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<style[^>]*>.*?</style>', '', text, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<[^>]+>', ' ', text)
        text = re.sub(r'\s+', ' ', text)
        return text.strip()
    
    def construct_email(self, sender: str = "", subject: str = "", 
                       body: str = "", links: List[str] = None) -> Dict:
        """
        Construct an email dict from individual components.
        """
        links = links or []
        return {
            "sender": sender,
            "sender_name": "",
            "reply_to": "",
            "to": "",
            "subject": subject,
            "body": body,
            "html_body": "",
            "headers": {},
            "urls": links + self._extract_urls(body),
            "has_headers": False
        }
