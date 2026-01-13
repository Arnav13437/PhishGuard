"""
Header Analyzer - Analyzes email headers for authentication and spoofing
"""

import re
from typing import Dict, List, Tuple
import logging

logger = logging.getLogger(__name__)


class HeaderAnalyzer:
    """Analyze email headers for authentication issues and spoofing."""
    
    # Known free email providers
    FREE_EMAIL_PROVIDERS = {
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
        "aol.com", "mail.com", "protonmail.com", "icloud.com",
        "yandex.com", "zoho.com"
    }
    
    # Domains that should never send emails asking for verification
    IMPERSONATED_DOMAINS = {
        "paypal.com", "amazon.com", "apple.com", "microsoft.com",
        "google.com", "facebook.com", "instagram.com", "netflix.com",
        "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
        "ups.com", "fedex.com", "usps.com", "dhl.com"
    }
    
    def __init__(self):
        pass
    
    def analyze_sender(
        self, 
        sender: str, 
        reply_to: str = "", 
        headers: Dict = None
    ) -> Tuple[Dict, int, List[Dict]]:
        """
        Analyze sender information and headers.
        
        Returns:
            - sender_analysis: dict with email, domain, is_spoofed, issues
            - risk_score: contribution to total risk
            - indicators: threat indicators found
        """
        headers = headers or {}
        
        result = {
            "email": sender,
            "domain": "",
            "is_spoofed": False,
            "issues": []
        }
        
        risk_score = 0
        indicators = []
        
        # Extract domain from sender
        if sender:
            domain_match = re.search(r'@([^\s>]+)', sender)
            if domain_match:
                result["domain"] = domain_match.group(1).lower()
        
        # Check for domain spoofing patterns
        if result["domain"]:
            # Check for lookalike domains
            spoof_check = self._check_domain_spoofing(result["domain"])
            if spoof_check:
                result["is_spoofed"] = True
                result["issues"].append(spoof_check)
                risk_score += 25
                indicators.append({
                    "id": "spoofed_sender",
                    "title": "Suspicious Sender Domain",
                    "description": spoof_check,
                    "severity": "high",
                    "category": "header"
                })
        
        # Check reply-to mismatch
        if reply_to and sender:
            reply_domain = self._extract_domain(reply_to)
            sender_domain = result["domain"]
            
            if reply_domain and sender_domain and reply_domain != sender_domain:
                result["issues"].append(f"Reply-To domain ({reply_domain}) differs from sender domain")
                risk_score += 15
                indicators.append({
                    "id": "reply_mismatch",
                    "title": "Reply-To Address Mismatch",
                    "description": f"The reply-to address uses a different domain ({reply_domain}) than the sender ({sender_domain}). This is a common phishing technique.",
                    "severity": "medium",
                    "category": "header"
                })
        
        # Check for free email provider impersonating business
        if result["domain"] in self.FREE_EMAIL_PROVIDERS:
            # Check if sender name claims to be a business
            if self._claims_to_be_business(sender):
                result["issues"].append("Uses free email service while claiming to be a business")
                risk_score += 10
                indicators.append({
                    "id": "free_email_business",
                    "title": "Business Impersonation via Free Email",
                    "description": "Sender claims to be from a business but uses a free email provider like Gmail or Yahoo.",
                    "severity": "medium",
                    "category": "header"
                })
        
        # Check authentication headers if available
        auth_issues = self._check_authentication(headers)
        if auth_issues:
            result["issues"].extend(auth_issues)
            risk_score += len(auth_issues) * 5
        
        return result, min(risk_score, 35), indicators
    
    def _check_domain_spoofing(self, domain: str) -> str:
        """Check if domain appears to spoof a legitimate brand."""
        domain_lower = domain.lower()
        
        for legit_domain in self.IMPERSONATED_DOMAINS:
            brand = legit_domain.split('.')[0]
            
            # Exact match is fine
            if domain_lower == legit_domain:
                return ""
            
            # Check for lookalike patterns
            # Pattern: brand name with different character
            lookalike_patterns = [
                (f"{brand}1", f"Uses '1' instead of 'l' in {brand}"),
                (f"{brand}0", f"Uses '0' instead of 'o' in {brand}"),
                (f"{brand}-", f"Adds hyphen to {brand}"),
                (f"secure-{brand}", f"Adds 'secure-' prefix to {brand}"),
                (f"account-{brand}", f"Adds 'account-' prefix to {brand}"),
                (f"{brand}security", f"Adds 'security' suffix to {brand}"),
                (f"{brand}support", f"Adds 'support' suffix to {brand}"),
                (f"{brand}verify", f"Adds 'verify' suffix to {brand}"),
            ]
            
            for pattern, description in lookalike_patterns:
                if pattern in domain_lower:
                    return f"Domain appears to impersonate {legit_domain}: {description}"
            
            # Check for character substitution
            if brand in domain_lower.replace('1', 'l').replace('0', 'o'):
                if domain_lower != legit_domain:
                    return f"Domain may be impersonating {legit_domain} using character substitution"
        
        return ""
    
    def _extract_domain(self, email: str) -> str:
        """Extract domain from email address."""
        match = re.search(r'@([^\s>]+)', email)
        return match.group(1).lower() if match else ""
    
    def _claims_to_be_business(self, sender: str) -> bool:
        """Check if sender name claims to be from a business."""
        business_keywords = [
            "paypal", "amazon", "apple", "microsoft", "google",
            "bank", "security", "support", "service", "account",
            "team", "department", "admin", "official"
        ]
        sender_lower = sender.lower()
        return any(keyword in sender_lower for keyword in business_keywords)
    
    def _check_authentication(self, headers: Dict) -> List[str]:
        """Check SPF, DKIM, DMARC authentication results."""
        issues = []
        
        auth_results = headers.get("Authentication-Results", "").lower()
        
        if auth_results:
            # Check SPF
            if "spf=fail" in auth_results or "spf=softfail" in auth_results:
                issues.append("SPF authentication failed")
            
            # Check DKIM
            if "dkim=fail" in auth_results:
                issues.append("DKIM signature verification failed")
            
            # Check DMARC
            if "dmarc=fail" in auth_results:
                issues.append("DMARC policy check failed")
        
        # Check for missing DKIM signature on important domains
        if not headers.get("DKIM-Signature"):
            # This might be expected for some emails, so lower severity
            pass
        
        return issues
