"""
URL Analyzer - Detects malicious and suspicious URLs
"""

import re
from typing import Dict, List, Tuple
from urllib.parse import urlparse
import logging

try:
    import tldextract
    HAS_TLDEXTRACT = True
except ImportError:
    HAS_TLDEXTRACT = False

logger = logging.getLogger(__name__)


class URLAnalyzer:
    """Analyze URLs for phishing indicators."""
    
    # Known legitimate domains that are often spoofed
    LEGITIMATE_BRANDS = {
        "paypal": ["paypal.com", "paypal.me"],
        "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com"],
        "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com"],
        "google": ["google.com", "gmail.com", "googleapis.com"],
        "apple": ["apple.com", "icloud.com"],
        "facebook": ["facebook.com", "fb.com", "instagram.com"],
        "netflix": ["netflix.com"],
        "bank": ["chase.com", "wellsfargo.com", "bankofamerica.com", "citibank.com"],
        "dropbox": ["dropbox.com"],
        "linkedin": ["linkedin.com"],
    }
    
    # Suspicious TLDs often used in phishing
    SUSPICIOUS_TLDS = {
        "tk", "ml", "ga", "cf", "gq",  # Free domains
        "xyz", "top", "work", "click", "link", "info",
        "online", "site", "website", "space", "fun",
    }
    
    # Phishing keywords in URLs
    PHISHING_KEYWORDS = [
        "login", "signin", "verify", "account", "secure", "update",
        "confirm", "banking", "password", "credential", "suspend",
        "authenticate", "wallet", "recover", "unlock", "validate",
    ]
    
    # Homograph attack characters
    HOMOGRAPH_MAP = {
        'а': 'a', 'е': 'e', 'і': 'i', 'о': 'o', 'р': 'p',
        'с': 'c', 'у': 'y', 'х': 'x', 'ѕ': 's', 'ј': 'j',
        '0': 'o', '1': 'l', '3': 'e', '5': 's', '8': 'b',
    }
    
    def __init__(self):
        pass
    
    def analyze_urls(self, urls: List[str]) -> Tuple[List[Dict], int, List[Dict]]:
        """
        Analyze a list of URLs.
        Returns: (url_analyses, total_risk_score, threat_indicators)
        """
        analyses = []
        indicators = []
        total_risk = 0
        
        for url in urls:
            analysis = self.analyze_single_url(url)
            analyses.append(analysis)
            
            if not analysis["is_safe"]:
                risk_contribution = 15 if len(analysis["issues"]) > 2 else 10
                total_risk += risk_contribution
                
                # Create indicator for dangerous URL
                if analysis["issues"]:
                    indicators.append({
                        "id": f"url_{len(indicators)}",
                        "title": f"Suspicious URL Detected",
                        "description": f"The URL '{analysis['domain']}' has the following issues: {', '.join(analysis['issues'][:2])}",
                        "severity": "high" if len(analysis["issues"]) > 2 else "medium",
                        "category": "url"
                    })
        
        return analyses, min(total_risk, 40), indicators
    
    def analyze_single_url(self, url: str) -> Dict:
        """Analyze a single URL for phishing indicators."""
        result = {
            "url": url,
            "domain": "",
            "is_safe": True,
            "issues": []
        }
        
        try:
            # Parse the URL
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            
            parsed = urlparse(url)
            
            # Extract domain
            if HAS_TLDEXTRACT:
                extracted = tldextract.extract(url)
                result["domain"] = f"{extracted.domain}.{extracted.suffix}"
                subdomain = extracted.subdomain
            else:
                result["domain"] = parsed.netloc.lower()
                subdomain = ""
            
            # Check for IP address instead of domain
            if self._is_ip_address(parsed.netloc):
                result["is_safe"] = False
                result["issues"].append("Uses IP address instead of domain name")
            
            # Check for suspicious TLD
            tld = result["domain"].split('.')[-1] if '.' in result["domain"] else ""
            if tld.lower() in self.SUSPICIOUS_TLDS:
                result["is_safe"] = False
                result["issues"].append(f"Uses suspicious TLD (.{tld})")
            
            # Check for brand impersonation
            impersonation = self._check_brand_impersonation(result["domain"], subdomain)
            if impersonation:
                result["is_safe"] = False
                result["issues"].append(impersonation)
            
            # Check for homograph attacks
            if self._has_homograph_characters(url):
                result["is_safe"] = False
                result["issues"].append("Contains lookalike characters (homograph attack)")
            
            # Check for phishing keywords in path
            path_keywords = self._check_path_keywords(parsed.path + parsed.query)
            if path_keywords:
                result["issues"].append(f"Contains suspicious keywords: {', '.join(path_keywords)}")
            
            # Check for excessive subdomains
            if subdomain and subdomain.count('.') > 2:
                result["is_safe"] = False
                result["issues"].append("Uses excessive subdomains")
            
            # Check for URL shorteners
            if self._is_url_shortener(result["domain"]):
                result["issues"].append("Uses URL shortening service")
            
            # Check for suspicious patterns
            if len(parsed.netloc) > 50:
                result["is_safe"] = False
                result["issues"].append("Unusually long domain name")
            
            if '-' in result["domain"].split('.')[0] and len(result["domain"].split('.')[0]) > 15:
                result["issues"].append("Domain contains suspicious hyphen pattern")
            
        except Exception as e:
            logger.warning(f"Failed to analyze URL {url}: {e}")
            result["issues"].append("Could not fully analyze URL")
        
        # If we found issues, mark as unsafe
        if result["issues"] and result["is_safe"]:
            # Some issues are warnings only
            warning_only = ["Uses URL shortening service", "Contains suspicious keywords"]
            critical_issues = [i for i in result["issues"] if i not in warning_only and not i.startswith("Contains suspicious keywords")]
            if critical_issues:
                result["is_safe"] = False
        
        return result
    
    def _is_ip_address(self, netloc: str) -> bool:
        """Check if netloc is an IP address."""
        # Remove port if present
        host = netloc.split(':')[0]
        # Check IPv4
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, host):
            return True
        # Check IPv6 (simplified)
        if '[' in netloc:
            return True
        return False
    
    def _check_brand_impersonation(self, domain: str, subdomain: str) -> str:
        """Check if domain appears to impersonate a known brand."""
        domain_lower = domain.lower()
        subdomain_lower = subdomain.lower() if subdomain else ""
        full = f"{subdomain_lower}.{domain_lower}" if subdomain_lower else domain_lower
        
        for brand, legit_domains in self.LEGITIMATE_BRANDS.items():
            # Check if it's actually the legitimate domain
            if domain_lower in legit_domains:
                continue
            
            # Check if brand name appears in domain (possible impersonation)
            if brand in domain_lower.replace('.', ''):
                # Common impersonation patterns
                patterns = [
                    f"{brand}1", f"{brand}-", f"{brand}_",
                    f"my{brand}", f"secure{brand}", f"{brand}login",
                    f"{brand}verify", f"{brand}account"
                ]
                for pattern in patterns:
                    if pattern in domain_lower.replace('.', ''):
                        return f"Appears to impersonate {brand.title()} (uses similar name)"
                
                # Check lookalike
                if self._is_lookalike(domain_lower, brand):
                    return f"Appears to impersonate {brand.title()} (lookalike domain)"
            
            # Check if brand is in subdomain with different main domain
            if brand in subdomain_lower:
                return f"Uses '{brand}' in subdomain to impersonate {brand.title()}"
        
        return ""
    
    def _is_lookalike(self, domain: str, brand: str) -> bool:
        """Check if domain is a lookalike of a brand."""
        # Check for character substitutions
        substitutions = [
            ('l', '1'), ('o', '0'), ('a', '4'), ('e', '3'),
            ('s', '5'), ('i', '1'), ('t', '7')
        ]
        
        domain_clean = domain.replace('.', '').replace('-', '')
        
        for orig, sub in substitutions:
            if sub in domain_clean:
                normalized = domain_clean.replace(sub, orig)
                if brand in normalized:
                    return True
        
        return False
    
    def _has_homograph_characters(self, url: str) -> bool:
        """Check for homograph attack characters."""
        for char in url:
            if char in self.HOMOGRAPH_MAP:
                return True
        return False
    
    def _check_path_keywords(self, path: str) -> List[str]:
        """Check for phishing keywords in URL path."""
        found = []
        path_lower = path.lower()
        for keyword in self.PHISHING_KEYWORDS:
            if keyword in path_lower:
                found.append(keyword)
        return found[:3]  # Limit to 3
    
    def _is_url_shortener(self, domain: str) -> bool:
        """Check if domain is a URL shortener."""
        shorteners = [
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
            "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "short.io"
        ]
        return domain.lower() in shorteners
