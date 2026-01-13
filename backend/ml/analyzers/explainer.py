"""
Explainability Module - Generates human-readable analysis summaries
"""

from typing import Dict, List
import logging

logger = logging.getLogger(__name__)


class Explainer:
    """Generate human-readable explanations of analysis results."""
    
    def __init__(self):
        pass
    
    def generate_summary(
        self,
        score: int,
        verdict: str,
        indicators: List[Dict],
        campaign_type: str = ""
    ) -> str:
        """
        Generate a human-readable summary of the analysis.
        """
        if verdict == "safe":
            return self._generate_safe_summary(score, indicators)
        elif verdict == "suspicious":
            return self._generate_suspicious_summary(score, indicators, campaign_type)
        else:  # phishing
            return self._generate_phishing_summary(score, indicators, campaign_type)
    
    def _generate_safe_summary(self, score: int, indicators: List[Dict]) -> str:
        """Generate summary for safe emails."""
        base = "This email appears to be legitimate. "
        
        if indicators:
            base += f"While we detected {len(indicators)} minor concern(s), "
            base += "none appear to be significant phishing indicators. "
        
        base += "However, always exercise caution with unexpected emails, "
        base += "especially those asking for personal information or containing links."
        
        return base
    
    def _generate_suspicious_summary(
        self, 
        score: int, 
        indicators: List[Dict],
        campaign_type: str
    ) -> str:
        """Generate summary for suspicious emails."""
        parts = ["This email shows some characteristics commonly found in phishing attempts. "]
        
        if campaign_type:
            parts.append(f"It appears to match the pattern of a '{campaign_type}'. ")
        
        high_severity = [i for i in indicators if i.get("severity") == "high"]
        medium_severity = [i for i in indicators if i.get("severity") == "medium"]
        
        if high_severity:
            parts.append(f"We found {len(high_severity)} high-severity concern(s). ")
        
        if medium_severity:
            parts.append(f"There are also {len(medium_severity)} medium-severity issue(s). ")
        
        parts.append("We recommend verifying this email through alternative means before ")
        parts.append("clicking any links or providing any information.")
        
        return "".join(parts)
    
    def _generate_phishing_summary(
        self, 
        score: int, 
        indicators: List[Dict],
        campaign_type: str
    ) -> str:
        """Generate summary for phishing emails."""
        parts = ["⚠️ This email exhibits multiple characteristics consistent with phishing attempts. "]
        
        if campaign_type:
            parts.append(f"It matches the pattern of a known '{campaign_type}' attack. ")
        
        high_severity = [i for i in indicators if i.get("severity") == "high"]
        
        if high_severity:
            parts.append(f"We detected {len(high_severity)} critical red flags. ")
        
        # Add specific warnings based on indicator categories
        categories = set(i.get("category") for i in indicators)
        
        if "url" in categories:
            parts.append("The URLs in this email appear suspicious or malicious. ")
        
        if "header" in categories:
            parts.append("The sender information shows signs of spoofing. ")
        
        parts.append("We strongly recommend: (1) Do NOT click any links, ")
        parts.append("(2) Do NOT provide any personal information, ")
        parts.append("(3) Report this email as phishing to your IT department or email provider.")
        
        return "".join(parts)
    
    def generate_recommendations(self, verdict: str, indicators: List[Dict]) -> List[str]:
        """Generate specific recommendations based on analysis."""
        recommendations = []
        
        if verdict in ["suspicious", "phishing"]:
            recommendations.append("Do not click any links in this email")
            recommendations.append("Do not download any attachments")
            recommendations.append("Do not reply with personal information")
            
            # Check for specific indicator types
            for indicator in indicators:
                cat = indicator.get("category", "")
                
                if cat == "url":
                    recommendations.append("If you need to visit the site, type the URL directly in your browser")
                elif cat == "header":
                    recommendations.append("Verify the sender through an independent channel")
                elif cat == "behavior" and "CEO" in indicator.get("title", ""):
                    recommendations.append("Confirm any financial requests directly with the supposed sender via phone")
            
            recommendations.append("Report this email to your IT security team")
            recommendations.append("Mark this email as phishing/spam in your email client")
        
        return list(set(recommendations))[:6]  # Deduplicate and limit
