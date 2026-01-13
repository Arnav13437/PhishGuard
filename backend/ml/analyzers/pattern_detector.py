"""
Pattern Detector - Detects specific phishing campaign patterns
"""

import re
from typing import Dict, List, Tuple
import logging

logger = logging.getLogger(__name__)


class PatternDetector:
    """
    Detects known phishing patterns and campaign types:
    - CEO/BEC fraud
    - Fake delivery notices
    - Fake invoice/payment
    - Account verification scams
    - Prize/lottery scams
    """
    
    # CEO Fraud / Business Email Compromise patterns
    CEO_FRAUD_PATTERNS = [
        r"(?:urgent|confidential).*(?:wire|transfer|payment)",
        r"(?:CEO|CFO|president|director).*(?:request|asked|need)",
        r"(?:gift cards?|itunes|amazon).*(?:buy|purchase|get)",
        r"i need you to.*(?:urgent|asap|immediately)",
        r"please process.*(?:payment|transfer|wire).*(?:today|immediately)",
        r"keep this.*(?:confidential|between us|private)",
        r"(?:are you available|can you help).*(?:urgent|quick|small favor)",
    ]
    
    # Fake delivery/shipping patterns
    DELIVERY_SCAM_PATTERNS = [
        r"(?:ups|fedex|usps|dhl|amazon).*(?:delivery|package|shipment)",
        r"(?:failed|missed|unable).*(?:deliver|delivery)",
        r"(?:tracking|package).*(?:confirm|verify|update).*(?:address|information)",
        r"delivery.*(?:reschedule|fee|payment)",
        r"(?:customs|import).*(?:fee|duty|payment).*(?:required|pending)",
    ]
    
    # Fake invoice/payment patterns
    INVOICE_SCAM_PATTERNS = [
        r"(?:invoice|payment|bill).*(?:attached|enclosed|due)",
        r"(?:overdue|outstanding|unpaid).*(?:invoice|balance|payment)",
        r"(?:view|download|open).*(?:invoice|statement|receipt)",
        r"payment.*(?:failed|declined|unsuccessful)",
        r"(?:subscription|renewal).*(?:expire|cancel|charge)",
    ]
    
    # Account verification scams
    VERIFICATION_SCAM_PATTERNS = [
        r"(?:verify|confirm|validate).*(?:account|identity|email)",
        r"(?:unusual|suspicious).*(?:activity|sign-in|login)",
        r"(?:account|access).*(?:limited|restricted|suspended)",
        r"(?:password|security).*(?:reset|update|change).*(?:required|needed)",
        r"(?:unlock|restore|reactivate).*(?:account|access)",
    ]
    
    # Prize/lottery scam patterns
    LOTTERY_SCAM_PATTERNS = [
        r"(?:congratulations|winner|selected|chosen)",
        r"(?:won|awarded|claim).*(?:prize|lottery|inheritance|millions?)",
        r"(?:transfer|release).*(?:funds?|money|payment)",
        r"(?:nigerian?|african|overseas).*(?:prince|royalty|inheritance)",
        r"(?:processing|handling|transfer).*(?:fee|charge)",
    ]
    
    # Job scam patterns
    JOB_SCAM_PATTERNS = [
        r"(?:job|position|opportunity).*(?:offer|available|home)",
        r"(?:work from home|remote).*(?:earn|salary|\$)",
        r"(?:secret|mystery).*(?:shopper|buyer)",
        r"(?:no experience|training provided).*(?:salary|weekly|monthly)",
        r"(?:easy money|quick cash|guaranteed income)",
    ]
    
    def __init__(self):
        pass
    
    def detect_patterns(
        self, 
        body: str, 
        subject: str = "", 
        sender: str = ""
    ) -> Tuple[int, List[Dict], str]:
        """
        Detect known phishing campaign patterns.
        
        Returns:
            - risk_score: contribution to total risk
            - indicators: threat indicators found
            - campaign_type: detected campaign type if any
        """
        full_text = f"{subject}\n{body}".lower()
        
        risk_score = 0
        indicators = []
        campaign_type = ""
        
        # Check CEO/BEC fraud
        ceo_matches = self._check_patterns(full_text, self.CEO_FRAUD_PATTERNS)
        if ceo_matches >= 2:
            risk_score += 30
            campaign_type = "Business Email Compromise (CEO Fraud)"
            indicators.append({
                "id": "ceo_fraud",
                "title": "CEO/BEC Fraud Pattern Detected",
                "description": "This email matches patterns commonly used in Business Email Compromise attacks, where attackers impersonate executives to request urgent payments.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check delivery scams
        delivery_matches = self._check_patterns(full_text, self.DELIVERY_SCAM_PATTERNS)
        if delivery_matches >= 2:
            risk_score += 25
            campaign_type = campaign_type or "Fake Delivery Notice"
            indicators.append({
                "id": "delivery_scam",
                "title": "Fake Delivery Notice Pattern",
                "description": "Email resembles fake package delivery notifications used to steal personal information or payments.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check invoice scams
        invoice_matches = self._check_patterns(full_text, self.INVOICE_SCAM_PATTERNS)
        if invoice_matches >= 2:
            risk_score += 25
            campaign_type = campaign_type or "Fake Invoice/Payment Scam"
            indicators.append({
                "id": "invoice_scam",
                "title": "Fake Invoice/Payment Pattern",
                "description": "Email matches patterns used in fake invoice attacks designed to trick recipients into making fraudulent payments.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check verification scams
        verification_matches = self._check_patterns(full_text, self.VERIFICATION_SCAM_PATTERNS)
        if verification_matches >= 2:
            risk_score += 25
            campaign_type = campaign_type or "Account Verification Scam"
            indicators.append({
                "id": "verification_scam",
                "title": "Account Verification Scam Pattern",
                "description": "Email attempts to trick you into 'verifying' account details, a common credential-stealing technique.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check lottery scams
        lottery_matches = self._check_patterns(full_text, self.LOTTERY_SCAM_PATTERNS)
        if lottery_matches >= 2:
            risk_score += 30
            campaign_type = campaign_type or "Prize/Lottery Scam"
            indicators.append({
                "id": "lottery_scam",
                "title": "Prize/Lottery Scam Detected",
                "description": "Email claims you've won a prize or lottery - this is almost always a scam to steal money or information.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check job scams
        job_matches = self._check_patterns(full_text, self.JOB_SCAM_PATTERNS)
        if job_matches >= 2:
            risk_score += 20
            campaign_type = campaign_type or "Fake Job Offer"
            indicators.append({
                "id": "job_scam",
                "title": "Suspicious Job Offer Pattern",
                "description": "Email matches patterns used in fake job scams designed to steal personal information or money.",
                "severity": "medium",
                "category": "behavior"
            })
        
        return min(risk_score, 40), indicators, campaign_type
    
    def _check_patterns(self, text: str, patterns: List[str]) -> int:
        """Count how many patterns match in the text."""
        matches = 0
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                matches += 1
        return matches
