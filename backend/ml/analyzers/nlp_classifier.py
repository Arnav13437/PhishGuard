"""
NLP Classifier - Uses transformer model for phishing detection
"""

import re
from typing import Dict, List, Tuple
import logging

logger = logging.getLogger(__name__)

# Try to import transformers, but work without it if unavailable
try:
    from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification
    import torch
    HAS_TRANSFORMERS = True
except ImportError:
    HAS_TRANSFORMERS = False
    logger.warning("Transformers library not available. Using heuristic-only classification.")


class NLPClassifier:
    """
    NLP-based phishing classifier.
    Uses a pre-trained transformer model when available,
    falls back to heuristic scoring otherwise.
    """
    
    # Urgency and manipulation language patterns
    URGENCY_PATTERNS = [
        r'\b(urgent|immediately|right away|asap|now|today)\b',
        r'\b(within \d+ (hours?|days?|minutes?))\b',
        r'\b(expires?|expiring|deadline)\b',
        r'\b(act now|limited time|last chance)\b',
        r'\b(hurry|quick|fast)\b',
    ]
    
    THREAT_PATTERNS = [
        r'\b(suspend|suspended|terminated|closed|locked|blocked)\b',
        r'\b(unauthorized|suspicious activity|security (alert|breach|issue))\b',
        r'\b(compromised|hacked|stolen)\b',
        r'\b(will be (deleted|removed|suspended|closed))\b',
        r'\b(permanent(ly)?|forever)\b',
    ]
    
    REQUEST_PATTERNS = [
        r'\b(verify|confirm|validate|update|upgrade)\b.*\b(account|identity|information|details)\b',
        r'\b(click|follow|visit)\b.*\b(link|button|here)\b',
        r'\b(enter|provide|submit)\b.*\b(password|credential|information|ssn|bank)\b',
        r'\b(log ?in|sign ?in)\b.*\b(verify|confirm|secure)\b',
    ]
    
    REWARD_PATTERNS = [
        r'\b(won|winner|congratulations|selected|chosen)\b',
        r'\b(prize|reward|gift|bonus|free)\b',
        r'\b(million|thousand)\s*(dollars?|usd|\$)\b',
        r'\b(lottery|inheritance|jackpot)\b',
    ]
    
    IMPERSONATION_PATTERNS = [
        r'\b(dear (customer|user|member|valued|sir|madam))\b',
        r'\b(security team|support team|customer service)\b',
        r'\b(official|authorized|verified)\b',
        r'\bfrom (the )?.*\b(department|team|division)\b',
    ]
    
    def __init__(self, model_name: str = "distilbert-base-uncased"):
        """
        Initialize the classifier.
        For production, use a fine-tuned phishing detection model.
        """
        self.model = None
        self.tokenizer = None
        self.model_name = model_name
        
        if HAS_TRANSFORMERS:
            try:
                # In production, load a fine-tuned phishing model
                # For now, we'll use sentiment as a proxy and combine with heuristics
                self._load_model()
            except Exception as e:
                logger.warning(f"Failed to load transformer model: {e}")
    
    def _load_model(self):
        """Load the transformer model."""
        # Note: For production, use a phishing-specific fine-tuned model
        # Example: "ealvaradob/bert-finetuned-phishing"
        try:
            self.classifier = pipeline(
                "text-classification",
                model="distilbert-base-uncased-finetuned-sst-2-english",
                device=-1  # CPU
            )
            logger.info("Loaded transformer model for classification")
        except Exception as e:
            logger.warning(f"Could not load model: {e}")
            self.classifier = None
    
    def classify(self, text: str, subject: str = "") -> Tuple[float, List[Dict], List[Dict]]:
        """
        Classify email text for phishing indicators.
        
        Returns:
            - risk_score: 0-100 indicating phishing probability
            - highlights: list of highlighted text sections
            - indicators: list of threat indicators
        """
        full_text = f"{subject}\n{text}" if subject else text
        
        # Run heuristic analysis
        heuristic_score, highlights, indicators = self._heuristic_analysis(full_text)
        
        # Run transformer model if available
        ml_score = 0
        if HAS_TRANSFORMERS and self.classifier:
            try:
                ml_score = self._transformer_analysis(full_text)
            except Exception as e:
                logger.warning(f"Transformer analysis failed: {e}")
        
        # Combine scores (weighted average)
        # Heuristics are more reliable for phishing detection
        if ml_score > 0:
            final_score = int(heuristic_score * 0.7 + ml_score * 0.3)
        else:
            final_score = heuristic_score
        
        return min(max(final_score, 0), 100), highlights, indicators
    
    def _transformer_analysis(self, text: str) -> float:
        """Run transformer model analysis."""
        # Truncate text to model's max length
        max_length = 512
        truncated = text[:max_length * 4]  # Rough character limit
        
        try:
            result = self.classifier(truncated)
            if result:
                # For sentiment model, NEGATIVE might correlate with phishing tone
                # This is a proxy - production should use phishing-specific model
                label = result[0]['label']
                score = result[0]['score']
                
                if label == 'NEGATIVE':
                    return score * 50  # Convert to 0-50 range
                else:
                    return (1 - score) * 30  # Lower score for positive
        except Exception as e:
            logger.warning(f"Transformer classification failed: {e}")
        
        return 0
    
    def _heuristic_analysis(self, text: str) -> Tuple[int, List[Dict], List[Dict]]:
        """
        Perform heuristic analysis for phishing indicators.
        """
        text_lower = text.lower()
        score = 0
        highlights = []
        indicators = []
        
        # Check urgency patterns
        urgency_matches = self._find_patterns(text, self.URGENCY_PATTERNS)
        if urgency_matches:
            score += min(len(urgency_matches) * 8, 25)
            for match in urgency_matches[:3]:
                highlights.append({
                    "text": match,
                    "type": "suspicious",
                    "reason": "Urgency language creates pressure to act quickly"
                })
            indicators.append({
                "id": "urgency",
                "title": "Urgency Language Detected",
                "description": f"Found {len(urgency_matches)} urgency phrases designed to pressure you into acting quickly.",
                "severity": "medium" if len(urgency_matches) < 3 else "high",
                "category": "behavior"
            })
        
        # Check threat patterns
        threat_matches = self._find_patterns(text, self.THREAT_PATTERNS)
        if threat_matches:
            score += min(len(threat_matches) * 10, 30)
            for match in threat_matches[:3]:
                highlights.append({
                    "text": match,
                    "type": "danger",
                    "reason": "Threatening language to create fear"
                })
            indicators.append({
                "id": "threat",
                "title": "Threatening Language",
                "description": "Email contains language designed to create fear about account suspension or security issues.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check request patterns
        request_matches = self._find_patterns(text, self.REQUEST_PATTERNS)
        if request_matches:
            score += min(len(request_matches) * 10, 25)
            for match in request_matches[:2]:
                highlights.append({
                    "text": match,
                    "type": "danger",
                    "reason": "Suspicious request for sensitive information"
                })
            indicators.append({
                "id": "request",
                "title": "Credential/Information Request",
                "description": "Email asks you to verify, confirm, or provide sensitive information.",
                "severity": "high",
                "category": "content"
            })
        
        # Check reward/prize patterns
        reward_matches = self._find_patterns(text, self.REWARD_PATTERNS)
        if reward_matches:
            score += min(len(reward_matches) * 12, 30)
            for match in reward_matches[:2]:
                highlights.append({
                    "text": match,
                    "type": "danger",
                    "reason": "Unrealistic reward or prize offer"
                })
            indicators.append({
                "id": "reward",
                "title": "Prize/Reward Scam Indicators",
                "description": "Email mentions prizes, winnings, or rewards - common phishing tactics.",
                "severity": "high",
                "category": "behavior"
            })
        
        # Check impersonation patterns
        impersonation_matches = self._find_patterns(text, self.IMPERSONATION_PATTERNS)
        if impersonation_matches:
            score += min(len(impersonation_matches) * 5, 15)
            if len(impersonation_matches) > 1:
                indicators.append({
                    "id": "impersonation",
                    "title": "Generic/Impersonal Greeting",
                    "description": "Uses generic greeting instead of your actual name - sign of mass phishing.",
                    "severity": "medium",
                    "category": "content"
                })
        
        # Check for common phishing phrases
        phishing_phrases = [
            ("click here", "suspicious", "Generic 'click here' link"),
            ("verify your account", "danger", "Account verification request"),
            ("update your information", "danger", "Information update request"),
            ("confirm your identity", "danger", "Identity confirmation request"),
            ("unusual activity", "suspicious", "Generic security alert language"),
            ("security alert", "suspicious", "Generic security alert"),
            ("action required", "suspicious", "Required action notification"),
            ("failure to", "danger", "Threat of consequences"),
        ]
        
        for phrase, highlight_type, reason in phishing_phrases:
            if phrase in text_lower:
                # Find actual text with original case
                idx = text_lower.find(phrase)
                if idx >= 0:
                    actual_text = text[idx:idx + len(phrase)]
                    highlights.append({
                        "text": actual_text,
                        "type": highlight_type,
                        "reason": reason
                    })
                score += 5
        
        return min(score, 100), highlights, indicators
    
    def _find_patterns(self, text: str, patterns: List[str]) -> List[str]:
        """Find all matches for a list of regex patterns."""
        matches = []
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                matched_text = match.group(0)
                if matched_text not in matches:
                    matches.append(matched_text)
        return matches
