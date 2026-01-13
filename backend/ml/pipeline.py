"""
Phishing Detection Pipeline - Orchestrates all analysis components
"""

import asyncio
from typing import Dict, List, Optional
import logging
import uuid

from app.models.schemas import (
    AnalysisResponse,
    Highlight,
    ThreatIndicator,
    URLAnalysis,
    SenderAnalysis
)
from ml.analyzers.email_parser import EmailParser
from ml.analyzers.url_analyzer import URLAnalyzer
from ml.analyzers.nlp_classifier import NLPClassifier
from ml.analyzers.header_analyzer import HeaderAnalyzer
from ml.analyzers.pattern_detector import PatternDetector
from ml.analyzers.explainer import Explainer

logger = logging.getLogger(__name__)


class PhishingDetectionPipeline:
    """
    Main phishing detection pipeline.
    Orchestrates all analysis components and combines results.
    """
    
    # Weights for different analysis components
    WEIGHTS = {
        "nlp": 0.30,      # NLP/heuristic analysis
        "url": 0.25,      # URL analysis
        "header": 0.20,   # Header/sender analysis
        "pattern": 0.25,  # Pattern detection
    }
    
    def __init__(self):
        """Initialize all analyzer components."""
        self.email_parser = EmailParser()
        self.url_analyzer = URLAnalyzer()
        self.nlp_classifier = NLPClassifier()
        self.header_analyzer = HeaderAnalyzer()
        self.pattern_detector = PatternDetector()
        self.explainer = Explainer()
        
        logger.info("PhishingDetectionPipeline initialized")
    
    async def analyze(
        self,
        raw_email: Optional[str] = None,
        sender: Optional[str] = None,
        subject: Optional[str] = None,
        body: Optional[str] = None,
        links: Optional[List[str]] = None
    ) -> AnalysisResponse:
        """
        Analyze an email for phishing indicators.
        
        Args:
            raw_email: Complete raw email with headers
            sender: Sender email address
            subject: Email subject
            body: Email body content
            links: List of URLs in the email
        
        Returns:
            AnalysisResponse with complete results
        """
        # Parse the email
        if raw_email:
            email_data = self.email_parser.parse_raw(raw_email)
        else:
            email_data = self.email_parser.construct_email(
                sender=sender or "",
                subject=subject or "",
                body=body or "",
                links=links or []
            )
        
        # Run analysis pipeline
        return await self._run_analysis(email_data)
    
    async def analyze_file(
        self,
        contents: bytes,
        filename: str
    ) -> AnalysisResponse:
        """
        Analyze an email file (.eml or .msg).
        """
        email_data = self.email_parser.parse_file(contents, filename)
        return await self._run_analysis(email_data)
    
    async def _run_analysis(self, email_data: Dict) -> AnalysisResponse:
        """
        Run the full analysis pipeline on parsed email data.
        """
        all_indicators: List[Dict] = []
        all_highlights: List[Dict] = []
        component_scores: Dict[str, int] = {}
        campaign_type = ""
        
        # 1. NLP Classification
        nlp_score, nlp_highlights, nlp_indicators = self.nlp_classifier.classify(
            email_data.get("body", ""),
            email_data.get("subject", "")
        )
        component_scores["nlp"] = nlp_score
        all_highlights.extend(nlp_highlights)
        all_indicators.extend(nlp_indicators)
        
        # 2. URL Analysis
        urls = email_data.get("urls", [])
        url_analyses, url_score, url_indicators = self.url_analyzer.analyze_urls(urls)
        component_scores["url"] = url_score
        all_indicators.extend(url_indicators)
        
        # Add URL highlights
        for url_analysis in url_analyses:
            if not url_analysis["is_safe"]:
                all_highlights.append({
                    "text": url_analysis["url"][:50] + "..." if len(url_analysis["url"]) > 50 else url_analysis["url"],
                    "type": "link",
                    "reason": "Suspicious URL detected"
                })
        
        # 3. Header/Sender Analysis
        sender_analysis, header_score, header_indicators = self.header_analyzer.analyze_sender(
            email_data.get("sender", ""),
            email_data.get("reply_to", ""),
            email_data.get("headers", {})
        )
        component_scores["header"] = header_score
        all_indicators.extend(header_indicators)
        
        # 4. Pattern Detection
        pattern_score, pattern_indicators, detected_campaign = self.pattern_detector.detect_patterns(
            email_data.get("body", ""),
            email_data.get("subject", ""),
            email_data.get("sender", "")
        )
        component_scores["pattern"] = pattern_score
        all_indicators.extend(pattern_indicators)
        campaign_type = detected_campaign
        
        # Calculate weighted final score
        final_score = self._calculate_final_score(component_scores)
        
        # Determine verdict
        verdict = self._determine_verdict(final_score)
        
        # Generate summary
        summary = self.explainer.generate_summary(
            final_score,
            verdict,
            all_indicators,
            campaign_type
        )
        
        # Prepare email content for display
        email_content = self._prepare_email_content(email_data)
        
        # Deduplicate indicators by ID
        seen_ids = set()
        unique_indicators = []
        for ind in all_indicators:
            if ind["id"] not in seen_ids:
                seen_ids.add(ind["id"])
                unique_indicators.append(ind)
        
        # Deduplicate highlights
        unique_highlights = self._deduplicate_highlights(all_highlights)
        
        # Build response
        return AnalysisResponse(
            score=final_score,
            verdict=verdict,
            summary=summary,
            email_content=email_content,
            highlights=[
                Highlight(
                    text=h["text"],
                    type=h["type"],
                    reason=h["reason"]
                ) for h in unique_highlights[:10]  # Limit highlights
            ],
            indicators=[
                ThreatIndicator(
                    id=i["id"],
                    title=i["title"],
                    description=i["description"],
                    severity=i["severity"],
                    category=i["category"]
                ) for i in unique_indicators[:8]  # Limit indicators
            ],
            urls=[
                URLAnalysis(
                    url=u["url"],
                    domain=u["domain"],
                    is_safe=u["is_safe"],
                    issues=u["issues"]
                ) for u in url_analyses
            ],
            sender_analysis=SenderAnalysis(
                email=sender_analysis["email"] or "unknown@unknown.com",
                domain=sender_analysis["domain"] or "unknown",
                is_spoofed=sender_analysis["is_spoofed"],
                issues=sender_analysis["issues"]
            )
        )
    
    def _calculate_final_score(self, component_scores: Dict[str, int]) -> int:
        """
        Calculate the final weighted score.
        Uses a combination of weighted average and max-contribution.
        """
        # Weighted average
        weighted_sum = sum(
            score * self.WEIGHTS.get(component, 0)
            for component, score in component_scores.items()
        )
        
        # Also consider the maximum score (catches strong signals)
        max_score = max(component_scores.values()) if component_scores else 0
        
        # Combine: 70% weighted, 30% max
        final = int(weighted_sum * 0.7 + max_score * 0.3)
        
        # Ensure bounds
        return min(max(final, 0), 100)
    
    def _determine_verdict(self, score: int) -> str:
        """Determine verdict based on score."""
        if score < 30:
            return "safe"
        elif score < 70:
            return "suspicious"
        else:
            return "phishing"
    
    def _prepare_email_content(self, email_data: Dict) -> str:
        """Prepare email content for display."""
        parts = []
        
        if email_data.get("sender"):
            parts.append(f"From: {email_data['sender']}")
        
        if email_data.get("to"):
            parts.append(f"To: {email_data['to']}")
        
        if email_data.get("subject"):
            parts.append(f"Subject: {email_data['subject']}")
        
        if parts:
            parts.append("")  # Empty line between headers and body
        
        if email_data.get("body"):
            parts.append(email_data["body"])
        
        return "\n".join(parts)
    
    def _deduplicate_highlights(self, highlights: List[Dict]) -> List[Dict]:
        """Deduplicate highlights by text."""
        seen = set()
        unique = []
        for h in highlights:
            key = h["text"].lower()
            if key not in seen:
                seen.add(key)
                unique.append(h)
        return unique
