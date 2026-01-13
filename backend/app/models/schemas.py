"""
Pydantic Models for API Request/Response
"""

from pydantic import BaseModel, Field, EmailStr
from typing import Optional, List, Literal


class AnalysisRequest(BaseModel):
    """Request model for text-based analysis."""
    raw_email: Optional[str] = Field(None, description="Complete raw email with headers")
    sender: Optional[str] = Field(None, description="Sender email address")
    subject: Optional[str] = Field(None, description="Email subject line")
    body: Optional[str] = Field(None, description="Email body content")
    links: Optional[List[str]] = Field(None, description="List of URLs in the email")


class StructuredEmailRequest(BaseModel):
    """Request model for structured email input."""
    sender: Optional[str] = None
    subject: Optional[str] = None
    body: str = Field(..., description="Email body content is required")
    links: Optional[List[str]] = None


class Highlight(BaseModel):
    """Model for text highlights in the email."""
    text: str = Field(..., description="The highlighted text")
    type: Literal["danger", "suspicious", "link"] = Field(..., description="Type of highlight")
    reason: str = Field(..., description="Explanation for the highlight")


class ThreatIndicator(BaseModel):
    """Model for individual threat indicators."""
    id: str = Field(..., description="Unique identifier")
    title: str = Field(..., description="Short title")
    description: str = Field(..., description="Detailed description")
    severity: Literal["low", "medium", "high"] = Field(..., description="Severity level")
    category: Literal["content", "url", "header", "behavior"] = Field(..., description="Category")


class URLAnalysis(BaseModel):
    """Model for URL analysis results."""
    url: str = Field(..., description="The analyzed URL")
    domain: str = Field(..., description="Extracted domain")
    is_safe: bool = Field(..., description="Whether the URL is considered safe")
    issues: List[str] = Field(default_factory=list, description="List of issues found")


class SenderAnalysis(BaseModel):
    """Model for sender analysis results."""
    email: str = Field(..., description="Sender email address")
    domain: str = Field(..., description="Sender domain")
    is_spoofed: bool = Field(..., description="Whether the sender appears spoofed")
    issues: List[str] = Field(default_factory=list, description="List of issues found")


class AnalysisResponse(BaseModel):
    """Complete analysis response model."""
    score: int = Field(..., ge=0, le=100, description="Risk score (0-100)")
    verdict: Literal["safe", "suspicious", "phishing"] = Field(..., description="Overall verdict")
    summary: str = Field(..., description="Human-readable summary")
    email_content: str = Field(..., description="Processed email content")
    highlights: List[Highlight] = Field(default_factory=list, description="Highlighted sections")
    indicators: List[ThreatIndicator] = Field(default_factory=list, description="Threat indicators")
    urls: List[URLAnalysis] = Field(default_factory=list, description="URL analysis results")
    sender_analysis: SenderAnalysis = Field(..., description="Sender analysis")
