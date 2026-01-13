"""
API Routes for Email Analysis
"""

from fastapi import APIRouter, UploadFile, File, HTTPException, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
import logging

from app.models.schemas import (
    AnalysisRequest,
    AnalysisResponse,
    StructuredEmailRequest
)
from ml.pipeline import PhishingDetectionPipeline

logger = logging.getLogger(__name__)
router = APIRouter()
limiter = Limiter(key_func=get_remote_address)

# Initialize the ML pipeline
pipeline = PhishingDetectionPipeline()


@router.post("/analyze/text", response_model=AnalysisResponse)
@limiter.limit("10/minute")
async def analyze_text(request: Request, data: AnalysisRequest):
    """
    Analyze raw email text for phishing indicators.
    Accepts complete email with headers or just the body.
    """
    try:
        if data.raw_email:
            result = await pipeline.analyze(raw_email=data.raw_email)
        else:
            result = await pipeline.analyze(
                sender=data.sender,
                subject=data.subject,
                body=data.body,
                links=data.links
            )
        return result
    except Exception as e:
        logger.error(f"Analysis failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Analysis failed")


@router.post("/analyze/file", response_model=AnalysisResponse)
@limiter.limit("5/minute")
async def analyze_file(request: Request, file: UploadFile = File(...)):
    """
    Analyze an uploaded .eml or .msg email file.
    """
    # Validate file type
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")
    
    if not (file.filename.endswith('.eml') or file.filename.endswith('.msg')):
        raise HTTPException(
            status_code=400, 
            detail="Invalid file type. Only .eml and .msg files are supported."
        )
    
    # Check file size (max 5MB)
    contents = await file.read()
    if len(contents) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File too large. Maximum size is 5MB.")
    
    try:
        result = await pipeline.analyze_file(contents, file.filename)
        return result
    except Exception as e:
        logger.error(f"File analysis failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="File analysis failed")


@router.post("/analyze/structured", response_model=AnalysisResponse)
@limiter.limit("10/minute")
async def analyze_structured(request: Request, data: StructuredEmailRequest):
    """
    Analyze email components provided separately.
    """
    try:
        result = await pipeline.analyze(
            sender=data.sender,
            subject=data.subject,
            body=data.body,
            links=data.links
        )
        return result
    except Exception as e:
        logger.error(f"Structured analysis failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Analysis failed")
