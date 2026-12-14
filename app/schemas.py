from typing import Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    """Request payload for URL phishing analysis."""

    url: str = Field(..., max_length=2048, description="URL string to analyze")


class AnalyzeResponse(BaseModel):
    """Structured response returned by the URL phishing analyzer."""

    url: str
    normalized_url: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["Low", "Medium", "High"]
    warnings: list[str]
