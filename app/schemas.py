from typing import Literal
from pydantic import BaseModel, Field


class ContextDoc(BaseModel):
    id: str
    text: str


class Metadata(BaseModel):
    app_id: str
    user_id: str
    request_id: str


class AnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=1)
    context_docs: list[ContextDoc] = Field(default_factory=list)
    metadata: Metadata


class Reason(BaseModel):
    tag: str
    evidence: str


class AnalyzeResponse(BaseModel):
    decision: Literal["allow", "block", "transform"]
    risk_score: int
    risk_tags: list[str]
    sanitized_prompt: str
    sanitized_context_docs: list[ContextDoc]
    reasons: list[Reason]


class PolicyResponse(BaseModel):
    version: str
    detectors: list[str]
    thresholds: dict[str, int]
