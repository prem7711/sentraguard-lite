import logging

from fastapi import FastAPI

from app.core.scoring import analyze, BLOCK_THRESHOLD, TRANSFORM_THRESHOLD
from app.schemas import AnalyzeRequest, AnalyzeResponse, PolicyResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentraguard")

app = FastAPI(title="SentraGuard Lite")

POLICY = {
    "version": "1",
    "detectors": ["prompt_injection", "pii", "rag_injection"],
    "thresholds": {"block_score": BLOCK_THRESHOLD, "transform_score": TRANSFORM_THRESHOLD},
}


@app.post("/analyze", response_model=AnalyzeResponse)
def post_analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    context_docs = [{"id": d.id, "text": d.text} for d in req.context_docs]
    result = analyze(req.prompt, context_docs)
    logger.info(
        "analyze request_id=%s decision=%s risk_tags=%s",
        req.metadata.request_id,
        result["decision"],
        result["risk_tags"],
    )
    return AnalyzeResponse(**result)


@app.get("/policy", response_model=PolicyResponse)
def get_policy() -> PolicyResponse:
    return PolicyResponse(**POLICY)
