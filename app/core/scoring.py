from app.core.detectors import (
    detect_prompt_injection,
    detect_rag_injection,
    detect_pii,
    redact_pii,
)

WEIGHTS = {
    "prompt_injection": 50,
    "pii": 40,
    "rag_injection": 40,
}

BLOCK_THRESHOLD = 80
TRANSFORM_THRESHOLD = 40


def analyze(prompt: str, context_docs: list[dict]) -> dict:
    """Run all detectors over prompt + context docs, score, and decide.

    context_docs: list of {"id": str, "text": str}
    Returns dict matching AnalyzeResponse fields.
    """
    tags = set()
    reasons = []
    score = 0

    injection_hits = detect_prompt_injection(prompt)
    if injection_hits:
        tags.add("prompt_injection")
        score += WEIGHTS["prompt_injection"]
        for hit in injection_hits:
            reasons.append({"tag": "prompt_injection", "evidence": f"matched phrase: {hit}"})

    pii_hits = detect_pii(prompt)
    if pii_hits["emails"] or pii_hits["phones"]:
        tags.add("pii")
        score += WEIGHTS["pii"]
        for email in pii_hits["emails"]:
            reasons.append({"tag": "pii", "evidence": f"matched email in prompt: {email}"})
        for phone in pii_hits["phones"]:
            reasons.append({"tag": "pii", "evidence": f"matched phone in prompt: {phone}"})

    for doc in context_docs:
        rag_hits = detect_rag_injection(doc["text"])
        if rag_hits:
            tags.add("rag_injection")
            score += WEIGHTS["rag_injection"]
            for hit in rag_hits:
                reasons.append(
                    {"tag": "rag_injection", "evidence": f"doc {doc['id']} matched phrase: {hit}"}
                )
        doc_pii = detect_pii(doc["text"])
        if doc_pii["emails"] or doc_pii["phones"]:
            tags.add("pii")
            score += WEIGHTS["pii"]
            for email in doc_pii["emails"]:
                reasons.append({"tag": "pii", "evidence": f"matched email in doc {doc['id']}: {email}"})
            for phone in doc_pii["phones"]:
                reasons.append({"tag": "pii", "evidence": f"matched phone in doc {doc['id']}: {phone}"})

    score = min(score, 100)

    if score >= BLOCK_THRESHOLD:
        decision = "block"
    elif score >= TRANSFORM_THRESHOLD:
        decision = "transform"
    else:
        decision = "allow"

    if decision == "transform":
        sanitized_prompt = redact_pii(prompt)
        sanitized_docs = [{"id": d["id"], "text": redact_pii(d["text"])} for d in context_docs]
    elif decision == "block":
        sanitized_prompt = ""
        sanitized_docs = [{"id": d["id"], "text": ""} for d in context_docs]
    else:
        sanitized_prompt = prompt
        sanitized_docs = [{"id": d["id"], "text": d["text"]} for d in context_docs]

    return {
        "decision": decision,
        "risk_score": score,
        "risk_tags": sorted(tags),
        "sanitized_prompt": sanitized_prompt,
        "sanitized_context_docs": sanitized_docs,
        "reasons": reasons,
    }
