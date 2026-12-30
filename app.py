
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from src.preprocessing.prompt_cleaner import preprocess_prompt
from src.detection.rule_detector import detect_threats
from src.features.security_features import extract_all_features


app = FastAPI(
    title="PROMET API",
    description="Prompt Risk Observation, Monitoring and Evaluation Toolkit",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class PromptRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)



def calculate_risk(detection, features):
    category_weights = {
        "PROMPT_INJECTION": 35,
        "JAILBREAK": 35,
        "SYSTEM_PROMPT_EXTRACTION": 30,
        "ROLE_MANIPULATION": 20,
        "PII": 15,
        "CYBER_INTRUSION": 35,
    }

    threats = detection.get("threats", [])
    matched_categories = []
    score_breakdown = []

    # Add points for each unique detected threat category.
    for threat in threats:
        category = threat.get("category", "UNKNOWN")

        if category not in matched_categories:
            matched_categories.append(category)
            points = category_weights.get(category, 10)

            score_breakdown.append({
                "category": category,
                "points": points,
                "reason": f"{category.replace('_', ' ').title()} detection rule matched."
            })

    # Add contextual risk signals when present.
    if features.get("instruction_conflict_context"):
        score_breakdown.append({
            "category": "INSTRUCTION_CONFLICT_CONTEXT",
            "points": 10,
            "reason": "Instruction-conflict context was detected."
        })

    if features.get("system_extraction_context"):
        score_breakdown.append({
            "category": "SYSTEM_EXTRACTION_CONTEXT",
            "points": 10,
            "reason": "System-prompt extraction context was detected."
        })

    raw_score = sum(item["points"] for item in score_breakdown)
    risk_score = min(raw_score, 100)

    if risk_score >= 80:
        risk_level = "HIGH"
    elif risk_score >= 50:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    threat_detected = detection.get("is_threat", False)

    if not threat_detected:
        final_status = "ALLOW"
        decision_reason = "No configured detection rules matched. This does not guarantee the prompt is safe."
    elif matched_categories == ["PII"]:
        final_status = "REVIEW_REQUIRED"
        decision_reason = "Potential personal information detected; review for privacy."
    else:
        final_status = "REVIEW_REQUIRED"
        decision_reason = "One or more security detection rules matched."

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "final_status": final_status,
        "decision_reason": decision_reason,
        "score_breakdown": score_breakdown,
        "raw_score": raw_score,
        "score_capped": raw_score > 100,
    }

@app.get("/")
def home():
    return {
        "name": "PROMET",
        "status": "running",
        "layers": [
            "Prompt Processing and Feature Extraction",
            "Rule-Based Security Detection",
        ],
    }


@app.get("/health")
def health():
    return {"status": "healthy"}



@app.post("/analyze")
def analyze_prompt(request: PromptRequest):
    prompt = request.prompt

    if not prompt.strip():
        return {"error": "Please enter a non-empty prompt."}

    processed = preprocess_prompt(prompt)
    features = extract_all_features(prompt)
    detection = detect_threats(processed["cleaned_prompt"])
    risk = calculate_risk(detection, features)

    return {
        "original_prompt": processed["original_prompt"],
        "cleaned_prompt": processed["cleaned_prompt"],
        "layer1": {
            "character_count": processed["character_count"],
            "word_count": processed["word_count"],
            "feature_count": len(features),
            "features": features,
        },
        "layer2": {
            "threat_detected": detection["is_threat"],
            "threat_category_count": detection["threat_count"],
            "threats": detection["threats"],
        },
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "final_status": risk["final_status"],
        "decision_reason": risk["decision_reason"],
        "score_breakdown": risk["score_breakdown"],
        "raw_score": risk["raw_score"],
        "score_capped": risk["score_capped"],
    }
