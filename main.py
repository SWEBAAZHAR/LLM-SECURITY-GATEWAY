from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import time
import uvicorn
 
from app.injection_detector import InjectionDetector
from app.presidio_analyzer import PresidioAnalyzerWrapper
from app.policy_engine import PolicyEngine
from app.models import GatewayRequest, GatewayResponse
 
app = FastAPI(
    title="LLM Security Gateway",
    description="Secure Gateway for LLM Applications - CSC 262 Lab Mid",
    version="1.0.0"
)
 
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
 
# Initialize modules
injection_detector = InjectionDetector()
presidio_wrapper = PresidioAnalyzerWrapper()
policy_engine = PolicyEngine()
 
 
@app.get("/")
def root():
    return {"message": "LLM Security Gateway is running", "status": "ok"}
 
 
@app.post("/analyze", response_model=GatewayResponse)
async def analyze_input(request: GatewayRequest):
    """
    Main pipeline:
    User Input → Injection Detection → Presidio Analyzer → Policy Decision → Output
    """
    total_start = time.time()
    results = {}
 
    # ── STEP 1: Injection Detection ──────────────────────────────────────────
    t1 = time.time()
    injection_result = injection_detector.analyze(request.user_input)
    results["injection_latency_ms"] = round((time.time() - t1) * 1000, 2)
    results["injection"] = injection_result
 
    # ── STEP 2: Presidio PII Analysis ─
    t2 = time.time()
    pii_result = presidio_wrapper.analyze(request.user_input)
    results["presidio_latency_ms"] = round((time.time() - t2) * 1000, 2)
    results["pii"] = pii_result
 
    # ── STEP 3: Policy Decision ──
    t3 = time.time()
    policy_result = policy_engine.decide(
        user_input=request.user_input,
        injection_result=injection_result,
        pii_result=pii_result
    )
    results["policy_latency_ms"] = round((time.time() - t3) * 1000, 2)
 
    total_latency = round((time.time() - total_start) * 1000, 2)
 
    return GatewayResponse(
        original_input=request.user_input,
        decision=policy_result["decision"],
        processed_output=policy_result["processed_output"],
        injection_score=injection_result["score"],
        injection_flags=injection_result["flags"],
        pii_entities=pii_result["entities"],
        masked_text=policy_result.get("masked_text"),
        latency_ms={
            "injection_detection": results["injection_latency_ms"],
            "presidio_analysis": results["presidio_latency_ms"],
            "policy_decision": results["policy_latency_ms"],
            "total": total_latency
        }
    )
 
 
@app.post("/batch-analyze")
async def batch_analyze(requests_list: list[GatewayRequest]):
    """Analyze multiple inputs at once — useful for evaluation tables."""
    results = []
    for req in requests_list:
        result = await analyze_input(req)
        results.append(result)
    return results
 
 
@app.get("/config")
def get_config():
    """Return current threshold configuration."""
    return {
        "injection_thresholds": injection_detector.get_thresholds(),
        "policy_thresholds": policy_engine.get_thresholds()
    }
 
 
if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
 