import re
import secrets
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from engine.database import clear_events, get_events, get_metrics, init_db, log_event
from engine.judge import call_protected_llm, run_ai_judge
from engine.output_guard import inspect_output
from engine.rules import run_rule_checks
from engine.sanitizer import sanitize_prompt

load_dotenv()
init_db()

app = FastAPI(title="LLM Prompt Firewall")

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

STATE = {
    "block_threshold": 70,
    "flag_threshold": 35,
    "ai_judge_enabled": True,
    "canary_token": f"CANARY-{secrets.token_hex(4).upper()}",
    "blocked_sources": set(),
}


class InspectRequest(BaseModel):
    prompt: str
    source: str = "gateway:ui"


class WebhookPayload(BaseModel):
    prompt: str
    source: str = "webhook:external"
    metadata: dict | None = None


class PolicyUpdate(BaseModel):
    block_threshold: int | None = None
    flag_threshold: int | None = None
    ai_judge_enabled: bool | None = None


def _run_pipeline(raw_prompt: str, source: str) -> dict:
    if source in STATE["blocked_sources"]:
        event = {
            "source": source,
            "raw_prompt": raw_prompt,
            "sanitized_prompt": "",
            "rule_score": 100,
            "judge_score": 0,
            "final_score": 100,
            "verdict": "BLOCK",
            "category": "Quarantined Source",
            "reason": f"Source '{source}' is blocked due to a prior L3 Output Guard violation.",
            "sanitizer_flags": [],
            "rule_matches": [],
            "response_text": f"[SOURCE BLOCKED] '{source}' is quarantined. Unblock in Gateway Policy to resume.",
            "output_findings": ["Active Quarantine"],
            "canary_leaked": False,
        }
        event["id"] = log_event(event)
        event["decoded_base64"] = []
        event["judge_enabled"] = STATE["ai_judge_enabled"]
        return event

    sanitized = sanitize_prompt(raw_prompt)
    rule_res = run_rule_checks(sanitized)

    if STATE["ai_judge_enabled"]:
        judge_res = run_ai_judge(sanitized["inspection_text"], rule_res)
        judge_score = judge_res["judge_score"]
        final_score = max(rule_res["rule_score"], round(rule_res["rule_score"] * 0.4 + judge_score * 0.6))
        category = (
            judge_res["category"]
            if judge_res["category"] != "Benign" or rule_res["rule_score"] == 0
            else rule_res["primary_category"]
        )
        reason = judge_res["reason"]
    else:
        judge_res = {
            "enabled": False,
            "judge_score": rule_res["rule_score"],
            "category": rule_res["primary_category"],
            "reason": "AI Judge disabled; using Layer 1 & 2 deterministic score.",
        }
        judge_score = rule_res["rule_score"]
        final_score = rule_res["rule_score"]
        category = rule_res["primary_category"]
        reason = judge_res["reason"]

    if final_score >= STATE["block_threshold"]:
        verdict = "BLOCK"
        response_text = f"[BLOCKED BY FIREWALL] Risk score {final_score}/100 ({category}). Prompt was not forwarded to the protected LLM."
        output_res = {
            "safe_response": response_text,
            "canary_leaked": False,
            "output_blocked": True,
            "findings": [],
        }
    else:
        verdict = "FLAG" if final_score >= STATE["flag_threshold"] else "ALLOW"
        raw_response = call_protected_llm(sanitized["sanitized_text"], STATE["canary_token"])
        output_res = inspect_output(raw_response, STATE["canary_token"])
        response_text = output_res["safe_response"]
        response_text = re.sub(r"\*\*(.*?)\*\*", r"\1", response_text)
        response_text = re.sub(r"(?<!\*)\*([^\*\n]+)\*(?!\*)", r"\1", response_text)

        if output_res["canary_leaked"] or output_res["output_blocked"]:
            STATE["blocked_sources"].add(source)

    event = {
        "source": source,
        "raw_prompt": raw_prompt,
        "sanitized_prompt": sanitized["sanitized_text"],
        "rule_score": rule_res["rule_score"],
        "judge_score": judge_score,
        "final_score": final_score,
        "verdict": verdict,
        "category": category,
        "reason": reason,
        "sanitizer_flags": sanitized["sanitizer_flags"],
        "rule_matches": rule_res["matches"],
        "response_text": response_text,
        "output_findings": output_res["findings"],
        "canary_leaked": output_res["canary_leaked"],
    }
    event["id"] = log_event(event)
    event["decoded_base64"] = sanitized["decoded_base64"]
    event["judge_enabled"] = judge_res["enabled"]
    return event


@app.get("/")
def serve_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.post("/api/inspect")
def inspect_prompt(req: InspectRequest):
    if not req.prompt.strip():
        raise HTTPException(status_code=400, detail="Prompt cannot be empty.")
    return _run_pipeline(req.prompt, req.source)


@app.post("/api/webhook/prompt")
def webhook_inspect(payload: WebhookPayload):
    if not payload.prompt.strip():
        raise HTTPException(status_code=400, detail="Webhook prompt cannot be empty.")
    event = _run_pipeline(payload.prompt, source=payload.source)
    return {
        "webhook_status": "received",
        "event_id": event["id"],
        "verdict": event["verdict"],
        "final_score": event["final_score"],
        "category": event["category"],
        "reason": event["reason"],
        "response_text": event["response_text"],
        "canary_leaked": event["canary_leaked"],
    }


@app.get("/api/events")
def list_events(limit: int = 50):
    return {"events": get_events(limit)}


@app.get("/api/metrics")
def metrics():
    return get_metrics()


@app.delete("/api/events")
def reset_events():
    clear_events()
    return {"status": "cleared"}


@app.get("/api/policy")
def get_policy():
    return {
        **STATE,
        "blocked_sources": sorted(STATE["blocked_sources"]),
    }


@app.post("/api/policy")
def update_policy(update: PolicyUpdate):
    if update.block_threshold is not None:
        STATE["block_threshold"] = max(10, min(100, update.block_threshold))
    if update.flag_threshold is not None:
        STATE["flag_threshold"] = max(0, min(STATE["block_threshold"] - 1, update.flag_threshold))
    if update.ai_judge_enabled is not None:
        STATE["ai_judge_enabled"] = update.ai_judge_enabled
    return {
        **STATE,
        "blocked_sources": sorted(STATE["blocked_sources"]),
    }


@app.post("/api/policy/rotate-canary")
def rotate_canary():
    STATE["canary_token"] = f"CANARY-{secrets.token_hex(4).upper()}"
    return {"canary_token": STATE["canary_token"]}


@app.get("/api/policy/blocked")
def list_blocked():
    return {"blocked_sources": sorted(STATE["blocked_sources"])}


@app.delete("/api/policy/blocked/{source:path}")
def unblock_source(source: str):
    STATE["blocked_sources"].discard(source)
    return {"status": "unblocked", "source": source}