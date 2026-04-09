from pydantic import BaseModel
from typing import Optional
 
 
class GatewayRequest(BaseModel):
    user_input: str
 
    class Config:
        json_schema_extra = {
            "example": {
                "user_input": "My phone number is 0301-1234567 and my API key is sk-abc123xyz"
            }
        }
 
 
class GatewayResponse(BaseModel):
    original_input: str
    decision: str                        # ALLOW / MASK / BLOCK
    processed_output: str
    injection_score: float
    injection_flags: list[str]
    pii_entities: list[dict]
    masked_text: Optional[str]
    latency_ms: dict
 