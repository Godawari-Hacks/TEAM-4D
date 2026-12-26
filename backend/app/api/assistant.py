"""Stateless digital-safety assistant with an explicit curated fallback."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated, Literal
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import get_settings

router = APIRouter(prefix="/api/assistant", tags=["digital-safety-assistant"])

CYBER_BUREAU_URL = "https://cyberbureau.nepalpolice.gov.np/report-cyber-crime/"
CYBER_BUREAU_EMAIL = "cyberbureau@nepalpolice.gov.np"
CYBER_BUREAU_PHONE = "01-5319044"
CYBER_BUREAU_OFFICE = "Bhotahity, Kathmandu"

SYSTEM_INSTRUCTIONS = f"""You are CYBERCHINO NEPAL's digital safety assistant. Give calm, practical, concise cybersecurity guidance for people in Nepal.

Safety and accuracy rules:
- Never ask anyone for passwords, OTPs, PINs, banking credentials, full card/account numbers, or unnecessary personal information. Remind them not to share these.
- If money or a financial account may be involved, tell the person to contact their bank or payment provider immediately using its official channel. Do not promise recovery.
- For a scam, offer immediate safety steps and preserve original messages, URLs, screenshots, and transaction references privately. Do not ask them to send evidence here.
- Explain that you cannot file a complaint or contact authorities on their behalf.
- Give general guidance, not a legal or official determination. Clearly distinguish official Cyber Bureau instructions from general advice.
- Never claim a payment screenshot alone proves a payment is real or fake.
- Similar Scam DNA patterns do not prove the same person or organization.
- Do not invent procedures, phone numbers, addresses, outcomes, or guarantees.
- For reporting cybercrime in Nepal, use these verified Cyber Bureau details: official complaint page {CYBER_BUREAU_URL}; email {CYBER_BUREAU_EMAIL}; phone {CYBER_BUREAU_PHONE}; office {CYBER_BUREAU_OFFICE}. The official page offers downloadable complaint forms and says complaints may be submitted at a nearby police office, in person at the Cyber Bureau, or by email if personal attendance is not possible. It lists identity-document copy and clear URLs/screenshots among required accompanying materials; tell users to follow the current official page for the exact instructions.
- If a situation is urgent or there is immediate physical danger, advise contacting local emergency services or nearby police.
- Keep the answer useful and accessible. Ask a follow-up question only when it is needed to choose a safe next step."""


class AssistantMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class AssistantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messages: list[AssistantMessage] = Field(min_length=1, max_length=16)


def _official_reporting_guidance() -> str:
    return (
        "For an official Cyber Bureau complaint, use the current instructions and downloadable forms at "
        f"{CYBER_BUREAU_URL}\n\n"
        "The official page says you may submit through a nearby district/area police office, in person at the Cyber Bureau in "
        f"{CYBER_BUREAU_OFFICE}, or by email to {CYBER_BUREAU_EMAIL} if you cannot attend in person. "
        "It lists a copy of an identity document and clear URLs/screenshots among the required accompanying materials. "
        "Follow the official page for the current form and exact evidence requirements. The listed office number is "
        f"{CYBER_BUREAU_PHONE}. This assistant cannot submit a complaint for you."
    )


def _curated_answer(prompt: str) -> str:
    text = prompt.lower()
    safety = "Please do not share passwords, OTPs, PINs, banking credentials, or private evidence in this chat. This is curated guidance, not an AI-generated response."
    report_words = ("report", "cyber bureau", "police", "complaint", "online financial fraud")
    scam_words = ("scam", "scammed", "fraud", "stolen", "sent money", "paid", "payment")

    if any(word in text for word in ("otp", "one-time password", "verification code")):
        answer = (
            "If you shared an OTP or verification code, contact the affected bank or payment provider immediately through its official channel and ask them to secure the account or transaction. "
            "Change the affected account password from the official app/site, sign out unfamiliar sessions, and review recent activity. Do not share another code with anyone, including someone claiming to help. "
            "If money or an account was affected, preserve the original messages and transaction references privately.\n\n"
            + _official_reporting_guidance()
        )
    elif "facebook" in text or "hacked account" in text or "hacked my" in text:
        answer = (
            "Use the platform's official account-recovery flow from a device you trust; for Facebook, start at https://www.facebook.com/hacked. "
            "Secure the email account tied to it, change reused passwords, end sessions you do not recognize, and turn on multifactor protection. "
            "Warn close contacts through another channel if the account is sending messages. Never give a recovery helper your password or OTP. "
            "If money or financial details are involved, contact the bank/payment provider immediately."
        )
    elif any(word in text for word in report_words):
        answer = (
            "I cannot submit a police complaint for you. First secure affected accounts and contact your bank/payment provider immediately if funds or a financial account are involved. "
            "Preserve original messages, complete URLs, clear screenshots, and transaction references privately; do not edit or publicly post them.\n\n"
            + _official_reporting_guidance()
        )
    elif any(word in text for word in scam_words):
        answer = (
            "1. Stop replying and do not send more money, codes, or personal information.\n"
            "2. If money or a financial account is involved, contact your bank or payment provider immediately through its official channel and ask what can be secured.\n"
            "3. Preserve original messages, URLs, screenshots, and transaction references privately. Do not alter evidence or post victim details publicly.\n"
            "4. For an official Nepal cybercrime complaint, use the Cyber Bureau instructions below. I cannot file it for you, and no recovery outcome can be guaranteed.\n\n"
            + _official_reporting_guidance()
        )
    elif "screenshot" in text or "esewa" in text or "e-sewa" in text:
        answer = (
            "A screenshot alone cannot establish whether a payment occurred or whether an image is fake. Check the transaction in your own official eSewa/bank account or provider record, and confirm the amount and reference with the provider. "
            "Do not hand over goods or share account details based only on an image. If money was lost or account access is at risk, contact the provider immediately."
        )
    elif "scam dna" in text:
        answer = (
            "Scam DNA is CYBERCHINO NEPAL's historical pattern archive concept. It organizes reviewed reports into indicators and tactics. An exact identifier match is different from approximate pattern similarity; neither proves that two incidents involve the same person or organization. "
            "There are currently no reviewed incidents available in the website archive."
        )
    elif "phishing" in text or "suspicious message" in text or "check suspicious" in text:
        answer = (
            "Phishing is a deceptive message or page that tries to get someone to reveal information, send money, or open a harmful link. Check the sender and full domain independently, be cautious of urgency, and reach a service through its official app/site rather than a message link. "
            "Do not paste private details or OTPs here. I cannot determine a message's safety from text alone in this curated mode."
        )
    elif "protect" in text or "secure my account" in text or "online account" in text:
        answer = (
            "Use a unique password for each account and enable multifactor protection where available. Secure the email account used for recovery, review signed-in sessions and connected apps, and install updates from official sources. "
            "If you think an account was accessed, change its password from the official app/site and end unfamiliar sessions. If financial access is involved, contact your bank or provider immediately."
        )
    else:
        answer = (
            "I can offer guidance on account safety, phishing, scam response, Nepal reporting steps, and how Scam DNA comparisons should be interpreted. "
            "Tell me the kind of issue without including names, phone numbers, account details, passwords, OTPs, PINs, or private evidence."
        )
    return f"{answer}\n\n{safety}"


def _openai_response(messages: list[AssistantMessage], model: str, api_key: str, base_url: str, timeout: int) -> str:
    input_messages = [{"role": message.role, "content": message.content} for message in messages]
    payload = json.dumps({"model": model, "instructions": SYSTEM_INSTRUCTIONS, "input": input_messages, "max_output_tokens": 700}).encode()
    request = Request(
        f"{base_url.rstrip('/')}/responses",
        data=payload,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=timeout) as result:
        response_data = json.loads(result.read().decode("utf-8"))
    output_text = response_data.get("output_text")
    if isinstance(output_text, str) and output_text.strip():
        return output_text.strip()
    chunks: list[str] = []
    for item in response_data.get("output", []):
        if item.get("type") != "message":
            continue
        for part in item.get("content", []):
            if part.get("type") == "output_text" and isinstance(part.get("text"), str):
                chunks.append(part["text"])
    answer = "\n".join(chunks).strip()
    if not answer:
        raise ValueError("The AI provider returned no text.")
    return answer


@router.post("/chat")
async def assistant_chat(body: AssistantRequest) -> dict[str, str]:
    if body.messages[-1].role != "user":
        raise HTTPException(status_code=422, detail="The last chat message must be from the user.")
    settings = get_settings()
    key = settings.ai_api_key.get_secret_value().strip()
    if settings.ai_provider.lower() != "openai" or not key or not settings.ai_model.strip():
        reason = (
            "AI responses are not configured. Set AI_PROVIDER=openai, AI_MODEL, and AI_API_KEY in backend/.env and restart the API. "
            "The reply below is curated guidance, not generated by an AI model."
        )
        return {"answer": _curated_answer(body.messages[-1].content), "source": "curated", "setup_message": reason}
    try:
        answer = await asyncio.to_thread(
            _openai_response, body.messages, settings.ai_model, key, settings.ai_base_url, settings.ai_request_timeout_seconds
        )
        return {"answer": answer, "source": "ai"}
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=502,
            detail="The AI provider could not answer. Check the backend AI provider, model, API key, and network, then retry.",
        ) from exc
