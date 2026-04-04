"""
M-Pesa payments endpoints (Daraja STK Push).
"""

from __future__ import annotations

import base64
import os
from datetime import datetime

import requests
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db, MpesaTransaction

router = APIRouter()


class MpesaStkPushRequest(BaseModel):
    phone_number: str = Field(min_length=9, max_length=20)
    amount: int = Field(ge=1, le=150000)
    account_reference: str = Field(min_length=2, max_length=30)
    description: str = Field(default="NeuralGuard plan payment", max_length=100)

    @field_validator("phone_number")
    @classmethod
    def _clean_phone(cls, value: str) -> str:
        digits = "".join(ch for ch in value if ch.isdigit())
        if digits.startswith("0") and len(digits) == 10:
            return f"254{digits[1:]}"
        if digits.startswith("254") and len(digits) == 12:
            return digits
        if digits.startswith("7") and len(digits) == 9:
            return f"254{digits}"
        raise ValueError("Use a valid Kenyan phone number.")


class MpesaStkPushResponse(BaseModel):
    success: bool
    merchant_request_id: str | None = None
    checkout_request_id: str | None = None
    customer_message: str


class MpesaTransactionOut(BaseModel):
    id: str
    created_at: str
    phone_number: str
    amount: int
    account_reference: str
    status: str
    result_code: int | None = None
    result_desc: str | None = None
    checkout_request_id: str | None = None
    mpesa_receipt_number: str | None = None


@router.post("/payments/mpesa/stk-push", response_model=MpesaStkPushResponse)
async def mpesa_stk_push(
    request: MpesaStkPushRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Initiate STK Push using Safaricom Daraja API.
    """
    env = os.getenv("MPESA_ENV", "sandbox").lower()
    base_url = (
        "https://sandbox.safaricom.co.ke"
        if env != "production"
        else "https://api.safaricom.co.ke"
    )

    consumer_key = os.getenv("MPESA_CONSUMER_KEY", "").strip()
    consumer_secret = os.getenv("MPESA_CONSUMER_SECRET", "").strip()
    shortcode = os.getenv("MPESA_SHORTCODE", "").strip()
    passkey = os.getenv("MPESA_PASSKEY", "").strip()
    callback_url = os.getenv("MPESA_CALLBACK_URL", "").strip()

    missing = [
        key
        for key, value in {
            "MPESA_CONSUMER_KEY": consumer_key,
            "MPESA_CONSUMER_SECRET": consumer_secret,
            "MPESA_SHORTCODE": shortcode,
            "MPESA_PASSKEY": passkey,
            "MPESA_CALLBACK_URL": callback_url,
        }.items()
        if not value
    ]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"M-Pesa is not configured. Missing: {', '.join(missing)}",
        )

    auth = base64.b64encode(f"{consumer_key}:{consumer_secret}".encode()).decode()
    token_res = requests.get(
        f"{base_url}/oauth/v1/generate?grant_type=client_credentials",
        headers={"Authorization": f"Basic {auth}"},
        timeout=25,
    )
    if token_res.status_code != 200:
        raise HTTPException(status_code=502, detail="Failed to authenticate with M-Pesa.")

    access_token = token_res.json().get("access_token")
    if not access_token:
        raise HTTPException(status_code=502, detail="Invalid M-Pesa token response.")

    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    password = base64.b64encode(f"{shortcode}{passkey}{timestamp}".encode()).decode()

    stk_payload = {
        "BusinessShortCode": shortcode,
        "Password": password,
        "Timestamp": timestamp,
        "TransactionType": "CustomerPayBillOnline",
        "Amount": request.amount,
        "PartyA": request.phone_number,
        "PartyB": shortcode,
        "PhoneNumber": request.phone_number,
        "CallBackURL": callback_url,
        "AccountReference": request.account_reference,
        "TransactionDesc": request.description,
    }

    stk_res = requests.post(
        f"{base_url}/mpesa/stkpush/v1/processrequest",
        headers={"Authorization": f"Bearer {access_token}"},
        json=stk_payload,
        timeout=25,
    )
    data = stk_res.json() if stk_res.content else {}
    if stk_res.status_code != 200:
        message = data.get("errorMessage") or data.get("ResponseDescription") or "STK push failed."
        raise HTTPException(status_code=502, detail=message)

    tx_id = f"mp_{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}"
    tx = MpesaTransaction(
        id=tx_id,
        phone_number=request.phone_number,
        amount=request.amount,
        account_reference=request.account_reference,
        description=request.description,
        status="initiated",
        merchant_request_id=data.get("MerchantRequestID"),
        checkout_request_id=data.get("CheckoutRequestID"),
        callback_payload={"stk_response": data},
    )
    db.add(tx)

    return MpesaStkPushResponse(
        success=True,
        merchant_request_id=data.get("MerchantRequestID"),
        checkout_request_id=data.get("CheckoutRequestID"),
        customer_message=data.get("CustomerMessage", "STK push sent. Confirm on your phone."),
    )


@router.post("/payments/mpesa/callback")
async def mpesa_callback(payload: dict, db: AsyncSession = Depends(get_db)):
    """
    Callback receiver for Safaricom confirmation.
    Persist to DB in production use-cases.
    """
    callback = payload.get("Body", {}).get("stkCallback", {})
    checkout_request_id = callback.get("CheckoutRequestID")
    if not checkout_request_id:
        return {"accepted": True}

    result_code = callback.get("ResultCode")
    result_desc = callback.get("ResultDesc")

    q = await db.execute(
        select(MpesaTransaction).where(MpesaTransaction.checkout_request_id == checkout_request_id)
    )
    tx = q.scalar_one_or_none()
    if not tx:
        return {"accepted": True}

    tx.updated_at = datetime.utcnow()
    tx.result_code = result_code
    tx.result_desc = result_desc
    tx.status = "success" if result_code == 0 else "failed"

    callback_items = callback.get("CallbackMetadata", {}).get("Item", []) or []
    values = {
        item.get("Name"): item.get("Value")
        for item in callback_items
        if isinstance(item, dict) and item.get("Name")
    }
    receipt = values.get("MpesaReceiptNumber")
    if receipt:
        tx.mpesa_receipt_number = str(receipt)
    tx.callback_payload = payload

    return {"accepted": True}


@router.get("/payments/mpesa/transactions", response_model=list[MpesaTransactionOut])
async def mpesa_transactions(limit: int = 20, db: AsyncSession = Depends(get_db)):
    safe_limit = max(1, min(limit, 100))
    q = await db.execute(
        select(MpesaTransaction)
        .order_by(MpesaTransaction.created_at.desc())
        .limit(safe_limit)
    )
    rows = q.scalars().all()
    return [
        MpesaTransactionOut(
            id=row.id,
            created_at=row.created_at.isoformat(),
            phone_number=row.phone_number,
            amount=row.amount,
            account_reference=row.account_reference,
            status=row.status,
            result_code=row.result_code,
            result_desc=row.result_desc,
            checkout_request_id=row.checkout_request_id,
            mpesa_receipt_number=row.mpesa_receipt_number,
        )
        for row in rows
    ]
