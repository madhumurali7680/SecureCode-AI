import json
import os
import subprocess
import tempfile
import ast

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from fastapi import HTTPException
from agents.scanner_agent import scan_python_code
from agents.analyzer_agent import analyze_findings
from agents.validator_agent import validate_patch
from agents.patch_agent import generate_patch as create_patch
from agents.report_agent import generate_security_report

app = FastAPI(
    title="SecureCode AI",
    description="Autonomous Multi-Agent Code Vulnerability Auditor",
    version="1.0.0"
)

# Allow our React frontend to communicate with the backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://secure-code-ai-flame.vercel.app"
],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_FILE_SIZE = 1024 * 1024  # 1 MB
class PatchRequest(BaseModel):
    original_code: str
    finding_id: str


@app.get("/")
def home():
    return {
        "message": "Welcome to SecureCode AI!",
        "status": "Backend is running"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}

from pydantic import BaseModel
from fastapi.responses import Response


class ReportRequest(BaseModel):
    filename: str
    findings: list
    analysis: list
    validation: dict | None = None

@app.post("/generate-patch")
def generate_patch_endpoint(request: PatchRequest):

    try:
        patched_code = create_patch(
            request.original_code,
            request.finding_id
        )
        print("PATCH GENERATED:", repr(patched_code), flush=True)
        

        


        return {
            "status": "patch generated",
            "patched_code": patched_code,
            "message": "Agent 3 generated a patch suggestion. Review and test it before use."
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.post("/scan")
async def scan_file(file: UploadFile = File(...)):

    if not file.filename.endswith(".py"):
        raise HTTPException(
            status_code=400,
            detail="Only Python files are supported."
        )

    content = await file.read()

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File is too large."
        )

    try:
        source_code = content.decode("utf-8")

        result = scan_python_code(source_code)
        print("DEBUG: Scan endpoint reached Agent 2", flush=True)
        analysis = analyze_findings(result["findings"])
        return {
            "filename": file.filename,
            "total_findings": result["total_findings"],
            "findings": result["findings"],
             "analysis": analysis
        }

    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="File must contain valid UTF-8 text."
        )

    except RuntimeError as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )

class ValidationRequest(BaseModel):
    patched_code: str


@app.post("/validate-patch")
def validate_generated_patch(request: ValidationRequest):

    if len(request.patched_code) > 100000:
        raise HTTPException(
            status_code=413,
            detail="Patched code is too large."
        )

    result = validate_patch(request.patched_code)

    if result["status"] == "ERROR":
        raise HTTPException(
            status_code=500,
            detail=result["message"]
        )

    return result

@app.post("/generate-report")
def generate_report_endpoint(request: ReportRequest):

    return generate_security_report(
        request.filename,
        request.findings,
        request.analysis,
        request.validation
    )