from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from typing import List, Optional

import models, database

models.Base.metadata.create_all(bind=database.engine)

app = FastAPI(title="ShieldAI API", description="Core API for ShieldAI Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {"message": "Welcome to ShieldAI API"}

from ai_pipelines import text_analyzer, url_analyzer, media_analyzer

@app.post("/api/analyze")
async def analyze_payload(
    payload_type: str = Form(...),
    text_content: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    db: Session = Depends(database.get_db)
):
    content_to_analyze = text_content if text_content else (file.filename if file else "unknown")
    result = {"risk_score": 0.0, "category": "Safe", "evidence": []}
    
    if payload_type == "text":
        result = text_analyzer.analyze(text_content or "")
    elif payload_type == "url":
        result = url_analyzer.analyze(text_content or "")
    elif payload_type in ["image", "video", "audio"]:
        file_bytes = await file.read() if file else b""
        result = media_analyzer.analyze_media(payload_type, file_bytes)
        
    scan = models.ScanHistory(
        payload_type=payload_type,
        payload_content=content_to_analyze,
        risk_score=result["risk_score"],
        risk_category=result["category"],
        evidence=result["evidence"]
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    
    return scan

@app.get("/api/history")
def get_history(skip: int = 0, limit: int = 100, db: Session = Depends(database.get_db)):
    return db.query(models.ScanHistory).order_by(models.ScanHistory.timestamp.desc()).offset(skip).limit(limit).all()
