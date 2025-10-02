"""
PhishShield ML Backend - Main FastAPI Application
Advanced Multi-Modal Phishing Detection System
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import uvicorn
import asyncio
from loguru import logger

# Import ML modules
from services.bert_nlp import BERTAnalyzer
from services.cnn_visual import CNNVisualAnalyzer  
from services.gnn_domain import GNNDomainAnalyzer
from services.threat_intel import ThreatIntelligence
from services.ensemble import EnsemblePredictor
from models.schemas import (
    TextAnalysisRequest, 
    VisualAnalysisRequest,
    DomainAnalysisRequest,
    ComprehensiveAnalysisRequest,
    AnalysisResponse,
    ThreatLevel
)

# Initialize FastAPI app
app = FastAPI(
    title="PhishShield ML Backend",
    description="Advanced Multi-Modal Phishing Detection System",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware for frontend communication
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize ML services
bert_analyzer = BERTAnalyzer()
cnn_analyzer = CNNVisualAnalyzer()
gnn_analyzer = GNNDomainAnalyzer()
threat_intel = ThreatIntelligence()
ensemble = EnsemblePredictor()

@app.on_event("startup")
async def startup_event():
    """Initialize ML models on startup"""
    logger.info("Initializing PhishShield ML Backend...")
    
    try:
        # Initialize models in parallel for faster startup
        await asyncio.gather(
            bert_analyzer.initialize(),
            cnn_analyzer.initialize(),
            gnn_analyzer.initialize(),
            threat_intel.initialize(),
            ensemble.initialize()
        )
        logger.info("All ML models initialized successfully")
    except Exception as e:
        logger.error(f"Failed to initialize ML models: {e}")
        raise e

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "services": {
            "bert": bert_analyzer.is_ready,
            "cnn": cnn_analyzer.is_ready,
            "gnn": gnn_analyzer.is_ready,
            "threat_intel": threat_intel.is_ready,
            "ensemble": ensemble.is_ready
        }
    }

@app.post("/analyze/text", response_model=AnalysisResponse)
async def analyze_text(request: TextAnalysisRequest):
    """
    BERT-based text analysis for phishing detection
    Analyzes sentiment, urgency, trust indicators, and adversarial content
    """
    try:
        logger.info(f"Analyzing text content: {request.text[:100]}...")
        
        if not bert_analyzer.is_ready:
            raise HTTPException(status_code=503, detail="BERT analyzer not ready")
        
        result = await bert_analyzer.analyze(request.text, request.metadata)
        
        return AnalysisResponse(
            analysis_type="text",
            confidence=result.confidence,
            threat_level=result.threat_level,
            risk_score=result.risk_score,
            features=result.features,
            explanation=result.explanation,
            risk_factors=result.risk_factors
        )
        
    except Exception as e:
        logger.error(f"Text analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/analyze/visual", response_model=AnalysisResponse)
async def analyze_visual(request: VisualAnalysisRequest):
    """
    CNN-based visual/structural analysis
    Analyzes URL patterns, DOM structure, and webpage characteristics
    """
    try:
        logger.info(f"Analyzing URL: {request.url}")
        
        if not cnn_analyzer.is_ready:
            raise HTTPException(status_code=503, detail="CNN analyzer not ready")
        
        result = await cnn_analyzer.analyze(
            url=request.url,
            html_content=request.html_content,
            screenshot=request.screenshot
        )
        
        return AnalysisResponse(
            analysis_type="visual",
            confidence=result.confidence,
            threat_level=result.threat_level,
            risk_score=result.risk_score,
            features=result.features,
            explanation=result.explanation,
            risk_factors=result.risk_factors
        )
        
    except Exception as e:
        logger.error(f"Visual analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/analyze/domain", response_model=AnalysisResponse)
async def analyze_domain(request: DomainAnalysisRequest):
    """
    GNN-based domain relationship analysis
    Analyzes domain networks, WHOIS data, and infrastructure relationships
    """
    try:
        logger.info(f"Analyzing domain: {request.domain}")
        
        if not gnn_analyzer.is_ready:
            raise HTTPException(status_code=503, detail="GNN analyzer not ready")
        
        result = await gnn_analyzer.analyze(
            domain=request.domain,
            include_subdomains=request.include_subdomains,
            depth=request.analysis_depth
        )
        
        return AnalysisResponse(
            analysis_type="domain",
            confidence=result.confidence,
            threat_level=result.threat_level,
            risk_score=result.risk_score,
            features=result.features,
            explanation=result.explanation,
            risk_factors=result.risk_factors
        )
        
    except Exception as e:
        logger.error(f"Domain analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/analyze/comprehensive", response_model=AnalysisResponse)
async def comprehensive_analysis(request: ComprehensiveAnalysisRequest):
    """
    Full multi-modal analysis combining BERT, CNN, and GNN
    Provides ensemble prediction with explainability
    """
    try:
        logger.info(f"Starting comprehensive analysis for: {request.url or 'text content'}")
        
        # Run all analyses in parallel
        tasks = []
        
        if request.text_content:
            tasks.append(bert_analyzer.analyze(request.text_content, request.metadata))
        
        if request.url:
            tasks.append(cnn_analyzer.analyze(
                url=request.url,
                html_content=request.html_content,
                screenshot=request.screenshot
            ))
            
            # Extract domain for GNN analysis
            from urllib.parse import urlparse
            domain = urlparse(request.url).netloc
            if domain:
                tasks.append(gnn_analyzer.analyze(domain))
        
        # Get threat intelligence
        if request.url or request.text_content:
            tasks.append(threat_intel.analyze(request.url, request.text_content))
        
        # Execute all analyses
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter successful results
        valid_results = [r for r in results if not isinstance(r, Exception)]
        
        if not valid_results:
            raise HTTPException(status_code=500, detail="All analysis modules failed")
        
        # Combine results using ensemble
        ensemble_result = await ensemble.predict(valid_results)
        
        return AnalysisResponse(
            analysis_type="comprehensive",
            confidence=ensemble_result.confidence,
            threat_level=ensemble_result.threat_level,
            risk_score=ensemble_result.risk_score,
            features=ensemble_result.features,
            explanation=ensemble_result.explanation,
            risk_factors=ensemble_result.risk_factors,
            individual_scores={
                "bert_score": ensemble_result.individual_scores.get("bert"),
                "cnn_score": ensemble_result.individual_scores.get("cnn"),
                "gnn_score": ensemble_result.individual_scores.get("gnn"),
                "threat_intel_score": ensemble_result.individual_scores.get("threat_intel")
            }
        )
        
    except Exception as e:
        logger.error(f"Comprehensive analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/feedback")
async def submit_feedback(
    report_id: int,
    correct_label: ThreatLevel,
    user_feedback: str,
    background_tasks: BackgroundTasks
):
    """
    Submit feedback for continuous learning
    """
    try:
        # Add to background training queue
        background_tasks.add_task(
            ensemble.add_training_sample,
            report_id, correct_label, user_feedback
        )
        
        return {"status": "feedback_received", "report_id": report_id}
        
    except Exception as e:
        logger.error(f"Feedback submission failed: {e}")
        raise HTTPException(status_code=500, detail=f"Feedback failed: {str(e)}")

@app.get("/models/status")
async def get_model_status():
    """Get status of all ML models"""
    return {
        "bert": {
            "loaded": bert_analyzer.is_ready,
            "model": bert_analyzer.model_info if bert_analyzer.is_ready else None
        },
        "cnn": {
            "loaded": cnn_analyzer.is_ready,
            "model": cnn_analyzer.model_info if cnn_analyzer.is_ready else None
        },
        "gnn": {
            "loaded": gnn_analyzer.is_ready,
            "model": gnn_analyzer.model_info if gnn_analyzer.is_ready else None
        },
        "ensemble": {
            "loaded": ensemble.is_ready,
            "version": ensemble.version if ensemble.is_ready else None
        }
    }

@app.post("/models/retrain")
async def trigger_retrain(background_tasks: BackgroundTasks):
    """Trigger model retraining with new data"""
    try:
        background_tasks.add_task(ensemble.retrain_models)
        return {"status": "retraining_started"}
    except Exception as e:
        logger.error(f"Retrain trigger failed: {e}")
        raise HTTPException(status_code=500, detail=f"Retrain failed: {str(e)}")

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )