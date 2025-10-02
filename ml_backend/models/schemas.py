"""
Pydantic schemas for API requests and responses
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any, Union
from enum import Enum

class ThreatLevel(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    LIKELY_PHISHING = "likely_phishing"
    CONFIRMED_PHISHING = "confirmed_phishing"
    MALWARE = "malware"

class SourceType(str, Enum):
    EMAIL = "email"
    SMS = "sms"
    WEB = "web"
    SOCIAL_MEDIA = "social_media"
    INSTANT_MESSAGE = "instant_message"

# Request Models
class TextAnalysisRequest(BaseModel):
    text: str = Field(..., description="Text content to analyze")
    source_type: Optional[SourceType] = Field(SourceType.EMAIL, description="Source type of the text")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Additional metadata")

class VisualAnalysisRequest(BaseModel):
    url: str = Field(..., description="URL to analyze")
    html_content: Optional[str] = Field(None, description="HTML content of the page")
    screenshot: Optional[str] = Field(None, description="Base64 encoded screenshot")
    check_ssl: bool = Field(True, description="Whether to check SSL certificate")

class DomainAnalysisRequest(BaseModel):
    domain: str = Field(..., description="Domain to analyze")
    include_subdomains: bool = Field(True, description="Include subdomain analysis")
    analysis_depth: int = Field(2, description="Analysis depth for graph traversal")

class ComprehensiveAnalysisRequest(BaseModel):
    url: Optional[str] = Field(None, description="URL to analyze")
    text_content: Optional[str] = Field(None, description="Text content to analyze")
    html_content: Optional[str] = Field(None, description="HTML content")
    screenshot: Optional[str] = Field(None, description="Screenshot data")
    source_type: SourceType = Field(SourceType.EMAIL, description="Source type")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Additional metadata")

# Response Models
class AnalysisResult(BaseModel):
    confidence: float = Field(..., description="Confidence score (0-1)")
    threat_level: ThreatLevel = Field(..., description="Predicted threat level")
    risk_score: float = Field(..., description="Risk score (0-1)")
    features: Dict[str, Any] = Field(..., description="Extracted features")
    explanation: str = Field(..., description="Human-readable explanation")
    risk_factors: List[str] = Field(..., description="List of detected risk factors")

class AnalysisResponse(AnalysisResult):
    analysis_type: str = Field(..., description="Type of analysis performed")
    processing_time: Optional[float] = Field(None, description="Processing time in seconds")
    individual_scores: Optional[Dict[str, float]] = Field(None, description="Individual model scores")

# ML Model Schemas
class BERTFeatures(BaseModel):
    sentiment: float = Field(..., description="Sentiment score (-1 to 1)")
    urgency_score: float = Field(..., description="Urgency indicators (0-1)")
    trust_score: float = Field(..., description="Authority/trust claims (0-1)")
    language_quality: float = Field(..., description="Grammar/spelling quality (0-1)")
    ai_generated: float = Field(..., description="AI-generated content probability (0-1)")
    obfuscation: float = Field(..., description="Text obfuscation score (0-1)")
    key_phrases: List[str] = Field(..., description="Extracted suspicious phrases")
    embeddings: Optional[List[float]] = Field(None, description="BERT embeddings")

class CNNFeatures(BaseModel):
    url_complexity: float = Field(..., description="URL complexity score")
    domain_age: Optional[int] = Field(None, description="Domain age in days")
    subdomain_count: int = Field(..., description="Number of subdomains")
    redirect_count: int = Field(..., description="Number of redirects")
    ssl_valid: Optional[bool] = Field(None, description="SSL certificate validity")
    brand_similarity: Optional[float] = Field(None, description="Brand impersonation score")
    layout_anomaly: Optional[float] = Field(None, description="Layout anomaly score")
    technologies: Optional[List[str]] = Field(None, description="Detected technologies")

class GNNFeatures(BaseModel):
    neighborhood_risk: float = Field(..., description="Risk from connected domains")
    cluster_size: int = Field(..., description="Size of domain cluster")
    infrastructure_age: float = Field(..., description="Infrastructure age score")
    whois_privacy: bool = Field(..., description="WHOIS privacy protection")
    fast_flux: bool = Field(..., description="Fast-flux DNS detected")
    registrar_risk: float = Field(..., description="Registrar reputation score")
    ip_reputation: float = Field(..., description="IP reputation score")
    autonomous_system: Optional[str] = Field(None, description="AS information")

class ThreatIntelFeatures(BaseModel):
    ioc_matches: List[Dict[str, Any]] = Field(..., description="Matched IOCs")
    reputation_scores: Dict[str, float] = Field(..., description="Reputation scores from various sources")
    sandbox_results: Optional[Dict[str, Any]] = Field(None, description="Sandbox analysis results")
    first_seen: Optional[str] = Field(None, description="First seen timestamp")
    last_seen: Optional[str] = Field(None, description="Last seen timestamp")

# Training and Feedback
class FeedbackRequest(BaseModel):
    report_id: int = Field(..., description="Report ID")
    correct_label: ThreatLevel = Field(..., description="Correct threat level")
    user_feedback: str = Field(..., description="User feedback text")
    confidence: Optional[float] = Field(None, description="User confidence in label")

class TrainingDataPoint(BaseModel):
    features: Dict[str, Any] = Field(..., description="Input features")
    label: ThreatLevel = Field(..., description="Ground truth label")
    source: str = Field(..., description="Data source")
    confidence: float = Field(1.0, description="Label confidence")

# Model Management
class ModelInfo(BaseModel):
    name: str = Field(..., description="Model name")
    version: str = Field(..., description="Model version")
    accuracy: Optional[float] = Field(None, description="Model accuracy")
    precision: Optional[float] = Field(None, description="Model precision")
    recall: Optional[float] = Field(None, description="Model recall")
    f1_score: Optional[float] = Field(None, description="F1 score")
    training_date: Optional[str] = Field(None, description="Training date")
    is_active: bool = Field(True, description="Whether model is active")

class HealthStatus(BaseModel):
    status: str = Field(..., description="Overall health status")
    services: Dict[str, bool] = Field(..., description="Individual service status")
    uptime: Optional[float] = Field(None, description="Uptime in seconds")
    memory_usage: Optional[float] = Field(None, description="Memory usage in MB")
    cpu_usage: Optional[float] = Field(None, description="CPU usage percentage")