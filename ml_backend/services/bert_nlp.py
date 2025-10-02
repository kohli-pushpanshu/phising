"""
BERT-based NLP Analysis Service
Advanced transformer-based text analysis for phishing detection
"""

import asyncio
import re
import string
from typing import Dict, List, Optional, Any
import numpy as np
from loguru import logger

# ML imports
from transformers import AutoTokenizer, AutoModel, pipeline
import torch
import nltk
from textblob import TextBlob
from langdetect import detect, DetectorFactory
import spacy

# Local imports
from models.schemas import BERTFeatures, AnalysisResult, ThreatLevel

# Set seed for consistent language detection
DetectorFactory.seed = 0

class BERTAnalyzer:
    """BERT-based NLP analyzer for phishing detection"""
    
    def __init__(self):
        self.is_ready = False
        self.model = None
        self.tokenizer = None
        self.sentiment_pipeline = None
        self.nlp = None
        
        # Phishing indicators
        self.urgency_keywords = {
            'urgent', 'immediate', 'asap', 'expires', 'deadline', 'limited time',
            'act now', 'hurry', 'final notice', 'last chance', 'suspension',
            'terminate', 'expire', 'within 24 hours', 'immediately', 'emergency',
            'critical', 'time sensitive', 'expires today', 'last warning'
        }
        
        self.trust_keywords = {
            'bank', 'security', 'verify', 'confirm', 'update', 'validate',
            'official', 'support', 'customer service', 'account', 'credit card',
            'paypal', 'amazon', 'microsoft', 'google', 'apple', 'ebay',
            'wells fargo', 'chase', 'citibank', 'authorized', 'legitimate'
        }
        
        self.suspicious_patterns = [
            re.compile(r'click\s+here', re.IGNORECASE),
            re.compile(r'verify\s+account', re.IGNORECASE),
            re.compile(r'suspended?\s+account', re.IGNORECASE),
            re.compile(r'update\s+payment', re.IGNORECASE),
            re.compile(r'confirm\s+identity', re.IGNORECASE),
            re.compile(r'security\s+alert', re.IGNORECASE),
            re.compile(r'unusual\s+activity', re.IGNORECASE),
            re.compile(r'temporary\s+suspension', re.IGNORECASE),
            re.compile(r'account\s+locked', re.IGNORECASE),
            re.compile(r'refund\s+pending', re.IGNORECASE)
        ]
        
        self.model_info = {
            "name": "BERT-based NLP Analyzer",
            "version": "1.0.0",
            "base_model": "sentence-transformers/all-MiniLM-L6-v2"
        }
    
    async def initialize(self):
        """Initialize BERT model and dependencies"""
        try:
            logger.info("Initializing BERT NLP Analyzer...")
            
            # Download NLTK data
            try:
                nltk.download('punkt', quiet=True)
                nltk.download('stopwords', quiet=True)
                nltk.download('vader_lexicon', quiet=True)
            except Exception as e:
                logger.warning(f"NLTK download failed: {e}")
            
            # Load spaCy model
            try:
                self.nlp = spacy.load("en_core_web_sm")
            except OSError:
                logger.warning("spaCy model not found, installing...")
                import subprocess
                subprocess.run(["python", "-m", "spacy", "download", "en_core_web_sm"])
                self.nlp = spacy.load("en_core_web_sm")
            
            # Load BERT model for embeddings
            model_name = "sentence-transformers/all-MiniLM-L6-v2"
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
            self.model = AutoModel.from_pretrained(model_name)
            
            # Load sentiment analysis pipeline
            self.sentiment_pipeline = pipeline(
                "sentiment-analysis",
                model="cardiffnlp/twitter-roberta-base-sentiment-latest",
                tokenizer="cardiffnlp/twitter-roberta-base-sentiment-latest"
            )
            
            self.is_ready = True
            logger.info("BERT NLP Analyzer initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize BERT analyzer: {e}")
            raise e
    
    async def analyze(self, text: str, metadata: Optional[Dict] = None) -> AnalysisResult:
        """
        Perform comprehensive text analysis
        
        Args:
            text: Input text to analyze
            metadata: Additional context information
            
        Returns:
            AnalysisResult with threat assessment
        """
        if not self.is_ready:
            raise RuntimeError("BERT analyzer not initialized")
        
        try:
            logger.info(f"Analyzing text: {text[:100]}...")
            
            # Extract features
            features = await self._extract_features(text)
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(features)
            
            # Determine threat level
            threat_level = self._determine_threat_level(risk_score)
            
            # Generate explanation
            explanation = self._generate_explanation(features, risk_score)
            
            # Extract risk factors
            risk_factors = self._extract_risk_factors(features)
            
            # Calculate confidence
            confidence = self._calculate_confidence(features, risk_score)
            
            return AnalysisResult(
                confidence=confidence,
                threat_level=threat_level,
                risk_score=risk_score,
                features=features.dict(),
                explanation=explanation,
                risk_factors=risk_factors
            )
            
        except Exception as e:
            logger.error(f"Text analysis failed: {e}")
            raise e
    
    async def _extract_features(self, text: str) -> BERTFeatures:
        """Extract comprehensive text features"""
        
        # Basic preprocessing
        clean_text = self._preprocess_text(text)
        
        # Get BERT embeddings
        embeddings = await self._get_embeddings(clean_text)
        
        # Sentiment analysis
        sentiment = await self._analyze_sentiment(clean_text)
        
        # Urgency score
        urgency_score = self._calculate_urgency_score(text)
        
        # Trust score
        trust_score = self._calculate_trust_score(text)
        
        # Language quality
        language_quality = self._assess_language_quality(text)
        
        # AI-generated content detection
        ai_generated = self._detect_ai_generated(text)
        
        # Obfuscation detection
        obfuscation = self._detect_obfuscation(text)
        
        # Key phrase extraction
        key_phrases = self._extract_key_phrases(text)
        
        return BERTFeatures(
            sentiment=sentiment,
            urgency_score=urgency_score,
            trust_score=trust_score,
            language_quality=language_quality,
            ai_generated=ai_generated,
            obfuscation=obfuscation,
            key_phrases=key_phrases,
            embeddings=embeddings.tolist() if embeddings is not None else []
        )
    
    def _preprocess_text(self, text: str) -> str:
        """Basic text preprocessing"""
        # Remove excessive whitespace
        text = re.sub(r'\s+', ' ', text)
        # Remove special characters but keep punctuation
        text = re.sub(r'[^\w\s\.\!\?\,\;\:]', ' ', text)
        return text.strip()
    
    async def _get_embeddings(self, text: str) -> Optional[np.ndarray]:
        """Get BERT embeddings for text"""
        try:
            # Tokenize
            inputs = self.tokenizer(
                text,
                padding=True,
                truncation=True,
                max_length=512,
                return_tensors="pt"
            )
            
            # Get embeddings
            with torch.no_grad():
                outputs = self.model(**inputs)
                # Use mean pooling of last hidden state
                embeddings = outputs.last_hidden_state.mean(dim=1)
                
            return embeddings.numpy().flatten()
            
        except Exception as e:
            logger.error(f"Failed to get embeddings: {e}")
            return None
    
    async def _analyze_sentiment(self, text: str) -> float:
        """Analyze sentiment using RoBERTa"""
        try:
            result = self.sentiment_pipeline(text)[0]
            
            # Convert to -1 to 1 scale
            if result['label'] == 'LABEL_0':  # Negative
                return -result['score']
            elif result['label'] == 'LABEL_2':  # Positive
                return result['score']
            else:  # Neutral
                return 0.0
                
        except Exception as e:
            logger.error(f"Sentiment analysis failed: {e}")
            return 0.0
    
    def _calculate_urgency_score(self, text: str) -> float:
        """Calculate urgency indicators in text"""
        text_lower = text.lower()
        score = 0.0
        
        # Check urgency keywords
        for keyword in self.urgency_keywords:
            if keyword in text_lower:
                score += 0.1
        
        # Check time-based urgency patterns
        time_patterns = [
            r'\d+\s*(hour|minute|day)s?\s*(left|remaining)',
            r'expire[sd]?\s*in\s*\d+',
            r'deadline.*\d+',
            r'(today|tonight|immediate)',
            r'(asap|urgent|emergency)'
        ]
        
        for pattern in time_patterns:
            if re.search(pattern, text_lower):
                score += 0.15
        
        # Check for ALL CAPS words (urgency indicator)
        caps_words = re.findall(r'[A-Z]{3,}', text)
        score += min(0.2, len(caps_words) * 0.03)
        
        # Multiple exclamation marks
        exclamation_matches = re.findall(r'!{2,}', text)
        score += min(0.1, len(exclamation_matches) * 0.05)
        
        return min(1.0, score)
    
    def _calculate_trust_score(self, text: str) -> float:
        """Calculate trust/authority claims"""
        text_lower = text.lower()
        score = 0.0
        
        # Check trust keywords
        for keyword in self.trust_keywords:
            if keyword in text_lower:
                score += 0.08
        
        # Check suspicious patterns
        for pattern in self.suspicious_patterns:
            if pattern.search(text):
                score += 0.12
        
        # Brand impersonation patterns
        brand_patterns = [
            r'(we are|this is)\s+(microsoft|google|apple|amazon|paypal)',
            r'(microsoft|google|apple|amazon|paypal)\s+security',
            r'official\s+(microsoft|google|apple|amazon|paypal)',
            r'(bank|financial)\s+institution'
        ]
        
        for pattern in brand_patterns:
            if re.search(pattern, text_lower):
                score += 0.15
        
        return min(1.0, score)
    
    def _assess_language_quality(self, text: str) -> float:
        """Assess grammar and spelling quality"""
        try:
            blob = TextBlob(text)
            
            # Basic quality indicators
            quality_score = 1.0
            
            # Check for common misspellings
            misspellings = [
                'recieve', 'seperate', 'occured', 'neccessary', 'definately',
                'truely', 'untill', 'similiar', 'priviledge', 'accomodate'
            ]
            
            text_lower = text.lower()
            for word in misspellings:
                if word in text_lower:
                    quality_score -= 0.1
            
            # Check sentence structure
            sentences = blob.sentences
            if len(sentences) > 0:
                avg_length = sum(len(str(s).split()) for s in sentences) / len(sentences)
                
                # Penalize very short or very long sentences
                if avg_length < 5:
                    quality_score -= 0.2
                elif avg_length > 30:
                    quality_score -= 0.1
            
            # Check excessive punctuation
            excessive_punct = re.findall(r'[!?]{2,}|[.]{3,}', text)
            quality_score -= min(0.3, len(excessive_punct) * 0.1)
            
            return max(0.0, quality_score)
            
        except Exception as e:
            logger.error(f"Language quality assessment failed: {e}")
            return 0.5  # Neutral score
    
    def _detect_ai_generated(self, text: str) -> float:
        """Detect AI-generated content patterns"""
        score = 0.0
        
        # Check for overly perfect structure
        sentences = re.split(r'[.!?]+', text)
        if len(sentences) > 3:
            lengths = [len(s.split()) for s in sentences if s.strip()]
            if lengths:
                variance = np.var(lengths)
                if variance < 10:  # Very consistent length
                    score += 0.3
        
        # Check for repetitive patterns
        words = text.lower().split()
        if len(words) > 10:
            word_freq = {}
            for word in words:
                word_freq[word] = word_freq.get(word, 0) + 1
            
            # High frequency of certain words
            max_freq = max(word_freq.values())
            if max_freq > len(words) * 0.1:
                score += 0.2
        
        # Check for AI-like phrasing patterns
        ai_patterns = [
            r'i understand (that|how)',
            r'it is important to (note|remember)',
            r'please note that',
            r'it should be noted',
            r'as an ai'
        ]
        
        for pattern in ai_patterns:
            if re.search(pattern, text.lower()):
                score += 0.3
        
        return min(1.0, score)
    
    def _detect_obfuscation(self, text: str) -> float:
        """Detect text obfuscation techniques"""
        score = 0.0
        
        # Character substitution
        substitutions = [
            (r'[0o]', 'o'),  # 0 for O
            (r'[1il]', 'i'),  # 1, i, l confusion
            (r'[5s]', 's'),   # 5 for S
            (r'[3e]', 'e'),   # 3 for E
            (r'[4a]', 'a')    # 4 for A
        ]
        
        for pattern, _ in substitutions:
            matches = re.findall(pattern, text)
            if len(matches) > 3:
                score += 0.1
        
        # Unicode obfuscation
        try:
            # Check for non-ASCII characters that look like ASCII
            suspicious_chars = 0
            for char in text:
                if ord(char) > 127 and char.isalpha():
                    suspicious_chars += 1
            
            if suspicious_chars > 0:
                score += min(0.4, suspicious_chars * 0.05)
        except:
            pass
        
        # Base64 or hex patterns
        base64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
        hex_pattern = r'[0-9A-Fa-f]{16,}'
        
        if re.search(base64_pattern, text):
            score += 0.3
        if re.search(hex_pattern, text):
            score += 0.2
        
        # Excessive spacing or special characters
        weird_spacing = re.findall(r'\s{3,}|[^\w\s]{3,}', text)
        score += min(0.2, len(weird_spacing) * 0.1)
        
        return min(1.0, score)
    
    def _extract_key_phrases(self, text: str) -> List[str]:
        """Extract suspicious key phrases"""
        try:
            doc = self.nlp(text)
            phrases = []
            
            # Extract noun phrases
            for chunk in doc.noun_chunks:
                phrase = chunk.text.lower()
                if any(keyword in phrase for keyword in 
                      ['account', 'security', 'verify', 'update', 'confirm', 'click', 'login']):
                    phrases.append(phrase)
            
            # Extract entities
            for ent in doc.ents:
                if ent.label_ in ['ORG', 'PRODUCT']:
                    phrases.append(ent.text)
            
            # Add pattern matches
            for pattern in self.suspicious_patterns:
                matches = pattern.findall(text)
                phrases.extend(matches)
            
            return list(set(phrases))[:10]  # Limit to top 10
            
        except Exception as e:
            logger.error(f"Key phrase extraction failed: {e}")
            return []
    
    def _calculate_risk_score(self, features: BERTFeatures) -> float:
        """Calculate overall risk score from features"""
        # Weighted combination of features
        weights = {
            'urgency': 0.25,
            'trust': 0.30,
            'language_quality': -0.15,  # Higher quality = lower risk
            'ai_generated': 0.10,
            'obfuscation': 0.20,
            'sentiment': 0.10  # Negative sentiment can indicate threats
        }
        
        score = 0.0
        score += weights['urgency'] * features.urgency_score
        score += weights['trust'] * features.trust_score
        score += weights['language_quality'] * (1 - features.language_quality)
        score += weights['ai_generated'] * features.ai_generated
        score += weights['obfuscation'] * features.obfuscation
        
        # Negative sentiment adds to risk
        if features.sentiment < 0:
            score += weights['sentiment'] * abs(features.sentiment)
        
        return min(1.0, max(0.0, score))
    
    def _determine_threat_level(self, risk_score: float) -> ThreatLevel:
        """Determine threat level based on risk score"""
        if risk_score >= 0.8:
            return ThreatLevel.CONFIRMED_PHISHING
        elif risk_score >= 0.6:
            return ThreatLevel.LIKELY_PHISHING
        elif risk_score >= 0.3:
            return ThreatLevel.SUSPICIOUS
        else:
            return ThreatLevel.SAFE
    
    def _calculate_confidence(self, features: BERTFeatures, risk_score: float) -> float:
        """Calculate confidence in the prediction"""
        # Base confidence on feature consistency
        feature_scores = [
            features.urgency_score,
            features.trust_score,
            features.obfuscation,
            1 - features.language_quality
        ]
        
        # Higher variance = lower confidence
        variance = np.var(feature_scores)
        confidence = 1.0 - min(0.5, variance * 2)
        
        # Adjust based on risk score extremes
        if risk_score > 0.8 or risk_score < 0.2:
            confidence += 0.1
        
        return min(1.0, max(0.0, confidence))
    
    def _generate_explanation(self, features: BERTFeatures, risk_score: float) -> str:
        """Generate human-readable explanation"""
        explanations = []
        
        if features.urgency_score > 0.5:
            explanations.append("Contains urgent language and time pressure tactics")
        
        if features.trust_score > 0.5:
            explanations.append("Claims authority or impersonates trusted entities")
        
        if features.language_quality < 0.5:
            explanations.append("Poor grammar and spelling quality")
        
        if features.obfuscation > 0.3:
            explanations.append("Uses obfuscation or encoding techniques")
        
        if features.ai_generated > 0.4:
            explanations.append("Shows patterns consistent with AI-generated content")
        
        if not explanations:
            explanations.append("No significant risk indicators detected")
        
        risk_level = "high" if risk_score > 0.6 else "medium" if risk_score > 0.3 else "low"
        
        return f"Risk level: {risk_level}. " + ". ".join(explanations) + "."
    
    def _extract_risk_factors(self, features: BERTFeatures) -> List[str]:
        """Extract specific risk factors"""
        factors = []
        
        if features.urgency_score > 0.4:
            factors.append("Urgency pressure tactics")
        
        if features.trust_score > 0.4:
            factors.append("Authority impersonation")
        
        if features.language_quality < 0.6:
            factors.append("Poor language quality")
        
        if features.obfuscation > 0.2:
            factors.append("Text obfuscation")
        
        if features.ai_generated > 0.3:
            factors.append("AI-generated patterns")
        
        if features.sentiment < -0.5:
            factors.append("Negative emotional tone")
        
        if len(features.key_phrases) > 5:
            factors.append("Multiple suspicious phrases")
        
        return factors