"""
CNN-based Visual and Structural Analysis Service
Advanced computer vision and URL pattern analysis for phishing detection
"""

import asyncio
import re
import urllib.parse
from typing import Dict, List, Optional, Any, Tuple
import numpy as np
from loguru import logger
import aiohttp
import ssl
import socket
from datetime import datetime, timezone
import whois
import requests
from bs4 import BeautifulSoup
import cv2
import base64
from PIL import Image
import io

# ML imports
import torch
import torch.nn as nn
import torchvision.transforms as transforms
from sklearn.feature_extraction.text import TfidfVectorizer
import joblib

# Local imports
from models.schemas import CNNFeatures, AnalysisResult, ThreatLevel

class URLFeatureExtractor:
    """Extract features from URLs for CNN analysis"""
    
    def __init__(self):
        self.suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.ru', '.cn', '.cc'}
        self.trusted_domains = {
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'paypal.com', 'ebay.com', 'facebook.com', 'twitter.com'
        }
    
    def extract_url_features(self, url: str) -> Dict[str, Any]:
        """Extract comprehensive URL features"""
        try:
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path
            query = parsed.query
            
            features = {
                'url_length': len(url),
                'domain_length': len(domain),
                'path_length': len(path),
                'query_length': len(query),
                'subdomain_count': domain.count('.') - 1,
                'has_ip': self._is_ip_address(domain),
                'has_suspicious_tld': any(domain.endswith(tld) for tld in self.suspicious_tlds),
                'suspicious_chars': self._count_suspicious_chars(url),
                'entropy': self._calculate_entropy(domain),
                'has_shortening': self._is_url_shortener(domain),
                'https': parsed.scheme == 'https',
                'port_specified': parsed.port is not None,
                'has_at_symbol': '@' in url,
                'double_slash_redirect': '//' in path,
                'dash_count': domain.count('-'),
                'digit_count': sum(c.isdigit() for c in domain),
                'vowel_ratio': self._vowel_ratio(domain),
                'brand_similarity': self._brand_similarity(domain)
            }
            
            return features
            
        except Exception as e:
            logger.error(f"URL feature extraction failed: {e}")
            return {}
    
    def _is_ip_address(self, domain: str) -> bool:
        """Check if domain is an IP address"""
        try:
            socket.inet_aton(domain)
            return True
        except socket.error:
            return False
    
    def _count_suspicious_chars(self, url: str) -> int:
        """Count suspicious characters in URL"""
        suspicious = ['%', '&', '=', '?', '#', '@', '!', '*', '(', ')', '[', ']']
        return sum(url.count(char) for char in suspicious)
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0.0
        
        prob = [text.count(c) / len(text) for c in set(text)]
        entropy = -sum(p * np.log2(p) for p in prob if p > 0)
        return entropy
    
    def _is_url_shortener(self, domain: str) -> bool:
        """Check if domain is a URL shortener"""
        shorteners = {
            'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
            'short.link', 'tiny.cc', 'is.gd', 'buff.ly'
        }
        return domain in shorteners
    
    def _vowel_ratio(self, text: str) -> float:
        """Calculate ratio of vowels to total characters"""
        if not text:
            return 0.0
        vowels = sum(1 for c in text.lower() if c in 'aeiou')
        return vowels / len(text)
    
    def _brand_similarity(self, domain: str) -> float:
        """Calculate similarity to known brand domains"""
        max_similarity = 0.0
        
        for trusted in self.trusted_domains:
            # Simple Levenshtein-like similarity
            similarity = self._string_similarity(domain, trusted)
            max_similarity = max(max_similarity, similarity)
        
        return max_similarity
    
    def _string_similarity(self, s1: str, s2: str) -> float:
        """Calculate string similarity"""
        if not s1 or not s2:
            return 0.0
        
        # Simple character overlap metric
        set1, set2 = set(s1), set(s2)
        intersection = len(set1 & set2)
        union = len(set1 | set2)
        
        return intersection / union if union > 0 else 0.0

class DOMAnalyzer:
    """Analyze DOM structure and webpage content"""
    
    def __init__(self):
        self.suspicious_elements = {
            'input[type="password"]': 2,
            'input[type="email"]': 1,
            'input[type="text"]': 1,
            'form': 2,
            'iframe': 3,
            'script[src*="unknown"]': 4
        }
    
    def analyze_html(self, html_content: str) -> Dict[str, Any]:
        """Analyze HTML content for suspicious patterns"""
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            
            features = {
                'form_count': len(soup.find_all('form')),
                'input_count': len(soup.find_all('input')),
                'iframe_count': len(soup.find_all('iframe')),
                'script_count': len(soup.find_all('script')),
                'external_links': self._count_external_links(soup),
                'suspicious_keywords': self._count_suspicious_keywords(html_content),
                'title_length': len(soup.title.string) if soup.title else 0,
                'has_favicon': bool(soup.find('link', rel='icon')),
                'meta_tags': len(soup.find_all('meta')),
                'hidden_elements': len(soup.find_all(style=re.compile(r'display:\s*none|visibility:\s*hidden')))
            }
            
            return features
            
        except Exception as e:
            logger.error(f"HTML analysis failed: {e}")
            return {}
    
    def _count_external_links(self, soup: BeautifulSoup) -> int:
        """Count external links in HTML"""
        links = soup.find_all('a', href=True)
        external = 0
        
        for link in links:
            href = link['href']
            if href.startswith('http') and not href.startswith('#'):
                external += 1
        
        return external
    
    def _count_suspicious_keywords(self, html: str) -> int:
        """Count suspicious keywords in HTML"""
        keywords = [
            'verify', 'account', 'suspended', 'urgent', 'click here',
            'update payment', 'confirm identity', 'security alert'
        ]
        
        html_lower = html.lower()
        return sum(html_lower.count(keyword) for keyword in keywords)

class CNNModel(nn.Module):
    """CNN model for visual pattern recognition"""
    
    def __init__(self, input_size: int = 50):
        super(CNNModel, self).__init__()
        
        self.feature_layers = nn.Sequential(
            nn.Linear(input_size, 128),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 1),
            nn.Sigmoid()
        )
    
    def forward(self, x):
        return self.feature_layers(x)

class CNNVisualAnalyzer:
    """CNN-based visual and structural analyzer"""
    
    def __init__(self):
        self.is_ready = False
        self.model = None
        self.url_extractor = URLFeatureExtractor()
        self.dom_analyzer = DOMAnalyzer()
        self.model_info = {
            "name": "CNN Visual Analyzer",
            "version": "1.0.0",
            "architecture": "Feed-forward Neural Network"
        }
    
    async def initialize(self):
        """Initialize CNN model and dependencies"""
        try:
            logger.info("Initializing CNN Visual Analyzer...")
            
            # Initialize or load pre-trained model
            self.model = CNNModel(input_size=50)
            
            # In production, load pre-trained weights
            # self.model.load_state_dict(torch.load('cnn_model.pth'))
            
            self.model.eval()
            self.is_ready = True
            logger.info("CNN Visual Analyzer initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize CNN analyzer: {e}")
            raise e
    
    async def analyze(self, url: str, html_content: Optional[str] = None, 
                     screenshot: Optional[str] = None) -> AnalysisResult:
        """
        Perform comprehensive visual analysis
        
        Args:
            url: URL to analyze
            html_content: HTML content of the page
            screenshot: Base64 encoded screenshot
            
        Returns:
            AnalysisResult with threat assessment
        """
        if not self.is_ready:
            raise RuntimeError("CNN analyzer not initialized")
        
        try:
            logger.info(f"Analyzing URL: {url}")
            
            # Extract features
            features = await self._extract_features(url, html_content, screenshot)
            
            # Calculate risk score using CNN
            risk_score = await self._calculate_risk_score(features)
            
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
            logger.error(f"Visual analysis failed: {e}")
            raise e
    
    async def _extract_features(self, url: str, html_content: Optional[str] = None,
                              screenshot: Optional[str] = None) -> CNNFeatures:
        """Extract comprehensive visual features"""
        
        # URL features
        url_features = self.url_extractor.extract_url_features(url)
        
        # Domain information
        domain_info = await self._get_domain_info(url)
        
        # HTML analysis
        html_features = {}
        if html_content:
            html_features = self.dom_analyzer.analyze_html(html_content)
        
        # SSL analysis
        ssl_info = await self._analyze_ssl(url)
        
        # Technology detection
        technologies = await self._detect_technologies(html_content) if html_content else []
        
        return CNNFeatures(
            url_complexity=self._calculate_url_complexity(url_features),
            domain_age=domain_info.get('age_days'),
            subdomain_count=url_features.get('subdomain_count', 0),
            redirect_count=await self._count_redirects(url),
            ssl_valid=ssl_info.get('valid'),
            brand_similarity=url_features.get('brand_similarity', 0.0),
            layout_anomaly=self._calculate_layout_anomaly(html_features),
            technologies=technologies
        )
    
    def _calculate_url_complexity(self, url_features: Dict) -> float:
        """Calculate URL complexity score"""
        complexity = 0.0
        
        # Length-based complexity
        if url_features.get('url_length', 0) > 100:
            complexity += 0.3
        
        # Character-based complexity
        if url_features.get('suspicious_chars', 0) > 5:
            complexity += 0.2
        
        # Entropy-based complexity
        entropy = url_features.get('entropy', 0)
        if entropy > 4:
            complexity += 0.2
        
        # Structure-based complexity
        if url_features.get('subdomain_count', 0) > 3:
            complexity += 0.2
        
        if url_features.get('has_ip'):
            complexity += 0.4
        
        return min(1.0, complexity)
    
    async def _get_domain_info(self, url: str) -> Dict[str, Any]:
        """Get domain registration information"""
        try:
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc
            
            # WHOIS lookup
            domain_info = whois.whois(domain)
            
            if domain_info.creation_date:
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                age_days = (datetime.now() - creation_date).days
                return {'age_days': age_days}
            
            return {'age_days': None}
            
        except Exception as e:
            logger.warning(f"Domain info lookup failed: {e}")
            return {'age_days': None}
    
    async def _analyze_ssl(self, url: str) -> Dict[str, Any]:
        """Analyze SSL certificate"""
        try:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme != 'https':
                return {'valid': False}
            
            hostname = parsed.netloc
            port = parsed.port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Basic certificate validation
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    valid = not_after > datetime.now()
                    
                    return {
                        'valid': valid,
                        'issuer': cert.get('issuer'),
                        'subject': cert.get('subject'),
                        'expires': not_after.isoformat()
                    }
        
        except Exception as e:
            logger.warning(f"SSL analysis failed: {e}")
            return {'valid': False}
    
    async def _count_redirects(self, url: str) -> int:
        """Count number of redirects"""
        try:
            async with aiohttp.ClientSession() as session:
                redirect_count = 0
                current_url = url
                
                for _ in range(10):  # Max 10 redirects
                    async with session.get(current_url, allow_redirects=False) as response:
                        if response.status in [301, 302, 303, 307, 308]:
                            redirect_count += 1
                            current_url = str(response.headers.get('Location', ''))
                            if not current_url:
                                break
                        else:
                            break
                
                return redirect_count
                
        except Exception as e:
            logger.warning(f"Redirect counting failed: {e}")
            return 0
    
    async def _detect_technologies(self, html_content: str) -> List[str]:
        """Detect technologies used in webpage"""
        if not html_content:
            return []
        
        technologies = []
        soup = BeautifulSoup(html_content, 'html.parser')
        
        # Framework detection
        if soup.find(attrs={'name': 'generator'}):
            generator = soup.find(attrs={'name': 'generator'})['content']
            technologies.append(f"Generator: {generator}")
        
        # JavaScript framework detection
        scripts = soup.find_all('script', src=True)
        for script in scripts:
            src = script['src'].lower()
            if 'jquery' in src:
                technologies.append('jQuery')
            elif 'angular' in src:
                technologies.append('Angular')
            elif 'react' in src:
                technologies.append('React')
            elif 'vue' in src:
                technologies.append('Vue.js')
        
        # CSS framework detection
        links = soup.find_all('link', rel='stylesheet')
        for link in links:
            if 'href' in link.attrs:
                href = link['href'].lower()
                if 'bootstrap' in href:
                    technologies.append('Bootstrap')
                elif 'foundation' in href:
                    technologies.append('Foundation')
        
        return technologies
    
    def _calculate_layout_anomaly(self, html_features: Dict) -> Optional[float]:
        """Calculate layout anomaly score"""
        if not html_features:
            return None
        
        anomaly = 0.0
        
        # Too many forms
        form_count = html_features.get('form_count', 0)
        if form_count > 3:
            anomaly += 0.3
        
        # Excessive hidden elements
        hidden_count = html_features.get('hidden_elements', 0)
        if hidden_count > 5:
            anomaly += 0.2
        
        # Too many iframes
        iframe_count = html_features.get('iframe_count', 0)
        if iframe_count > 2:
            anomaly += 0.4
        
        # Suspicious keyword density
        keyword_count = html_features.get('suspicious_keywords', 0)
        if keyword_count > 10:
            anomaly += 0.3
        
        return min(1.0, anomaly)
    
    async def _calculate_risk_score(self, features: CNNFeatures) -> float:
        """Calculate risk score using CNN model"""
        try:
            # Prepare feature vector
            feature_vector = self._features_to_vector(features)
            
            # Convert to tensor
            feature_tensor = torch.FloatTensor(feature_vector).unsqueeze(0)
            
            # Get prediction from model
            with torch.no_grad():
                risk_score = self.model(feature_tensor).item()
            
            return risk_score
            
        except Exception as e:
            logger.error(f"CNN risk calculation failed: {e}")
            # Fallback to rule-based calculation
            return self._fallback_risk_calculation(features)
    
    def _features_to_vector(self, features: CNNFeatures) -> List[float]:
        """Convert features to numerical vector"""
        vector = [
            features.url_complexity,
            features.subdomain_count / 10.0,  # Normalize
            features.redirect_count / 5.0,   # Normalize
            1.0 if features.ssl_valid else 0.0,
            features.brand_similarity or 0.0,
            features.layout_anomaly or 0.0,
            features.domain_age / 365.0 if features.domain_age else 0.0,  # Normalize to years
            len(features.technologies or []) / 10.0  # Normalize
        ]
        
        # Pad or truncate to fixed size
        target_size = 50
        if len(vector) < target_size:
            vector.extend([0.0] * (target_size - len(vector)))
        else:
            vector = vector[:target_size]
        
        return vector
    
    def _fallback_risk_calculation(self, features: CNNFeatures) -> float:
        """Fallback rule-based risk calculation"""
        risk = 0.0
        
        # URL complexity
        risk += features.url_complexity * 0.3
        
        # Domain age (new domains are riskier)
        if features.domain_age is not None:
            if features.domain_age < 30:  # Less than 30 days
                risk += 0.4
            elif features.domain_age < 365:  # Less than 1 year
                risk += 0.2
        
        # SSL validity
        if features.ssl_valid is False:
            risk += 0.3
        
        # Redirects
        if features.redirect_count > 2:
            risk += 0.2
        
        # Subdomains
        if features.subdomain_count > 3:
            risk += 0.2
        
        # Layout anomalies
        if features.layout_anomaly and features.layout_anomaly > 0.5:
            risk += 0.3
        
        return min(1.0, risk)
    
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
    
    def _calculate_confidence(self, features: CNNFeatures, risk_score: float) -> float:
        """Calculate confidence in prediction"""
        confidence = 0.8  # Base confidence
        
        # Adjust based on available features
        if features.domain_age is not None:
            confidence += 0.1
        
        if features.ssl_valid is not None:
            confidence += 0.1
        
        if features.layout_anomaly is not None:
            confidence += 0.1
        
        # Extreme scores have higher confidence
        if risk_score > 0.8 or risk_score < 0.2:
            confidence += 0.1
        
        return min(1.0, confidence)
    
    def _generate_explanation(self, features: CNNFeatures, risk_score: float) -> str:
        """Generate human-readable explanation"""
        explanations = []
        
        if features.url_complexity > 0.5:
            explanations.append("Complex or suspicious URL structure")
        
        if features.domain_age and features.domain_age < 30:
            explanations.append("Very new domain (less than 30 days old)")
        
        if features.ssl_valid is False:
            explanations.append("Invalid or missing SSL certificate")
        
        if features.redirect_count > 2:
            explanations.append("Multiple redirects detected")
        
        if features.layout_anomaly and features.layout_anomaly > 0.5:
            explanations.append("Suspicious webpage layout patterns")
        
        if not explanations:
            explanations.append("No significant visual risk indicators detected")
        
        risk_level = "high" if risk_score > 0.6 else "medium" if risk_score > 0.3 else "low"
        return f"Visual analysis risk level: {risk_level}. " + ". ".join(explanations) + "."
    
    def _extract_risk_factors(self, features: CNNFeatures) -> List[str]:
        """Extract specific risk factors"""
        factors = []
        
        if features.url_complexity > 0.4:
            factors.append("Complex URL structure")
        
        if features.domain_age and features.domain_age < 90:
            factors.append("New domain registration")
        
        if features.ssl_valid is False:
            factors.append("SSL certificate issues")
        
        if features.redirect_count > 1:
            factors.append("Multiple redirects")
        
        if features.subdomain_count > 3:
            factors.append("Excessive subdomains")
        
        if features.layout_anomaly and features.layout_anomaly > 0.3:
            factors.append("Layout anomalies")
        
        if features.brand_similarity and features.brand_similarity > 0.7:
            factors.append("Brand impersonation attempt")
        
        return factors