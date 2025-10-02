"""
Threat Intelligence Integration Service
Real-time threat intelligence from multiple sources
"""

import asyncio
import hashlib
from typing import Dict, List, Optional, Any, Tuple
import aiohttp
import json
from datetime import datetime, timedelta
from loguru import logger

# Local imports
from models.schemas import ThreatIntelFeatures, AnalysisResult, ThreatLevel

class ThreatIntelligence:
    """Threat intelligence aggregator"""
    
    def __init__(self):
        self.is_ready = False
        self.sources = {}
        self.cache = {}  # Simple in-memory cache
        self.cache_ttl = 3600  # 1 hour
        
        # Configure threat intel sources
        self.configure_sources()
    
    def configure_sources(self):
        """Configure threat intelligence sources"""
        self.sources = {
            'virustotal': {
                'name': 'VirusTotal',
                'enabled': True,
                'api_key': None,  # Set from environment
                'base_url': 'https://www.virustotal.com/vtapi/v2/',
                'rate_limit': 4,  # requests per minute
            },
            'alienvault': {
                'name': 'AlienVault OTX',
                'enabled': True,
                'api_key': None,
                'base_url': 'https://otx.alienvault.com/api/v1/',
                'rate_limit': 10,
            },
            'urlvoid': {
                'name': 'URLVoid',
                'enabled': True,
                'api_key': None,
                'base_url': 'http://api.urlvoid.com/1000/',
                'rate_limit': 1000,
            },
            'phishtank': {
                'name': 'PhishTank',
                'enabled': True,
                'api_key': None,
                'base_url': 'http://checkurl.phishtank.com/checkurl/',
                'rate_limit': 100,
            },
            'safebrowsing': {
                'name': 'Google Safe Browsing',
                'enabled': True,
                'api_key': None,
                'base_url': 'https://safebrowsing.googleapis.com/v4/threatMatches:find',
                'rate_limit': 10000,
            }
        }
    
    async def initialize(self):
        """Initialize threat intelligence service"""
        try:
            logger.info("Initializing Threat Intelligence service...")
            
            # Load API keys from environment or config
            # In production, load from secure configuration
            
            self.is_ready = True
            logger.info("Threat Intelligence service initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize threat intelligence: {e}")
            raise e
    
    async def analyze(self, url: Optional[str] = None, content: Optional[str] = None) -> AnalysisResult:
        """
        Perform threat intelligence analysis
        
        Args:
            url: URL to check
            content: Text content to analyze
            
        Returns:
            AnalysisResult with threat intelligence findings
        """
        if not self.is_ready:
            raise RuntimeError("Threat intelligence not initialized")
        
        try:
            logger.info(f"Checking threat intelligence for: {url or 'content'}")
            
            # Extract features
            features = await self._extract_features(url, content)
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(features)
            
            # Determine threat level
            threat_level = self._determine_threat_level(risk_score)
            
            # Generate explanation
            explanation = self._generate_explanation(features, risk_score)
            
            # Extract risk factors
            risk_factors = self._extract_risk_factors(features)
            
            # Calculate confidence
            confidence = self._calculate_confidence(features)
            
            return AnalysisResult(
                confidence=confidence,
                threat_level=threat_level,
                risk_score=risk_score,
                features=features.dict(),
                explanation=explanation,
                risk_factors=risk_factors
            )
            
        except Exception as e:
            logger.error(f"Threat intelligence analysis failed: {e}")
            raise e
    
    async def _extract_features(self, url: Optional[str], content: Optional[str]) -> ThreatIntelFeatures:
        """Extract threat intelligence features"""
        
        ioc_matches = []
        reputation_scores = {}
        sandbox_results = None
        first_seen = None
        last_seen = None
        
        # Check URL against threat intelligence sources
        if url:
            url_results = await self._check_url_sources(url)
            ioc_matches.extend(url_results.get('ioc_matches', []))
            reputation_scores.update(url_results.get('reputation_scores', {}))
            
            # Get first/last seen dates
            first_seen = url_results.get('first_seen')
            last_seen = url_results.get('last_seen')
        
        # Check content for IOCs
        if content:
            content_results = await self._check_content_iocs(content)
            ioc_matches.extend(content_results.get('ioc_matches', []))
        
        # Sandbox analysis (if available)
        if url:
            sandbox_results = await self._get_sandbox_results(url)
        
        return ThreatIntelFeatures(
            ioc_matches=ioc_matches,
            reputation_scores=reputation_scores,
            sandbox_results=sandbox_results,
            first_seen=first_seen,
            last_seen=last_seen
        )
    
    async def _check_url_sources(self, url: str) -> Dict[str, Any]:
        """Check URL against multiple threat intelligence sources"""
        results = {
            'ioc_matches': [],
            'reputation_scores': {},
            'first_seen': None,
            'last_seen': None
        }
        
        # Check cache first
        cache_key = f"url:{hashlib.md5(url.encode()).hexdigest()}"
        cached_result = self._get_cached_result(cache_key)
        if cached_result:
            return cached_result
        
        # Check multiple sources
        tasks = []
        
        if self.sources['virustotal']['enabled']:
            tasks.append(self._check_virustotal_url(url))
        
        if self.sources['phishtank']['enabled']:
            tasks.append(self._check_phishtank(url))
        
        if self.sources['safebrowsing']['enabled']:
            tasks.append(self._check_safe_browsing(url))
        
        if self.sources['urlvoid']['enabled']:
            tasks.append(self._check_urlvoid(url))
        
        # Execute checks in parallel
        source_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Aggregate results
        for result in source_results:
            if isinstance(result, dict):
                if 'ioc_matches' in result:
                    results['ioc_matches'].extend(result['ioc_matches'])
                if 'reputation_score' in result:
                    results['reputation_scores'][result['source']] = result['reputation_score']
                if 'first_seen' in result and result['first_seen']:
                    if not results['first_seen'] or result['first_seen'] < results['first_seen']:
                        results['first_seen'] = result['first_seen']
                if 'last_seen' in result and result['last_seen']:
                    if not results['last_seen'] or result['last_seen'] > results['last_seen']:
                        results['last_seen'] = result['last_seen']
        
        # Cache results
        self._cache_result(cache_key, results)
        
        return results
    
    async def _check_virustotal_url(self, url: str) -> Dict[str, Any]:
        """Check URL against VirusTotal"""
        try:
            # Simplified VirusTotal check (requires API key in production)
            # This is a mock implementation
            
            result = {
                'source': 'virustotal',
                'ioc_matches': [],
                'reputation_score': 0.8,  # Mock score
                'first_seen': None,
                'last_seen': None
            }
            
            # In production, make actual API call:
            # async with aiohttp.ClientSession() as session:
            #     params = {
            #         'apikey': self.sources['virustotal']['api_key'],
            #         'resource': url
            #     }
            #     async with session.get(f"{self.sources['virustotal']['base_url']}url/report", params=params) as response:
            #         data = await response.json()
            #         # Process response
            
            return result
            
        except Exception as e:
            logger.warning(f"VirusTotal check failed: {e}")
            return {'source': 'virustotal', 'ioc_matches': [], 'reputation_score': 0.5}
    
    async def _check_phishtank(self, url: str) -> Dict[str, Any]:
        """Check URL against PhishTank"""
        try:
            # Mock PhishTank check
            result = {
                'source': 'phishtank',
                'ioc_matches': [],
                'reputation_score': 0.9
            }
            
            # Check for known phishing patterns
            suspicious_patterns = [
                'bit.ly', 'tinyurl', 'secure-update', 'verify-account',
                'paypal-security', 'amazon-update'
            ]
            
            for pattern in suspicious_patterns:
                if pattern in url.lower():
                    result['ioc_matches'].append({
                        'type': 'suspicious_pattern',
                        'value': pattern,
                        'confidence': 0.7
                    })
                    result['reputation_score'] = 0.2
            
            return result
            
        except Exception as e:
            logger.warning(f"PhishTank check failed: {e}")
            return {'source': 'phishtank', 'ioc_matches': [], 'reputation_score': 0.5}
    
    async def _check_safe_browsing(self, url: str) -> Dict[str, Any]:
        """Check URL against Google Safe Browsing"""
        try:
            # Mock Safe Browsing check
            result = {
                'source': 'safebrowsing',
                'ioc_matches': [],
                'reputation_score': 0.85
            }
            
            # Simple pattern matching for demo
            threat_indicators = ['phishing', 'malware', 'scam', 'fake']
            
            for indicator in threat_indicators:
                if indicator in url.lower():
                    result['ioc_matches'].append({
                        'type': 'threat_indicator',
                        'value': indicator,
                        'confidence': 0.9
                    })
                    result['reputation_score'] = 0.1
            
            return result
            
        except Exception as e:
            logger.warning(f"Safe Browsing check failed: {e}")
            return {'source': 'safebrowsing', 'ioc_matches': [], 'reputation_score': 0.5}
    
    async def _check_urlvoid(self, url: str) -> Dict[str, Any]:
        """Check URL against URLVoid"""
        try:
            # Mock URLVoid check
            result = {
                'source': 'urlvoid',
                'ioc_matches': [],
                'reputation_score': 0.8
            }
            
            return result
            
        except Exception as e:
            logger.warning(f"URLVoid check failed: {e}")
            return {'source': 'urlvoid', 'ioc_matches': [], 'reputation_score': 0.5}
    
    async def _check_content_iocs(self, content: str) -> Dict[str, Any]:
        """Check content for indicators of compromise"""
        ioc_matches = []
        
        # Check for suspicious keywords
        suspicious_keywords = [
            'urgent', 'verify account', 'suspended', 'click here',
            'update payment', 'confirm identity', 'security alert',
            'bitcoin', 'cryptocurrency', 'prince', 'lottery'
        ]
        
        content_lower = content.lower()
        for keyword in suspicious_keywords:
            if keyword in content_lower:
                ioc_matches.append({
                    'type': 'suspicious_keyword',
                    'value': keyword,
                    'confidence': 0.6
                })
        
        # Check for email patterns
        import re
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails = re.findall(email_pattern, content)
        
        for email in emails:
            # Check against known malicious domains
            suspicious_domains = ['tempmail', 'guerrillamail', '10minutemail']
            if any(domain in email.lower() for domain in suspicious_domains):
                ioc_matches.append({
                    'type': 'suspicious_email',
                    'value': email,
                    'confidence': 0.7
                })
        
        return {'ioc_matches': ioc_matches}
    
    async def _get_sandbox_results(self, url: str) -> Optional[Dict[str, Any]]:
        """Get sandbox analysis results"""
        try:
            # Mock sandbox results
            # In production, integrate with actual sandbox services
            
            sandbox_result = {
                'analyzed': True,
                'threat_detected': False,
                'analysis_time': datetime.now().isoformat(),
                'network_behavior': {
                    'dns_requests': 5,
                    'http_requests': 12,
                    'suspicious_connections': 0
                },
                'file_behavior': {
                    'files_created': 0,
                    'files_modified': 0,
                    'suspicious_activity': False
                }
            }
            
            return sandbox_result
            
        except Exception as e:
            logger.warning(f"Sandbox analysis failed: {e}")
            return None
    
    def _get_cached_result(self, cache_key: str) -> Optional[Dict[str, Any]]:
        """Get cached threat intelligence result"""
        if cache_key in self.cache:
            cached_data, timestamp = self.cache[cache_key]
            if datetime.now() - timestamp < timedelta(seconds=self.cache_ttl):
                return cached_data
            else:
                del self.cache[cache_key]
        return None
    
    def _cache_result(self, cache_key: str, result: Dict[str, Any]):
        """Cache threat intelligence result"""
        self.cache[cache_key] = (result, datetime.now())
    
    def _calculate_risk_score(self, features: ThreatIntelFeatures) -> float:
        """Calculate risk score from threat intelligence"""
        risk_score = 0.0
        
        # IOC matches contribute to risk
        for ioc in features.ioc_matches:
            confidence = ioc.get('confidence', 0.5)
            risk_score += confidence * 0.3
        
        # Reputation scores
        if features.reputation_scores:
            avg_reputation = sum(features.reputation_scores.values()) / len(features.reputation_scores)
            risk_score += (1.0 - avg_reputation) * 0.5
        
        # Sandbox results
        if features.sandbox_results and features.sandbox_results.get('threat_detected'):
            risk_score += 0.8
        
        # Recency (newer threats are more concerning)
        if features.last_seen:
            try:
                last_seen_date = datetime.fromisoformat(features.last_seen.replace('Z', '+00:00'))
                days_since = (datetime.now() - last_seen_date).days
                if days_since < 7:
                    risk_score += 0.2
                elif days_since < 30:
                    risk_score += 0.1
            except:
                pass
        
        return min(1.0, risk_score)
    
    def _determine_threat_level(self, risk_score: float) -> ThreatLevel:
        """Determine threat level from risk score"""
        if risk_score >= 0.8:
            return ThreatLevel.CONFIRMED_PHISHING
        elif risk_score >= 0.6:
            return ThreatLevel.LIKELY_PHISHING
        elif risk_score >= 0.3:
            return ThreatLevel.SUSPICIOUS
        else:
            return ThreatLevel.SAFE
    
    def _calculate_confidence(self, features: ThreatIntelFeatures) -> float:
        """Calculate confidence in threat intelligence assessment"""
        confidence = 0.6  # Base confidence
        
        # More sources = higher confidence
        source_count = len(features.reputation_scores)
        confidence += min(0.3, source_count * 0.1)
        
        # Recent data = higher confidence
        if features.last_seen:
            try:
                last_seen_date = datetime.fromisoformat(features.last_seen.replace('Z', '+00:00'))
                days_since = (datetime.now() - last_seen_date).days
                if days_since < 7:
                    confidence += 0.2
                elif days_since < 30:
                    confidence += 0.1
            except:
                pass
        
        # Sandbox analysis = higher confidence
        if features.sandbox_results:
            confidence += 0.1
        
        return min(1.0, confidence)
    
    def _generate_explanation(self, features: ThreatIntelFeatures, risk_score: float) -> str:
        """Generate explanation of threat intelligence findings"""
        explanations = []
        
        if features.ioc_matches:
            explanations.append(f"Found {len(features.ioc_matches)} indicators of compromise")
        
        if features.reputation_scores:
            low_rep_sources = [source for source, score in features.reputation_scores.items() if score < 0.5]
            if low_rep_sources:
                explanations.append(f"Poor reputation from: {', '.join(low_rep_sources)}")
        
        if features.sandbox_results and features.sandbox_results.get('threat_detected'):
            explanations.append("Malicious behavior detected in sandbox analysis")
        
        if features.last_seen:
            try:
                last_seen_date = datetime.fromisoformat(features.last_seen.replace('Z', '+00:00'))
                days_since = (datetime.now() - last_seen_date).days
                if days_since < 7:
                    explanations.append("Recently observed threat")
            except:
                pass
        
        if not explanations:
            explanations.append("No significant threat intelligence findings")
        
        risk_level = "high" if risk_score > 0.6 else "medium" if risk_score > 0.3 else "low"
        return f"Threat intelligence risk level: {risk_level}. " + ". ".join(explanations) + "."
    
    def _extract_risk_factors(self, features: ThreatIntelFeatures) -> List[str]:
        """Extract specific risk factors"""
        factors = []
        
        if len(features.ioc_matches) > 0:
            factors.append("Indicators of compromise detected")
        
        if features.reputation_scores:
            avg_rep = sum(features.reputation_scores.values()) / len(features.reputation_scores)
            if avg_rep < 0.5:
                factors.append("Poor reputation scores")
        
        if features.sandbox_results and features.sandbox_results.get('threat_detected'):
            factors.append("Malicious sandbox behavior")
        
        # Check for specific IOC types
        ioc_types = set(ioc.get('type', '') for ioc in features.ioc_matches)
        if 'suspicious_keyword' in ioc_types:
            factors.append("Suspicious keywords detected")
        if 'suspicious_email' in ioc_types:
            factors.append("Suspicious email addresses")
        if 'threat_indicator' in ioc_types:
            factors.append("Known threat indicators")
        
        return factors