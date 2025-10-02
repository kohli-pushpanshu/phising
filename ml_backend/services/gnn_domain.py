"""
GNN-based Domain Relationship Analysis Service
Graph neural network for analyzing domain networks and infrastructure relationships
"""

import asyncio
import re
import socket
import hashlib
from typing import Dict, List, Optional, Any, Tuple, Set
import numpy as np
from loguru import logger
import networkx as nx
from datetime import datetime
import whois
import dns.resolver
import ssl
import requests

# ML imports
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv, global_mean_pool
from torch_geometric.data import Data, Batch
import pandas as pd
from sklearn.preprocessing import StandardScaler

# Local imports
from models.schemas import GNNFeatures, AnalysisResult, ThreatLevel

class DomainGraph:
    """Represents domain relationship graph"""
    
    def __init__(self):
        self.graph = nx.DiGraph()
        self.node_features = {}
        self.edge_types = {
            'subdomain': 1,
            'redirect': 2,
            'same_ip': 3,
            'same_registrar': 4,
            'same_nameserver': 5,
            'ssl_similarity': 6,
            'content_similarity': 7
        }
    
    def add_domain(self, domain: str, features: Dict[str, Any]):
        """Add domain node to graph"""
        self.graph.add_node(domain)
        self.node_features[domain] = features
    
    def add_relationship(self, source: str, target: str, rel_type: str, weight: float = 1.0):
        """Add relationship edge between domains"""
        edge_type = self.edge_types.get(rel_type, 0)
        self.graph.add_edge(source, target, type=edge_type, weight=weight)
    
    def get_neighbors(self, domain: str, depth: int = 1) -> Set[str]:
        """Get neighboring domains up to specified depth"""
        neighbors = set()
        current_level = {domain}
        
        for _ in range(depth):
            next_level = set()
            for node in current_level:
                if node in self.graph:
                    next_level.update(self.graph.neighbors(node))
                    next_level.update(self.graph.predecessors(node))
            
            neighbors.update(next_level)
            current_level = next_level - neighbors
        
        return neighbors
    
    def to_pytorch_geometric(self, center_domain: str, max_nodes: int = 100) -> Data:
        """Convert to PyTorch Geometric format"""
        # Get subgraph around center domain
        neighbors = self.get_neighbors(center_domain, depth=2)
        subgraph_nodes = list(neighbors)[:max_nodes]
        
        if center_domain not in subgraph_nodes:
            subgraph_nodes.insert(0, center_domain)
        
        # Create node mapping
        node_to_idx = {node: idx for idx, node in enumerate(subgraph_nodes)}
        
        # Extract node features
        node_features = []
        for node in subgraph_nodes:
            features = self.node_features.get(node, {})
            feature_vector = self._features_to_vector(features)
            node_features.append(feature_vector)
        
        # Extract edges
        edge_index = []
        edge_attr = []
        
        for source, target, data in self.graph.edges(data=True):
            if source in node_to_idx and target in node_to_idx:
                edge_index.append([node_to_idx[source], node_to_idx[target]])
                edge_attr.append([data.get('type', 0), data.get('weight', 1.0)])
        
        # Convert to tensors
        x = torch.FloatTensor(node_features)
        edge_index = torch.LongTensor(edge_index).t().contiguous() if edge_index else torch.empty((2, 0), dtype=torch.long)
        edge_attr = torch.FloatTensor(edge_attr) if edge_attr else torch.empty((0, 2))
        
        return Data(x=x, edge_index=edge_index, edge_attr=edge_attr)
    
    def _features_to_vector(self, features: Dict[str, Any]) -> List[float]:
        """Convert domain features to numerical vector"""
        vector = [
            features.get('domain_length', 0) / 50.0,  # Normalize
            features.get('subdomain_count', 0) / 5.0,
            features.get('entropy', 0) / 5.0,
            features.get('digit_ratio', 0),
            features.get('vowel_ratio', 0),
            features.get('hyphen_count', 0) / 10.0,
            features.get('ip_reputation', 0.5),  # Default neutral
            features.get('age_days', 365) / 365.0,  # Normalize to years
            1.0 if features.get('has_ssl') else 0.0,
            1.0 if features.get('whois_privacy') else 0.0,
            features.get('alexa_rank', 1000000) / 1000000.0,  # Normalize
        ]
        
        # Pad to fixed size
        target_size = 20
        if len(vector) < target_size:
            vector.extend([0.0] * (target_size - len(vector)))
        
        return vector[:target_size]

class GNNModel(nn.Module):
    """Graph Neural Network for domain analysis"""
    
    def __init__(self, input_dim: int = 20, hidden_dim: int = 64, output_dim: int = 1):
        super(GNNModel, self).__init__()
        
        self.conv1 = GCNConv(input_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, hidden_dim)
        self.conv3 = GCNConv(hidden_dim, hidden_dim // 2)
        
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim // 2, 32),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(32, output_dim),
            nn.Sigmoid()
        )
    
    def forward(self, data):
        x, edge_index, batch = data.x, data.edge_index, data.batch
        
        # Graph convolutions
        x = F.relu(self.conv1(x, edge_index))
        x = F.dropout(x, training=self.training)
        
        x = F.relu(self.conv2(x, edge_index))
        x = F.dropout(x, training=self.training)
        
        x = F.relu(self.conv3(x, edge_index))
        
        # Global pooling
        x = global_mean_pool(x, batch)
        
        # Classification
        x = self.classifier(x)
        
        return x

class DomainIntelligence:
    """Domain intelligence gathering"""
    
    def __init__(self):
        self.dns_resolver = dns.resolver.Resolver()
        self.dns_resolver.timeout = 5
        self.dns_resolver.lifetime = 10
    
    async def gather_domain_info(self, domain: str) -> Dict[str, Any]:
        """Gather comprehensive domain information"""
        info = {}
        
        try:
            # Basic domain features
            info.update(self._extract_domain_features(domain))
            
            # WHOIS information
            whois_info = await self._get_whois_info(domain)
            info.update(whois_info)
            
            # DNS information
            dns_info = await self._get_dns_info(domain)
            info.update(dns_info)
            
            # SSL information
            ssl_info = await self._get_ssl_info(domain)
            info.update(ssl_info)
            
            # IP reputation
            ip_info = await self._get_ip_info(domain)
            info.update(ip_info)
            
        except Exception as e:
            logger.error(f"Domain intelligence gathering failed for {domain}: {e}")
        
        return info
    
    def _extract_domain_features(self, domain: str) -> Dict[str, Any]:
        """Extract basic domain features"""
        return {
            'domain_length': len(domain),
            'subdomain_count': domain.count('.') - 1,
            'entropy': self._calculate_entropy(domain),
            'digit_ratio': sum(c.isdigit() for c in domain) / len(domain) if domain else 0,
            'vowel_ratio': sum(c.lower() in 'aeiou' for c in domain) / len(domain) if domain else 0,
            'hyphen_count': domain.count('-'),
            'has_www': domain.startswith('www.'),
            'tld': domain.split('.')[-1] if '.' in domain else '',
        }
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy"""
        if not text:
            return 0.0
        
        prob = [text.count(c) / len(text) for c in set(text)]
        entropy = -sum(p * np.log2(p) for p in prob if p > 0)
        return entropy
    
    async def _get_whois_info(self, domain: str) -> Dict[str, Any]:
        """Get WHOIS information"""
        try:
            w = whois.whois(domain)
            
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            age_days = None
            if creation_date:
                age_days = (datetime.now() - creation_date).days
            
            return {
                'age_days': age_days,
                'registrar': str(w.registrar) if w.registrar else None,
                'whois_privacy': 'privacy' in str(w).lower() or 'private' in str(w).lower(),
                'name_servers': w.name_servers if w.name_servers else [],
            }
        
        except Exception as e:
            logger.warning(f"WHOIS lookup failed for {domain}: {e}")
            return {'age_days': None, 'registrar': None, 'whois_privacy': False}
    
    async def _get_dns_info(self, domain: str) -> Dict[str, Any]:
        """Get DNS information"""
        try:
            # A records
            a_records = []
            try:
                for record in self.dns_resolver.resolve(domain, 'A'):
                    a_records.append(str(record))
            except:
                pass
            
            # MX records
            mx_records = []
            try:
                for record in self.dns_resolver.resolve(domain, 'MX'):
                    mx_records.append(str(record))
            except:
                pass
            
            # NS records
            ns_records = []
            try:
                for record in self.dns_resolver.resolve(domain, 'NS'):
                    ns_records.append(str(record))
            except:
                pass
            
            # Check for fast-flux
            fast_flux = len(a_records) > 5  # Simple heuristic
            
            return {
                'a_records': a_records,
                'mx_records': mx_records,
                'ns_records': ns_records,
                'fast_flux': fast_flux,
                'ip_count': len(a_records)
            }
        
        except Exception as e:
            logger.warning(f"DNS lookup failed for {domain}: {e}")
            return {'a_records': [], 'fast_flux': False}
    
    async def _get_ssl_info(self, domain: str) -> Dict[str, Any]:
        """Get SSL certificate information"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Extract certificate fingerprint
                    cert_der = ssock.getpeercert(binary_form=True)
                    fingerprint = hashlib.sha256(cert_der).hexdigest()
                    
                    return {
                        'has_ssl': True,
                        'ssl_issuer': str(cert.get('issuer', '')),
                        'ssl_subject': str(cert.get('subject', '')),
                        'ssl_fingerprint': fingerprint,
                        'ssl_valid': True  # If we got here, it's valid
                    }
        
        except Exception as e:
            logger.warning(f"SSL check failed for {domain}: {e}")
            return {'has_ssl': False, 'ssl_valid': False}
    
    async def _get_ip_info(self, domain: str) -> Dict[str, Any]:
        """Get IP reputation information"""
        try:
            ip = socket.gethostbyname(domain)
            
            # Simple IP reputation check (in production, use real reputation APIs)
            reputation = await self._check_ip_reputation(ip)
            
            # Get ASN information
            asn_info = await self._get_asn_info(ip)
            
            return {
                'ip_address': ip,
                'ip_reputation': reputation,
                'autonomous_system': asn_info.get('asn'),
                'country': asn_info.get('country')
            }
        
        except Exception as e:
            logger.warning(f"IP lookup failed for {domain}: {e}")
            return {'ip_reputation': 0.5}  # Neutral
    
    async def _check_ip_reputation(self, ip: str) -> float:
        """Check IP reputation (simplified)"""
        # In production, integrate with real reputation services
        # For now, simple heuristics
        
        # Check if it's a known bad range
        if ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('172.'):
            return 0.3  # Private IPs are suspicious for public websites
        
        # Check against simple blacklist patterns
        bad_patterns = ['185.', '194.', '91.']  # Example suspicious ranges
        for pattern in bad_patterns:
            if ip.startswith(pattern):
                return 0.2
        
        return 0.7  # Default decent reputation
    
    async def _get_asn_info(self, ip: str) -> Dict[str, Any]:
        """Get ASN information for IP"""
        try:
            # Simple ASN lookup (in production, use proper ASN database)
            return {'asn': 'AS0000', 'country': 'Unknown'}
        except:
            return {'asn': None, 'country': None}

class GNNDomainAnalyzer:
    """GNN-based domain relationship analyzer"""
    
    def __init__(self):
        self.is_ready = False
        self.model = None
        self.domain_graph = DomainGraph()
        self.domain_intel = DomainIntelligence()
        self.scaler = StandardScaler()
        
        self.model_info = {
            "name": "GNN Domain Analyzer",
            "version": "1.0.0",
            "architecture": "Graph Convolutional Network"
        }
    
    async def initialize(self):
        """Initialize GNN model and dependencies"""
        try:
            logger.info("Initializing GNN Domain Analyzer...")
            
            # Initialize GNN model
            self.model = GNNModel(input_dim=20, hidden_dim=64, output_dim=1)
            
            # In production, load pre-trained weights
            # self.model.load_state_dict(torch.load('gnn_model.pth'))
            
            self.model.eval()
            self.is_ready = True
            logger.info("GNN Domain Analyzer initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize GNN analyzer: {e}")
            raise e
    
    async def analyze(self, domain: str, include_subdomains: bool = True,
                     depth: int = 2) -> AnalysisResult:
        """
        Perform comprehensive domain analysis using GNN
        
        Args:
            domain: Domain to analyze
            include_subdomains: Whether to include subdomain analysis
            depth: Analysis depth for graph traversal
            
        Returns:
            AnalysisResult with threat assessment
        """
        if not self.is_ready:
            raise RuntimeError("GNN analyzer not initialized")
        
        try:
            logger.info(f"Analyzing domain: {domain}")
            
            # Build domain graph
            await self._build_domain_graph(domain, include_subdomains, depth)
            
            # Extract features
            features = await self._extract_features(domain)
            
            # Calculate risk score using GNN
            risk_score = await self._calculate_risk_score(domain)
            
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
            logger.error(f"Domain analysis failed: {e}")
            raise e
    
    async def _build_domain_graph(self, center_domain: str, include_subdomains: bool, depth: int):
        """Build domain relationship graph"""
        domains_to_analyze = {center_domain}
        analyzed_domains = set()
        
        for level in range(depth):
            current_level = domains_to_analyze - analyzed_domains
            if not current_level:
                break
            
            for domain in current_level:
                # Gather domain information
                domain_info = await self.domain_intel.gather_domain_info(domain)
                self.domain_graph.add_domain(domain, domain_info)
                
                # Find related domains
                related_domains = await self._find_related_domains(domain, domain_info)
                
                # Add relationships
                for related_domain, relationship in related_domains:
                    if related_domain not in self.domain_graph.graph:
                        related_info = await self.domain_intel.gather_domain_info(related_domain)
                        self.domain_graph.add_domain(related_domain, related_info)
                    
                    self.domain_graph.add_relationship(domain, related_domain, relationship)
                    domains_to_analyze.add(related_domain)
                
                analyzed_domains.add(domain)
    
    async def _find_related_domains(self, domain: str, domain_info: Dict) -> List[Tuple[str, str]]:
        """Find domains related to the given domain"""
        related = []
        
        try:
            # Subdomain relationships
            if '.' in domain:
                parent_domain = '.'.join(domain.split('.')[1:])
                if parent_domain and len(parent_domain.split('.')) >= 2:
                    related.append((parent_domain, 'subdomain'))
            
            # Same IP relationships
            ip_address = domain_info.get('ip_address')
            if ip_address:
                # In production, query for other domains on same IP
                pass
            
            # Same registrar relationships
            registrar = domain_info.get('registrar')
            if registrar:
                # In production, find domains with same registrar
                pass
            
            # SSL certificate relationships
            ssl_fingerprint = domain_info.get('ssl_fingerprint')
            if ssl_fingerprint:
                # In production, find domains with similar SSL certs
                pass
        
        except Exception as e:
            logger.warning(f"Related domain search failed for {domain}: {e}")
        
        return related
    
    async def _extract_features(self, domain: str) -> GNNFeatures:
        """Extract comprehensive domain features"""
        domain_info = self.domain_graph.node_features.get(domain, {})
        
        # Graph-based features
        neighbors = self.domain_graph.get_neighbors(domain, depth=1)
        cluster_size = len(neighbors) + 1  # Include the domain itself
        
        # Calculate neighborhood risk
        neighborhood_risk = await self._calculate_neighborhood_risk(domain, neighbors)
        
        # Infrastructure age
        infrastructure_age = self._calculate_infrastructure_age(domain_info, neighbors)
        
        return GNNFeatures(
            neighborhood_risk=neighborhood_risk,
            cluster_size=cluster_size,
            infrastructure_age=infrastructure_age,
            whois_privacy=domain_info.get('whois_privacy', False),
            fast_flux=domain_info.get('fast_flux', False),
            registrar_risk=self._calculate_registrar_risk(domain_info),
            ip_reputation=domain_info.get('ip_reputation', 0.5),
            autonomous_system=domain_info.get('autonomous_system')
        )
    
    async def _calculate_neighborhood_risk(self, domain: str, neighbors: Set[str]) -> float:
        """Calculate risk based on neighboring domains"""
        if not neighbors:
            return 0.0
        
        total_risk = 0.0
        valid_neighbors = 0
        
        for neighbor in neighbors:
            neighbor_info = self.domain_graph.node_features.get(neighbor, {})
            
            # Age-based risk
            age_days = neighbor_info.get('age_days')
            if age_days is not None:
                if age_days < 30:
                    total_risk += 0.8
                elif age_days < 365:
                    total_risk += 0.3
                else:
                    total_risk += 0.1
                valid_neighbors += 1
            
            # IP reputation risk
            ip_rep = neighbor_info.get('ip_reputation', 0.5)
            total_risk += (1.0 - ip_rep)
            valid_neighbors += 1
        
        return total_risk / valid_neighbors if valid_neighbors > 0 else 0.0
    
    def _calculate_infrastructure_age(self, domain_info: Dict, neighbors: Set[str]) -> float:
        """Calculate infrastructure age score"""
        ages = []
        
        # Domain age
        age_days = domain_info.get('age_days')
        if age_days is not None:
            ages.append(age_days)
        
        # Neighbor ages
        for neighbor in neighbors:
            neighbor_info = self.domain_graph.node_features.get(neighbor, {})
            neighbor_age = neighbor_info.get('age_days')
            if neighbor_age is not None:
                ages.append(neighbor_age)
        
        if not ages:
            return 0.5  # Neutral
        
        avg_age = sum(ages) / len(ages)
        return min(1.0, avg_age / 365.0)  # Normalize to years
    
    def _calculate_registrar_risk(self, domain_info: Dict) -> float:
        """Calculate registrar reputation risk"""
        registrar = domain_info.get('registrar', '').lower()
        
        # Known risky registrars (simplified)
        risky_registrars = ['namecheap', 'godaddy', 'registrar.eu']
        trusted_registrars = ['verisign', 'markmonitor', 'corporatedomains']
        
        if any(risky in registrar for risky in risky_registrars):
            return 0.7
        elif any(trusted in registrar for trusted in trusted_registrars):
            return 0.2
        else:
            return 0.5  # Neutral
    
    async def _calculate_risk_score(self, domain: str) -> float:
        """Calculate risk score using GNN model"""
        try:
            # Convert graph to PyTorch Geometric format
            graph_data = self.domain_graph.to_pytorch_geometric(domain)
            
            # Create batch
            batch = Batch.from_data_list([graph_data])
            
            # Get prediction from GNN
            with torch.no_grad():
                risk_score = self.model(batch).item()
            
            return risk_score
            
        except Exception as e:
            logger.error(f"GNN risk calculation failed: {e}")
            # Fallback to feature-based calculation
            return await self._fallback_risk_calculation(domain)
    
    async def _fallback_risk_calculation(self, domain: str) -> float:
        """Fallback rule-based risk calculation"""
        domain_info = self.domain_graph.node_features.get(domain, {})
        risk = 0.0
        
        # Age-based risk
        age_days = domain_info.get('age_days')
        if age_days is not None:
            if age_days < 30:
                risk += 0.4
            elif age_days < 365:
                risk += 0.2
        
        # IP reputation
        ip_rep = domain_info.get('ip_reputation', 0.5)
        risk += (1.0 - ip_rep) * 0.3
        
        # Fast flux
        if domain_info.get('fast_flux'):
            risk += 0.3
        
        # WHOIS privacy
        if domain_info.get('whois_privacy'):
            risk += 0.1
        
        # SSL issues
        if not domain_info.get('has_ssl'):
            risk += 0.2
        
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
    
    def _calculate_confidence(self, features: GNNFeatures, risk_score: float) -> float:
        """Calculate confidence in prediction"""
        confidence = 0.7  # Base confidence
        
        # More neighbors = higher confidence
        if features.cluster_size > 5:
            confidence += 0.1
        
        # Clear risk indicators
        if features.fast_flux or features.neighborhood_risk > 0.7:
            confidence += 0.1
        
        # Extreme scores
        if risk_score > 0.8 or risk_score < 0.2:
            confidence += 0.1
        
        return min(1.0, confidence)
    
    def _generate_explanation(self, features: GNNFeatures, risk_score: float) -> str:
        """Generate human-readable explanation"""
        explanations = []
        
        if features.neighborhood_risk > 0.5:
            explanations.append("Associated with risky domain infrastructure")
        
        if features.fast_flux:
            explanations.append("Fast-flux DNS patterns detected")
        
        if features.whois_privacy:
            explanations.append("Domain registration privacy protection enabled")
        
        if features.ip_reputation < 0.4:
            explanations.append("Low IP address reputation")
        
        if features.cluster_size > 10:
            explanations.append("Part of large domain cluster")
        
        if not explanations:
            explanations.append("No significant infrastructure risk indicators detected")
        
        risk_level = "high" if risk_score > 0.6 else "medium" if risk_score > 0.3 else "low"
        return f"Infrastructure analysis risk level: {risk_level}. " + ". ".join(explanations) + "."
    
    def _extract_risk_factors(self, features: GNNFeatures) -> List[str]:
        """Extract specific risk factors"""
        factors = []
        
        if features.neighborhood_risk > 0.4:
            factors.append("Risky domain neighborhood")
        
        if features.fast_flux:
            factors.append("Fast-flux DNS")
        
        if features.whois_privacy:
            factors.append("WHOIS privacy protection")
        
        if features.ip_reputation < 0.5:
            factors.append("Poor IP reputation")
        
        if features.cluster_size > 15:
            factors.append("Large domain cluster")
        
        if features.infrastructure_age < 0.3:
            factors.append("New infrastructure")
        
        return factors