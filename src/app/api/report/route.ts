/**
 * PhishShield API Route - Advanced ML-Powered Phishing Detection
 * Integrates with Python ML backend for comprehensive analysis
 */

import { NextRequest } from 'next/server';
import { prisma } from '@/lib/prisma';

// ML Backend Integration
class MLBackendClient {
  private baseURL: string;

  constructor() {
    this.baseURL = process.env.ML_BACKEND_URL || 'http://localhost:8000';
  }

  async comprehensiveAnalysis(data: {
    url?: string;
    text_content?: string;
    html_content?: string;
    source_type?: string;
  }) {
    try {
      const response = await fetch(`${this.baseURL}/analyze/comprehensive`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(data),
      });

      if (!response.ok) {
        throw new Error(`ML Backend error: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      console.error('ML Backend request failed:', error);
      // Fallback to basic detection
      return this.fallbackDetection(data);
    }
  }

  private fallbackDetection(data: { url?: string; text_content?: string }) {
    const riskyWords = ['login','bank','verify','password','update','confirm'];
    let score = 0;
    const source = ((data.url || '') + ' ' + (data.text_content || '')).toLowerCase();
    
    riskyWords.forEach(w => { 
      if (source.includes(w)) score += 0.18; 
    });
    
    if (data.url) {
      if (data.url.endsWith('.ru') || data.url.includes('tinyurl') || data.url.includes('bit.ly')) {
        score += 0.3;
      }
      if (data.url.includes('@') || data.url.includes('//%')) {
        score += 0.15;
      }
    }

    const riskScore = Math.min(1, Math.round(score * 100) / 100);
    const threatLevel = riskScore > 0.5 ? 'likely_phishing' : 'safe';

    return {
      analysis_type: 'fallback',
      confidence: 0.6,
      threat_level: threatLevel,
      risk_score: riskScore,
      features: { fallback: true },
      explanation: `Fallback analysis indicates ${threatLevel} with score ${riskScore}`,
      risk_factors: riskScore > 0.5 ? ['Suspicious keywords detected'] : []
    };
  }
}

const mlClient = new MLBackendClient();

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { url, text, source_type = 'email' } = body;

    // Validate input
    if (!url && !text) {
      return Response.json(
        { error: 'Either URL or text content is required' },
        { status: 400 }
      );
    }

    // Create report in database
    const report = await prisma.report.create({
      data: {
        url: url || null,
        textContent: text || null,
        sourceType: source_type.toUpperCase() as any,
        metadata: {
          userAgent: req.headers.get('user-agent'),
          timestamp: new Date().toISOString(),
          clientIP: req.headers.get('x-forwarded-for') || 'unknown'
        }
      }
    });

    // Perform comprehensive ML analysis
    const mlResult = await mlClient.comprehensiveAnalysis({
      url,
      text_content: text,
      source_type
    });

    // Map threat levels
    const threatLevelMapping: Record<string, string> = {
      'safe': 'SAFE',
      'suspicious': 'SUSPICIOUS', 
      'likely_phishing': 'LIKELY_PHISHING',
      'confirmed_phishing': 'CONFIRMED_PHISHING',
      'malware': 'MALWARE'
    };

    const mappedThreatLevel = threatLevelMapping[mlResult.threat_level] || 'SUSPICIOUS';

    // Store prediction in database
    const prediction = await prisma.prediction.create({
      data: {
        reportId: report.id,
        overallScore: mlResult.risk_score,
        confidence: mlResult.confidence,
        verdict: mappedThreatLevel as any,
        bertScore: mlResult.individual_scores?.bert_score || null,
        cnnScore: mlResult.individual_scores?.cnn_score || null,
        gnnScore: mlResult.individual_scores?.gnn_score || null,
        ruleScore: mlResult.analysis_type === 'fallback' ? mlResult.risk_score : null,
        riskFactors: mlResult.risk_factors || [],
        explanation: mlResult.explanation
      }
    });

    // Store detailed analysis results if available
    if (mlResult.features) {
      // Store text analysis
      if (mlResult.features.bert_features) {
        await prisma.textAnalysis.create({
          data: {
            reportId: report.id,
            sentiment: mlResult.features.bert_features.sentiment || 0,
            urgencyScore: mlResult.features.bert_features.urgency_score || 0,
            trustScore: mlResult.features.bert_features.trust_score || 0,
            textEmbeddings: mlResult.features.bert_features.embeddings || [],
            keyPhrases: mlResult.features.bert_features.key_phrases || [],
            languageQuality: mlResult.features.bert_features.language_quality || 1,
            aiGenerated: mlResult.features.bert_features.ai_generated || 0,
            obfuscation: mlResult.features.bert_features.obfuscation || 0
          }
        });
      }

      // Store visual analysis
      if (mlResult.features.cnn_features && url) {
        await prisma.visualAnalysis.create({
          data: {
            reportId: report.id,
            urlComplexity: mlResult.features.cnn_features.url_complexity || 0,
            domainAge: mlResult.features.cnn_features.domain_age,
            subdomainCount: mlResult.features.cnn_features.subdomain_count || 0,
            redirectCount: mlResult.features.cnn_features.redirect_count || 0,
            sslValid: mlResult.features.cnn_features.ssl_valid,
            brandSimilarity: mlResult.features.cnn_features.brand_similarity,
            layoutAnomaly: mlResult.features.cnn_features.layout_anomaly,
            technologies: mlResult.features.cnn_features.technologies || []
          }
        });
      }

      // Store domain analysis
      if (mlResult.features.gnn_features && url) {
        const domain = new URL(url).hostname;
        await prisma.domainAnalysis.create({
          data: {
            reportId: report.id,
            domain: domain,
            neighborhoodRisk: mlResult.features.gnn_features.neighborhood_risk || 0,
            clusterSize: mlResult.features.gnn_features.cluster_size || 1,
            infrastructureAge: mlResult.features.gnn_features.infrastructure_age || 0.5,
            whoisPrivacy: mlResult.features.gnn_features.whois_privacy || false,
            fastFlux: mlResult.features.gnn_features.fast_flux || false,
            registrarRisk: mlResult.features.gnn_features.registrar_risk || 0.5,
            ipReputation: mlResult.features.gnn_features.ip_reputation || 0.5,
            autonomousSystem: mlResult.features.gnn_features.autonomous_system,
            geolocation: {}
          }
        });
      }

      // Store threat intelligence
      if (mlResult.features.threat_intel_features) {
        const tiFeatures = mlResult.features.threat_intel_features;
        
        for (const ioc of tiFeatures.ioc_matches || []) {
          await prisma.threatIntel.create({
            data: {
              reportId: report.id,
              source: 'ml_backend',
              indicatorType: (ioc.type?.toUpperCase() || 'URL') as any,
              indicatorValue: ioc.value || '',
              confidence: ioc.confidence || 0.5,
              severity: mappedThreatLevel as any,
              description: `Detected via ML analysis: ${ioc.type}`,
              firstSeen: new Date(),
              lastSeen: new Date()
            }
          });
        }
      }
    }

    // Return comprehensive response
    return Response.json({
      success: true,
      reportId: report.id,
      analysis: {
        threatLevel: mappedThreatLevel,
        riskScore: mlResult.risk_score,
        confidence: mlResult.confidence,
        explanation: mlResult.explanation,
        riskFactors: mlResult.risk_factors,
        analysisType: mlResult.analysis_type,
        individualScores: mlResult.individual_scores
      },
      timestamp: new Date().toISOString()
    }, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'X-Analysis-Time': Date.now().toString()
      }
    });

  } catch (error) {
    console.error('Analysis failed:', error);
    
    return Response.json({
      success: false,
      error: 'Analysis failed',
      message: error instanceof Error ? error.message : 'Unknown error',
      timestamp: new Date().toISOString()
    }, {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
}
