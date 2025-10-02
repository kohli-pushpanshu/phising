'use client';
import { useState } from 'react';

interface AnalysisResult {
  success: boolean;
  reportId: number;
  analysis: {
    threatLevel: string;
    riskScore: number;
    confidence: number;
    explanation: string;
    riskFactors: string[];
    analysisType: string;
    individualScores?: {
      bert_score?: number;
      cnn_score?: number;
      gnn_score?: number;
      threat_intel_score?: number;
    };
  };
  timestamp: string;
}

export default function Home() {
  const [url, setUrl] = useState('');
  const [text, setText] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string>('');

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!url && !text) {
      setError('Please provide either a URL or text content');
      return;
    }

    setLoading(true);
    setError('');
    setResult(null);

    try {
      const res = await fetch('/api/report', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ url, text, source_type: 'web' })
      });
      
      const data = await res.json();
      
      if (data.success) {
        setResult(data);
      } else {
        setError(data.message || 'Analysis failed');
      }
    } catch (err) {
      setError('Failed to analyze. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  const getThreatColor = (threatLevel: string) => {
    switch (threatLevel) {
      case 'SAFE': return 'text-green-600';
      case 'SUSPICIOUS': return 'text-yellow-600';
      case 'LIKELY_PHISHING': return 'text-orange-600';
      case 'CONFIRMED_PHISHING': return 'text-red-600';
      case 'MALWARE': return 'text-red-800';
      default: return 'text-gray-600';
    }
  };

  const getThreatEmoji = (threatLevel: string) => {
    switch (threatLevel) {
      case 'SAFE': return '✅';
      case 'SUSPICIOUS': return '⚠️';
      case 'LIKELY_PHISHING': return '🚨';
      case 'CONFIRMED_PHISHING': return '🔴';
      case 'MALWARE': return '☠️';
      default: return '❓';
    }
  };

  return (
    <main className="max-w-4xl mx-auto p-6">
      <div className="text-center mb-8">
        <h1 className="text-4xl font-bold mb-2 bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent">
          🛡️ PhishShield
        </h1>
        <p className="text-xl text-gray-600">Advanced AI-Powered Phishing Detection</p>
        <p className="text-sm text-gray-500 mt-2">Multi-Modal Analysis • BERT + CNN + GNN • Real-time Protection</p>
      </div>

      <form onSubmit={submit} className="space-y-4 mb-8">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">Suspicious URL</label>
            <input 
              value={url} 
              onChange={e=>setUrl(e.target.value)} 
              placeholder="https://example-phishing-site.com"
              className="w-full p-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent" 
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">Source Type</label>
            <select 
              title="Select source type"
              className="w-full p-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
            >
              <option value="web">Web</option>
              <option value="email">Email</option>
              <option value="sms">SMS</option>
              <option value="social_media">Social Media</option>
            </select>
          </div>
        </div>
        
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">Message Content (Optional)</label>
          <textarea 
            value={text} 
            onChange={e=>setText(e.target.value)} 
            placeholder="Paste suspicious email content, SMS message, or social media post here..." 
            className="w-full p-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent" 
            rows={4} 
          />
        </div>
        
        <button 
          type="submit" 
          disabled={loading || (!url && !text)}
          className="w-full px-6 py-3 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:bg-gray-400 disabled:cursor-not-allowed transition-colors font-medium"
        >
          {loading ? (
            <span className="flex items-center justify-center">
              <svg className="animate-spin -ml-1 mr-3 h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              Analyzing with AI...
            </span>
          ) : (
            '🔍 Analyze with PhishShield AI'
          )}
        </button>
      </form>

      {error && (
        <div className="mb-8 p-4 bg-red-50 border border-red-200 rounded-lg">
          <p className="text-red-800">❌ {error}</p>
        </div>
      )}

      {result && result.success && (
        <div className="mb-8 p-6 bg-white border border-gray-200 rounded-lg shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-2xl font-bold">
              {getThreatEmoji(result.analysis.threatLevel)} Analysis Result
            </h2>
            <span className="px-3 py-1 bg-gray-100 text-gray-700 rounded-full text-sm">
              Report #{result.reportId}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
            <div className="text-center p-4 bg-gray-50 rounded-lg">
              <div className="text-sm text-gray-600 mb-1">Threat Level</div>
              <div className={`text-xl font-bold ${getThreatColor(result.analysis.threatLevel)}`}>
                {result.analysis.threatLevel.replace('_', ' ')}
              </div>
            </div>
            <div className="text-center p-4 bg-gray-50 rounded-lg">
              <div className="text-sm text-gray-600 mb-1">Risk Score</div>
              <div className="text-xl font-bold text-gray-800">
                {(result.analysis.riskScore * 100).toFixed(1)}%
              </div>
            </div>
            <div className="text-center p-4 bg-gray-50 rounded-lg">
              <div className="text-sm text-gray-600 mb-1">Confidence</div>
              <div className="text-xl font-bold text-gray-800">
                {(result.analysis.confidence * 100).toFixed(1)}%
              </div>
            </div>
          </div>

          {result.analysis.individualScores && (
            <div className="mb-6">
              <h3 className="text-lg font-semibold mb-3">🧠 AI Model Breakdown</h3>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {result.analysis.individualScores.bert_score !== undefined && (
                  <div className="p-3 bg-blue-50 rounded-lg">
                    <div className="text-sm text-blue-600 font-medium">📝 BERT NLP</div>
                    <div className="text-lg font-bold text-blue-800">
                      {(result.analysis.individualScores.bert_score * 100).toFixed(1)}%
                    </div>
                  </div>
                )}
                {result.analysis.individualScores.cnn_score !== undefined && (
                  <div className="p-3 bg-green-50 rounded-lg">
                    <div className="text-sm text-green-600 font-medium">👁️ CNN Visual</div>
                    <div className="text-lg font-bold text-green-800">
                      {(result.analysis.individualScores.cnn_score * 100).toFixed(1)}%
                    </div>
                  </div>
                )}
                {result.analysis.individualScores.gnn_score !== undefined && (
                  <div className="p-3 bg-purple-50 rounded-lg">
                    <div className="text-sm text-purple-600 font-medium">🕸️ GNN Graph</div>
                    <div className="text-lg font-bold text-purple-800">
                      {(result.analysis.individualScores.gnn_score * 100).toFixed(1)}%
                    </div>
                  </div>
                )}
                {result.analysis.individualScores.threat_intel_score !== undefined && (
                  <div className="p-3 bg-orange-50 rounded-lg">
                    <div className="text-sm text-orange-600 font-medium">🛡️ Threat Intel</div>
                    <div className="text-lg font-bold text-orange-800">
                      {(result.analysis.individualScores.threat_intel_score * 100).toFixed(1)}%
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {result.analysis.riskFactors && result.analysis.riskFactors.length > 0 && (
            <div className="mb-6">
              <h3 className="text-lg font-semibold mb-3">⚠️ Risk Factors Detected</h3>
              <ul className="space-y-2">
                {result.analysis.riskFactors.map((factor, index) => (
                  <li key={index} className="flex items-center">
                    <span className="w-2 h-2 bg-red-500 rounded-full mr-3"></span>
                    <span className="text-gray-700">{factor}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {result.analysis.explanation && (
            <div className="mb-4">
              <h3 className="text-lg font-semibold mb-3">💡 AI Explanation</h3>
              <p className="text-gray-700 bg-gray-50 p-4 rounded-lg">
                {result.analysis.explanation}
              </p>
            </div>
          )}

          <div className="text-xs text-gray-500 mt-4 pt-4 border-t">
            Analysis completed at {new Date(result.timestamp).toLocaleString()} • 
            Type: {result.analysis.analysisType} • 
            Powered by PhishShield AI
          </div>
        </div>
      )}

      <div className="text-center text-sm text-gray-500">
        <p>🔬 <strong>PhishShield AI Features:</strong></p>
        <p>Multi-Modal Analysis • Real-time Processing • Explainable AI • Continuous Learning</p>
        <p>BERT NLP + CNN Visual + GNN Graph + Threat Intelligence + Ensemble ML</p>
      </div>
    </main>
  );
}
