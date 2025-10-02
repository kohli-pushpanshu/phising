/**
 * PhishShield Background Service Worker
 * Handles real-time URL analysis and threat detection
 */

const ML_BACKEND_URL = 'http://localhost:8000';
const CACHE_DURATION = 5 * 60 * 1000; // 5 minutes
const urlCache = new Map();

// Initialize extension
chrome.runtime.onInstalled.addListener(() => {
  console.log('PhishShield extension installed');
  
  // Set default settings
  chrome.storage.sync.set({
    enabled: true,
    protectionLevel: 'high',
    notifications: true,
    autoBlock: false,
    mlBackendUrl: ML_BACKEND_URL
  });
});

// Monitor navigation events
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId === 0) { // Main frame only
    await analyzeURL(details.url, details.tabId);
  }
});

// Analyze URL for phishing threats
async function analyzeURL(url, tabId) {
  try {
    // Skip internal pages and safe protocols
    if (isInternalUrl(url)) return;
    
    // Check cache first
    const cached = getCachedResult(url);
    if (cached) {
      handleThreatResult(cached, url, tabId);
      return;
    }
    
    // Get settings
    const settings = await chrome.storage.sync.get(['enabled', 'protectionLevel']);
    if (!settings.enabled) return;
    
    // Perform ML analysis
    const result = await performMLAnalysis(url);
    
    // Cache result
    setCachedResult(url, result);
    
    // Handle threat based on result
    await handleThreatResult(result, url, tabId);
    
  } catch (error) {
    console.error('Error analyzing URL:', error);
  }
}

// Perform comprehensive ML analysis
async function performMLAnalysis(url) {
  try {
    const response = await fetch(`${ML_BACKEND_URL}/analyze/comprehensive`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        url: url,
        text_content: '', // Will be extracted from content script
        source_type: 'web'
      })
    });
    
    if (!response.ok) {
      throw new Error(`ML Backend error: ${response.status}`);
    }
    
    return await response.json();
  } catch (error) {
    console.error('ML Analysis failed:', error);
    
    // Fallback to basic URL analysis
    return performBasicAnalysis(url);
  }
}

// Basic URL analysis fallback
function performBasicAnalysis(url) {
  let riskScore = 0;
  const features = [];
  
  try {
    const urlObj = new URL(url);
    
    // Check for suspicious patterns
    if (urlObj.hostname.includes('paypal') && !urlObj.hostname === 'paypal.com') {
      riskScore += 0.7;
      features.push('Brand impersonation detected');
    }
    
    if (urlObj.hostname.match(/\d+\.\d+\.\d+\.\d+/)) {
      riskScore += 0.5;
      features.push('IP address instead of domain');
    }
    
    if (urlObj.hostname.length > 30) {
      riskScore += 0.3;
      features.push('Unusually long domain');
    }
    
    if (urlObj.hostname.split('.').length > 4) {
      riskScore += 0.4;
      features.push('Multiple subdomains');
    }
    
    // Check for suspicious TLDs
    const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf'];
    if (suspiciousTlds.some(tld => urlObj.hostname.endsWith(tld))) {
      riskScore += 0.6;
      features.push('Suspicious TLD');
    }
    
  } catch (error) {
    riskScore = 0.8; // Invalid URL is suspicious
    features.push('Invalid URL format');
  }
  
  return {
    risk_score: Math.min(riskScore, 1.0),
    threat_level: riskScore > 0.7 ? 'likely_phishing' : riskScore > 0.4 ? 'suspicious' : 'safe',
    confidence: 0.6, // Lower confidence for basic analysis
    analysis_results: {
      risk_factors: features,
      detection_methods: ['basic_url_analysis']
    }
  };
}

// Handle threat detection results
async function handleThreatResult(result, url, tabId) {
  const settings = await chrome.storage.sync.get(['notifications', 'autoBlock', 'protectionLevel']);
  
  if (result.threat_level === 'likely_phishing' || result.threat_level === 'confirmed_phishing') {
    // High threat detected
    if (settings.autoBlock) {
      // Block the page
      chrome.tabs.update(tabId, {
        url: chrome.runtime.getURL('warning.html') + `?blocked=${encodeURIComponent(url)}&reason=${encodeURIComponent(result.analysis_results.risk_factors.join(', '))}`
      });
    } else {
      // Show warning notification
      if (settings.notifications) {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'icons/icon48.png',
          title: 'PhishShield Alert',
          message: `Potential phishing site detected: ${new URL(url).hostname}`
        });
      }
      
      // Inject warning overlay
      chrome.tabs.sendMessage(tabId, {
        action: 'showWarning',
        threat: result,
        url: url
      });
    }
    
    // Update badge
    chrome.action.setBadgeText({
      text: '!',
      tabId: tabId
    });
    chrome.action.setBadgeBackgroundColor({
      color: '#ff0000',
      tabId: tabId
    });
    
  } else if (result.threat_level === 'suspicious') {
    // Medium threat
    if (settings.protectionLevel === 'high') {
      chrome.tabs.sendMessage(tabId, {
        action: 'showSuspiciousWarning',
        threat: result,
        url: url
      });
    }
    
    chrome.action.setBadgeText({
      text: '?',
      tabId: tabId
    });
    chrome.action.setBadgeBackgroundColor({
      color: '#ff8800',
      tabId: tabId
    });
    
  } else {
    // Safe or low risk
    chrome.action.setBadgeText({
      text: '',
      tabId: tabId
    });
  }
  
  // Store result for popup
  chrome.storage.local.set({
    [`analysis_${tabId}`]: {
      url: url,
      result: result,
      timestamp: Date.now()
    }
  });
}

// Cache management
function getCachedResult(url) {
  const cached = urlCache.get(url);
  if (cached && Date.now() - cached.timestamp < CACHE_DURATION) {
    return cached.result;
  }
  return null;
}

function setCachedResult(url, result) {
  urlCache.set(url, {
    result: result,
    timestamp: Date.now()
  });
  
  // Clean old cache entries
  if (urlCache.size > 1000) {
    const entries = Array.from(urlCache.entries());
    const cutoff = Date.now() - CACHE_DURATION;
    entries.forEach(([key, value]) => {
      if (value.timestamp < cutoff) {
        urlCache.delete(key);
      }
    });
  }
}

// Utility functions
function isInternalUrl(url) {
  return url.startsWith('chrome://') || 
         url.startsWith('chrome-extension://') ||
         url.startsWith('moz-extension://') ||
         url.startsWith('about:') ||
         url.startsWith('file://');
}

// Handle messages from content script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'analyzePage') {
    performMLAnalysis(request.url, request.content)
      .then(result => sendResponse(result))
      .catch(error => sendResponse({ error: error.message }));
    return true; // Keep message channel open for async response
  }
});

// Clean up when tabs are closed
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`analysis_${tabId}`);
});