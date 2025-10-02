/**
 * PhishShield Popup Interface
 * Displays analysis results and extension controls
 */

let currentTab = null;
let analysisResult = null;

// Initialize popup
document.addEventListener('DOMContentLoaded', async () => {
  await loadCurrentTab();
  await loadSettings();
  await loadAnalysisResult();
  setupEventListeners();
});

// Load current active tab
async function loadCurrentTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTab = tab;
  } catch (error) {
    console.error('Error loading current tab:', error);
  }
}

// Load extension settings
async function loadSettings() {
  try {
    const settings = await chrome.storage.sync.get(['enabled', 'notifications', 'autoBlock']);
    
    document.getElementById('protectionToggle').classList.toggle('active', settings.enabled !== false);
    document.getElementById('notificationsToggle').classList.toggle('active', settings.notifications !== false);
    document.getElementById('autoBlockToggle').classList.toggle('active', settings.autoBlock === true);
  } catch (error) {
    console.error('Error loading settings:', error);
  }
}

// Load analysis result for current tab
async function loadAnalysisResult() {
  if (!currentTab) return;
  
  try {
    const result = await chrome.storage.local.get(`analysis_${currentTab.id}`);
    const analysis = result[`analysis_${currentTab.id}`];
    
    if (analysis && Date.now() - analysis.timestamp < 300000) { // 5 minutes
      analysisResult = analysis.result;
      displayAnalysisResult(analysis.result);
    } else {
      // No recent analysis, show safe by default
      displaySafeStatus();
    }
  } catch (error) {
    console.error('Error loading analysis result:', error);
    displaySafeStatus();
  }
}

// Display analysis result
function displayAnalysisResult(result) {
  hideLoading();
  
  const threatIcon = document.getElementById('threatIcon');
  const threatTitle = document.getElementById('threatTitle');
  const threatDescription = document.getElementById('threatDescription');
  const analysisDetails = document.getElementById('analysisDetails');
  const riskScore = document.getElementById('riskScore');
  const confidence = document.getElementById('confidence');
  const analysisTime = document.getElementById('analysisTime');
  
  // Update based on threat level
  switch (result.threat_level) {
    case 'confirmed_phishing':
    case 'likely_phishing':
      threatIcon.textContent = '🚨';
      threatTitle.textContent = 'High Risk Detected';
      threatTitle.className = 'danger';
      threatDescription.textContent = 'This page appears to be a phishing attempt.';
      break;
      
    case 'suspicious':
      threatIcon.textContent = '⚠️';
      threatTitle.textContent = 'Suspicious Activity';
      threatTitle.className = 'suspicious';
      threatDescription.textContent = 'This page has some suspicious characteristics.';
      break;
      
    case 'safe':
    default:
      threatIcon.textContent = '✅';
      threatTitle.textContent = 'Page Appears Safe';
      threatTitle.className = 'safe';
      threatDescription.textContent = 'No immediate threats detected.';
      break;
  }
  
  // Show analysis details
  analysisDetails.style.display = 'block';
  riskScore.textContent = `${Math.round(result.risk_score * 100)}%`;
  confidence.textContent = `${Math.round(result.confidence * 100)}%`;
  analysisTime.textContent = new Date().toLocaleTimeString();
  
  // Color code risk score
  if (result.risk_score > 0.7) {
    riskScore.className = 'detail-value danger';
  } else if (result.risk_score > 0.4) {
    riskScore.className = 'detail-value suspicious';
  } else {
    riskScore.className = 'detail-value safe';
  }
}

// Display safe status when no analysis available
function displaySafeStatus() {
  hideLoading();
  
  document.getElementById('threatIcon').textContent = '🛡️';
  document.getElementById('threatTitle').textContent = 'Protection Active';
  document.getElementById('threatTitle').className = 'safe';
  document.getElementById('threatDescription').textContent = 'PhishShield is monitoring this page.';
}

// Hide loading indicator
function hideLoading() {
  document.getElementById('loading').style.display = 'none';
  document.getElementById('status').style.display = 'block';
}

// Setup event listeners
function setupEventListeners() {
  // Settings toggles
  document.getElementById('protectionToggle').addEventListener('click', toggleProtection);
  document.getElementById('notificationsToggle').addEventListener('click', toggleNotifications);
  document.getElementById('autoBlockToggle').addEventListener('click', toggleAutoBlock);
  
  // Action buttons
  document.getElementById('reportBtn').addEventListener('click', reportIssue);
  document.getElementById('detailsBtn').addEventListener('click', showDetails);
}

// Toggle protection
async function toggleProtection() {
  const toggle = document.getElementById('protectionToggle');
  const enabled = !toggle.classList.contains('active');
  
  toggle.classList.toggle('active');
  await chrome.storage.sync.set({ enabled });
  
  if (enabled) {
    showNotification('Protection enabled', 'PhishShield is now actively monitoring websites.');
  } else {
    showNotification('Protection disabled', 'PhishShield monitoring has been turned off.');
  }
}

// Toggle notifications
async function toggleNotifications() {
  const toggle = document.getElementById('notificationsToggle');
  const enabled = !toggle.classList.contains('active');
  
  toggle.classList.toggle('active');
  await chrome.storage.sync.set({ notifications: enabled });
}

// Toggle auto-block
async function toggleAutoBlock() {
  const toggle = document.getElementById('autoBlockToggle');
  const enabled = !toggle.classList.contains('active');
  
  toggle.classList.toggle('active');
  await chrome.storage.sync.set({ autoBlock: enabled });
  
  if (enabled) {
    showNotification('Auto-block enabled', 'Suspicious sites will be automatically blocked.');
  }
}

// Report issue
function reportIssue() {
  if (!currentTab || !analysisResult) {
    alert('No analysis data available to report.');
    return;
  }
  
  const subject = encodeURIComponent('PhishShield False Positive Report');
  const body = encodeURIComponent(`
URL: ${currentTab.url}
Threat Level: ${analysisResult.threat_level}
Risk Score: ${analysisResult.risk_score}
Confidence: ${analysisResult.confidence}

Please describe the issue:
`);
  
  const mailtoUrl = `mailto:support@phishshield.com?subject=${subject}&body=${body}`;
  chrome.tabs.create({ url: mailtoUrl });
}

// Show detailed analysis
function showDetails() {
  if (!analysisResult) {
    alert('No analysis data available.');
    return;
  }
  
  let details = `Analysis Details:\n\n`;
  details += `URL: ${currentTab.url}\n`;
  details += `Threat Level: ${analysisResult.threat_level}\n`;
  details += `Risk Score: ${Math.round(analysisResult.risk_score * 100)}%\n`;
  details += `Confidence: ${Math.round(analysisResult.confidence * 100)}%\n\n`;
  
  if (analysisResult.analysis_results && analysisResult.analysis_results.risk_factors) {
    details += `Risk Factors:\n`;
    analysisResult.analysis_results.risk_factors.forEach(factor => {
      details += `• ${factor}\n`;
    });
  }
  
  if (analysisResult.analysis_results && analysisResult.analysis_results.detection_methods) {
    details += `\nDetection Methods:\n`;
    analysisResult.analysis_results.detection_methods.forEach(method => {
      details += `• ${method}\n`;
    });
  }
  
  // Create a better details view
  showDetailedAnalysis(details);
}

// Show detailed analysis in a modal-like overlay
function showDetailedAnalysis(details) {
  const overlay = document.createElement('div');
  overlay.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(0, 0, 0, 0.8);
    z-index: 1000;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: inherit;
  `;
  
  const modal = document.createElement('div');
  modal.style.cssText = `
    background: white;
    padding: 20px;
    border-radius: 8px;
    max-width: 400px;
    max-height: 80%;
    overflow-y: auto;
    color: #333;
  `;
  
  const content = document.createElement('pre');
  content.style.cssText = `
    white-space: pre-wrap;
    font-size: 12px;
    line-height: 1.4;
    margin: 0;
    font-family: monospace;
  `;
  content.textContent = details;
  
  const closeBtn = document.createElement('button');
  closeBtn.textContent = 'Close';
  closeBtn.style.cssText = `
    margin-top: 15px;
    padding: 8px 16px;
    background: #667eea;
    color: white;
    border: none;
    border-radius: 4px;
    cursor: pointer;
  `;
  
  closeBtn.addEventListener('click', () => {
    document.body.removeChild(overlay);
  });
  
  modal.appendChild(content);
  modal.appendChild(closeBtn);
  overlay.appendChild(modal);
  document.body.appendChild(overlay);
}

// Show notification
function showNotification(title, message) {
  // Simple in-popup notification
  const notification = document.createElement('div');
  notification.style.cssText = `
    position: fixed;
    top: 10px;
    left: 10px;
    right: 10px;
    background: #4caf50;
    color: white;
    padding: 10px;
    border-radius: 4px;
    font-size: 12px;
    z-index: 1001;
  `;
  notification.innerHTML = `<strong>${title}</strong><br>${message}`;
  
  document.body.appendChild(notification);
  
  setTimeout(() => {
    if (document.body.contains(notification)) {
      document.body.removeChild(notification);
    }
  }, 3000);
}