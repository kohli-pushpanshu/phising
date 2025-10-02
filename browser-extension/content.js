/**
 * PhishShield Content Script
 * Monitors page content and displays warnings
 */

let warningShown = false;
let pageAnalyzed = false;

// Initialize content script
(function() {
  'use strict';
  
  // Monitor for email content if on webmail
  if (isWebmailSite()) {
    monitorEmailContent();
  }
  
  // Monitor for forms and suspicious elements
  monitorForms();
  
  // Analyze page content when loaded
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', analyzePage);
  } else {
    analyzePage();
  }
})();

// Check if current site is webmail
function isWebmailSite() {
  const hostname = window.location.hostname.toLowerCase();
  const webmailSites = [
    'gmail.com', 'mail.google.com',
    'outlook.com', 'outlook.live.com',
    'yahoo.com', 'mail.yahoo.com',
    'hotmail.com',
    'icloud.com'
  ];
  
  return webmailSites.some(site => hostname.includes(site));
}

// Monitor email content in webmail
function monitorEmailContent() {
  const observer = new MutationObserver((mutations) => {
    mutations.forEach((mutation) => {
      mutation.addedNodes.forEach((node) => {
        if (node.nodeType === Node.ELEMENT_NODE) {
          // Look for email content
          const emailContent = node.querySelector('[role="main"], .email-content, .message-body');
          if (emailContent) {
            analyzeEmailContent(emailContent);
          }
        }
      });
    });
  });
  
  observer.observe(document.body, {
    childList: true,
    subtree: true
  });
}

// Analyze email content for phishing
function analyzeEmailContent(emailElement) {
  const text = emailElement.innerText || emailElement.textContent;
  const links = emailElement.querySelectorAll('a[href]');
  
  if (text.length > 50) { // Only analyze substantial content
    chrome.runtime.sendMessage({
      action: 'analyzePage',
      url: window.location.href,
      content: text,
      type: 'email'
    }, (response) => {
      if (response && response.threat_level !== 'safe') {
        showEmailWarning(response, emailElement);
      }
    });
  }
  
  // Check individual links
  links.forEach(link => {
    if (link.href && !link.href.startsWith('mailto:')) {
      checkSuspiciousLink(link);
    }
  });
}

// Monitor forms for credential harvesting
function monitorForms() {
  const forms = document.querySelectorAll('form');
  
  forms.forEach(form => {
    const passwordFields = form.querySelectorAll('input[type="password"]');
    const emailFields = form.querySelectorAll('input[type="email"], input[name*="email"], input[placeholder*="email"]');
    
    if (passwordFields.length > 0 && emailFields.length > 0) {
      // This looks like a login form
      checkLoginFormSecurity(form);
    }
  });
}

// Check login form security
function checkLoginFormSecurity(form) {
  const risks = [];
  
  // Check if form submits over HTTP
  if (window.location.protocol === 'http:') {
    risks.push('Form submits over unencrypted HTTP');
  }
  
  // Check form action
  if (form.action && !form.action.startsWith('https:')) {
    risks.push('Form submits to insecure endpoint');
  }
  
  // Check domain mismatch
  const hostname = window.location.hostname;
  if (form.action) {
    try {
      const actionUrl = new URL(form.action);
      if (actionUrl.hostname !== hostname) {
        risks.push('Form submits to different domain');
      }
    } catch (e) {
      // Invalid URL
      risks.push('Form has invalid action URL');
    }
  }
  
  if (risks.length > 0) {
    showFormWarning(form, risks);
  }
}

// Check suspicious links
function checkSuspiciousLink(link) {
  const href = link.href;
  const displayText = link.innerText || link.textContent;
  
  try {
    const url = new URL(href);
    const risks = [];
    
    // Check for URL mismatch
    if (displayText.includes('http') && !displayText.includes(url.hostname)) {
      risks.push('Link text doesn\'t match actual URL');
    }
    
    // Check for suspicious patterns
    if (url.hostname.match(/\d+\.\d+\.\d+\.\d+/)) {
      risks.push('Link points to IP address');
    }
    
    // Check for URL shorteners (could hide real destination)
    const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly'];
    if (shorteners.some(shortener => url.hostname.includes(shortener))) {
      risks.push('Shortened URL - destination hidden');
    }
    
    if (risks.length > 0) {
      addLinkWarning(link, risks);
    }
    
  } catch (e) {
    // Invalid URL
    addLinkWarning(link, ['Invalid or malformed URL']);
  }
}

// Analyze current page
function analyzePage() {
  if (pageAnalyzed || warningShown) return;
  pageAnalyzed = true;
  
  const content = document.body.innerText || document.body.textContent || '';
  
  chrome.runtime.sendMessage({
    action: 'analyzePage',
    url: window.location.href,
    content: content.substring(0, 5000), // Limit content length
    type: 'web'
  }, (response) => {
    // Response handled by background script
  });
}

// Listen for messages from background script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  switch (request.action) {
    case 'showWarning':
      if (!warningShown) {
        showPhishingWarning(request.threat, request.url);
      }
      break;
      
    case 'showSuspiciousWarning':
      if (!warningShown) {
        showSuspiciousWarning(request.threat, request.url);
      }
      break;
  }
});

// Show phishing warning overlay
function showPhishingWarning(threat, url) {
  warningShown = true;
  
  const overlay = document.createElement('div');
  overlay.id = 'phishshield-warning';
  overlay.innerHTML = `
    <div style="
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background: rgba(0, 0, 0, 0.9);
      z-index: 999999;
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: Arial, sans-serif;
    ">
      <div style="
        background: white;
        padding: 30px;
        border-radius: 10px;
        max-width: 500px;
        text-align: center;
        box-shadow: 0 10px 30px rgba(0,0,0,0.3);
      ">
        <div style="color: #d32f2f; font-size: 48px; margin-bottom: 20px;">⚠️</div>
        <h2 style="color: #d32f2f; margin: 0 0 15px 0;">Phishing Threat Detected</h2>
        <p style="margin: 15px 0; color: #333; line-height: 1.5;">
          This website may be attempting to steal your personal information, passwords, or financial data.
        </p>
        <div style="margin: 20px 0; padding: 15px; background: #f5f5f5; border-radius: 5px; text-align: left;">
          <strong>Risk Factors:</strong><br>
          ${threat.analysis_results.risk_factors.map(factor => `• ${factor}`).join('<br>')}
        </div>
        <div style="margin-top: 25px;">
          <button id="phish-go-back" style="
            background: #d32f2f;
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 5px;
            font-size: 16px;
            margin-right: 10px;
            cursor: pointer;
          ">Go Back (Recommended)</button>
          <button id="phish-continue" style="
            background: transparent;
            color: #666;
            border: 1px solid #ddd;
            padding: 12px 24px;
            border-radius: 5px;
            font-size: 16px;
            cursor: pointer;
          ">Continue Anyway</button>
        </div>
        <div style="margin-top: 15px; font-size: 12px; color: #666;">
          Protected by PhishShield - Confidence: ${Math.round(threat.confidence * 100)}%
        </div>
      </div>
    </div>
  `;
  
  document.body.appendChild(overlay);
  
  // Event listeners
  document.getElementById('phish-go-back').addEventListener('click', () => {
    window.history.back();
  });
  
  document.getElementById('phish-continue').addEventListener('click', () => {
    overlay.remove();
    warningShown = false;
  });
}

// Show suspicious warning (less intrusive)
function showSuspiciousWarning(threat, url) {
  const banner = document.createElement('div');
  banner.id = 'phishshield-suspicious';
  banner.innerHTML = `
    <div style="
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      background: linear-gradient(135deg, #ff9800, #f57c00);
      color: white;
      padding: 12px;
      text-align: center;
      z-index: 999998;
      font-family: Arial, sans-serif;
      box-shadow: 0 2px 10px rgba(0,0,0,0.2);
    ">
      <span style="margin-right: 10px;">⚠️</span>
      <strong>Suspicious Website:</strong> This site may not be legitimate. Exercise caution.
      <button id="phish-details" style="
        margin-left: 15px;
        background: rgba(255,255,255,0.2);
        border: 1px solid rgba(255,255,255,0.3);
        color: white;
        padding: 5px 10px;
        border-radius: 3px;
        cursor: pointer;
      ">Details</button>
      <button id="phish-dismiss" style="
        margin-left: 10px;
        background: transparent;
        border: none;
        color: white;
        padding: 5px 10px;
        cursor: pointer;
      ">×</button>
    </div>
  `;
  
  document.body.appendChild(banner);
  document.body.style.paddingTop = '60px';
  
  // Event listeners
  document.getElementById('phish-dismiss').addEventListener('click', () => {
    banner.remove();
    document.body.style.paddingTop = '';
  });
  
  document.getElementById('phish-details').addEventListener('click', () => {
    alert(`Risk Factors:\n${threat.analysis_results.risk_factors.join('\n')}\n\nConfidence: ${Math.round(threat.confidence * 100)}%`);
  });
}

// Show email warning
function showEmailWarning(threat, emailElement) {
  const warning = document.createElement('div');
  warning.innerHTML = `
    <div style="
      border: 2px solid #d32f2f;
      background: #ffebee;
      padding: 15px;
      margin: 10px 0;
      border-radius: 5px;
      color: #d32f2f;
      font-family: Arial, sans-serif;
    ">
      <strong>⚠️ Potential Phishing Email</strong><br>
      This email contains suspicious content that may be attempting to deceive you.
      <details style="margin-top: 10px;">
        <summary style="cursor: pointer;">Show details</summary>
        <div style="margin-top: 10px; font-size: 12px;">
          ${threat.analysis_results.risk_factors.map(factor => `• ${factor}`).join('<br>')}
        </div>
      </details>
    </div>
  `;
  
  emailElement.insertBefore(warning, emailElement.firstChild);
}

// Add warning to suspicious links
function addLinkWarning(link, risks) {
  link.style.border = '2px solid #ff9800';
  link.style.backgroundColor = '#fff3e0';
  link.title = `⚠️ Suspicious Link: ${risks.join(', ')}`;
  
  link.addEventListener('click', (e) => {
    if (!confirm(`⚠️ This link may be suspicious:\n${risks.join('\n')}\n\nDo you want to continue?`)) {
      e.preventDefault();
    }
  });
}

// Show form warning
function showFormWarning(form, risks) {
  const warning = document.createElement('div');
  warning.innerHTML = `
    <div style="
      border: 2px solid #ff9800;
      background: #fff3e0;
      padding: 15px;
      margin: 10px 0;
      border-radius: 5px;
      color: #e65100;
      font-family: Arial, sans-serif;
    ">
      <strong>⚠️ Insecure Login Form</strong><br>
      ${risks.join('<br>')}
    </div>
  `;
  
  form.insertBefore(warning, form.firstChild);
}