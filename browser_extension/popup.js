document.addEventListener('DOMContentLoaded', async () => {
     // Load last result
     await loadLastResult();

     // Setup event listeners
     setupEventListeners();
});

// Setup event listeners
function setupEventListeners() {
     const recheckBtn = document.getElementById('recheckBtn');
     const optionsBtn = document.getElementById('optionsBtn');
     const aboutLink = document.getElementById('aboutLink');

     recheckBtn.addEventListener('click', recheckCurrentURL);
     optionsBtn.addEventListener('click', openOptions);
     aboutLink.addEventListener('click', (e) => {
          e.preventDefault();
          showAbout();
     });
}

// Load last result from storage
async function loadLastResult() {
     try {
          showLoading();

          // Get current tab
          const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

          if (!tab || !tab.url) {
               showNoData();
               return;
          }

          // Check if URL is a chrome:// page or extension page
          if (tab.url.startsWith('chrome://') || tab.url.startsWith('chrome-extension://') || tab.url.startsWith('edge://') || tab.url.startsWith('about:')) {
               showError('Cannot check browser internal pages');
               return;
          }

          // Check if URL is valid
          if (!tab.url.startsWith('http://') && !tab.url.startsWith('https://')) {
               showError('Cannot check this type of URL');
               return;
          }          // Get stored result for this URL
          const url = tab.url;
          const urlHash = hashURL(url);
          const key = `result_${urlHash}`;

          const data = await chrome.storage.local.get([key, 'lastResult', 'lastCheckedURL']);

          // Try to get result for current URL first
          let result = data[key];

          // If not found, try last result if it matches current URL
          if (!result && data.lastCheckedURL === url) {
               result = data.lastResult;
          }

          if (result) {
               displayResult(result);
          } else {
               // No cached result, perform check
               await recheckCurrentURL();
          }

     } catch (error) {
          console.error('Error loading result:', error);
          showError('Error loading results: ' + error.message);
     }
}

// Recheck current URL
async function recheckCurrentURL() {
     try {
          showLoading();

          // Get current tab
          const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

          if (!tab || !tab.url) {
               showError('No active tab found');
               return;
          }

          const url = tab.url;

          // Check if URL is valid
          if (url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('edge://') || url.startsWith('about:')) {
               showError('Cannot check browser internal pages');
               return;
          }

          if (!url.startsWith('http://') && !url.startsWith('https://')) {
               showError('Cannot check this type of URL');
               return;
          }          // Request check from background script
          const response = await chrome.runtime.sendMessage({
               action: 'checkURL',
               url: url
          });

          if (response.success) {
               displayResult(response.data);
          } else {
               showError('Error: ' + (response.error || 'Unknown error occurred'));
          }

     } catch (error) {
          console.error('Error rechecking URL:', error);
          showError('Error checking URL: ' + error.message);
     }
}

// Display result in popup
function displayResult(result) {
     hideLoading();
     hideNoData();
     hideError();

     const resultsDiv = document.getElementById('results');
     resultsDiv.style.display = 'block';

     // Display URL (truncated)
     const urlDisplay = document.getElementById('urlDisplay');
     urlDisplay.textContent = result.url.length > 60
          ? result.url.substring(0, 60) + '...'
          : result.url;
     urlDisplay.title = result.url;

     // Display probability
     const probability = result.probability || 0;
     const percentage = (probability * 100).toFixed(1);
     const probabilityDisplay = document.getElementById('probabilityDisplay');
     probabilityDisplay.textContent = percentage + '%';

     // Display risk level and set color
     const riskLevel = result.riskLevel || getRiskLevel(probability);
     const riskIndicator = document.getElementById('riskIndicator');
     const riskLevelSpan = document.getElementById('riskLevel');

     riskIndicator.className = 'risk-indicator risk-' + riskLevel;
     riskLevelSpan.textContent = capitalizeFirst(riskLevel);
     riskLevelSpan.style.color = getRiskColor(riskLevel);
     riskLevelSpan.style.fontWeight = 'bold';

     // Display label
     const labelDisplay = document.getElementById('labelDisplay');
     labelDisplay.textContent = capitalizeFirst(result.label || 'Unknown');
     labelDisplay.style.color = result.label === 'phishing' ? '#dc3545' : '#28a745';
     labelDisplay.style.fontWeight = 'bold';

     // Display confidence
     const confidence = probability > 0.5 ? probability : (1 - probability);
     const confidenceDisplay = document.getElementById('confidenceDisplay');
     confidenceDisplay.textContent = (confidence * 100).toFixed(1) + '%';

     // Display explanation
     if (result.explanation) {
          const explanationDiv = document.getElementById('explanation');
          explanationDiv.textContent = result.explanation;
          explanationDiv.style.display = 'block';
     }

     // Display detailed reasons
     if (result.reasons && result.reasons.length > 0) {
          const reasonsContainer = document.getElementById('reasonsContainer');
          const reasonsList = document.getElementById('reasonsList');

          // Clear existing reasons
          reasonsList.innerHTML = '';

          // Add each reason
          result.reasons.forEach(reason => {
               const reasonItem = document.createElement('div');
               reasonItem.className = 'reason-item';

               const indicator = document.createElement('div');
               indicator.className = 'reason-indicator';
               indicator.textContent = '⚠ ' + reason.indicator;

               const description = document.createElement('div');
               description.className = 'reason-description';
               description.textContent = reason.description;

               reasonItem.appendChild(indicator);
               reasonItem.appendChild(description);
               reasonsList.appendChild(reasonItem);
          });

          reasonsContainer.style.display = 'block';
     } else {
          document.getElementById('reasonsContainer').style.display = 'none';
     }

     // Display timestamp
     if (result.timestamp) {
          const timestampDiv = document.getElementById('timestamp');
          const date = new Date(result.timestamp);
          timestampDiv.textContent = 'Checked: ' + formatTimestamp(date);
     }
}

// Get risk level from probability
function getRiskLevel(probability) {
     if (probability < 0.40) {
          return 'low';
     } else if (probability < 0.75) {
          return 'medium';
     } else {
          return 'high';
     }
}

// Get color for risk level
function getRiskColor(riskLevel) {
     switch (riskLevel) {
          case 'low':
               return '#28a745';
          case 'medium':
               return '#fd7e14';
          case 'high':
               return '#dc3545';
          default:
               return '#6c757d';
     }
}

// Show loading state
function showLoading() {
     document.getElementById('loading').style.display = 'block';
     document.getElementById('results').style.display = 'none';
     document.getElementById('noData').style.display = 'none';
     document.getElementById('error').style.display = 'none';
}

// Hide loading state
function hideLoading() {
     document.getElementById('loading').style.display = 'none';
}

// Show no data message
function showNoData() {
     hideLoading();
     document.getElementById('noData').style.display = 'block';
     document.getElementById('results').style.display = 'none';
     document.getElementById('error').style.display = 'none';
}

// Hide no data message
function hideNoData() {
     document.getElementById('noData').style.display = 'none';
}

// Show error message
function showError(message) {
     hideLoading();
     hideNoData();
     const errorDiv = document.getElementById('error');
     errorDiv.textContent = message;
     errorDiv.style.display = 'block';
     document.getElementById('results').style.display = 'none';
}

// Hide error message
function hideError() {
     document.getElementById('error').style.display = 'none';
}

// Open options page
function openOptions() {
     chrome.runtime.openOptionsPage();
}

// Show about information
function showAbout() {
     const message = `Phishing URL Guardian v1.0.0

An AI-powered browser extension that protects you from phishing websites by analyzing URLs in real-time.

Features:
• Real-time URL analysis
• AI-powered detection
• Risk level indicators
• Automatic notifications
• Custom API endpoint support

© 2025 Phishing URL Guardian`;

     alert(message);
}

// Capitalize first letter
function capitalizeFirst(str) {
     return str.charAt(0).toUpperCase() + str.slice(1);
}

// Format timestamp
function formatTimestamp(date) {
     const now = new Date();
     const diffMs = now - date;
     const diffMins = Math.floor(diffMs / 60000);

     if (diffMins < 1) {
          return 'Just now';
     } else if (diffMins < 60) {
          return diffMins + ' min' + (diffMins > 1 ? 's' : '') + ' ago';
     } else if (diffMins < 1440) {
          const hours = Math.floor(diffMins / 60);
          return hours + ' hour' + (hours > 1 ? 's' : '') + ' ago';
     } else {
          return date.toLocaleDateString() + ' ' + date.toLocaleTimeString();
     }
}

// Simple hash function for URL (must match background.js)
function hashURL(url) {
     let hash = 0;
     for (let i = 0; i < url.length; i++) {
          const char = url.charCodeAt(i);
          hash = ((hash << 5) - hash) + char;
          hash = hash & hash;
     }
     return Math.abs(hash).toString(36);
}
