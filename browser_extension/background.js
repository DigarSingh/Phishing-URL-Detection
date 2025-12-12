// Background Service Worker for Phishing URL Guardian

// Default API endpoint
const DEFAULT_API_ENDPOINT = 'http://localhost:5000/predict';

// Listen for messages from content script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
     if (request.action === 'checkURL') {
          checkPhishingURL(request.url, request.htmlSnippet)
               .then(result => sendResponse({ success: true, data: result }))
               .catch(error => sendResponse({ success: false, error: error.message }));
          return true; // Indicates async response
     }
});

// Listen for tab updates to automatically check URLs
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
     if (changeInfo.status === 'complete' && tab.url && !tab.url.startsWith('chrome://')) {
          // Auto-check the URL when page loads
          performAutoCheck(tab.url, tabId);
     }
});

// Listen for tab activation to update popup data
chrome.tabs.onActivated.addListener(async (activeInfo) => {
     const tab = await chrome.tabs.get(activeInfo.tabId);
     if (tab.url && !tab.url.startsWith('chrome://')) {
          // Check if we have cached results for this URL
          const cached = await getCachedResult(tab.url);
          if (!cached) {
               performAutoCheck(tab.url, activeInfo.tabId);
          }
     }
});

// Main function to check phishing URL
async function checkPhishingURL(url, htmlSnippet = '') {
     try {
          // Get API endpoint from storage
          const { apiEndpoint } = await chrome.storage.local.get('apiEndpoint');
          const endpoint = apiEndpoint || DEFAULT_API_ENDPOINT;

          // Prepare request body
          const body = {
               url: url
          };

          if (htmlSnippet) {
               body.html_snippet = htmlSnippet;
          }

          // Call the API
          const response = await fetch(endpoint, {
               method: 'POST',
               headers: {
                    'Content-Type': 'application/json'
               },
               body: JSON.stringify(body)
          });

          if (!response.ok) {
               throw new Error(`API returned status ${response.status}`);
          }

          const data = await response.json();

          // Validate response structure
          if (typeof data.probability === 'undefined' || !data.label) {
               throw new Error('Invalid API response format');
          }

          // Prepare result object
          const result = {
               url: url,
               probability: data.probability,
               label: data.label,
               explanation: data.explanation || 'Model-based prediction',
               timestamp: new Date().toISOString(),
               riskLevel: getRiskLevel(data.probability)
          };

          // Store result
          await storeResult(url, result);

          // Show notification if high risk
          if (data.probability > 0.90) {
               showHighRiskNotification(url, data.probability);
          }

          return result;

     } catch (error) {
          console.error('Error checking phishing URL:', error);
          throw error;
     }
}

// Perform automatic check
async function performAutoCheck(url, tabId) {
     try {
          // Don't check chrome:// or extension pages
          if (url.startsWith('chrome://') || url.startsWith('chrome-extension://')) {
               return;
          }

          // Check if URL was recently checked (within 5 minutes)
          const cached = await getCachedResult(url);
          if (cached && isRecentCheck(cached.timestamp)) {
               return;
          }

          // Get HTML snippet from content script
          chrome.tabs.sendMessage(tabId, { action: 'getPageInfo' }, async (response) => {
               if (chrome.runtime.lastError) {
                    // Content script not ready, check without HTML
                    await checkPhishingURL(url);
               } else if (response && response.htmlSnippet) {
                    await checkPhishingURL(url, response.htmlSnippet);
               }
          });

     } catch (error) {
          console.error('Auto-check error:', error);
     }
}

// Get risk level based on probability
function getRiskLevel(probability) {
     if (probability < 0.40) {
          return 'low';
     } else if (probability < 0.75) {
          return 'medium';
     } else {
          return 'high';
     }
}

// Store result in chrome.storage.local
async function storeResult(url, result) {
     try {
          // Store individual result
          const key = `result_${hashURL(url)}`;
          await chrome.storage.local.set({ [key]: result });

          // Update last checked URL
          await chrome.storage.local.set({ lastCheckedURL: url, lastResult: result });

     } catch (error) {
          console.error('Error storing result:', error);
     }
}

// Get cached result for URL
async function getCachedResult(url) {
     try {
          const key = `result_${hashURL(url)}`;
          const data = await chrome.storage.local.get(key);
          return data[key] || null;
     } catch (error) {
          console.error('Error getting cached result:', error);
          return null;
     }
}

// Check if result is recent (within 5 minutes)
function isRecentCheck(timestamp) {
     const fiveMinutes = 5 * 60 * 1000;
     const checkTime = new Date(timestamp).getTime();
     const now = new Date().getTime();
     return (now - checkTime) < fiveMinutes;
}

// Simple hash function for URL
function hashURL(url) {
     let hash = 0;
     for (let i = 0; i < url.length; i++) {
          const char = url.charCodeAt(i);
          hash = ((hash << 5) - hash) + char;
          hash = hash & hash; // Convert to 32-bit integer
     }
     return Math.abs(hash).toString(36);
}

// Show high risk notification
function showHighRiskNotification(url, probability) {
     const percentageRisk = (probability * 100).toFixed(1);

     chrome.notifications.create({
          type: 'basic',
          iconUrl: 'icons/icon128.png',
          title: '⚠️ High Risk Phishing Alert!',
          message: `WARNING: This website has a ${percentageRisk}% phishing probability!\n\nURL: ${url.substring(0, 50)}...`,
          priority: 2,
          requireInteraction: true
     });
}

// Listen for extension installation
chrome.runtime.onInstalled.addListener(() => {
     console.log('Phishing URL Guardian installed successfully');

     // Set default API endpoint
     chrome.storage.local.set({
          apiEndpoint: DEFAULT_API_ENDPOINT
     });
});
