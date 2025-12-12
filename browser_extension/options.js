// Options Script for Phishing URL Guardian

const DEFAULT_API_ENDPOINT = 'http://localhost:5000/predict';

// Initialize when DOM loads
document.addEventListener('DOMContentLoaded', async () => {
     await loadSettings();
     await loadStatistics();
     setupEventListeners();
});

// Setup event listeners
function setupEventListeners() {
     document.getElementById('saveBtn').addEventListener('click', saveSettings);
     document.getElementById('testBtn').addEventListener('click', testConnection);
     document.getElementById('resetBtn').addEventListener('click', resetToDefault);
     document.getElementById('clearStatsBtn').addEventListener('click', clearStatistics);

     // Threshold slider
     const slider = document.getElementById('notificationThreshold');
     slider.addEventListener('input', (e) => {
          document.getElementById('thresholdValue').textContent = e.target.value + '%';
     });
}

// Load settings from storage
async function loadSettings() {
     try {
          const data = await chrome.storage.local.get([
               'apiEndpoint',
               'enableNotifications',
               'notificationThreshold',
               'autoCheck'
          ]);

          // Set values
          document.getElementById('apiEndpoint').value = data.apiEndpoint || DEFAULT_API_ENDPOINT;
          document.getElementById('enableNotifications').checked = data.enableNotifications !== false;
          document.getElementById('notificationThreshold').value = data.notificationThreshold || 90;
          document.getElementById('thresholdValue').textContent = (data.notificationThreshold || 90) + '%';
          document.getElementById('autoCheck').checked = data.autoCheck !== false;

     } catch (error) {
          console.error('Error loading settings:', error);
          showAlert('error', 'Error loading settings: ' + error.message);
     }
}

// Save settings to storage
async function saveSettings() {
     try {
          const apiEndpoint = document.getElementById('apiEndpoint').value.trim();
          const enableNotifications = document.getElementById('enableNotifications').checked;
          const notificationThreshold = parseInt(document.getElementById('notificationThreshold').value);
          const autoCheck = document.getElementById('autoCheck').checked;

          // Validate API endpoint
          if (!apiEndpoint) {
               showAlert('error', 'API endpoint cannot be empty');
               return;
          }

          try {
               new URL(apiEndpoint);
          } catch {
               showAlert('error', 'Invalid API endpoint URL');
               return;
          }

          // Save to storage
          await chrome.storage.local.set({
               apiEndpoint,
               enableNotifications,
               notificationThreshold,
               autoCheck
          });

          showAlert('success', 'Settings saved successfully!');

     } catch (error) {
          console.error('Error saving settings:', error);
          showAlert('error', 'Error saving settings: ' + error.message);
     }
}

// Test API connection
async function testConnection() {
     try {
          const apiEndpoint = document.getElementById('apiEndpoint').value.trim();

          if (!apiEndpoint) {
               showAlert('error', 'Please enter an API endpoint');
               return;
          }

          showAlert('info', 'Testing connection...');

          // Test with a sample URL
          const response = await fetch(apiEndpoint, {
               method: 'POST',
               headers: {
                    'Content-Type': 'application/json'
               },
               body: JSON.stringify({
                    url: 'https://example.com'
               })
          });

          if (response.ok) {
               const data = await response.json();

               if (typeof data.probability !== 'undefined' && data.label) {
                    showAlert('success', '✅ Connection successful! API is responding correctly.');
               } else {
                    showAlert('error', '⚠️ API responded but format is incorrect. Expected: {probability, label, explanation}');
               }
          } else {
               showAlert('error', `❌ API returned error: ${response.status} ${response.statusText}`);
          }

     } catch (error) {
          console.error('Connection test error:', error);
          showAlert('error', '❌ Connection failed: ' + error.message + '. Make sure your API server is running.');
     }
}

// Reset to default settings
async function resetToDefault() {
     if (confirm('Reset all settings to default values?')) {
          document.getElementById('apiEndpoint').value = DEFAULT_API_ENDPOINT;
          document.getElementById('enableNotifications').checked = true;
          document.getElementById('notificationThreshold').value = 90;
          document.getElementById('thresholdValue').textContent = '90%';
          document.getElementById('autoCheck').checked = true;

          await saveSettings();
     }
}

// Load statistics
async function loadStatistics() {
     try {
          const data = await chrome.storage.local.get([
               'totalChecks',
               'phishingDetected',
               'legitSites'
          ]);

          document.getElementById('totalChecks').textContent = data.totalChecks || 0;
          document.getElementById('phishingDetected').textContent = data.phishingDetected || 0;
          document.getElementById('legitSites').textContent = data.legitSites || 0;

     } catch (error) {
          console.error('Error loading statistics:', error);
     }
}

// Clear statistics
async function clearStatistics() {
     if (confirm('Clear all statistics? This cannot be undone.')) {
          try {
               await chrome.storage.local.set({
                    totalChecks: 0,
                    phishingDetected: 0,
                    legitSites: 0
               });

               await loadStatistics();
               showAlert('success', 'Statistics cleared successfully!');

          } catch (error) {
               console.error('Error clearing statistics:', error);
               showAlert('error', 'Error clearing statistics: ' + error.message);
          }
     }
}

// Show alert message
function showAlert(type, message) {
     // Hide all alerts
     document.getElementById('alertSuccess').style.display = 'none';
     document.getElementById('alertError').style.display = 'none';
     document.getElementById('alertInfo').style.display = 'none';

     // Show appropriate alert
     let alertElement;
     switch (type) {
          case 'success':
               alertElement = document.getElementById('alertSuccess');
               alertElement.textContent = message;
               break;
          case 'error':
               alertElement = document.getElementById('alertError');
               alertElement.textContent = message;
               break;
          case 'info':
               alertElement = document.getElementById('alertInfo');
               alertElement.textContent = message;
               break;
     }

     if (alertElement) {
          alertElement.style.display = 'block';

          // Auto-hide after 5 seconds (except errors)
          if (type !== 'error') {
               setTimeout(() => {
                    alertElement.style.display = 'none';
               }, 5000);
          }

          // Scroll to top to show alert
          window.scrollTo({ top: 0, behavior: 'smooth' });
     }
}
