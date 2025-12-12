# 🛡️ Phishing URL Guardian

A **Manifest V3 Browser Extension** that uses AI to detect phishing URLs in real-time.

## 📋 Features

- ✅ **Automatic URL Detection** - Captures and analyzes the current tab's URL
- 🤖 **AI-Powered Analysis** - Connects to your backend ML model
- 🎨 **Visual Risk Indicators** - Color-coded risk levels (Green/Orange/Red)
- 🔔 **High-Risk Notifications** - Alerts when probability > 90%
- 💾 **Local Storage** - Caches results for quick access
- ⚙️ **Configurable Settings** - Custom API endpoint configuration
- 🔄 **Re-check Button** - Manually re-analyze URLs
- 📊 **Statistics Tracking** - Monitor detection history

## 🏗️ Architecture

```
┌─────────────────┐
│  Content Script │ ─── Extracts URL & page info
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   Background    │ ─── Calls AI API
│  Service Worker │ ─── Stores results
└────────┬────────┘     └─── Triggers notifications
         │
         ▼
┌─────────────────┐
│   Popup UI      │ ─── Displays results
└─────────────────┘     └─── Color-coded indicators
```

## 📁 File Structure

```
browser_extension/
├── manifest.json           # Extension configuration (Manifest V3)
├── background.js           # Service worker (API calls, storage)
├── content_script.js       # Page content extraction
├── popup.html             # Extension popup interface
├── popup.js               # Popup logic and UI updates
├── options.html           # Settings page
├── options.js             # Settings logic
├── icons/                 # Extension icons
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
└── README.md              # This file
```

## 🚀 Installation

### Step 1: Load Extension in Chrome/Brave

1. Open Chrome/Brave browser
2. Navigate to `chrome://extensions/`
3. Enable **Developer mode** (toggle in top-right)
4. Click **"Load unpacked"**
5. Select the `browser_extension` folder

### Step 2: Configure API Endpoint

1. Click the extension icon in the toolbar
2. Click **⚙️ Settings**
3. Enter your API endpoint (default: `http://localhost:5000/predict`)
4. Click **🧪 Test Connection** to verify
5. Click **💾 Save Settings**

### Step 3: Start Your Backend API

Make sure your phishing detection API is running:

```powershell
cd d:\Phishing_python_project
python phishing_server.py
```

The server should be accessible at `http://localhost:5000`

## 🔌 API Requirements

Your backend must respond to POST requests at `/predict` with this format:

**Request:**
```json
{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "probability": 0.87,
  "label": "phishing",
  "explanation": "Model-based prediction"
}
```

### Response Fields:
- `probability` (float 0-1): Phishing probability
- `label` (string): "phishing" or "legit"
- `explanation` (string, optional): Human-readable explanation

## 🎨 Risk Levels

The extension uses color-coded risk indicators:

| Probability | Risk Level | Color  |
|-------------|-----------|--------|
| < 40%       | Low       | 🟢 Green  |
| 40-75%      | Medium    | 🟠 Orange |
| > 75%       | High      | 🔴 Red    |

## 🔔 Notifications

When a URL has **>90% phishing probability**, the extension automatically shows a browser notification with:
- ⚠️ Warning message
- Phishing percentage
- Truncated URL

## ⚙️ Settings

Access settings by clicking the extension icon → **⚙️ Settings**

**Available Settings:**
- API Endpoint URL
- Enable/disable notifications
- Notification threshold (50-100%)
- Auto-check on page load
- Clear statistics

## 🧪 Testing the Extension

1. **Test with known safe URL:**
   - Visit `https://google.com`
   - Click extension icon
   - Should show low risk (green)

2. **Test with suspicious URL:**
   - Create a test URL in your API
   - Extension should classify correctly

3. **Test connection:**
   - Go to Settings
   - Click **🧪 Test Connection**
   - Should see success message

## 📊 Statistics

Track your protection history:
- **Total Checks**: URLs analyzed
- **Phishing Detected**: Malicious sites blocked
- **Legitimate Sites**: Safe sites visited

View in Settings → Statistics section

## 🛠️ Troubleshooting

### Extension not working?

1. **Check API is running:**
   ```powershell
   curl http://localhost:5000/predict -Method POST -Body '{"url":"test"}' -ContentType "application/json"
   ```

2. **Check extension console:**
   - Right-click extension icon → Inspect popup
   - Check for JavaScript errors

3. **Verify permissions:**
   - Go to `chrome://extensions`
   - Ensure all permissions are granted

4. **Check CORS:**
   - Backend must allow requests from extension
   - Add CORS headers to your Flask/FastAPI server

### No results showing?

- Make sure you're on a valid webpage (not chrome://)
- Check that auto-check is enabled in Settings
- Click **Re-check** button manually

### API connection fails?

- Verify backend is running on correct port
- Check firewall settings
- Ensure API endpoint in Settings is correct
- Try Test Connection in Settings

## 🔒 Privacy & Security

- ✅ All processing done locally and on your API
- ✅ No data sent to third parties
- ✅ Results cached locally using `chrome.storage.local`
- ✅ No tracking or analytics
- ✅ Open source and auditable

## 📝 Development

### Modifying the Extension

1. Edit files in `browser_extension/` folder
2. Go to `chrome://extensions/`
3. Click **↻ Reload** button for your extension
4. Test changes

### Adding Features

Common customizations:
- **Change colors**: Edit CSS in `popup.html`
- **Adjust thresholds**: Modify risk levels in `background.js`
- **Add fields**: Update API request in `background.js`
- **Customize UI**: Edit `popup.html` and `popup.js`

## 🎯 Future Enhancements

Potential improvements you can add:

1. **URL Whitelist/Blacklist**
   - Allow users to whitelist trusted domains
   - Manually blacklist known phishing sites

2. **Historical Dashboard**
   - View all checked URLs
   - Export history as CSV

3. **Multiple API Support**
   - Ensemble of multiple detection models
   - Fallback APIs

4. **Advanced Notifications**
   - Desktop notifications with actions
   - Email alerts for high-risk sites

5. **Real-time Blocking**
   - Automatically block high-risk pages
   - Show warning page before proceeding

6. **Machine Learning Features**
   - Send page HTML for content analysis
   - Extract page screenshots
   - DOM structure analysis

7. **Team/Enterprise Features**
   - Share threat intelligence
   - Central management console
   - Compliance reporting

8. **Browser Sync**
   - Sync settings across devices
   - Cloud-based result caching

## 📄 License

MIT License - Feel free to modify and distribute

## 🤝 Support

For issues or questions:
1. Check Troubleshooting section
2. Review browser console logs
3. Verify API response format
4. Test API independently

---

**Built with ❤️ for security**

Extension Version: 1.0.0  
Manifest Version: 3  
Compatible: Chrome, Brave, Edge (Chromium-based browsers)
