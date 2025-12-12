// Listen for messages from background script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
     if (request.action === 'getPageInfo') {
          const pageInfo = extractPageInfo();
          sendResponse(pageInfo);
     }
     return true;
});

// Extract page information
function extractPageInfo() {
     try {
          const url = window.location.href;

          // Extract HTML snippet (first 1000 chars of body text)
          const bodyText = document.body ? document.body.innerText : '';
          const htmlSnippet = bodyText.substring(0, 1000);

          // Extract meta information
          const title = document.title || '';
          const metaDescription = getMetaContent('description');
          const metaKeywords = getMetaContent('keywords');

          // Count links
          const links = document.querySelectorAll('a');
          const externalLinks = Array.from(links).filter(link => {
               try {
                    const linkHost = new URL(link.href).hostname;
                    const currentHost = window.location.hostname;
                    return linkHost && linkHost !== currentHost;
               } catch {
                    return false;
               }
          });

          // Count forms
          const forms = document.querySelectorAll('form');

          return {
               url: url,
               htmlSnippet: htmlSnippet,
               title: title,
               metaDescription: metaDescription,
               metaKeywords: metaKeywords,
               linkCount: links.length,
               externalLinkCount: externalLinks.length,
               formCount: forms.length,
               hasPasswordField: document.querySelector('input[type="password"]') !== null,
               hasIframe: document.querySelector('iframe') !== null
          };

     } catch (error) {
          console.error('Error extracting page info:', error);
          return {
               url: window.location.href,
               htmlSnippet: '',
               error: error.message
          };
     }
}

// Get meta tag content
function getMetaContent(name) {
     const meta = document.querySelector(`meta[name="${name}"]`);
     return meta ? meta.getAttribute('content') || '' : '';
}

// Notify background script when page loads
function notifyPageLoad() {
     const url = window.location.href;

     // Skip chrome:// and extension pages
     if (url.startsWith('chrome://') || url.startsWith('chrome-extension://')) {
          return;
     }

     // Send page load notification
     chrome.runtime.sendMessage({
          action: 'pageLoaded',
          url: url
     });
}

// Initialize when DOM is ready
if (document.readyState === 'loading') {
     document.addEventListener('DOMContentLoaded', notifyPageLoad);
} else {
     notifyPageLoad();
}

// Monitor URL changes for single-page applications
let lastURL = window.location.href;
const urlCheckInterval = setInterval(() => {
     const currentURL = window.location.href;
     if (currentURL !== lastURL) {
          lastURL = currentURL;
          notifyPageLoad();
     }
}, 1000);

// Cleanup on unload
window.addEventListener('unload', () => {
     clearInterval(urlCheckInterval);
});
