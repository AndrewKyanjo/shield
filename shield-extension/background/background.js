// Background service worker for SHIELD extension

let cachedResults = new Map();
const CACHE_DURATION = 30 * 60 * 1000; // 30 minutes

// Initialize context menu
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "shield-preview",
    title: "Preview in SHIELD",
    contexts: ["link"]
  });
  
  // Clear old cache
  setInterval(() => {
    const now = Date.now();
    for (const [key, value] of cachedResults.entries()) {
      if (now - value.timestamp > CACHE_DURATION) {
        cachedResults.delete(key);
      }
    }
  }, 60000);
});

// Handle context menu clicks
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === "shield-preview") {
    const sourceUrl = info.pageUrl;
    const targetUrl = info.linkUrl;
    
    // Store URLs for popup
    await chrome.storage.local.set({
      currentScan: {
        sourceUrl,
        targetUrl,
        timestamp: Date.now()
      }
    });
    
    // Open popup
    chrome.action.openPopup();
  }
});

// Handle messages from popup and content scripts
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.type === "ANALYZE_URL") {
    analyzeUrl(request.url, request.sourceUrl)
      .then(result => sendResponse(result))
      .catch(error => sendResponse({ error: error.message }));
    return true; // Keep message channel open for async
  }
  
  if (request.type === "GET_CACHED_RESULT") {
    const cached = cachedResults.get(request.url);
    sendResponse(cached ? cached.data : null);
  }
});

// Main URL analysis function
async function analyzeUrl(url, sourceUrl) {
  const cacheKey = `${url}-${sourceUrl}`;
  const cached = cachedResults.get(cacheKey);
  
  if (cached && (Date.now() - cached.timestamp) < CACHE_DURATION) {
    console.log("Returning cached result for:", url);
    return cached.data;
  }
  
  try {
    // In production, this would call your backend API
    // For demo, we'll simulate analysis
    const analysis = await simulateAnalysis(url, sourceUrl);
    
    cachedResults.set(cacheKey, {
      data: analysis,
      timestamp: Date.now()
    });
    
    return analysis;
  } catch (error) {
    console.error("Analysis failed:", error);
    return {
      verdict: "ERROR",
      score: 0,
      factors: [],
      screenshot: null,
      error: error.message
    };
  }
}

// Simulated analysis (replace with actual API call)
// Replace the simulateAnalysis function with:
async function analyzeUrl(url, sourceUrl) {
  const cacheKey = `${url}-${sourceUrl}`;
  const cached = cachedResults.get(cacheKey);
  
  if (cached && (Date.now() - cached.timestamp) < CACHE_DURATION) {
    console.log("Returning cached result for:", url);
    return cached.data;
  }
  
  try {
    // Replace with your actual backend URL
    const BACKEND_URL = 'http://localhost:3000'; // or your deployed URL
    
    const response = await fetch(`${BACKEND_URL}/api/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url, sourceUrl })
    });
    
    if (!response.ok) {
      throw new Error(`Backend error: ${response.status}`);
    }
    
    const analysis = await response.json();
    
    cachedResults.set(cacheKey, {
      data: analysis,
      timestamp: Date.now()
    });
    
    return analysis;
  } catch (error) {
    console.error("Analysis failed:", error);
    
    // Fallback to mock analysis if backend is down
    return await simulateAnalysis(url, sourceUrl);
  }
}
function calculateMockRiskScore(url) {
  let score = 0;
  
  // High-risk TLDs
  const riskyTLDs = ['.xyz', '.zip', '.click', '.top', '.tk', '.ml'];
  if (riskyTLDs.some(tld => url.includes(tld))) score += 30;
  
  // IP address
  if (/https?:\/\/(\d{1,3}\.){3}\d{1,3}/.test(url)) score += 25;
  
  // Long URL
  if (url.length > 100) score += 10;
  
  // Contains suspicious words
  const suspiciousWords = ['login', 'secure', 'verify', 'account', 'update'];
  if (suspiciousWords.some(word => url.toLowerCase().includes(word))) score += 15;
  
  // Random entropy
  if (url.match(/[0-9]{5,}/)) score += 10;
  
  return Math.min(score, 100);
}

function getVerdict(score) {
  if (score < 30) return "SAFE";
  if (score < 70) return "SUSPICIOUS";
  return "DANGER";
}

function generateMockFactors(url, sourceUrl, score) {
  const factors = [];
  
  if (score > 20) factors.push("URL contains suspicious patterns");
  if (score > 30) factors.push("Domain appears to be newly registered");
  if (score > 40) factors.push("Source and target domains mismatch");
  if (score > 50) factors.push("Contains potential phishing indicators");
  if (score > 60) factors.push("High-risk top-level domain detected");
  if (score > 70) factors.push("Multiple security red flags detected");
  
  return factors;
}

function generateMockScreenshot() {
  return `<svg width="800" height="600" xmlns="http://www.w3.org/2000/svg">
    <rect width="800" height="600" fill="#f0f0f0"/>
    <rect x="50" y="50" width="700" height="100" fill="#ffffff" stroke="#ccc"/>
    <rect x="50" y="200" width="700" height="300" fill="#ffffff" stroke="#ccc"/>
    <text x="100" y="120" font-family="Arial" font-size="24">Example Website Preview</text>
    <rect x="100" y="250" width="200" height="40" fill="#4a90e2"/>
    <text x="150" y="275" font-family="Arial" fill="white">Login</text>
    <rect x="350" y="250" width="200" height="40" fill="#f5f5f5"/>
    <text x="400" y="275" font-family="Arial">Sign Up</text>
  </svg>`;
}