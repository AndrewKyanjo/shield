const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const puppeteer = require('puppeteer');
const axios = require('axios');
const whois = require('whois');
const dns = require('dns2');
const tldjs = require('tldjs');
const { RateLimiterMemory } = require('rate-limiter-flexible');
const { createClient } = require('redis');

const app = express();
const port = process.env.PORT || 3000;

// Security middleware
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));
app.use(cors());
app.use(express.json());

// Rate limiting
const rateLimiter = new RateLimiterMemory({
  points: 10, // 10 requests
  duration: 60, // per minute
});

// Redis client for caching
let redisClient;
if (process.env.REDIS_URL) {
  redisClient = createClient({ url: process.env.REDIS_URL });
  redisClient.connect();
} else {
  redisClient = createClient();
  redisClient.connect();
}

// Threat intelligence APIs (replace with your own keys)
const THREAT_API_KEYS = {
  GOOGLE_SAFE_BROWSING: process.env.GOOGLE_API_KEY || '',
  VIRUSTOTAL: process.env.VIRUSTOTAL_API_KEY || '',
  IPQUALITYSCORE: process.env.IPQS_API_KEY || ''
};

// Brand list for typosquatting detection
const POPULAR_BRANDS = [
  'google', 'facebook', 'amazon', 'apple', 'microsoft',
  'netflix', 'paypal', 'twitter', 'instagram', 'linkedin',
  'bankofamerica', 'wellsfargo', 'chase', 'citibank',
  'github', 'dropbox', 'adobe', 'spotify', 'yahoo'
];

// High-risk TLDs
const HIGH_RISK_TLDS = [
  '.xyz', '.top', '.loan', '.click', '.link', '.online',
  '.site', '.pw', '.tk', '.ml', '.ga', '.cf', '.gq',
  '.zip', '.mov', '.php', '.html', '.exe', '.download'
];

// Main analysis endpoint
app.post('/api/analyze', async (req, res) => {
  try {
    const { url, sourceUrl } = req.body;
    
    if (!url) {
      return res.status(400).json({ error: 'URL is required' });
    }

    // Rate limiting
    try {
      await rateLimiter.consume(req.ip);
    } catch (rateLimiterRes) {
      return res.status(429).json({ 
        error: 'Too many requests. Please try again later.' 
      });
    }

    // Check cache first
    const cacheKey = `analysis:${Buffer.from(url).toString('base64')}`;
    const cached = await redisClient.get(cacheKey);
    
    if (cached) {
      console.log('Cache hit for:', url);
      return res.json(JSON.parse(cached));
    }

    // Start analysis
    console.log('Analyzing URL:', url);
    
    const analysis = await analyzeUrl(url, sourceUrl);
    
    // Cache results for 30 minutes
    await redisClient.setEx(cacheKey, 1800, JSON.stringify(analysis));
    
    res.json(analysis);
    
  } catch (error) {
    console.error('Analysis error:', error);
    res.status(500).json({ 
      error: 'Analysis failed', 
      details: error.message 
    });
  }
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ 
    status: 'healthy', 
    timestamp: new Date().toISOString(),
    service: 'SHIELD API' 
  });
});

// Clear cache endpoint (protected)
app.post('/api/clear-cache', async (req, res) => {
  const { adminKey } = req.body;
  
  if (adminKey !== process.env.ADMIN_KEY) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  
  await redisClient.flushAll();
  res.json({ message: 'Cache cleared successfully' });
});

// Main analysis function
async function analyzeUrl(url, sourceUrl) {
  const startTime = Date.now();
  
  // Parse URL
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch (error) {
    parsedUrl = new URL('https://' + url);
  }
  
  const domain = parsedUrl.hostname;
  const protocol = parsedUrl.protocol.replace(':', '');
  
  // Run all checks in parallel
  const [
    screenshotData,
    redirectInfo,
    domainAge,
    dnsRecords,
    threatIntel,
    contentAnalysis
  ] = await Promise.all([
    captureScreenshot(parsedUrl.href),
    analyzeRedirects(parsedUrl.href),
    getDomainAge(domain),
    analyzeDNS(domain),
    checkThreatIntelligence(domain, parsedUrl.href),
    analyzePageContent(parsedUrl.href)
  ]);
  
  // Calculate risk score
  const riskAnalysis = calculateRiskScore({
    url: parsedUrl.href,
    domain,
    protocol,
    domainAge,
    dnsRecords,
    threatIntel,
    contentAnalysis,
    redirectInfo,
    sourceUrl
  });
  
  const analysisTime = Date.now() - startTime;
  
  return {
    url: parsedUrl.href,
    finalUrl: redirectInfo.finalUrl || parsedUrl.href,
    verdict: riskAnalysis.verdict,
    riskScore: riskAnalysis.score,
    factors: riskAnalysis.factors,
    screenshot: `data:image/png;base64,${screenshotData}`,
    analysisTime,
    details: {
      domainAge,
      hasHttps: protocol === 'https',
      redirects: redirectInfo.count,
      tld: domain.split('.').pop(),
      ipAddress: dnsRecords.ipv4 || dnsRecords.ipv6,
      domainRegistrar: domainAge.registrar,
      threats: threatIntel.detections
    }
  };
}

// Screenshot capture
async function captureScreenshot(url) {
  let browser;
  try {
    browser = await puppeteer.launch({
      headless: 'new',
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--disable-features=VizDisplayCompositor'
      ],
      executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || undefined
    });
    
    const page = await browser.newPage();
    
    // Set viewport and block unnecessary resources
    await page.setViewport({ width: 1280, height: 800 });
    await page.setRequestInterception(true);
    
    page.on('request', (req) => {
      const resourceType = req.resourceType();
      if (['image', 'font', 'media'].includes(resourceType)) {
        req.abort();
      } else {
        req.continue();
      }
    });
    
    // Navigate with timeout
    await page.goto(url, { 
      waitUntil: 'networkidle0',
      timeout: 10000 
    });
    
    // Wait a bit for page to render
    await page.waitForTimeout(1000);
    
    // Take screenshot
    const screenshot = await page.screenshot({
      encoding: 'base64',
      fullPage: false,
      type: 'png'
    });
    
    await browser.close();
    return screenshot;
    
  } catch (error) {
    console.log('Screenshot capture failed:', error.message);
    // Generate a fallback screenshot
    return generateFallbackScreenshot();
  }
}

// Redirect analysis
async function analyzeRedirects(url) {
  try {
    const response = await axios.head(url, {
      maxRedirects: 10,
      timeout: 5000,
      validateStatus: null
    });
    
    return {
      count: response.request._redirectable._redirectCount || 0,
      finalUrl: response.request.res.responseUrl || url,
      chain: response.request._redirectable._redirects || []
    };
  } catch (error) {
    return { count: 0, finalUrl: url, chain: [] };
  }
}

// Domain age via WHOIS
async function getDomainAge(domain) {
  return new Promise((resolve) => {
    whois.lookup(domain, (err, data) => {
      if (err) {
        resolve({ ageDays: null, registrar: 'Unknown', created: null });
        return;
      }
      
      // Parse WHOIS data for creation date
      const lines = data.split('\n');
      let createdDate = null;
      let registrar = 'Unknown';
      
      for (const line of lines) {
        const lowerLine = line.toLowerCase();
        if (lowerLine.includes('creation date') || lowerLine.includes('created')) {
          const match = line.match(/\d{4}-\d{2}-\d{2}/);
          if (match) createdDate = match[0];
        }
        if (lowerLine.includes('registrar:')) {
          registrar = line.split(':')[1]?.trim() || 'Unknown';
        }
      }
      
      let ageDays = null;
      if (createdDate) {
        const created = new Date(createdDate);
        const now = new Date();
        ageDays = Math.floor((now - created) / (1000 * 60 * 60 * 24));
      }
      
      resolve({ ageDays, registrar, created: createdDate });
    });
  });
}

// DNS analysis
async function analyzeDNS(domain) {
  const dnsClient = new dns({ dns: '8.8.8.8' });
  
  try {
    const [aRecords, mxRecords, txtRecords] = await Promise.all([
      dnsClient.resolveA(domain).catch(() => ({ answers: [] })),
      dnsClient.resolve(domain, 'MX').catch(() => ({ answers: [] })),
      dnsClient.resolve(domain, 'TXT').catch(() => ({ answers: [] }))
    ]);
    
    return {
      ipv4: aRecords.answers[0]?.address,
      mx: mxRecords.answers.map(r => r.exchange),
      txt: txtRecords.answers.map(r => r.data.join('')),
      hasSpf: txtRecords.answers.some(r => 
        r.data.some(d => d.includes('v=spf1'))
      ),
      hasDmarc: txtRecords.answers.some(r => 
        r.data.some(d => d.includes('v=DMARC1'))
      )
    };
  } catch (error) {
    return { ipv4: null, mx: [], txt: [] };
  }
}
// Enhanced FREE threat intelligence using community blocklists
async function checkThreatIntelligence(domain, url) {
  const detections = [];
  
  // 1. Google Safe Browsing (you have this!)
  if (process.env.GOOGLE_API_KEY) {
    try {
      const googleResult = await checkGoogleSafeBrowsing(url);
      if (googleResult) {
        detections.push(...googleResult);
      }
    } catch (error) {
      console.log('Google Safe Browsing check failed:', error.message);
    }
  }
  
  // 2. Check against FREE community blocklists (no API needed)
  const communityChecks = await Promise.all([
    checkFireholBlocklist(domain),
    checkMalwareDomains(domain),
    checkURLhaus(domain),
    checkOpenPhish(url)
  ]);
  
  communityChecks.forEach(result => {
    if (result) detections.push(result);
  });
  
  // 3. Local heuristic checks
  const localChecks = performLocalHeuristicChecks(domain, url);
  detections.push(...localChecks);
  
  return { 
    detections: [...new Set(detections)], // Remove duplicates
    sourcesChecked: 5 
  };
}

// Google Safe Browsing check
async function checkGoogleSafeBrowsing(url) {
  if (!process.env.GOOGLE_API_KEY) return [];
  
  const response = await axios.post(
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${process.env.GOOGLE_API_KEY}`,
    {
      client: { clientId: "shield", clientVersion: "1.0.0" },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }]
      }
    },
    { timeout: 5000 }
  );
  
  if (response.data.matches) {
    return response.data.matches.map(m => `GOOGLE_${m.threatType}`);
  }
  return [];
}

// Check FireHOL IP blocklist (community maintained)
async function checkFireholBlocklist(domain) {
  try {
    const response = await axios.get(
      `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset`,
      { timeout: 3000 }
    );
    
    // Convert domain to IP if needed, or check directly
    const lines = response.data.split('\n');
    if (lines.some(line => !line.startsWith('#') && line.includes(domain))) {
      return 'FIREHOL_BLOCKLIST';
    }
  } catch (error) {
    // Silent fail - it's okay if community lists fail
  }
  return null;
}

// Check MalwareDomains list
async function checkMalwareDomains(domain) {
  try {
    const response = await axios.get(
      `https://mirror1.malwaredomains.com/files/justdomains`,
      { timeout: 3000 }
    );
    
    const domains = response.data.split('\n');
    if (domains.includes(domain)) {
      return 'MALWARE_DOMAINS_LIST';
    }
  } catch (error) {
    // Silent fail
  }
  return null;
}

// Check URLhaus (free, no API key needed)
async function checkURLhaus(domain) {
  try {
    const response = await axios.get(
      `https://urlhaus.abuse.ch/downloads/csv/`,
      { timeout: 3000 }
    );
    
    if (response.data.includes(domain)) {
      return 'URLHAUS_MALICIOUS';
    }
  } catch (error) {
    // Silent fail
  }
  return null;
}

// Check OpenPhish feed
async function checkOpenPhish(url) {
  try {
    const response = await axios.get(
      `https://openphish.com/feed.txt`,
      { timeout: 3000 }
    );
    
    const lines = response.data.split('\n');
    if (lines.some(line => line.includes(url))) {
      return 'OPENPHISH_DETECTED';
    }
  } catch (error) {
    // Silent fail
  }
  return null;
}

// Enhanced local heuristic checks
function performLocalHeuristicChecks(domain, url) {
  const detections = [];
  const urlLower = url.toLowerCase();
  
  // High-risk TLDs
  const highRiskTLDs = ['.xyz', '.top', '.loan', '.click', '.gq', '.cf', '.ml', '.ga', '.tk', '.pw'];
  const tld = '.' + domain.split('.').pop();
  if (highRiskTLDs.includes(tld)) {
    detections.push('HIGH_RISK_TLD');
  }
  
  // IP address in domain
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(domain)) {
    detections.push('IP_ADDRESS_DOMAIN');
  }
  
  // Long subdomains (common in phishing)
  const subdomainCount = domain.split('.').length - 2;
  if (subdomainCount > 3) {
    detections.push('EXCESSIVE_SUBDOMAINS');
  }
  
  // Suspicious keywords in URL
  const phishingKeywords = [
    'login', 'verify', 'secure', 'account', 'update',
    'bank', 'paypal', 'apple', 'microsoft', 'google',
    'password', 'confirm', 'validation', 'authenticate'
  ];
  
  if (phishingKeywords.some(keyword => urlLower.includes(keyword))) {
    detections.push('PHISHING_KEYWORDS');
  }
  
  // Hex/encoded characters
  if (url.match(/%[0-9a-fA-F]{2}/g)?.length > 3) {
    detections.push('ENCODED_CHARACTERS');
  }
  
  // Short URL services (often used in phishing)
  const shorteners = [
    'bit.ly', 'tinyurl.com', 'ow.ly', 'is.gd', 'buff.ly',
    'shorturl.at', 'cutt.ly', 'shorte.st', 'bc.vc', 'adf.ly'
  ];
  
  if (shorteners.some(shortener => domain.includes(shortener))) {
    detections.push('URL_SHORTENER');
  }
  
  return detections;
}

// Page content analysis
async function analyzePageContent(url) {
  let browser;
  try {
    browser = await puppeteer.launch({
      headless: 'new',
      args: ['--no-sandbox', '--disable-setuid-sandbox']
    });
    
    const page = await browser.newPage();
    
    // Block unnecessary resources
    await page.setRequestInterception(true);
    page.on('request', (req) => {
      if (['stylesheet', 'font', 'image'].includes(req.resourceType())) {
        req.abort();
      } else {
        req.continue();
      }
    });
    
    await page.goto(url, { 
      waitUntil: 'domcontentloaded',
      timeout: 8000 
    });
    
    // Extract page information
    const content = await page.evaluate(() => {
      const forms = Array.from(document.querySelectorAll('form'));
      const inputs = Array.from(document.querySelectorAll('input'));
      const scripts = Array.from(document.querySelectorAll('script')).length;
      
      return {
        title: document.title,
        hasLoginForm: forms.some(f => 
          f.querySelector('input[type="password"]') || 
          f.querySelector('input[type="email"]')
        ),
        passwordFields: inputs.filter(i => i.type === 'password').length,
        scriptsCount: scripts,
        urgentText: document.body.innerText.match(
          /(urgent|verify|suspended|locked|immediate|warning)/gi
        )?.length || 0,
        brandNames: Array.from(document.querySelectorAll('*')).filter(el => 
          ['google', 'facebook', 'paypal', 'microsoft', 'apple']
            .some(brand => el.innerText?.toLowerCase().includes(brand))
        ).length
      };
    });
    
    await browser.close();
    return content;
    
  } catch (error) {
    console.log('Content analysis failed:', error.message);
    return {
      title: 'Analysis failed',
      hasLoginForm: false,
      passwordFields: 0,
      scriptsCount: 0,
      urgentText: 0,
      brandNames: 0
    };
  }
}

// Risk scoring algorithm
function calculateRiskScore(data) {
  let score = 0;
  const factors = [];
  
  // Domain age
  if (data.domainAge.ageDays !== null && data.domainAge.ageDays < 30) {
    score += 25;
    factors.push('Domain registered recently (less than 30 days)');
  }
  
  // HTTPS check
  if (data.protocol !== 'https') {
    score += 15;
    factors.push('Connection is not using HTTPS');
  }
  
  // High-risk TLD
  const tld = '.' + data.domain.split('.').pop();
  if (HIGH_RISK_TLDS.includes(tld)) {
    score += 20;
    factors.push(`High-risk top-level domain: ${tld}`);
  }
  
  // IP address in URL
  if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(data.domain)) {
    score += 25;
    factors.push('URL uses IP address instead of domain name');
  }
  
  // Threat intelligence
  if (data.threatIntel.detections.length > 0) {
    score += 40;
    factors.push(`Threat detected: ${data.threatIntel.detections.join(', ')}`);
  }
  
  // Suspicious page content
  if (data.contentAnalysis.hasLoginForm && data.contentAnalysis.brandNames > 0) {
    score += 20;
    factors.push('Page appears to impersonate a brand with login form');
  }
  
  if (data.contentAnalysis.urgentText > 3) {
    score += 15;
    factors.push('Page uses urgent/panic-inducing language');
  }
  
  // Redirect chain
  if (data.redirectInfo.count > 3) {
    score += 15;
    factors.push('Excessive redirects detected');
  }
  
  // Determine verdict
  let verdict;
  if (score < 30) {
    verdict = 'SAFE';
  } else if (score < 70) {
    verdict = 'SUSPICIOUS';
  } else {
    verdict = 'DANGER';
  }
  
  // If no factors but score is high, add generic factor
  if (factors.length === 0 && score > 30) {
    factors.push('Multiple minor risk indicators detected');
  }
  
  if (factors.length === 0) {
    factors.push('No significant risk indicators detected');
  }
  
  return { score: Math.min(score, 100), verdict, factors };
}

// Fallback screenshot generator
function generateFallbackScreenshot() {
  // Create a simple SVG as fallback
  const svg = `<svg width="800" height="600" xmlns="http://www.w3.org/2000/svg">
    <rect width="800" height="600" fill="#f5f5f5"/>
    <rect x="50" y="50" width="700" height="100" fill="#fff" stroke="#ddd" stroke-width="1"/>
    <rect x="50" y="200" width="700" height="350" fill="#fff" stroke="#ddd" stroke-width="1"/>
    <text x="100" y="110" font-family="Arial" font-size="20" fill="#666">SHIELD Security Preview</text>
    <text x="100" y="250" font-family="Arial" font-size="16" fill="#333">Unable to capture live screenshot</text>
    <text x="100" y="280" font-family="Arial" font-size="14" fill="#666">Security analysis still available</text>
  </svg>`;
  
  return Buffer.from(svg).toString('base64');
}

// Start server
app.listen(port, () => {
  console.log(`SHIELD API Server running on port ${port}`);
  console.log(`Health check: http://localhost:${port}/health`);
  console.log(`Analysis endpoint: POST http://localhost:${port}/api/analyze`);
});