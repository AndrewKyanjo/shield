const urlInput = document.getElementById('url-input');
const analyzeBtn = document.getElementById('analyze-btn');

document.addEventListener('DOMContentLoaded', async () => {
    const loadingEl = document.getElementById('loading');
    const resultsEl = document.getElementById('results');
    const errorEl = document.getElementById('error');
    const loadingUrlEl = document.getElementById('loading-url');
    const verdictBadgeEl = document.getElementById('verdict-badge');
    const verdictTextEl = document.getElementById('verdict-text');
    const screenshotEl = document.getElementById('screenshot');
    const finalUrlEl = document.getElementById('final-url');
    const riskScoreValueEl = document.getElementById('risk-score-value');
    const scoreFillEl = document.getElementById('score-fill');
    const factorsListEl = document.getElementById('factors-list');
    const redirectsCountEl = document.getElementById('redirects-count');
    const domainAgeEl = document.getElementById('domain-age');
    const httpsStatusEl = document.getElementById('https-status');
    const visitBtn = document.getElementById('visit-btn');
    const cancelBtn = document.getElementById('cancel-btn');
    const retryBtn = document.getElementById('retry-btn');
    let currentAnalysis = null;
    // Focus on input when popup opens
    urlInput.focus();

    // Handle paste events
    urlInput.addEventListener('paste', (e) => {
        setTimeout(() => {
            validateAndAnalyze();
        }, 100);
    });

    // Handle analyze button click
    analyzeBtn.addEventListener('click', () => {
        validateAndAnalyze();
    });

    // Handle Enter key
    urlInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            validateAndAnalyze();
        }
    });

    // Auto-paste from clipboard on open
    autoPasteFromClipboard();
});

// New functions for paste functionality
function autoPasteFromClipboard() {
    navigator.clipboard.readText()
        .then(text => {
            if (isValidUrl(text)) {
                urlInput.value = text;
                showPasteIndicator('Link pasted from clipboard');
            }
        })
        .catch(err => {
            console.log('Clipboard access not available:', err);
        });
}

function validateAndAnalyze() {
    const url = urlInput.value.trim();

    if (!url) {
        showError('Please enter a URL to analyze');
        return;
    }

    if (!isValidUrl(url)) {
        showError('Please enter a valid URL (include http:// or https://)');
        return;
    }

    // Store for analysis
    chrome.storage.local.set({
        currentScan: {
            sourceUrl: 'manual_paste',
            targetUrl: normalizeUrl(url),
            timestamp: Date.now()
        }
    });

    // Show loading and analyze
    showLoadingForUrl(url);
    analyzeLink(normalizeUrl(url), 'manual_paste');
}

function showLoadingForUrl(url) {
    loadingEl.classList.remove('hidden');
    resultsEl.classList.add('hidden');
    errorEl.classList.add('hidden');
    loadingUrlEl.textContent = url;
}

function showPasteIndicator(message) {
    const indicator = document.createElement('div');
    indicator.className = 'paste-indicator';
    indicator.textContent = message;
    document.body.appendChild(indicator);

    setTimeout(() => {
        indicator.remove();
    }, 2000);
}

function isValidUrl(string) {
    try {
        const url = new URL(string);
        return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (_) {
        return false;
    }
}

function normalizeUrl(url) {
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
        return 'https://' + url;
    }
    return url;
}

// Load current scan from storage
const { currentScan } = await chrome.storage.local.get('currentScan');

if (!currentScan) {
    showError('No link selected. Right-click on a link and select "Preview in SHIELD"');
    return;
}

loadingUrlEl.textContent = currentScan.targetUrl;
analyzeLink(currentScan.targetUrl, currentScan.sourceUrl);

// Event Listeners
visitBtn.addEventListener('click', () => {
    if (currentAnalysis && currentAnalysis.url) {
        chrome.tabs.create({ url: currentAnalysis.url });
    }
});

cancelBtn.addEventListener('click', () => {
    window.close();
});

retryBtn.addEventListener('click', () => {
    errorEl.classList.add('hidden');
    loadingEl.classList.remove('hidden');
    analyzeLink(currentScan.targetUrl, currentScan.sourceUrl);
});

async function analyzeLink(url, sourceUrl) {
    try {
        const response = await chrome.runtime.sendMessage({
            type: 'ANALYZE_URL',
            url,
            sourceUrl
        });

        if (response.error) {
            throw new Error(response.error);
        }

        currentAnalysis = response;
        displayResults(response);
    } catch (error) {
        console.error('Analysis error:', error);
        showError(`Analysis failed: ${error.message}`);
    }
}

function displayResults(data) {
    loadingEl.classList.add('hidden');
    resultsEl.classList.remove('hidden');

    // Set verdict
    verdictTextEl.textContent = data.verdict;
    verdictBadgeEl.className = 'verdict-badge ' + data.verdict.toLowerCase();

    // Set screenshot
    if (data.screenshot) {
        screenshotEl.src = data.screenshot;
    }

    // Set URL
    finalUrlEl.textContent = data.finalUrl || data.url;

    // Set risk score
    riskScoreValueEl.textContent = data.riskScore;

    // Animate score bar
    setTimeout(() => {
        scoreFillEl.style.width = `${data.riskScore}%`;
        scoreFillEl.style.background = getScoreColor(data.riskScore);
    }, 100);

    // Set factors
    factorsListEl.innerHTML = '';
    if (data.factors && data.factors.length > 0) {
        data.factors.forEach(factor => {
            const li = document.createElement('li');
            li.textContent = factor;
            factorsListEl.appendChild(li);
        });
    } else {
        const li = document.createElement('li');
        li.textContent = 'No significant risk indicators detected';
        li.style.color = '#4CAF50';
        factorsListEl.appendChild(li);
    }

    // Set details
    redirectsCountEl.textContent = data.redirects || 0;
    domainAgeEl.textContent = data.domainAge ? `${data.domainAge} days` : 'N/A';
    httpsStatusEl.textContent = data.hasHttps ? 'Yes ✓' : 'No ✗';
    httpsStatusEl.style.color = data.hasHttps ? '#4CAF50' : '#F44336';
}

function showError(message) {
    loadingEl.classList.add('hidden');
    errorEl.classList.remove('hidden');
    document.getElementById('error-message').textContent = message;
}

function getScoreColor(score) {
    if (score < 30) return '#4CAF50';
    if (score < 70) return '#FFC107';
    return '#F44336';
}
