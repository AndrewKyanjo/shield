// URL analysis utilities

class URLAnalyzer {
  static parseURL(url) {
    try {
      return new URL(url);
    } catch {
      return null;
    }
  }

  static getDomainInfo(url) {
    const parsed = this.parseURL(url);
    if (!parsed) return null;
    
    const hostname = parsed.hostname;
    const parts = hostname.split('.');
    const tld = parts.length > 1 ? '.' + parts.pop() : '';
    const domain = parts.pop() || '';
    
    return {
      hostname,
      domain,
      tld,
      subdomain: parts.join('.'),
      protocol: parsed.protocol.replace(':', ''),
      path: parsed.pathname,
      query: parsed.search,
      hash: parsed.hash
    };
  }

  static isHighRiskTLD(tld) {
    const riskyTLDs = [
      '.xyz', '.top', '.loan', '.click', '.link', '.online',
      '.site', '.pw', '.tk', '.ml', '.ga', '.cf', '.gq',
      '.zip', '.mov', '.php', '.html'
    ];
    return riskyTLDs.includes(tld.toLowerCase());
  }

  static isIPAddress(hostname) {
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    const ipv6Regex = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
    return ipv4Regex.test(hostname) || ipv6Regex.test(hostname);
  }

  static calculateEntropy(str) {
    const len = str.length;
    const freq = {};
    
    for (let char of str) {
      freq[char] = (freq[char] || 0) + 1;
    }
    
    let entropy = 0;
    for (let char in freq) {
      const p = freq[char] / len;
      entropy -= p * Math.log2(p);
    }
    
    return entropy;
  }

  static detectTyposquatting(domain, brandList) {
    const domainLower = domain.toLowerCase();
    const levenshtein = (a, b) => {
      if (a.length === 0) return b.length;
      if (b.length === 0) return a.length;
      
      const matrix = [];
      for (let i = 0; i <= b.length; i++) matrix[i] = [i];
      for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
      
      for (let i = 1; i <= b.length; i++) {
        for (let j = 1; j <= a.length; j++) {
          const cost = a[j - 1] === b[i - 1] ? 0 : 1;
          matrix[i][j] = Math.min(
            matrix[i - 1][j] + 1,
            matrix[i][j - 1] + 1,
            matrix[i - 1][j - 1] + cost
          );
        }
      }
      return matrix[b.length][a.length];
    };
    
    for (const brand of brandList) {
      if (levenshtein(domainLower, brand.toLowerCase()) <= 2) {
        return {
          detected: true,
          brand,
          distance: levenshtein(domainLower, brand.toLowerCase())
        };
      }
    }
    
    return { detected: false };
  }

  static extractKeywords(url) {
    const commonPhishingWords = [
      'login', 'verify', 'secure', 'account', 'update',
      'confirm', 'validate', 'authenticate', 'password',
      'banking', 'paypal', 'microsoft', 'apple', 'google',
      'amazon', 'facebook', 'netflix', 'instagram'
    ];
    
    const urlLower = url.toLowerCase();
    const found = commonPhishingWords.filter(word => 
      urlLower.includes(word)
    );
    
    return found;
  }
}

// Export for use in other modules
if (typeof module !== 'undefined') {
  module.exports = { URLAnalyzer };
}