// Risk scoring algorithm for SHIELD

class RiskScorer {
  constructor() {
    this.indicators = [];
  }

  addIndicator(name, weight, detected) {
    this.indicators.push({
      name,
      weight,
      detected,
      score: detected ? weight : 0
    });
  }

  calculateScore() {
    let totalWeight = 0;
    let totalScore = 0;
    
    this.indicators.forEach(indicator => {
      totalWeight += indicator.weight;
      totalScore += indicator.score;
    });
    
    if (totalWeight === 0) return 0;
    return Math.min(Math.round((totalScore / totalWeight) * 100), 100);
  }

  getDetectedIndicators() {
    return this.indicators
      .filter(i => i.detected)
      .map(i => i.name);
  }

  getConfidence() {
    const score = this.calculateScore();
    const detectedCount = this.getDetectedIndicators().length;
    
    if (detectedCount === 0) return 'high';
    if (score < 30) return 'medium';
    if (score < 70) return 'low';
    return 'high';
  }
}

// Export for use in other modules
if (typeof module !== 'undefined') {
  module.exports = { RiskScorer };
}