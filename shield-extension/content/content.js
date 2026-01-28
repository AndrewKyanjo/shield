// Content script for enhanced link detection

console.log('SHIELD content script loaded');

// Add SHIELD indicator to links on hover
document.addEventListener('mouseover', (e) => {
  const link = e.target.closest('a');
  if (link && link.href && !link.hasAttribute('data-shield-processed')) {
    processLink(link);
  }
});

function processLink(link) {
  link.setAttribute('data-shield-processed', 'true');
  
  // Add subtle hover effect
  link.addEventListener('mouseenter', () => {
    link.style.transition = 'all 0.3s ease';
    link.style.boxShadow = '0 2px 8px rgba(102, 126, 234, 0.2)';
  });
  
  link.addEventListener('mouseleave', () => {
    link.style.boxShadow = '';
  });
}

// Listen for messages from background script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.type === 'GET_PAGE_CONTEXT') {
    const context = {
      url: window.location.href,
      title: document.title,
      links: Array.from(document.querySelectorAll('a')).map(a => ({
        href: a.href,
        text: a.textContent,
        hostname: new URL(a.href).hostname
      })).slice(0, 10) // Limit to first 10 links
    };
    sendResponse(context);
  }
  return true;
});