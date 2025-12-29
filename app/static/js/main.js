// Main JavaScript for Threat Detection System

// Utility function for making API calls
async function apiCall(url, method = 'GET', data = null) {
    const options = {
        method: method,
        headers: {
            'Content-Type': 'application/json'
        }
    };
    
    if (data) {
        options.body = JSON.stringify(data);
    }
    
    const response = await fetch(url, options);
    return response.json();
}

// Format threat score with appropriate color
function formatThreatScore(score) {
    let className = 'threat-safe';
    if (score >= 70) className = 'threat-malicious';
    else if (score >= 40) className = 'threat-suspicious';
    
    return `<span class="threat-score ${className}">${score.toFixed(0)}%</span>`;
}

// Show notification
function showNotification(message, type = 'info') {
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type}`;
    alertDiv.textContent = message;
    alertDiv.style.marginTop = '20px';
    document.body.insertBefore(alertDiv, document.body.firstChild);
    
    setTimeout(() => alertDiv.remove(), 5000);
}

// Initialize tooltips if tooltips library is available
document.addEventListener('DOMContentLoaded', function() {
    // Add any global initialization code here
    console.log('Threat Detection System loaded');
});
