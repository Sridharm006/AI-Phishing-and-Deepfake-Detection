"""
URL Threat Analysis Engine
Detects malicious, phishing, and suspicious URLs using pattern analysis
"""

import re
from urllib.parse import urlparse, parse_qs


# ─── Known Malicious Patterns ────────────────────────────────────────────────

MALICIOUS_TLD = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.online']

PHISHING_KEYWORDS_IN_URL = [
    'login', 'signin', 'verify', 'secure', 'account', 'update',
    'confirm', 'banking', 'paypal', 'amazon', 'apple', 'microsoft',
    'google', 'facebook', 'netflix', 'ebay', 'support', 'helpdesk',
    'password', 'credential', 'wallet', 'auth', 'validate'
]

TRUSTED_DOMAINS = {
    'google.com', 'gmail.com', 'youtube.com', 'microsoft.com',
    'apple.com', 'amazon.com', 'facebook.com', 'twitter.com',
    'instagram.com', 'linkedin.com', 'github.com', 'wikipedia.org',
    'stackoverflow.com', 'reddit.com', 'netflix.com', 'paypal.com',
    'ebay.com', 'yahoo.com', 'bing.com', 'live.com', 'outlook.com'
}

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'short.io',
    'rebrand.ly', 'cutt.ly', 'buff.ly', 'soo.gd', 'is.gd'
}

BRAND_TYPOSQUATS = {
    'paypa1.com': 'paypal.com', 'g00gle.com': 'google.com',
    'amaz0n.com': 'amazon.com', 'micros0ft.com': 'microsoft.com',
    'app1e.com': 'apple.com', 'faceb00k.com': 'facebook.com',
    'netf1ix.com': 'netflix.com', 'arnazon.com': 'amazon.com',
    'rniicrosoft.com': 'microsoft.com', 'paypa1-secure.com': 'paypal.com',
    'amazon-support.net': 'amazon.com', 'apple-id-verify.com': 'apple.com'
}


def extract_domain(url):
    """Extract root domain from URL"""
    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        hostname = parsed.netloc.lower()
        # Remove port
        hostname = hostname.split(':')[0]
        # Remove www
        if hostname.startswith('www.'):
            hostname = hostname[4:]
        return hostname
    except:
        return url.lower()


def get_root_domain(domain):
    """Get root domain (e.g., sub.example.com -> example.com)"""
    parts = domain.split('.')
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return domain


def analyze_url(url):
    """
    Comprehensive URL threat analysis.
    Returns threat report with risk level, score, and detailed findings.
    """
    score = 0
    findings = []
    indicators = []

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
        full_domain = parsed.netloc.lower().split(':')[0]
        root_domain = get_root_domain(full_domain.lstrip('www.'))
        path = parsed.path.lower()
        query = parsed.query.lower()
        url_lower = url.lower()
    except Exception as e:
        return {
            'risk_level': 'UNKNOWN',
            'risk_color': 'medium',
            'verdict': 'Could not parse URL',
            'score': 0,
            'findings': [f'URL parsing error: {str(e)}'],
            'indicators': [],
            'analysis_type': 'URL Threat Analysis',
            'recommendation': 'Verify URL manually before visiting.'
        }

    # ─── HTTPS Check ─────────────────────────────────────────────────────
    if not url.startswith('https://'):
        score += 2
        findings.append('⚠️ No HTTPS: Connection is not encrypted')
        indicators.append('No SSL/TLS')

    # ─── IP Address URL ───────────────────────────────────────────────────
    if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', full_domain):
        score += 8
        findings.append('🔴 IP address used instead of domain name — major red flag')
        indicators.append('IP-Based URL')

    # ─── Trusted Domain Check ─────────────────────────────────────────────
    if root_domain in TRUSTED_DOMAINS:
        score -= 3
        findings.append(f'✅ Domain "{root_domain}" is a known trusted domain')
    
    # ─── URL Shortener ────────────────────────────────────────────────────
    if root_domain in URL_SHORTENERS:
        score += 3
        findings.append(f'⚡ URL shortener detected ({root_domain}): True destination is hidden')
        indicators.append('URL Shortener')

    # ─── Typosquatting ────────────────────────────────────────────────────
    for fake, real in BRAND_TYPOSQUATS.items():
        if fake in url_lower:
            score += 10
            findings.append(f'🎭 TYPOSQUATTING: "{fake}" is impersonating "{real}"')
            indicators.append('Typosquatting')
            break

    # ─── Brand Name in Subdomain ─────────────────────────────────────────
    trusted_brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google',
                      'facebook', 'netflix', 'ebay', 'bank', 'irs']
    subdomain_part = full_domain.replace(root_domain, '').rstrip('.')
    for brand in trusted_brands:
        if brand in subdomain_part and brand not in root_domain:
            score += 7
            findings.append(f'🎭 Brand impersonation: "{brand}" in subdomain but domain is "{root_domain}"')
            indicators.append('Brand Impersonation')
            break

    # ─── Phishing Keywords in URL ─────────────────────────────────────────
    phish_hits = [kw for kw in PHISHING_KEYWORDS_IN_URL if kw in path or kw in query]
    if phish_hits:
        score += len(phish_hits) * 1.5
        findings.append(f'🎣 Phishing keywords in URL path: {", ".join(phish_hits[:4])}')
        indicators.append('Phishing Keywords')

    # ─── Suspicious TLD ───────────────────────────────────────────────────
    for tld in MALICIOUS_TLD:
        if full_domain.endswith(tld):
            score += 4
            findings.append(f'⚠️ High-risk TLD: "{tld}" commonly used in malicious domains')
            indicators.append('Suspicious TLD')
            break

    # ─── URL Length ───────────────────────────────────────────────────────
    if len(url) > 150:
        score += 3
        findings.append(f'📏 Unusually long URL ({len(url)} chars): May be obfuscating destination')
        indicators.append('Obfuscated URL')
    elif len(url) > 100:
        score += 1
        findings.append(f'📏 Long URL ({len(url)} chars)')

    # ─── @ Symbol in URL ─────────────────────────────────────────────────
    if '@' in url:
        score += 5
        findings.append('🔀 URL contains "@" symbol: Browser ignores everything before it (redirect trick)')
        indicators.append('URL Redirect Trick')

    # ─── Multiple Subdomains ─────────────────────────────────────────────
    subdomain_count = full_domain.count('.')
    if subdomain_count > 3:
        score += 3
        findings.append(f'🌐 Too many subdomains ({subdomain_count}): Often used to trick users')
        indicators.append('Excessive Subdomains')

    # ─── Double Slashes or Encoded Characters ─────────────────────────────
    if '//' in path or '%' in path:
        score += 2
        findings.append('🔡 URL path contains encoded/obfuscated characters')
        indicators.append('URL Obfuscation')

    # ─── Risk Calculation ─────────────────────────────────────────────────
    score = max(0, min(100, score))

    if score >= 20:
        risk_level = 'CRITICAL'
        verdict = 'MALICIOUS URL — DO NOT VISIT'
        risk_color = 'critical'
    elif score >= 12:
        risk_level = 'HIGH'
        verdict = 'LIKELY PHISHING URL'
        risk_color = 'high'
    elif score >= 6:
        risk_level = 'MEDIUM'
        verdict = 'SUSPICIOUS URL'
        risk_color = 'medium'
    elif score >= 2:
        risk_level = 'LOW'
        verdict = 'SLIGHTLY SUSPICIOUS'
        risk_color = 'low'
    else:
        risk_level = 'SAFE'
        verdict = 'URL APPEARS SAFE'
        risk_color = 'safe'

    confidence = min(97, 50 + score * 2.5)

    return {
        'risk_level': risk_level,
        'risk_color': risk_color,
        'verdict': verdict,
        'score': round(score, 1),
        'confidence': round(confidence, 1),
        'findings': findings if findings else ['No significant threats detected in this URL.'],
        'indicators': list(set(indicators)),
        'domain_analyzed': root_domain,
        'analysis_type': 'URL Threat Analysis',
        'recommendation': get_url_recommendation(risk_level)
    }


def get_url_recommendation(risk_level):
    recommendations = {
        'CRITICAL': 'DO NOT visit this URL. It is highly likely to be malicious or phishing.',
        'HIGH': 'Avoid this URL. Report it to your security team or browser\'s safe browsing.',
        'MEDIUM': 'Do not visit without verifying the true source through official channels.',
        'LOW': 'Proceed with caution. Verify domain before entering any information.',
        'SAFE': 'URL appears safe, but always verify sensitive actions through official sites.'
    }
    return recommendations.get(risk_level, 'Exercise caution.')
