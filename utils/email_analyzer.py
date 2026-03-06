"""
Email Phishing Detection Engine
Uses rule-based + ML-inspired scoring to detect phishing emails
"""

import re
from collections import Counter

# ─── Phishing Indicators ────────────────────────────────────────────────────

URGENT_KEYWORDS = [
    'urgent', 'immediately', 'act now', 'limited time', 'expires today',
    'your account will be suspended', 'verify now', 'confirm immediately',
    'last chance', 'final notice', 'action required', 'important notice',
    'security alert', 'suspicious activity', 'unauthorized access'
]

FINANCIAL_KEYWORDS = [
    'prize', 'winner', 'lottery', 'reward', 'claim', 'inheritance',
    'million dollars', 'free gift', 'congratulations', 'selected',
    'investment opportunity', 'guaranteed return', 'wire transfer',
    'bitcoin', 'cryptocurrency', 'wallet', 'transfer funds'
]

CREDENTIAL_KEYWORDS = [
    'password', 'username', 'login', 'sign in', 'verify your account',
    'update your information', 'confirm your details', 'click here to verify',
    'enter your credentials', 'reset your password', 'account verification'
]

THREAT_KEYWORDS = [
    'suspended', 'terminated', 'deleted', 'banned', 'blocked',
    'illegal activity', 'legal action', 'law enforcement', 'arrested',
    'police', 'court', 'lawsuit', 'investigation', 'fraud detected'
]

SUSPICIOUS_SENDERS = [
    'noreply@', 'no-reply@', 'security@', 'admin@', 'support@',
    'helpdesk@', 'accounts@', 'billing@', 'update@', 'verify@'
]

TRUSTED_DOMAINS = [
    'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com',
    'microsoft.com', 'apple.com', 'amazon.com', 'google.com'
]


def extract_urls(text):
    """Extract all URLs from text"""
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    return re.findall(url_pattern, text, re.IGNORECASE)


def check_url_suspicious(url):
    """Check if a URL looks suspicious"""
    suspicious_signs = 0
    reasons = []

    # IP-based URL
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        suspicious_signs += 3
        reasons.append('IP-based URL instead of domain name')

    # Excessive subdomains
    try:
        domain_part = url.split('/')[2]
        subdomain_count = domain_part.count('.')
        if subdomain_count > 3:
            suspicious_signs += 2
            reasons.append(f'Excessive subdomains ({subdomain_count})')
    except:
        pass

    # URL contains @ symbol
    if '@' in url:
        suspicious_signs += 2
        reasons.append('URL contains @ symbol (redirect trick)')

    # Misspelled trusted brands
    brand_misspellings = {
        'paypa1': 'paypal', 'g00gle': 'google', 'amaz0n': 'amazon',
        'micros0ft': 'microsoft', 'app1e': 'apple', 'faceb00k': 'facebook',
        'netf1ix': 'netflix', 'arnazon': 'amazon'
    }
    url_lower = url.lower()
    for fake, real in brand_misspellings.items():
        if fake in url_lower:
            suspicious_signs += 4
            reasons.append(f'Misspelled brand name: "{fake}" looks like "{real}"')

    # Long URL
    if len(url) > 100:
        suspicious_signs += 1
        reasons.append('Unusually long URL')

    # URL shorteners
    shorteners = ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'ow.ly', 'short.io']
    if any(s in url_lower for s in shorteners):
        suspicious_signs += 1
        reasons.append('URL shortener detected (hides true destination)')

    return suspicious_signs, reasons


def analyze_email(body, subject='', sender=''):
    """
    Main email phishing analysis function.
    Returns detailed threat report.
    """
    score = 0
    findings = []
    indicators = []

    full_text = f"{subject} {body}".lower()

    # ─── Sender Analysis ─────────────────────────────────────────────────
    if sender:
        sender_lower = sender.lower()

        # Check for spoofed display name vs actual email
        if '<' in sender and '>' in sender:
            display_name = sender[:sender.index('<')].strip().lower()
            actual_email = sender[sender.index('<')+1:sender.index('>')].lower()
            actual_domain = actual_email.split('@')[-1] if '@' in actual_email else ''

            # Display name mentions a trusted brand but domain doesn't match
            trusted_brands = ['paypal', 'apple', 'google', 'amazon', 'microsoft',
                               'facebook', 'netflix', 'bank', 'irs', 'fedex', 'ups']
            for brand in trusted_brands:
                if brand in display_name and brand not in actual_domain:
                    score += 5
                    findings.append(f'⚠️ Sender spoofing: Display name contains "{brand}" but email domain is "{actual_domain}"')
                    indicators.append('Sender Spoofing')

        # Check domain against known suspicious patterns
        if re.search(r'\d{5,}', sender):
            score += 2
            findings.append('Sender email contains unusual number sequence')

    # ─── Keyword Scanning ────────────────────────────────────────────────
    urgent_hits = [kw for kw in URGENT_KEYWORDS if kw in full_text]
    if urgent_hits:
        score += len(urgent_hits) * 1.5
        findings.append(f'🚨 Urgency manipulation: {", ".join(urgent_hits[:3])}')
        indicators.append('Urgency Tactics')

    financial_hits = [kw for kw in FINANCIAL_KEYWORDS if kw in full_text]
    if financial_hits:
        score += len(financial_hits) * 2
        findings.append(f'💰 Financial lure detected: {", ".join(financial_hits[:3])}')
        indicators.append('Financial Lure')

    cred_hits = [kw for kw in CREDENTIAL_KEYWORDS if kw in full_text]
    if cred_hits:
        score += len(cred_hits) * 2
        findings.append(f'🔑 Credential harvesting phrases: {", ".join(cred_hits[:3])}')
        indicators.append('Credential Harvesting')

    threat_hits = [kw for kw in THREAT_KEYWORDS if kw in full_text]
    if threat_hits:
        score += len(threat_hits) * 1.5
        findings.append(f'⚡ Fear/threat tactics: {", ".join(threat_hits[:3])}')
        indicators.append('Fear Tactics')

    # ─── URL Analysis ────────────────────────────────────────────────────
    urls = extract_urls(body)
    for url in urls:
        url_score, url_reasons = check_url_suspicious(url)
        if url_score > 0:
            score += url_score
            for reason in url_reasons:
                findings.append(f'🔗 Suspicious URL [{url[:40]}...]: {reason}')
            if url_score >= 3:
                indicators.append('Malicious URL')

    # Many URLs = suspicious
    if len(urls) > 5:
        score += 2
        findings.append(f'Multiple embedded URLs ({len(urls)} found)')

    # ─── Content Patterns ────────────────────────────────────────────────

    # Asks to click a link to verify
    if re.search(r'click\s+(here|this|the link|below)', full_text):
        score += 2
        findings.append('📌 Prompts user to "click here" (common phishing tactic)')
        indicators.append('Click Bait')

    # Requests personal info
    personal_info_patterns = [
        r'social security', r'ssn', r'credit card', r'card number',
        r'date of birth', r'mother\'s maiden', r'pin number', r'cvv'
    ]
    for pattern in personal_info_patterns:
        if re.search(pattern, full_text):
            score += 4
            findings.append(f'🆔 Requests sensitive personal information: "{pattern}"')
            indicators.append('Personal Info Request')
            break

    # Poor grammar/spelling indicators (simplified check)
    typo_patterns = [r'kindly\s+do\s+the\s+needful', r'revert\s+back', r'do\s+the\s+needful']
    for p in typo_patterns:
        if re.search(p, full_text):
            score += 1
            findings.append('📝 Unusual phrasing patterns detected')
            break

    # Generic greeting
    if re.search(r'dear\s+(customer|user|account holder|valued member|sir|madam)', full_text):
        score += 1
        findings.append('👤 Generic greeting (not personalized)')

    # ─── Risk Level Calculation ──────────────────────────────────────────
    score = min(score, 100)  # Cap at 100

    if score >= 20:
        risk_level = 'CRITICAL'
        verdict = 'PHISHING EMAIL DETECTED'
        risk_color = 'critical'
    elif score >= 12:
        risk_level = 'HIGH'
        verdict = 'LIKELY PHISHING'
        risk_color = 'high'
    elif score >= 6:
        risk_level = 'MEDIUM'
        verdict = 'SUSPICIOUS EMAIL'
        risk_color = 'medium'
    elif score >= 2:
        risk_level = 'LOW'
        verdict = 'SLIGHTLY SUSPICIOUS'
        risk_color = 'low'
    else:
        risk_level = 'SAFE'
        verdict = 'EMAIL APPEARS SAFE'
        risk_color = 'safe'

    confidence = min(95, 50 + score * 2)

    return {
        'risk_level': risk_level,
        'risk_color': risk_color,
        'verdict': verdict,
        'score': round(score, 1),
        'confidence': confidence,
        'findings': findings if findings else ['No significant threats detected.'],
        'indicators': list(set(indicators)),
        'urls_found': len(urls),
        'analysis_type': 'Email Phishing Analysis',
        'recommendation': get_recommendation(risk_level)
    }


def get_recommendation(risk_level):
    recommendations = {
        'CRITICAL': 'Do NOT click any links or reply. Report this email as phishing immediately and delete it.',
        'HIGH': 'Treat as phishing. Do not click links or provide any information. Report and delete.',
        'MEDIUM': 'Exercise caution. Verify sender through official channels before taking any action.',
        'LOW': 'Be cautious. Double-check the sender and do not provide sensitive information.',
        'SAFE': 'Email appears legitimate, but always stay vigilant about unexpected requests.'
    }
    return recommendations.get(risk_level, 'Exercise caution.')
