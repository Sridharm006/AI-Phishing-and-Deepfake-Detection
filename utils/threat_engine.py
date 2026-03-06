"""
General Threat Intelligence Engine
Analyzes any text content for cybersecurity threats
"""

import re


class ThreatEngine:
    """
    General-purpose threat detection engine.
    Scans text for social engineering, malware indicators, and threat patterns.
    """

    SOCIAL_ENGINEERING_PATTERNS = [
        (r'(send|transfer|wire).{0,20}(money|funds|payment|bitcoin|crypto)', 5, 'Financial transfer request'),
        (r'(your|the)\s+(account|password|card).{0,30}(expire|suspend|terminat|block)', 4, 'Account threat tactic'),
        (r'(call|contact).{0,20}(immediately|urgently|now)', 3, 'Urgent call-to-action'),
        (r'(win|won|winner|prize|reward).{0,30}(claim|collect|receive)', 4, 'False prize/reward lure'),
        (r'(government|irs|fbi|police|court).{0,30}(notice|warrant|arrest|fine)', 5, 'Authority impersonation'),
        (r'(tech support|microsoft|apple).{0,30}(virus|infected|hacked|compromised)', 4, 'Tech support scam'),
        (r'do not\s+(tell|share|inform)', 3, 'Secrecy request (manipulation tactic)'),
        (r'(gift card|itunes|google play|steam)\s+card', 5, 'Gift card payment request (scam signal)'),
    ]

    MALWARE_INDICATORS = [
        (r'\b(exe|dll|bat|ps1|vbs|cmd|scr|pif)\b', 3, 'Executable file extension mentioned'),
        (r'(powershell|cmd\.exe|command prompt|run as admin)', 3, 'System command reference'),
        (r'(disable|turn off).{0,20}(antivirus|firewall|defender|security)', 6, 'Disabling security software'),
        (r'(download|install|run|execute).{0,30}(attachment|file|software|program)', 3, 'Download/execute instruction'),
        (r'macro.{0,20}(enable|allow|run)', 4, 'Macro execution request'),
    ]

    DATA_EXFILTRATION_PATTERNS = [
        (r'(send|email|share).{0,30}(password|credential|login|ssn|social security)', 6, 'Credential exfiltration request'),
        (r'(provide|enter|type).{0,20}(card|account|pin|cvv)', 5, 'Financial data request'),
        (r'(upload|attach|send).{0,20}(document|file|screenshot|photo)', 2, 'File exfiltration request'),
    ]

    def analyze_text(self, text):
        """Analyze arbitrary text for threat patterns."""
        score = 0
        findings = []
        indicators = []
        text_lower = text.lower()

        # Social Engineering Analysis
        for pattern, weight, label in self.SOCIAL_ENGINEERING_PATTERNS:
            matches = re.findall(pattern, text_lower)
            if matches:
                score += weight
                findings.append(f'🧠 Social Engineering: {label}')
                indicators.append('Social Engineering')

        # Malware Indicators
        for pattern, weight, label in self.MALWARE_INDICATORS:
            if re.search(pattern, text_lower):
                score += weight
                findings.append(f'🦠 Malware Indicator: {label}')
                indicators.append('Malware Indicator')

        # Data Exfiltration
        for pattern, weight, label in self.DATA_EXFILTRATION_PATTERNS:
            if re.search(pattern, text_lower):
                score += weight
                findings.append(f'📤 Data Theft Attempt: {label}')
                indicators.append('Data Exfiltration')

        # Additional pattern checks
        url_pattern = r'https?://[^\s]+'
        urls = re.findall(url_pattern, text)
        if urls:
            findings.append(f'🔗 {len(urls)} URL(s) found in text')

        # Risk level calculation
        score = min(score, 100)

        if score >= 18:
            risk_level = 'CRITICAL'
            verdict = 'CRITICAL THREAT DETECTED'
            risk_color = 'critical'
        elif score >= 10:
            risk_level = 'HIGH'
            verdict = 'HIGH THREAT CONTENT'
            risk_color = 'high'
        elif score >= 5:
            risk_level = 'MEDIUM'
            verdict = 'SUSPICIOUS CONTENT'
            risk_color = 'medium'
        elif score >= 2:
            risk_level = 'LOW'
            verdict = 'LOW THREAT CONTENT'
            risk_color = 'low'
        else:
            risk_level = 'SAFE'
            verdict = 'CONTENT APPEARS SAFE'
            risk_color = 'safe'

        confidence = min(92, 45 + score * 2.5)

        return {
            'risk_level': risk_level,
            'risk_color': risk_color,
            'verdict': verdict,
            'score': round(score, 1),
            'confidence': round(confidence, 1),
            'findings': findings if findings else ['No significant threats detected in this content.'],
            'indicators': list(set(indicators)),
            'analysis_type': 'General Threat Analysis',
            'recommendation': self.get_recommendation(risk_level)
        }

    def get_recommendation(self, risk_level):
        recs = {
            'CRITICAL': 'This content is highly dangerous. Do not act on any instructions within it.',
            'HIGH': 'Treat this content as malicious. Report to your IT security team.',
            'MEDIUM': 'Exercise extreme caution. Do not follow instructions without verification.',
            'LOW': 'Be cautious with this content. Verify source before taking any action.',
            'SAFE': 'Content appears safe. Remain vigilant as threats can be subtle.'
        }
        return recs.get(risk_level, 'Exercise caution.')
