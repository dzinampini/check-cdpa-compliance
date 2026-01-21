from flask import Flask, render_template, request, redirect, url_for
import requests
from bs4 import BeautifulSoup
import urllib.parse
import datetime

app = Flask(__name__)

class ZimCyberActExpert:
    def __init__(self, target_url):
        self.target_url = target_url
        self.compliance_score = 100
        self.violations = []
        self.risk_level = "Low"

    def run_audit(self, facts):
        # RULE 01 - 08 (Your existing logic remains here)
        if not facts.get('has_identity_details'):
            self._apply_penalty(15, "Section 15: Missing Controller Identity/Physical Address.")
        if not facts.get('explicit_purpose_stated'):
            self._apply_penalty(15, "Section 16: Purpose of data collection is vague or missing.")
        if facts.get('shares_with_third_parties') and not facts.get('lists_recipients'):
            self._apply_penalty(10, "Section 16: Third-party recipients are not disclosed.")
        if not facts.get('has_access_request_method'):
            self._apply_penalty(10, "Section 17: No clear mechanism for users to request their data.")
        if not facts.get('has_deletion_mechanism'):
            self._apply_penalty(10, "Section 20: No 'Right to be Forgotten' (deletion) process.")
        if not facts.get('uses_https'):
            self._apply_penalty(25, "Section 26: CRITICAL - Site is unencrypted (No HTTPS).")
        if facts.get('breach_notify_hours', 0) > 24:
            self._apply_penalty(15, "Section 26: Breach notification timeline exceeds legal 24-hour limit.")
        if facts.get('collects_sensitive_data'):
            if not facts.get('has_written_consent'):
                self._apply_penalty(30, "Section 11: Processing sensitive data without written consent.")
            if not facts.get('has_certified_dpo'):
                self._apply_penalty(20, "Section 11/Regulatory: High-risk processing requires a certified DPO.")
        self._calculate_risk()

    def _apply_penalty(self, points, message):
        self.compliance_score -= points
        self.violations.append(message)

    def _calculate_risk(self):
        if self.compliance_score < 40: self.risk_level = "CRITICAL"
        elif self.compliance_score < 70: self.risk_level = "HIGH"
        elif self.compliance_score < 90: self.risk_level = "MEDIUM"

def analyze_policy_text(text):
    text = text.lower()
    return {
        'has_identity_details': any(word in text for word in ['address', 'harare', 'bulawayo', 'located at']),
        'explicit_purpose_stated': any(word in text for word in ['purpose', 'we collect', 'objective']),
        'shares_with_third_parties': 'third party' in text or 'share' in text,
        'lists_recipients': 'partners' in text or 'affiliates' in text,
        'has_access_request_method': 'request access' in text or 'contact us' in text,
        'has_deletion_mechanism': any(word in text for word in ['delete', 'erase', 'remove']),
        'breach_notify_hours': 24 if '24 hours' in text else 72,
        'collects_sensitive_data': any(word in text for word in ['health', 'biometric', 'political', 'child']),
        'has_written_consent': 'opt-in' in text or 'explicit consent' in text,
        'has_certified_dpo': 'data protection officer' in text or 'dpo' in text
    }

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/audit', methods=['POST'])
def audit():
    policy_url = request.form.get('policy_url').strip()
    
    # URL Validation
    parsed = urllib.parse.urlparse(policy_url)
    if not (parsed.scheme and parsed.netloc):
        return "Invalid URL provided. Please include http:// or https://", 400

    try:
        uses_https = policy_url.startswith("https://")
        response = requests.get(policy_url, timeout=30)
        soup = BeautifulSoup(response.text, 'html.parser')
        policy_text = soup.get_text()

        audit_facts = analyze_policy_text(policy_text)
        audit_facts['uses_https'] = uses_https

        expert = ZimCyberActExpert(policy_url)
        expert.run_audit(audit_facts)

        return render_template('report.html', expert=expert, date=datetime.date.today(), policy_text=policy_text, policy_url=policy_url)
    except Exception as e:
        return f"Audit failed: {str(e)}", 500

if __name__ == '__main__':
    app.run(debug=True)