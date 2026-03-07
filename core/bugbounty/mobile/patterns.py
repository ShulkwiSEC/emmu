"""
Mobile Security Static Pattern Engine (Ultimate Edition)
High-fidelity vulnerability detection library with exploit chain logic.
Covers OWASP Mobile Top 10 2024, 150+ secret patterns, and exploit chains.

Drop-in compatible with automation expecting:

CATEGORIES[category]["patterns"][pattern] = {
    "regex": "...",
    "description": "...",
    "validate": ...,
    "meta": {"severity": ..., "exploit_hint": ...}
}
"""

import re
import math
import base64
import hashlib
from typing import Dict, Any, Optional, List, Callable
from pathlib import Path


# ============================================================
# Utility & Validation Functions
# ============================================================

def entropy(s: str) -> float:
    """Calculate Shannon entropy for detecting high-randomness strings."""
    if not s:
        return 0
    prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
    return -sum(p * math.log(p, 2) for p in prob)


def suspicious_string(s: str, min_length: int = 12, min_entropy: float = 3.3) -> bool:
    """Validate if string looks like a secret (high entropy, sufficient length)."""
    if len(s) < min_length:
        return False
    if entropy(s) < min_entropy:
        return False
    # Filter out common base64 false positives (images, etc)
    image_headers = ["IVB", "/9j/", "iVBOR", "/9J/", "R0lGOD", "Qk0", "SUkq"]
    if any(s.startswith(header) for header in image_headers):
        return False
    # Filter out common non-secret patterns
    noise_patterns = [
        r"^[a-f0-9]{32}$",  # MD5 hash
        r"^[a-f0-9]{40}$",  # SHA1 hash
        r"^[a-f0-9]{64}$",  # SHA256 hash
        r"^BuildConfig$", r"^BuildConfig\.", r"^R\.",
        r"^android\.", r"^java\.", r"^javax\.",
        r"^[A-Z_]+_ID$", r"^[A-Z_]+_NAME$",
    ]
    for pattern in noise_patterns:
        if re.match(pattern, s, re.IGNORECASE):
            return False
    return True


def validate_url(url: str) -> bool:
    """Validate URL isn't a schema or example."""
    noise = [
        "schemas.android.com", "www.w3.org", "schema.org",
        "example.com", "google.com/android", "xmlns", "android.com",
        "java.sun.com", "developer.android.com", "kotlinlang.org",
        "apache.org", "opensource.org", "github.com/spec", "ietf.org"
    ]
    if any(n in url.lower() for n in noise):
        return False
    return len(url) > 10 and (url.startswith("http://") or url.startswith("https://") or 
                              url.startswith("ftp://") or url.startswith("sftp://"))


def try_decode(value: str) -> Optional[str]:
    """Try to base64 decode and check if result is suspicious."""
    try:
        padded = value + "=" * (-len(value) % 4)
        decoded = base64.b64decode(padded)
        txt = decoded.decode(errors="ignore")
        if suspicious_string(txt, min_length=8, min_entropy=3.0):
            return txt
    except Exception:
        pass
    return None


def is_likely_password(s: str) -> bool:
    """Check if string looks like a hardcoded password."""
    if len(s) < 8:
        return False
    # Common password indicators
    has_upper = any(c.isupper() for c in s)
    has_lower = any(c.islower() for c in s)
    has_digit = any(c.isdigit() for c in s)
    has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in s)
    score = sum([has_upper, has_lower, has_digit, has_special])
    return score >= 3 and entropy(s) > 3.0


def is_jwt(token: str) -> bool:
    """Validate JWT token structure."""
    parts = token.split('.')
    if len(parts) != 3:
        return False
    try:
        for part in parts:
            padded = part + "=" * (-len(part) % 4)
            base64.b64decode(padded)
        return True
    except Exception:
        return False


def is_hex_string(s: str, min_len: int = 32) -> bool:
    """Check if string is valid hex (likely key material)."""
    if len(s) < min_len:
        return False
    try:
        int(s, 16)
        return True
    except ValueError:
        return False


def contains_common_secret_keywords(s: str) -> bool:
    """Check if string contains secret-related keywords."""
    keywords = ['key', 'secret', 'token', 'password', 'auth', 'credential', 
                'api', 'private', 'access', 'session', 'bearer', 'basic']
    return any(kw in s.lower() for kw in keywords)


# ============================================================
# CATEGORY BASE
# ============================================================

CATEGORIES: Dict[str, Dict[str, Any]] = {}


def category(name: str, label: str, icon: str, color: str, description: str = ""):
    CATEGORIES[name] = {
        "label": label,
        "icon": icon,
        "color": color,
        "description": description,
        "patterns": {}
    }


def add(cat: str, name: str, regex: str, desc: str, 
        validate: Callable = lambda x: True, 
        severity: int = 5, 
        hint: str = "",
        tags: List[str] = None):
    CATEGORIES[cat]["patterns"][name] = {
        "regex": regex,
        "description": desc,
        "validate": validate,
        "meta": {
            "severity": severity,
            "exploit_hint": hint,
            "tags": tags or []
        }
    }


# ============================================================
# Category Definitions
# ============================================================

category("secrets", "Hardcoded Secrets", "🔑", "#ec4899", 
         "API keys, tokens, passwords, and credentials embedded in code")
category("endpoints", "API Endpoints", "🔗", "#3b82f6",
         "URLs and API endpoints that may expose attack surface")
category("crypto", "Cryptographic Issues", "🔐", "#8b5cf6",
         "Weak crypto, hardcoded keys, insecure randomness")
category("webview", "WebView Vulnerabilities", "🌐", "#0ea5a4",
         "JavaScript bridges, file access, UXSS vectors")
category("deeplinks", "Deep Link Exploits", "⚡", "#f59e0b",
         "Custom schemes, intent filters, URL handling attacks")
category("storage", "Insecure Storage", "💾", "#84cc16",
         "SharedPrefs, external storage, world-readable files")
category("sql", "SQL Injection", "🧩", "#f97316",
         "Raw SQL queries, dynamic query construction")
category("components", "Exposed Components", "📦", "#ef4444",
         "Exported activities, services, receivers, providers")
category("network", "Network Security", "🔒", "#06b6d4",
         "Cleartext traffic, certificate pinning bypass, MITM")
category("firebase", "Firebase & Cloud", "🔥", "#f97316",
         "Firebase config, cloud misconfigurations, Realtime DB")
category("jwt", "JWT & Tokens", "🪪", "#22c55e",
         "Token handling, weak signing, exposed JWTs")
category("serialization", "Deserialization", "🔁", "#a78bfa",
         "Java serialization, JSON parsing, object injection")
category("native", "Native Code / JNI", "🧩", "#64748b",
         "Native libraries, JNI calls, .so vulnerabilities")
category("logging", "Sensitive Logging", "📝", "#eab308",
         "Password logging, PII exposure in logs")
category("biometric", "Biometric Bypass", "👆", "#14b8a6",
         "Biometric authentication weaknesses")
category("clipboard", "Clipboard Leaks", "📋", "#f43f5e",
         "Sensitive data copied to clipboard")
category("screenshot", "Screenshot Protection", "📸", "#8b5cf6",
         "Missing FLAG_SECURE, sensitive data exposure")
category("backup", "Backup Vulnerabilities", "💿", "#10b981",
         "AllowBackup, fullBackupContent misconfigurations")
category("overlay", "Overlay Attacks", "⬆️", "#f59e0b",
         "SYSTEM_ALERT_WINDOW, tapjacking vulnerabilities")
category("accessibility", "Accessibility Abuse", "♿", "#6366f1",
         "Accessibility services, screen readers, data theft")
category("exploit_chain", "Exploit Chains", "⛓️", "#dc2626", "Combined vulnerability patterns that create critical exploit paths")
category("logging", "Sensitive Logging", "📝", "#eab308", "Password logging, PII exposure in logs")
category("biometric", "Biometric Bypass", "👆", "#14b8a6", "Biometric authentication weaknesses")
category("clipboard", "Clipboard Leaks", "📋", "#f43f5e", "Sensitive data copied to clipboard")
category("screenshot", "Screenshot Protection", "📸", "#8b5cf6", "Missing FLAG_SECURE, sensitive data exposure")
category("backup", "Backup Vulnerabilities", "💿", "#10b981", "AllowBackup, fullBackupContent misconfigurations")
category("overlay", "Overlay Attacks", "⬆️", "#f59e0b", "SYSTEM_ALERT_WINDOW, tapjacking vulnerabilities")
category("accessibility", "Accessibility Abuse", "♿", "#6366f1", "Accessibility services, screen readers, data theft")
category("misc", "Miscellaneous", "🔧", "#6b7280", "General security issues and configurations")


# ============================================================
# 1. HARDCODED SECRETS (Massively Expanded)
# ============================================================

# Cloud Providers & Infrastructure
CLOUD_PATTERNS = [
    ("AWS Access Key ID", r"(AKIA[0-9A-Z]{16})", lambda x: len(x) == 20 and x.startswith("AKIA")),
    ("AWS Secret Access Key", r"(?:aws_secret_access_key|aws_secret|secret_key)\s*[=:]\s*[\"']([a-zA-Z0-9/+=]{40})[\"']", suspicious_string),
    ("AWS Session Token", r"(FwoGZXIvYXdzE|FwoGZXIvYXdzD|AQoDY|AQoDYG|AQoCX|AQoCY|AgoDYG)[a-zA-Z0-9/+=]{100,}", lambda x: len(x) > 100),
    ("Azure Storage Key", r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=([a-zA-Z0-9/+=]{88})", lambda x: len(x) >= 88),
    ("Azure AD Client Secret", r"([a-zA-Z0-9\-_~]{34,44})\.([a-zA-Z0-9\-_~]{34,44})", is_jwt),
    ("GCP API Key", r"(AIza[0-9A-Za-z_-]{35})", lambda x: len(x) == 39 and x.startswith("AIza")),
    ("GCP Service Account", r"\"type\": \"service_account\"", lambda x: True),
    ("GCP OAuth Token", r"(ya29\.[0-9A-Za-z_-]+)", lambda x: len(x) > 20),
    ("IBM Cloud API Key", r"(?:ibm|cloud)\s*(?:api[_-]?key|key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
    ("Alibaba Access Key", r"(LTAI[0-9A-Za-z]{12,20})", lambda x: x.startswith("LTAI")),
    ("DigitalOcean Token", r"(dop_v1_[a-f0-9]{64})", lambda x: len(x) == 71 and x.startswith("dop_v1_")),
    ("Heroku API Key", r"(?:heroku|heroku_api_key)\s*[=:]\s*[\"']([0-9a-f]{32,40})[\"']", is_hex_string),
    ("Vercel Token", r"(?:vercel|vercel_token)\s*[=:]\s*[\"']([a-zA-Z0-9_]{24,})[\"']", suspicious_string),
    ("Netlify Token", r"(?:netlify|netlify_token)\s*[=:]\s*[\"']([a-zA-Z0-9_]{40,})[\"']", suspicious_string),
    ("Cloudflare API Key", r"(?:cloudflare|cf_api_key)\s*[=:]\s*[\"']([a-f0-9]{37})[\"']", lambda x: len(x) == 37),
    ("Cloudflare Token", r"(?:cloudflare|cf_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40})[\"']", lambda x: len(x) == 40),
]

# Payment & Financial
PAYMENT_PATTERNS = [
    ("Stripe Live Key", r"(sk_live_[0-9a-zA-Z]{24,})", lambda x: x.startswith("sk_live_")),
    ("Stripe Test Key", r"(sk_test_[0-9a-zA-Z]{24,})", lambda x: x.startswith("sk_test_")),
    ("Stripe Publishable Key", r"(pk_(live|test)_[0-9a-zA-Z]{24,})", lambda x: x.startswith("pk_")),
    ("Stripe Webhook Secret", r"(whsec_[0-9a-zA-Z]{24,})", lambda x: x.startswith("whsec_")),
    ("PayPal Client ID", r"(A[0-9a-zA-Z_-]{80,})", lambda x: len(x) > 80 and x.startswith("A")),
    ("PayPal Secret", r"(?:paypal|paypalsecret)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Square Access Token", r"(sq0atp-[0-9A-Za-z_-]{22,})", lambda x: x.startswith("sq0atp-")),
    ("Square OAuth Secret", r"(sq0csp-[0-9A-Za-z_-]{43,})", lambda x: x.startswith("sq0csp-")),
    ("Braintree Key", r"(?:braintree|bt_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
    ("Razorpay Key ID", r"(rzp_(live|test)_[0-9a-zA-Z]{20})", lambda x: x.startswith("rzp_")),
    ("Razorpay Key Secret", r"(?:razorpay|razorpay_secret)\s*[=:]\s*[\"']([a-zA-Z0-9]{20,})[\"']", suspicious_string),
    ("Adyen API Key", r"(AQE[0-9a-zA-Z_-]{100,}=[0-9a-zA-Z_-]{8,})", lambda x: x.startswith("AQE")),
    ("Coinbase API Key", r"(?:coinbase|cb_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Blockchain API Key", r"(?:blockchain|blockchain_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
]

# Communication & Messaging
COMM_PATTERNS = [
    ("Twilio Account SID", r"(AC[0-9a-f]{32})", lambda x: len(x) == 34 and x.startswith("AC")),
    ("Twilio Auth Token", r"(?:twilio|twilio_token)\s*[=:]\s*[\"']([0-9a-f]{32})[\"']", lambda x: len(x) == 32 and all(c in "0123456789abcdef" for c in x)),
    ("SendGrid API Key", r"(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})", lambda x: x.startswith("SG.") and len(x) > 60),
    ("Mailgun API Key", r"(key-[0-9a-f]{32})", lambda x: x.startswith("key-") and len(x) == 36),
    ("Mailchimp API Key", r"([0-9a-f]{32}-us[0-9]{2})", lambda x: len(x) == 37 and "-us" in x),
    ("Postmark Token", r"(?:postmark|postmark_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{36})[\"']", lambda x: len(x) == 36),
    ("Slack Bot Token", r"(xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24})", lambda x: x.startswith("xoxb-")),
    ("Slack User Token", r"(xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24})", lambda x: x.startswith("xoxp-")),
    ("Slack App Token", r"(xapp-[0-9A-Za-z_-]{10,}-[0-9A-Za-z_-]{10,}-[0-9A-Za-z_-]{24})", lambda x: x.startswith("xapp-")),
    ("Slack Webhook", r"(https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{10,}/[a-zA-Z0-9_]{24})", validate_url),
    ("Discord Bot Token", r"([MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27})", lambda x: len(x) > 50),
    ("Discord Webhook", r"(https://discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[a-zA-Z0-9_-]{68})", validate_url),
    ("Telegram Bot Token", r"([0-9]{8,10}:[a-zA-Z0-9_-]{35})", lambda x: ":" in x and len(x.split(":")[0]) >= 8),
    ("PagerDuty Integration Key", r"(?:pagerduty|pd_key)\s*[=:]\s*[\"']([a-z0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Intercom Access Token", r"(?:intercom|intercom_token)\s*[=:]\s*[\"']([a-z0-9_-]{60,})[\"']", suspicious_string),
]

# Analytics & Monitoring
ANALYTICS_PATTERNS = [
    ("Mixpanel Token", r"(?:mixpanel|mixpanel_token)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Mixpanel Secret", r"(?:mixpanel|mixpanel_secret)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
    ("Segment Write Key", r"(?:segment|segment_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Amplitude API Key", r"(?:amplitude|amplitude_key)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Datadog API Key", r"(?:datadog|dd_api_key)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Datadog App Key", r"(?:datadog|dd_app_key)\s*[=:]\s*[\"']([a-f0-9]{40})[\"']", lambda x: len(x) == 40),
    ("Sentry DSN", r"(https://[0-9a-f]{32}@o[0-9]+\.ingest\.sentry\.io/[0-9]+)", validate_url),
    ("Sentry Auth Token", r"(?:sentry|sentry_token)\s*[=:]\s*[\"']([a-f0-9]{64})[\"']", lambda x: len(x) == 64),
    ("New Relic Key", r"(?:newrelic|nr_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Firebase API Key", r"(?:firebase|firebase_api_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{39})[\"']", lambda x: len(x) == 39),
    ("Firebase Database URL", r"(https://[a-z0-9-]+\.firebaseio\.com)", validate_url),
    ("Firebase Cloud Messaging", r"(AAAA[a-zA-Z0-9_-]{140,})", lambda x: len(x) > 140 and x.startswith("AAAA")),
    ("Google Analytics Tracking ID", r"(UA-[0-9]{4,10}-[0-9]{1,4})", lambda x: x.startswith("UA-")),
    ("Google Tag Manager", r"(GTM-[A-Z0-9]{7})", lambda x: x.startswith("GTM-")),
    ("Google Measurement Protocol", r"(?:google|ga_secret)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
    ("Flurry API Key", r"(?:flurry|flurry_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{30,})[\"']", suspicious_string),
    ("Crashlytics API Key", r"(?:crashlytics|fabric)\s*[=:]\s*[\"']([a-f0-9]{40,})[\"']", is_hex_string),
    ("AppsFlyer Dev Key", r"(?:appsflyer|af_dev_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
    ("Adjust App Token", r"(?:adjust|adjust_token)\s*[=:]\s*[\"']([a-z0-9]{12})[\"']", lambda x: len(x) == 12),
    ("Branch Key", r"(?:branch|branch_key)\s*[=:]\s*[\"']((key_live_|key_test_)[a-zA-Z0-9_-]{32,})[\"']", lambda x: x.startswith(("key_live_", "key_test_"))),
    ("Kochava App ID", r"(?:kochava|kochava_id)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
]

# AI / ML Services
AI_PATTERNS = [
    ("OpenAI API Key", r"(sk-[a-zA-Z0-9]{48})", lambda x: x.startswith("sk-") and len(x) == 51),
    ("OpenAI Org ID", r"(org-[a-zA-Z0-9]{24})", lambda x: x.startswith("org-") and len(x) == 28),
    ("Anthropic API Key", r"(sk-ant-[a-zA-Z0-9_-]{80,})", lambda x: x.startswith("sk-ant-")),
    ("Cohere API Key", r"(?:cohere|cohere_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Hugging Face Token", r"(hf_[a-zA-Z0-9]{34})", lambda x: x.startswith("hf_") and len(x) == 37),
    ("Replicate API Token", r"(r8_[a-zA-Z0-9]{40,})", lambda x: x.startswith("r8_")),
    ("Stability AI Key", r"(?:stability|stability_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Azure OpenAI Key", r"(?:azure_openai|aoai_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
    ("Gemini API Key", r"(?:gemini|gemini_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{39})[\"']", lambda x: len(x) == 39),
    ("Claude API Key", r"(sk-ant-api03-[a-zA-Z0-9_-]{100,})", lambda x: x.startswith("sk-ant-api03-")),
]

# Authentication & Identity
AUTH_PATTERNS = [
    ("JWT Token", r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*", is_jwt),
    ("Bearer Token", r"Bearer\s+([a-zA-Z0-9_\-\.]{20,})", lambda x: len(x) > 20),
    ("Basic Auth", r"Basic\s+([a-zA-Z0-9+/=]{20,})", lambda x: len(x) > 20),
    ("OAuth Client ID", r"(?:oauth|client_id)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
    ("OAuth Client Secret", r"(?:oauth|client_secret)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
    ("Auth0 Token", r"(?:auth0|auth0_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Okta API Token", r"(?:okta|okta_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Firebase Auth Token", r"(?:firebase_auth|fbtoken)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{200,})[\"']", lambda x: len(x) > 200),
    ("Mapbox Token", r"(pk\.eyJ1Ijoi[a-zA-Z0-9_-]*\.eyJ2Ijoi[a-zA-Z0-9_-]*)", lambda x: x.startswith("pk.eyJ1")),
    ("Mapbox Secret", r"(sk\.eyJ1Ijoi[a-zA-Z0-9_-]*\.eyJ2Ijoi[a-zA-Z0-9_-]*)", lambda x: x.startswith("sk.eyJ1")),
    ("Algolia App ID", r"(?:algolia|algolia_app_id)\s*[=:]\s*[\"']([A-Z0-9]{10})[\"']", lambda x: len(x) == 10 and x.isupper()),
    ("Algolia API Key", r"(?:algolia|algolia_key)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Algolia Search Key", r"(?:algolia|search_key)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
]

# Database & Storage
DB_PATTERNS = [
    ("MongoDB Connection String", r"(mongodb(\+srv)?://[^:]+:[^@]+@[^/]+)", lambda x: x.startswith("mongodb")),
    ("MongoDB URI", r"(mongodb://[a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+@[a-zA-Z0-9_.-]+:[0-9]+)", lambda x: "://" in x),
    ("PostgreSQL URI", r"(postgresql://[^:]+:[^@]+@[^/]+)", lambda x: x.startswith("postgresql")),
    ("MySQL Connection String", r"(mysql://[^:]+:[^@]+@[^/]+)", lambda x: x.startswith("mysql")),
    ("Redis Connection", r"(redis://:[a-zA-Z0-9_-]+@[a-zA-Z0-9_.-]+:[0-9]+)", lambda x: x.startswith("redis")),
    ("Elasticsearch", r"(?:elasticsearch|es_host)\s*[=:]\s*[\"'](https?://[a-zA-Z0-9_.-]+:[0-9]+)[\"']", validate_url),
    ("Cassandra Contact Points", r"(?:cassandra|cassandra_host)\s*[=:]\s*[\"']([a-zA-Z0-9_.-]+)[\"']", lambda x: len(x) > 5),
    ("DynamoDB Table", r"(?:dynamodb|dynamo_table)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{3,255})[\"']", lambda x: len(x) >= 3),
    ("Firebase Storage Bucket", r"(?:firebase_storage|storage_bucket)\s*[=:]\s*[\"']([a-z0-9-]+\.appspot\.com)[\"']", lambda x: x.endswith(".appspot.com")),
    ("AWS S3 Bucket", r"(?:s3_bucket|s3://)([a-z0-9][a-z0-9-]{1,61}[a-z0-9])", lambda x: len(x) >= 3 and x[0].isalnum()),
    ("Azure Blob Storage", r"(?:azure_blob|blob_url)\s*[=:]\s*[\"'](https?://[a-z0-9]+\.blob\.core\.windows\.net)[\"']", validate_url),
    ("Google Cloud Storage", r"(?:gcs|gs://)([a-z0-9][a-z0-9-_]{1,221}[a-z0-9])", lambda x: len(x) >= 3),
]

# Development & CI/CD
DEV_PATTERNS = [
    ("GitHub Personal Token", r"(ghp_[a-zA-Z0-9]{36})", lambda x: x.startswith("ghp_") and len(x) == 40),
    ("GitHub OAuth Token", r"(gho_[a-zA-Z0-9]{36})", lambda x: x.startswith("gho_") and len(x) == 40),
    ("GitHub App Token", r"(ghs_[a-zA-Z0-9]{36})", lambda x: x.startswith("ghs_") and len(x) == 40),
    ("GitHub Refresh Token", r"(ghr_[a-zA-Z0-9]{36})", lambda x: x.startswith("ghr_") and len(x) == 40),
    ("GitLab Token", r"(glpat-[a-zA-Z0-9-]{20})", lambda x: x.startswith("glpat-")),
    ("Bitbucket Token", r"(?:bitbucket|bb_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Docker Hub Token", r"(?:docker|docker_token)\s*[=:]\s*[\"']([a-f0-9]{64})[\"']", lambda x: len(x) == 64),
    ("NPM Token", r"(npm_[a-zA-Z0-9]{36})", lambda x: x.startswith("npm_") and len(x) == 40),
    ("PyPI Token", r"(pypi-[a-zA-Z0-9_-]{40,})", lambda x: x.startswith("pypi-")),
    ("RubyGems Token", r"(?:rubygems|gem_token)\s*[=:]\s*[\"']([a-f0-9]{48})[\"']", lambda x: len(x) == 48),
    ("NuGet API Key", r"(?:nuget|nuget_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Terraform Token", r"(?:terraform|tf_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("CircleCI Token", r"(?:circleci|circle_token)\s*[=:]\s*[\"']([a-f0-9]{40})[\"']", lambda x: len(x) == 40),
    ("Travis CI Token", r"(?:travis|travis_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{22})[\"']", lambda x: len(x) == 22),
    ("Jenkins API Token", r"(?:jenkins|jenkins_token)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Jira API Token", r"(?:jira|jira_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{24,})[\"']", suspicious_string),
    ("Confluence Token", r"(?:confluence|conf_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
]

# SaaS & Productivity
SAAS_PATTERNS = [
    ("Notion Integration Token", r"(?:notion|notion_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Notion Database ID", r"(?:notion|notion_db)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Airtable API Key", r"(?:airtable|airtable_key)\s*[=:]\s*[\"'](key[a-zA-Z0-9]{14})[\"']", lambda x: x.startswith("key") and len(x) == 17),
    ("Airtable Base ID", r"(?:airtable|airtable_base)\s*[=:]\s*[\"'](app[a-zA-Z0-9]{14})[\"']", lambda x: x.startswith("app") and len(x) == 17),
    ("Asana Token", r"(?:asana|asana_token)\s*[=:]\s*[\"']([0-9]/[0-9a-f]{32}:[a-zA-Z0-9_-]{30,})[\"']", lambda x: "/" in x),
    ("Monday.com Token", r"(?:monday|monday_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Trello Key", r"(?:trello|trello_key)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Trello Token", r"(?:trello|trello_token)\s*[=:]\s*[\"']([a-f0-9]{64})[\"']", lambda x: len(x) == 64),
    ("Zendesk Token", r"(?:zendesk|zendesk_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Shopify API Key", r"(?:shopify|shopify_key)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Shopify Password", r"(?:shopify|shopify_pass)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Shopify Shared Secret", r"(?:shopify|shopify_secret)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("WooCommerce Key", r"(?:woocommerce|wc_key)\s*[=:]\s*[\"'](ck_[a-f0-9]{40})[\"']", lambda x: x.startswith("ck_")),
    ("WooCommerce Secret", r"(?:woocommerce|wc_secret)\s*[=:]\s*[\"'](cs_[a-f0-9]{40})[\"']", lambda x: x.startswith("cs_")),
    ("BigCommerce Token", r"(?:bigcommerce|bc_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Contentful Delivery Token", r"(?:contentful|ctf_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{43})[\"']", lambda x: len(x) == 43),
    ("Contentful Preview Token", r"(?:contentful|ctf_preview)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{43})[\"']", lambda x: len(x) == 43),
    ("Strapi Token", r"(?:strapi|strapi_token)\s*[=:]\s*[\"']([a-f0-9]{24})[\"']", lambda x: len(x) == 24),
    ("Sanity Token", r"(?:sanity|sanity_token)\s*[=:]\s*[\"'](sk[a-zA-Z0-9]{40,})[\"']", lambda x: x.startswith("sk")),
    ("Prismic Token", r"(?:prismic|prismic_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Webflow API Token", r"(?:webflow|webflow_token)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Ghost Admin Key", r"(?:ghost|ghost_key)\s*[=:]\s*[\"']([a-f0-9]{24}:[a-f0-9]{64})[\"']", lambda x: ":" in x),
    ("WordPress App Password", r"(?:wordpress|wp_pass)\s*[=:]\s*[\"']([a-zA-Z0-9]{24})[\"']", lambda x: len(x) == 24),
]

# Social Media
SOCIAL_PATTERNS = [
    ("Facebook App ID", r"(?:facebook|fb_app_id)\s*[=:]\s*[\"']([0-9]{15,16})[\"']", lambda x: len(x) >= 15 and x.isdigit()),
    ("Facebook App Secret", r"(?:facebook|fb_secret)\s*[=:]\s*[\"']([a-f0-9]{32})[\"']", lambda x: len(x) == 32),
    ("Facebook Access Token", r"(EAACEdEose0cBA[a-zA-Z0-9]+)", lambda x: x.startswith("EAACEdEose0cBA")),
    ("Instagram Token", r"(?:instagram|ig_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{100,})[\"']", lambda x: len(x) > 100),
    ("Twitter API Key", r"(?:twitter|twitter_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{25,})[\"']", suspicious_string),
    ("Twitter API Secret", r"(?:twitter|twitter_secret)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{50,})[\"']", suspicious_string),
    ("Twitter Bearer Token", r"(?:twitter|twitter_bearer)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{100,})[\"']", lambda x: len(x) > 100),
    ("LinkedIn Client ID", r"(?:linkedin|li_client)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{12,})[\"']", suspicious_string),
    ("LinkedIn Secret", r"(?:linkedin|li_secret)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{16,})[\"']", suspicious_string),
    ("TikTok Key", r"(?:tiktok|tiktok_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
    ("Snapchat API Key", r"(?:snapchat|snap_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Pinterest Token", r"(?:pinterest|pin_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Reddit API Key", r"(?:reddit|reddit_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{27})[\"']", lambda x: len(x) == 27),
    ("Twitch Client ID", r"(?:twitch|twitch_client)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{30})[\"']", lambda x: len(x) == 30),
    ("Twitch OAuth Token", r"(?:twitch|twitch_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{30})[\"']", lambda x: len(x) == 30),
    ("YouTube API Key", r"(?:youtube|yt_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{39})[\"']", lambda x: len(x) == 39),
    ("Vimeo Token", r"(?:vimeo|vimeo_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{32,})[\"']", suspicious_string),
]

# Feature Flags & Config Management
FEATURE_PATTERNS = [
    ("LaunchDarkly SDK Key", r"(?:launchdarkly|ld_sdk_key)\s*[=:]\s*[\"']([a-f0-9-]{40,})[\"']", suspicious_string),
    ("LaunchDarkly Mobile Key", r"(?:launchdarkly|ld_mobile_key)\s*[=:]\s*[\"']([a-f0-9-]{40,})[\"']", suspicious_string),
    ("Split API Key", r"(?:split|split_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
    ("Flagsmith Key", r"(?:flagsmith|flagsmith_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{20,})[\"']", suspicious_string),
    ("ConfigCat SDK Key", r"(?:configcat|configcat_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Optimizely SDK Key", r"(?:optimizely|optimizely_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("Unleash API Token", r"(?:unleash|unleash_token)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
    ("GrowthBook API Key", r"(?:growthbook|gb_key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{40,})[\"']", suspicious_string),
]

# Generic / Custom Patterns
GENERIC_PATTERNS = [
    ("Generic API Key", r"(?:api[_-]?key|apikey)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Generic Secret", r"(?:secret|secret[_-]?key)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Generic Token", r"(?:token|access[_-]?token)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Generic Password", r"(?:password|passwd|pwd)\s*[=:]\s*[\"']([^\"']{8,})[\"']", is_likely_password),
    ("Private Key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", lambda x: True),
    ("SSH Public Key", r"ssh-(rsa|dss|ecdsa|ed25519)\s+[A-Za-z0-9+/=]+", lambda x: len(x) > 50),
    ("API Secret", r"(?:api[_-]?secret|client[_-]?secret)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("App Secret", r"(?:app[_-]?secret|application[_-]?secret)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Auth Token", r"(?:auth[_-]?token|authentication[_-]?token)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Session ID", r"(?:session[_-]?id|sessionid|sid)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Encryption Key", r"(?:encryption[_-]?key|encrypt[_-]?key|cipher[_-]?key)\s*[=:]\s*[\"']([a-zA-Z0-9+/=]{16,})[\"']", suspicious_string),
    ("Master Key", r"(?:master[_-]?key|primary[_-]?key)\s*[=:]\s*[\"']([a-zA-Z0-9_\-]{20,})[\"']", suspicious_string),
    ("Salt Value", r"(?:salt|password[_-]?salt)\s*[=:]\s*[\"']([a-zA-Z0-9+/=]{8,})[\"']", lambda x: len(x) >= 8),
    ("IV Vector", r"(?:iv|initialization[_-]?vector)\s*[=:]\s*[\"']([a-f0-9]{16,32})[\"']", is_hex_string),
    ("HMAC Key", r"(?:hmac[_-]?key|hmac[_-]?secret)\s*[=:]\s*[\"']([a-zA-Z0-9+/=]{20,})[\"']", suspicious_string),
    ("Database Password", r"(?:db[_-]?pass|database[_-]?password|dbpassword)\s*[=:]\s*[\"']([^\"']{8,})[\"']", is_likely_password),
    ("Admin Password", r"(?:admin[_-]?pass|admin[_-]?password|root[_-]?pass)\s*[=:]\s*[\"']([^\"']{8,})[\"']", is_likely_password),
    ("Test Password", r"(?:test[_-]?pass|test[_-]?password|demo[_-]?pass)\s*[=:]\s*[\"']([^\"']{6,})[\"']", is_likely_password),
]

# Combine all secret patterns
ALL_SECRET_PATTERNS = (
    CLOUD_PATTERNS + PAYMENT_PATTERNS + COMM_PATTERNS + 
    ANALYTICS_PATTERNS + AI_PATTERNS + AUTH_PATTERNS + 
    DB_PATTERNS + DEV_PATTERNS + SAAS_PATTERNS + 
    SOCIAL_PATTERNS + FEATURE_PATTERNS + GENERIC_PATTERNS
)

for label, regex, validator in ALL_SECRET_PATTERNS:
    safe_name = label.lower().replace(" ", "_").replace("/", "_").replace("-", "_")
    add(
        "secrets",
        safe_name,
        regex,
        f"{label} detected",
        validator,
        9 if any(x in label.lower() for x in ["private key", "secret", "password", "live", "production"]) else 7,
        f"Verify if this {label} is valid and rotate immediately if confirmed.",
        tags=["secret", "hardcoded", "credential"]
    )


# ============================================================
# 2. API ENDPOINTS (Expanded)
# ============================================================

add(
    "endpoints",
    "http_url",
    r"(https?://[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}[^\"'<>\\s]*)",
    "HTTP/HTTPS URL found",
    validate_url,
    5,
    "Check if endpoint requires authentication or exposes sensitive data.",
    tags=["endpoint", "url"]
)

add(
    "endpoints",
    "api_endpoint",
    r"(?:api|endpoint|base[_-]?url|server[_-]?url)\s*[=:]\s*[\"'](https?://[^\"']+)[\"']",
    "API Base URL configured",
    validate_url,
    4,
    "Verify this is not a staging/debug endpoint in production.",
    tags=["endpoint", "api", "configuration"]
)

add(
    "endpoints",
    "graphql_endpoint",
    r"(?:graphql|gql)[/_-]?endpoint\s*[=:]\s*[\"'](https?://[^\"']*(?:graphql|gql)[^\"']*)[\"']",
    "GraphQL Endpoint detected",
    validate_url,
    6,
    "Check for introspection query availability and missing auth.",
    tags=["endpoint", "graphql", "api"]
)

add(
    "endpoints",
    "websocket_url",
    r"(wss?://[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}[^\"'<>\\s]*)",
    "WebSocket URL found",
    lambda x: True,
    5,
    "Verify WebSocket authentication and origin validation.",
    tags=["endpoint", "websocket", "realtime"]
)

add(
    "endpoints",
    "grpc_endpoint",
    r"(?:grpc|grpc[_-]?target)\s*[=:]\s*[\"']([a-zA-Z0-9._-]+:[0-9]{2,5})[\"']",
    "gRPC Target configured",
    lambda x: True,
    5,
    "Check for insecure gRPC connections (missing TLS).",
    tags=["endpoint", "grpc", "microservice"]
)

add(
    "endpoints",
    "cdn_url",
    r"(?:cdn[_-]?url|cdn[_-]?base)\s*[=:]\s*[\"'](https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})[\"']",
    "CDN URL configured",
    validate_url,
    3,
    "Verify CDN configuration doesn't expose origin server.",
    tags=["endpoint", "cdn", "asset"]
)

add(
    "endpoints",
    "backup_endpoint",
    r"(?:backup[_-]?url|fallback[_-]?url|secondary[_-]?api)\s*[=:]\s*[\"'](https?://[^\"']+)[\"']",
    "Backup/Fallback API endpoint",
    validate_url,
    4,
    "Check if backup endpoints have same security controls as primary.",
    tags=["endpoint", "backup", "failover"]
)

add(
    "endpoints",
    "internal_ip",
    r"(?:https?://)?(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})",
    "Internal/Private IP address exposed",
    lambda x: True,
    6,
    "Internal IPs in mobile apps may indicate backend infrastructure exposure.",
    tags=["endpoint", "internal", "infrastructure"]
)

add(
    "endpoints",
    "localhost_reference",
    r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::[0-9]{1,5})?",
    "Localhost reference found",
    lambda x: True,
    4,
    "Debug/development endpoint left in production code.",
    tags=["endpoint", "debug", "development"]
)

add(
    "endpoints",
    "ftp_endpoint",
    r"(ftp://[^\"'<>\\s]+)",
    "FTP URL detected (insecure protocol)",
    lambda x: True,
    7,
    "FTP transmits credentials in plaintext. Use SFTP instead.",
    tags=["endpoint", "ftp", "insecure"]
)


# ============================================================
# 3. CRYPTOGRAPHIC ISSUES (Expanded)
# ============================================================

add(
    "crypto",
    "ecb_mode",
    r"AES/ECB|Cipher\.getInstance\s*\(\s*\"AES/ECB",
    "AES ECB Mode detected (Insecure)",
    lambda x: True,
    8,
    "ECB mode leaks data patterns. Use GCM or CBC with proper IV.",
    tags=["crypto", "aes", "ecb", "vulnerability"]
)

add(
    "crypto",
    "des_usage",
    r"DES/|DESede/|Cipher\.getInstance\s*\(\s*\"DES",
    "DES/3DES algorithm detected (Weak)",
    lambda x: True,
    9,
    "DES is broken. Use AES-256 instead.",
    tags=["crypto", "des", "weak", "deprecated"]
)

add(
    "crypto",
    "md5_hash",
    r"MessageDigest\.getInstance\s*\(\s*\"MD5\"|DigestUtils\.md5|md5\(",
    "MD5 Hashing detected (Weak)",
    lambda x: True,
    7,
    "MD5 is cryptographically broken. Use SHA-256 or bcrypt.",
    tags=["crypto", "md5", "hash", "weak"]
)

add(
    "crypto",
    "sha1_hash",
    r"MessageDigest\.getInstance\s*\(\s*\"SHA-?1\"|DigestUtils\.sha|sha1\(",
    "SHA-1 Hashing detected (Weak)",
    lambda x: True,
    6,
    "SHA-1 is deprecated. Use SHA-256 for integrity, Argon2 for passwords.",
    tags=["crypto", "sha1", "hash", "weak"]
)

add(
    "crypto",
    "hardcoded_iv",
    r"(?:iv|initialization[_-]?vector)\s*[=:]\s*[\"']([a-f0-9]{16,32})[\"']",
    "Hardcoded IV detected",
    lambda x: True,
    7,
    "Never hardcode IVs. Use SecureRandom for each encryption operation.",
    tags=["crypto", "iv", "hardcoded", "aes"]
)

add(
    "crypto",
    "static_salt",
    r"(?:salt|password[_-]?salt)\s*[=:]\s*[\"']([a-zA-Z0-9+/=]{8,})[\"']",
    "Static Salt detected",
    lambda x: True,
    7,
    "Salts must be unique per user/password. Use CSPRNG.",
    tags=["crypto", "salt", "hashing", "password"]
)

add(
    "crypto",
    "weak_random",
    r"Random\(\)|java\.util\.Random|Math\.random\(\)",
    "Weak Random Number Generator",
    lambda x: True,
    6,
    "Use SecureRandom for cryptographic operations.",
    tags=["crypto", "random", "prng", "weak"]
)

add(
    "crypto",
    "predictable_seed",
    r"setSeed\s*\(|srand\s*\(",
    "Predictable RNG seeding",
    lambda x: True,
    7,
    "Seeding RNG with predictable values (time, PID) compromises security.",
    tags=["crypto", "random", "seed", "predictable"]
)

add(
    "crypto",
    "no_hostname_verifier",
    r"getHostnameVerifier\s*\(\s*\)|setHostnameVerifier\s*\(\s*null\s*\)",
    "Null Hostname Verifier (MITM)",
    lambda x: True,
    9,
    "Accepts any SSL certificate. Critical MITM vulnerability.",
    tags=["crypto", "ssl", "mitm", "certificate"]
)

add(
    "crypto",
    "all_trusting_trustmanager",
    r"checkClientTrusted\s*\([^)]*\{\s*\}|checkServerTrusted\s*\([^)]*\{\s*\}|getAcceptedIssuers\s*\(\s*\)\s*{\s*return\s+new\s+X509Certificate",
    "All-Trusting TrustManager (MITM)",
    lambda x: True,
    10,
    "CRITICAL: Accepts ALL certificates. Complete SSL bypass.",
    tags=["crypto", "ssl", "mitm", "certificate", "critical"]
)

add(
    "crypto",
    "insecure_ssl_socket",
    r"SSLContext\.getInstance\s*\(\s*\"SSL\"|SSLContext\.getInstance\s*\(\s*\"TLSv1\.0\"|SSLContext\.getInstance\s*\(\s*\"TLSv1\.1\"",
    "Insecure SSL/TLS Version",
    lambda x: True,
    8,
    "Use TLS 1.2 or higher. SSLv3, TLS 1.0/1.1 are vulnerable to POODLE/BEAST.",
    tags=["crypto", "ssl", "tls", "deprecated"]
)

add(
    "crypto",
    "certificate_pinning_bypass",
    r"X509TrustManager|TrustManagerFactory|sslSocketFactory|hostnameVerifier",
    "Certificate Pinning Configuration",
    lambda x: True,
    4,
    "Verify certificate pinning is properly implemented and not bypassed.",
    tags=["crypto", "pinning", "certificate", "ssl"]
)

add(
    "crypto",
    "weak_key_derivation",
    r"PBKDF1|KeySpec|SecretKeyFactory\.getInstance\s*\(\s*\"PBKDF2WithHmacSHA1\"",
    "Weak Key Derivation",
    lambda x: True,
    6,
    "Use PBKDF2WithHmacSHA256 or Argon2 with high iteration counts.",
    tags=["crypto", "kdf", "pbkdf2", "password"]
)

add(
    "crypto",
    "hardcoded_keystore_pass",
    r"(?:keystore|key[_-]?store)[_-]?pass(?:word)?\s*[=:]\s*[\"']([^\"']{4,})[\"']",
    "Hardcoded Keystore Password",
    lambda x: len(x) >= 4,
    8,
    "Keystore passwords should be user-provided or use Android Keystore system.",
    tags=["crypto", "keystore", "password", "hardcoded"]
)

add(
    "crypto",
    "rsa_no_padding",
    r"RSA/ECB/NOPADDING|Cipher\.getInstance\s*\(\s*\"RSA/ECB/NOPADDING",
    "RSA without Padding (Insecure)",
    lambda x: True,
    9,
    "RSA without padding is vulnerable to oracle attacks. Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding.",
    tags=["crypto", "rsa", "padding", "oracle"]
)

add(
    "crypto",
    "short_key",
    r"(?:key|secret)[_-]?(?:size|length|bits)?\s*[=:]\s*[\"']?(64|128|192)[\"']?(?!\d)",
    "Short Cryptographic Key",
    lambda x: int(x) < 256,
    7,
    "Key length < 256 bits may be vulnerable to brute force.",
    tags=["crypto", "key", "length", "short"]
)


# ============================================================
# 4. WEBVIEW VULNERABILITIES (Expanded)
# ============================================================

add(
    "webview",
    "javascript_enabled",
    r"setJavaScriptEnabled\s*\(\s*true\s*\)",
    "JavaScript Enabled in WebView",
    lambda x: True,
    5,
    "Necessary for JS but increases attack surface. Verify no user-controlled URLs.",
    tags=["webview", "javascript", "xss"]
)

add(
    "webview",
    "javascript_interface",
    r"@JavascriptInterface|addJavascriptInterface\s*\(",
    "JavaScript Interface Bridge (RCE Risk)",
    lambda x: True,
    9,
    "CRITICAL: Exposed Java bridge. Check for reflection/command injection.",
    tags=["webview", "jsbridge", "rce", "javascript", "critical"]
)

add(
    "webview",
    "file_access_enabled",
    r"setAllowFileAccess\s*\(\s*true\s*\)",
    "WebView File Access Enabled",
    lambda x: True,
    6,
    "Allows file:// access. Combine with setAllowFileAccessFromFileURLs for UXSS.",
    tags=["webview", "file", "access", "uxss"]
)

add(
    "webview",
    "file_access_from_file_urls",
    r"setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)",
    "File Access from File URLs (UXSS)",
    lambda x: True,
    8,
    "Allows local file theft via XSS in local HTML files.",
    tags=["webview", "file", "uxss", "xss"]
)

add(
    "webview",
    "universal_access_from_file_urls",
    r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)",
    "Universal Access from File URLs (Critical UXSS)",
    lambda x: True,
    9,
    "Allows cross-origin requests from local files. Steal cookies/tokens.",
    tags=["webview", "cors", "uxss", "critical", "xss"]
)

add(
    "webview",
    "mixed_content_allowed",
    r"mixedContentMode\s*=\s*MIXED_CONTENT_ALWAYS_ALLOW|setMixedContentMode\s*\(\s*WebSettings\.MIXED_CONTENT_ALWAYS_ALLOW\s*\)",
    "Mixed Content Allowed (HTTP on HTTPS)",
    lambda x: True,
    7,
    "Allows loading HTTP content on HTTPS pages. MITM risk.",
    tags=["webview", "mixed", "content", "mitm"]
)

add(
    "webview",
    "geolocation_enabled",
    r"setGeolocationEnabled\s*\(\s*true\s*\)",
    "Geolocation Enabled in WebView",
    lambda x: True,
    4,
    "Verify geolocation permissions are properly requested and used.",
    tags=["webview", "geolocation", "privacy"]
)

add(
    "webview",
    "database_enabled",
    r"setDatabaseEnabled\s*\(\s*true\s*\)",
    "WebView Database Enabled (Deprecated)",
    lambda x: True,
    5,
    "WebSQL Database is deprecated and may have security issues.",
    tags=["webview", "database", "websql", "deprecated"]
)

add(
    "webview",
    "dom_storage_enabled",
    r"setDomStorageEnabled\s*\(\s*true\s*\)",
    "DOM Storage Enabled",
    lambda x: True,
    3,
    "LocalStorage may persist sensitive data. Clear on logout.",
    tags=["webview", "dom", "storage", "localstorage"]
)

add(
    "webview",
    "save_password_enabled",
    r"setSavePassword\s*\(\s*true\s*\)",
    "WebView Save Password Enabled (Deprecated/Insecure)",
    lambda x: True,
    7,
    "WebView stores passwords insecurely. Deprecated in API 18+.",
    tags=["webview", "password", "storage", "insecure"]
)

add(
    "webview",
    "load_url_variable",
    r"loadUrl\s*\(\s*[a-zA-Z0-9_]+\s*\)|loadUrl\s*\(\s*getIntent\(\)\.getDataString\(\)",
    "Dynamic URL Loading in WebView",
    lambda x: True,
    7,
    "User-controlled URL loading. Check for URL validation to prevent phishing/file theft.",
    tags=["webview", "url", "dynamic", "injection"]
)

add(
    "webview",
    "load_data_with_base_url",
    r"loadDataWithBaseURL\s*\(",
    "loadDataWithBaseURL Usage",
    lambda x: True,
    6,
    "Base URL injection possible. Verify base URL is trusted.",
    tags=["webview", "baseurl", "injection"]
)

add(
    "webview",
    "javascript_can_open_windows",
    r"setJavaScriptCanOpenWindowsAutomatically\s*\(\s*true\s*\)",
    "JS Can Open Windows Automatically",
    lambda x: True,
    5,
    "May allow unwanted popups or tabnabbing attacks.",
    tags=["webview", "javascript", "window", "popup"]
)

add(
    "webview",
    "web_contents_debugging",
    r"setWebContentsDebuggingEnabled\s*\(\s*true\s*\)",
    "WebView Debugging Enabled",
    lambda x: True,
    6,
    "Remote debugging enabled. Remove in production builds.",
    tags=["webview", "debug", "remote", "production"]
)

add(
    "webview",
    "set_proxy",
    r"WebView\.setProxy|ProxySelector|Proxy\.HTTP",
    "WebView Proxy Configuration",
    lambda x: True,
    4,
    "Verify proxy settings don't allow traffic interception.",
    tags=["webview", "proxy", "network"]
)


# ============================================================
# 5. EXPOSED COMPONENTS (Expanded)
# ============================================================

add(
    "components",
    "exported_activity",
    r"<activity[^>]*android:exported\s*=\s*\"true\"",
    "Exported Activity (Publicly Accessible)",
    lambda x: True,
    6,
    "Can be launched by any app. Check for intent injection and auth bypass.",
    tags=["component", "activity", "exported", "injection"]
)

add(
    "components",
    "exported_service",
    r"<service[^>]*android:exported\s*=\s*\"true\"",
    "Exported Service (Publicly Accessible)",
    lambda x: True,
    7,
    "Services can be bound/started by malicious apps. Check permissions.",
    tags=["component", "service", "exported", "binder"]
)

add(
    "components",
    "exported_receiver",
    r"<receiver[^>]*android:exported\s*=\s*\"true\"",
    "Exported Broadcast Receiver",
    lambda x: True,
    7,
    "Receives broadcasts from any app. Check for sensitive action handling.",
    tags=["component", "receiver", "broadcast", "exported"]
)

add(
    "components",
    "exported_provider",
    r"<provider[^>]*android:exported\s*=\s*\"true\"",
    "Exported Content Provider",
    lambda x: True,
    8,
    "CRITICAL: File/data access to all apps. Check for path traversal and SQL injection.",
    tags=["component", "provider", "content", "exported", "critical"]
)

add(
    "components",
    "implicit_export_activity",
    r"<activity[^>]*<intent-filter>[^<]*<action[^>]*android:name=\"android\.intent\.action\.(VIEW|SEND|MAIN)\"",
    "Implicitly Exported Activity (Intent Filter)",
    lambda x: True,
    5,
    "Android <12 exports components with intent filters by default. Explicitly set exported=\"false\".",
    tags=["component", "activity", "implicit", "intent-filter"]
)

add(
    "components",
    "task_affinity",
    r"android:taskAffinity\s*=\s*\"[^\"]*\"",
    "Custom Task Affinity (Task Hijacking)",
    lambda x: True,
    6,
    "Task affinity manipulation can lead to UI spoofing and phishing.",
    tags=["component", "task", "affinity", "hijacking", "ui"]
)

add(
    "components",
    "launch_mode_single_task",
    r"android:launchMode\s*=\s*\"singleTask\"",
    "Single Task Launch Mode (Task Hijacking)",
    lambda x: True,
    6,
    "singleTask launch mode vulnerable to task hijacking on Android < 11.",
    tags=["component", "launchmode", "singletask", "hijacking"]
)

add(
    "components",
    "allow_task_reparenting",
    r"android:allowTaskReparenting\s*=\s*\"true\"",
    "Allow Task Reparenting (Task Hijacking)",
    lambda x: True,
    6,
    "Task reparenting can be exploited for UI spoofing.",
    tags=["component", "task", "reparenting", "hijacking"]
)

add(
    "components",
    "process_attribute",
    r"android:process\s*=\s*\"[^\"]*\"",
    "Custom Process Attribute",
    lambda x: True,
    4,
    "Running in separate process may expose memory to other apps with same UID.",
    tags=["component", "process", "memory", "isolation"]
)

add(
    "components",
    "intent_get_extra",
    r"getIntent\(\)\.get(Extras|StringExtra|IntExtra|BooleanExtra|SerializableExtra|ParcelableExtra)",
    "Intent Extra Retrieval (Injection Source)",
    lambda x: True,
    5,
    "Source of Intent Injection. Verify all extras are validated before use.",
    tags=["component", "intent", "injection", "source"]
)

add(
    "components",
    "intent_parse_uri",
    r"Intent\.parseUri|Intent\.getIntentOld",
    "Intent Parsing from URI (Injection)",
    lambda x: True,
    7,
    "Parsing intents from URIs can lead to intent injection and arbitrary code execution.",
    tags=["component", "intent", "parse", "uri", "injection"]
)

add(
    "components",
    "pending_intent_immutable",
    r"PendingIntent\.get(Activity|Service|Broadcast)\s*\([^)]*PendingIntent\.FLAG_(IMMUTABLE|MUTABLE)",
    "PendingIntent Mutability Flag",
    lambda x: True,
    5,
    "FLAG_MUTABLE on Android < 12 allows intent hijacking. Use FLAG_IMMUTABLE.",
    tags=["component", "pendingintent", "mutable", "hijacking"]
)

add(
    "components",
    "sticky_broadcast",
    r"sendStickyBroadcast|sendStickyOrderedBroadcast",
    "Sticky Broadcast Usage (Deprecated)",
    lambda x: True,
    7,
    "Sticky broadcasts are deprecated and insecure. Any app can receive them.",
    tags=["component", "broadcast", "sticky", "deprecated", "information-disclosure"]
)

add(
    "components",
    "ordered_broadcast",
    r"sendOrderedBroadcast",
    "Ordered Broadcast (Interceptor Risk)",
    lambda x: True,
    5,
    "Malicious apps can intercept and abort ordered broadcasts.",
    tags=["component", "broadcast", "ordered", "interceptor"]
)


# ============================================================
# 6. INSECURE STORAGE (Expanded)
# ============================================================

add(
    "storage",
    "world_readable",
    r"MODE_WORLD_READABLE|Context\.MODE_WORLD_READABLE",
    "World Readable File Mode (Deprecated)",
    lambda x: True,
    8,
    "Any app can read this file. Removed in API 17+ but check old apps.",
    tags=["storage", "permission", "world-readable", "deprecated"]
)

add(
    "storage",
    "world_writeable",
    r"MODE_WORLD_WRITEABLE|Context\.MODE_WORLD_WRITEABLE",
    "World Writeable File Mode (Deprecated)",
    lambda x: True,
    8,
    "Any app can modify this file. Code injection possible.",
    tags=["storage", "permission", "world-writeable", "deprecated"]
)

add(
    "storage",
    "external_storage_write",
    r"getExternalStorageDirectory|getExternalStoragePublicDirectory|Environment\.getExternalStorage",
    "External Storage Usage (World Readable)",
    lambda x: True,
    6,
    "SD card files readable by any app with STORAGE permission. Encrypt sensitive data.",
    tags=["storage", "external", "sdcard", "public"]
)

add(
    "storage",
    "shared_prefs_world_readable",
    r"getSharedPreferences\s*\([^)]*,\s*Context\.MODE_WORLD_READABLE\s*\)",
    "SharedPreferences World Readable",
    lambda x: True,
    9,
    "CRITICAL: SharedPrefs readable by all apps. Store sensitive data in EncryptedSharedPreferences.",
    tags=["storage", "sharedpreferences", "world-readable", "critical"]
)

add(
    "storage",
    "shared_prefs_clear_text",
    r"getSharedPreferences\s*\([^)]*,\s*Context\.MODE_PRIVATE\s*\)",
    "SharedPreferences without Encryption",
    lambda x: True,
    5,
    "SharedPrefs stored in cleartext XML. Use EncryptedSharedPreferences for sensitive data.",
    tags=["storage", "sharedpreferences", "cleartext", "encryption"]
)

add(
    "storage",
    "sqlite_database",
    r"SQLiteDatabase\.openOrCreateDatabase|SQLiteOpenHelper|Room\.databaseBuilder",
    "SQLite Database Usage",
    lambda x: True,
    4,
    "Verify SQL injection protections and encryption (SQLCipher).",
    tags=["storage", "sqlite", "database", "sql"]
)

add(
    "storage",
    "sqlite_clear_text",
    r"SQLiteDatabase\.openOrCreateDatabase\s*\([^,]+,\s*null\s*,",
    "SQLite Database without Password",
    lambda x: True,
    6,
    "Unencrypted SQLite database. Use SQLCipher for sensitive data.",
    tags=["storage", "sqlite", "unencrypted", "sqlcipher"]
)

add(
    "storage",
    "internal_storage_sensitive",
    r"openFileOutput\s*\(\s*[\"'](?:password|secret|key|token|credential|auth)[\"']",
    "Sensitive Filename in Internal Storage",
    lambda x: True,
    5,
    "Filenames containing sensitive keywords may indicate poor data handling.",
    tags=["storage", "internal", "filename", "sensitive"]
)

add(
    "storage",
    "clipboard_usage",
    r"ClipboardManager|getSystemService\s*\(\s*Context\.CLIPBOARD_SERVICE\s*\)|clipData|setPrimaryClip",
    "Clipboard Manager Usage",
    lambda x: True,
    4,
    "Sensitive data in clipboard accessible to other apps. Clear after use.",
    tags=["storage", "clipboard", "sensitive", "privacy"]
)

add(
    "storage",
    "cache_directory",
    r"getCacheDir|getExternalCacheDir",
    "Cache Directory Usage",
    lambda x: True,
    3,
    "Cache may be accessible to other apps. Don't store sensitive data here.",
    tags=["storage", "cache", "temporary", "cleanup"]
)

add(
    "storage",
    "temp_file_creation",
    r"File\.createTempFile|createTempFile\s*\(",
    "Temporary File Creation",
    lambda x: True,
    4,
    "Temp files may have predictable names. Ensure proper permissions.",
    tags=["storage", "temp", "file", "predictable"]
)

add(
    "storage",
    "log_sensitive_data",
    r"Log\.[vdiew]\s*\([^)]*(?:password|secret|key|token|credential|ssn|credit|card)",
    "Sensitive Data in Logs",
    lambda x: True,
    8,
    "NEVER log passwords, keys, or PII. Use ProGuard to strip logs in production.",
    tags=["storage", "logging", "sensitive", "pii", "privacy"]
)

add(
    "storage",
    "screenshot_allowed",
    r"FLAG_SECURE|getWindow\(\)\.addFlags\s*\(\s*WindowManager\.LayoutParams\.FLAG_SECURE",
    "Screenshot Protection Missing",
    lambda x: "FLAG_SECURE" not in x,
    6,
    "Add FLAG_SECURE to prevent screenshots and screen recording of sensitive screens.",
    tags=["storage", "screenshot", "screen-recording", "protection"]
)

add(
    "storage",
    "backup_enabled",
    r"android:allowBackup\s*=\s*\"true\"",
    "Backup Enabled (Data Leakage)",
    lambda x: True,
    6,
    "App data backed up to Google Cloud unencrypted. Set allowBackup=\"false\" for sensitive apps.",
    tags=["storage", "backup", "cloud", "data-leakage"]
)

add(
    "storage",
    "full_backup_content",
    r"android:fullBackupContent\s*=\s*\"@xml/[^\"]*\"",
    "Full Backup Content Rules Defined",
    lambda x: True,
    4,
    "Verify backup rules don't exclude sensitive data from encryption.",
    tags=["storage", "backup", "rules", "configuration"]
)

add(
    "storage",
    "keychain_usage",
    r"KeyChain|KeyStore\.getInstance|AndroidKeyStore",
    "KeyChain/KeyStore Usage",
    lambda x: True,
    3,
    "Verify proper KeyStore usage. Keys should be stored in AndroidKeyStore, not SharedPrefs.",
    tags=["storage", "keystore", "keychain", "hardware-backed"]
)

add(
    "storage",
    "biometric_prompt",
    r"BiometricPrompt|BiometricManager|FingerprintManager",
    "Biometric Authentication",
    lambda x: True,
    4,
    "Verify biometric auth is properly implemented with CryptoObject.",
    tags=["storage", "biometric", "authentication", "fingerprint"]
)


# ============================================================
# 7. NETWORK SECURITY (Expanded)
# ============================================================

add(
    "network",
    "cleartext_traffic_allowed",
    r"android:usesCleartextTraffic\s*=\s*\"true\"",
    "Cleartext Traffic Allowed (HTTP)",
    lambda x: True,
    7,
    "App allows HTTP traffic. MITM attacks possible. Use HTTPS only.",
    tags=["network", "cleartext", "http", "mitm"]
)

add(
    "network",
    "network_security_config",
    r"android:networkSecurityConfig\s*=\s*\"@xml/[^\"]*\"",
    "Network Security Config Defined",
    lambda x: True,
    3,
    "Verify config properly pins certificates and restricts cleartext.",
    tags=["network", "security-config", "configuration", "pinning"]
)

add(
    "network",
    "trust_user_certs",
    r"<certificates\s+src\s*=\s*\"user\"|<certificates\s+src\s*=\s*\"@raw/user_certs\"",
    "User Certificates Trusted",
    lambda x: True,
    5,
    "Allows user-installed certs (Burp). Remove for production or pin certs.",
    tags=["network", "certificate", "user", "mitm", "debug"]
)

add(
    "network",
    "debug_certs_trusted",
    r"<debug-overrides>",
    "Debug Certificate Overrides",
    lambda x: True,
    6,
    "Debug certs trusted in production build. Remove debug-overrides.",
    tags=["network", "certificate", "debug", "production"]
)

add(
    "network",
    "certificate_pinning",
    r"<pin\s+digest\s*=\s*\"SHA-256\"|<pin-set",
    "Certificate Pinning Implemented",
    lambda x: True,
    2,
    "Good practice. Ensure backup pins are included.",
    tags=["network", "pinning", "certificate", "good-practice"]
)

add(
    "network",
    "hostname_verifier_bypass",
    r"AllTrustingHostnameVerifier|AllowAllHostnameVerifier|verify\s*\([^)]*\)\s*{\s*return\s+true",
    "Hostname Verification Bypass",
    lambda x: True,
    9,
    "CRITICAL: Accepts any hostname. Complete SSL bypass.",
    tags=["network", "hostname", "verification", "mitm", "critical"]
)

add(
    "network",
    "certificate_validation_bypass",
    r"checkServerTrusted\s*\([^)]*\)\s*{\s*}(?!.*throw)",
    "Certificate Validation Bypass",
    lambda x: True,
    10,
    "CRITICAL: Empty trust manager accepts ALL certificates.",
    tags=["network", "certificate", "validation", "mitm", "critical"]
)

add(
    "network",
    "insecure_socket_factory",
    r"SSLSocketFactory|SSLCertificateSocketFactory|getInsecure",
    "Custom SSLSocketFactory",
    lambda x: True,
    6,
    "Custom socket factories often disable security. Verify implementation.",
    tags=["network", "ssl", "socket", "factory", "custom"]
)

add(
    "network",
    "http_basic_auth",
    r"Authorization\s*:\s*Basic\s+[a-zA-Z0-9+/=]+|BasicAuthentication|BasicAuth",
    "HTTP Basic Authentication",
    lambda x: True,
    6,
    "Basic Auth sends credentials with every request. Use OAuth 2.0 instead.",
    tags=["network", "authentication", "basic", "credentials"]
)

add(
    "network",
    "weak_tls_version",
    r"TLSv1\.0|TLSv1\.1|SSLv3|getEnabledProtocols",
    "Weak TLS Version Enabled",
    lambda x: True,
    7,
    "TLS 1.0/1.1 and SSLv3 are broken. Force TLS 1.2+.",
    tags=["network", "tls", "ssl", "version", "weak"]
)

add(
    "network",
    "insecure_http_client",
    r"HttpClient|DefaultHttpClient|AndroidHttpClient",
    "Insecure HTTP Client (Deprecated)",
    lambda x: True,
    6,
    "Apache HTTP client is deprecated and insecure. Use OkHttp or HttpURLConnection.",
    tags=["network", "http", "client", "deprecated", "apache"]
)

add(
    "network",
    "cookie_insecure",
    r"CookieManager|setAcceptCookie\s*\(\s*true\s*\)|setAcceptThirdPartyCookies\s*\(\s*true\s*\)",
    "WebView Cookie Acceptance",
    lambda x: True,
    4,
    "Third-party cookies may enable tracking. Disable if not needed.",
    tags=["network", "cookie", "webview", "tracking", "privacy"]
)

add(
    "network",
    "proxy_detection",
    r"Proxy|ProxySelector|getDefaultHost|getDefaultPort",
    "Proxy Detection/Configuration",
    lambda x: True,
    3,
    "App detects or configures proxy. May be used to bypass security controls.",
    tags=["network", "proxy", "detection", "bypass"]
)


# ============================================================
# 8. DEEP LINK & INTENT ATTACKS (Expanded)
# ============================================================

add(
    "deeplinks",
    "custom_scheme",
    r"android:scheme\s*=\s*\"([a-z][a-z0-9+.-]+)\"",
    "Custom URL Scheme",
    lambda x: x not in ["http", "https", "file", "content", "mailto", "tel", "geo"],
    6,
    "Custom schemes can be hijacked or used for XSS. Verify intent validation.",
    tags=["deeplink", "scheme", "custom", "hijacking"]
)

add(
    "deeplinks",
    "deep_link_host",
    r"android:host\s*=\s*\"([a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9])\"",
    "Deep Link Host",
    lambda x: True,
    4,
    "Verify host validation is strict to prevent phishing.",
    tags=["deeplink", "host", "validation"]
)

add(
    "deeplinks",
    "deep_link_path_pattern",
    r"android:pathPattern\s*=\s*\"([^\"]*)\"",
    "Deep Link Path Pattern",
    lambda x: True,
    5,
    "Path patterns with wildcards may allow unintended access. Use pathPrefix for strict matching.",
    tags=["deeplink", "path", "pattern", "wildcard"]
)

add(
    "deeplinks",
    "browsable_category",
    r"<category\s+android:name\s*=\s*\"android\.intent\.category\.BROWSABLE\"",
    "Browsable Intent Category",
    lambda x: True,
    6,
    "Can be invoked from web browser. Check for intent injection via malicious links.",
    tags=["deeplink", "browsable", "browser", "web", "injection"]
)

add(
    "deeplinks",
    "default_category",
    r"<category\s+android:name\s*=\s*\"android\.intent\.category\.DEFAULT\"",
    "Default Intent Category",
    lambda x: True,
    3,
    "Implicit intent resolution. May be intercepted by malicious apps.",
    tags=["deeplink", "default", "implicit", "interception"]
)

add(
    "deeplinks",
    "intent_filter_data",
    r"<data\s+android:(scheme|host|port|path|mimeType)\s*=\s*\"",
    "Intent Filter Data Specification",
    lambda x: True,
    3,
    "Verify data filters are restrictive to prevent intent spoofing.",
    tags=["deeplink", "filter", "data", "specification"]
)

add(
    "deeplinks",
    "intent_data_string",
    r"getDataString\(\)|getData\(\)\.toString\(\)",
    "Intent Data String Access",
    lambda x: True,
    5,
    "Raw data string access may bypass validation. Parse URI properly.",
    tags=["deeplink", "data", "string", "parsing"]
)

add(
    "deeplinks",
    "intent_data_host",
    r"getData\(\)\.getHost\(\)",
    "Intent Data Host Access",
    lambda x: True,
    4,
    "Verify host validation against whitelist, not blacklist.",
    tags=["deeplink", "host", "validation", "whitelist"]
)

add(
    "deeplinks",
    "scheme_http_https",
    r"android:scheme\s*=\s*\"(http|https)\"",
    "HTTP/HTTPS Scheme Handler",
    lambda x: True,
    5,
    "App handles web URLs. Check for open redirect and XSS via malformed URLs.",
    tags=["deeplink", "http", "https", "url", "handler"]
)

add(
    "deeplinks",
    "app_links",
    r"android:autoVerify\s*=\s*\"true\"",
    "Android App Links (Auto Verify)",
    lambda x: True,
    3,
    "Auto-verification of app links. Ensure assetlinks.json is properly configured.",
    tags=["deeplink", "applinks", "autoverify", "digital-asset-links"]
)


# ============================================================
# 9. SQL INJECTION (Expanded)
# ============================================================

add(
    "sql",
    "raw_query",
    r"rawQuery\s*\(|execSQL\s*\(|query\s*\(",
    "Raw SQL Query Execution",
    lambda x: True,
    6,
    "Raw SQL methods. Verify parameterized queries are used.",
    tags=["sql", "raw", "query", "injection"]
)

add(
    "sql",
    "string_concatenation_sql",
    r"\"SELECT\s+.*\+\s*[a-zA-Z0-9_]+|\"INSERT\s+.*\+\s*[a-zA-Z0-9_]+|\"UPDATE\s+.*\+\s*[a-zA-Z0-9_]+|\"DELETE\s+.*\+\s*[a-zA-Z0-9_]+",
    "SQL String Concatenation",
    lambda x: True,
    9,
    "CRITICAL: String concatenation in SQL enables injection. Use parameterized queries.",
    tags=["sql", "injection", "concatenation", "critical"]
)

add(
    "sql",
    "format_sql",
    r"String\.format\s*\(\s*\"[^\"]*SELECT|String\.format\s*\(\s*\"[^\"]*INSERT|MessageFormat\.format",
    "SQL with String Formatting",
    lambda x: True,
    8,
    "Formatting SQL strings enables injection. Use ? placeholders.",
    tags=["sql", "injection", "format", "string"]
)

add(
    "sql",
    "content_provider_sql",
    r"query\s*\(\s*uri,\s*projection,\s*selection,\s*selectionArgs",
    "Content Provider Query",
    lambda x: True,
    5,
    "Verify selectionArgs are used properly to prevent injection in exported providers.",
    tags=["sql", "contentprovider", "query", "injection"]
)

add(
    "sql",
    "sqlite_raw_query",
    r"SQLiteQueryBuilder|setTables|appendWhere|appendWhereEscapeString",
    "SQLite Query Builder",
    lambda x: True,
    5,
    "QueryBuilder methods. Verify appendWhereEscapeString is used for user input.",
    tags=["sql", "sqlite", "querybuilder", "escape"]
)

add(
    "sql",
    "room_database",
    r"@Dao|@Query|@Insert|@Update|@Delete|RoomDatabase",
    "Room Database Usage",
    lambda x: True,
    3,
    "Room ORM detected. Verify @Query annotations don't concatenate user input.",
    tags=["sql", "room", "orm", "dao"]
)

add(
    "sql",
    "ormlite_usage",
    r"DaoManager|RuntimeExceptionDao|QueryBuilder",
    "ORMLite Usage",
    lambda x: True,
    4,
    "Verify ORMLite queries use parameterized where clauses.",
    tags=["sql", "ormlite", "orm", "dao"]
)

add(
    "sql",
    "greenDAO",
    r"DaoSession|AbstractDao|Property",
    "greenDAO ORM",
    lambda x: True,
    4,
    "Verify greenDAO queries don't use raw SQL with user input.",
    tags=["sql", "greendao", "orm", "dao"]
)

add(
    "sql",
    "objectbox_usage",
    r"BoxStore|Box<[a-zA-Z]+>|ObjectBox",
    "ObjectBox Database",
    lambda x: True,
    3,
    "NoSQL database. Verify query filters don't allow injection.",
    tags=["sql", "objectbox", "nosql", "database"]
)


# ============================================================
# 10. SERIALIZATION / DESERIALIZATION (Expanded)
# ============================================================

add(
    "serialization",
    "java_deserialization",
    r"ObjectInputStream|readObject\s*\(\s*\)|readUnshared",
    "Java Deserialization (ObjectInputStream)",
    lambda x: True,
    9,
    "CRITICAL: Java deserialization is dangerous. Implement look-ahead deserialization or avoid.",
    tags=["serialization", "java", "deserialization", "objectinputstream", "critical"]
)

add(
    "serialization",
    "json_parsing",
    r"JSONObject|JSONArray|JSONTokener|JsonParser|fromJson|toJson",
    "JSON Parsing",
    lambda x: True,
    3,
    "Verify JSON parsers don't enable arbitrary object instantiation (Jackson, Fastjson).",
    tags=["serialization", "json", "parsing"]
)

add(
    "serialization",
    "jackson_deserialization",
    r"ObjectMapper|readValue|enableDefaultTyping|activateDefaultTyping",
    "Jackson Deserialization",
    lambda x: True,
    7,
    "Jackson default typing enables remote code execution. Disable or use whitelist.",
    tags=["serialization", "jackson", "deserialization", "rce"]
)

add(
    "serialization",
    "fastjson_usage",
    r"JSON\.parseObject|JSON\.parse|com\.alibaba\.fastjson",
    "Fastjson Usage",
    lambda x: True,
    8,
    "Fastjson has history of RCE vulnerabilities. Update to latest version.",
    tags=["serialization", "fastjson", "deserialization", "rce"]
)

add(
    "serialization",
    "gson_usage",
    r"Gson|fromJson|TypeToken",
    "Gson Deserialization",
    lambda x: True,
    4,
    "Gson is safer but verify custom TypeAdapters don't enable code execution.",
    tags=["serialization", "gson", "deserialization"]
)

add(
    "serialization",
    "parcelable_usage",
    r"Parcelable|Parcel\.readValue|Parcel\.readParcelable",
    "Parcelable Implementation",
    lambda x: True,
    5,
    "Verify Parcelable read/write order matches. Mismatch = data corruption.",
    tags=["serialization", "parcelable", "android", "parcel"]
)

add(
    "serialization",
    "serializable_interface",
    r"implements\s+Serializable|serialVersionUID",
    "Java Serializable",
    lambda x: True,
    5,
    "Serializable is slower and less secure than Parcelable. Avoid for Android.",
    tags=["serialization", "serializable", "java", "legacy"]
)

add(
    "serialization",
    "kotlin_serialization",
    r"@Serializable|KotlinxSerialization|Json\.decodeFromString",
    "Kotlin Serialization",
    lambda x: True,
    3,
    "Kotlinx.serialization is safe by default. Verify no custom serializers enable RCE.",
    tags=["serialization", "kotlin", "serialization", "safe"]
)

add(
    "serialization",
    "xml_parsing",
    r"XmlPullParser|SAXParser|DocumentBuilder|XMLReader",
    "XML Parsing",
    lambda x: True,
    5,
    "XML parsers vulnerable to XXE. Disable DTDs and external entities.",
    tags=["serialization", "xml", "xxe", "parsing"]
)

add(
    "serialization",
    "xxe_vulnerable",
    r"setFeature\s*\(\s*\"http://apache\.org/xml/features/disallow-doctype-decl\",\s*false|setFeature\s*\(\s*\"http://xml\.org/sax/features/external-general-entities\",\s*true",
    "XXE Vulnerability (External Entities)",
    lambda x: True,
    9,
    "CRITICAL: External entities enabled. XXE can read local files and SSRF.",
    tags=["serialization", "xml", "xxe", "external-entities", "critical"]
)

add(
    "serialization",
    "yaml_parsing",
    r"Yaml|YamlLoader|load\s*\(|SnakeYAML",
    "YAML Parsing",
    lambda x: True,
    7,
    "YAML deserialization can execute arbitrary code. Use SafeConstructor.",
    tags=["serialization", "yaml", "deserialization", "code-execution"]
)

add(
    "serialization",
    "pickle_usage",
    r"pickle\.loads|pickle\.load|cPickle|unpickle",
    "Python Pickle (Cross-platform risk)",
    lambda x: True,
    8,
    "Pickle executes arbitrary code. Never unpickle untrusted data.",
    tags=["serialization", "pickle", "python", "code-execution"]
)


# ============================================================
# 11. FIREBASE & CLOUD CONFIGURATION (Expanded)
# ============================================================

add(
    "firebase",
    "google_services_json",
    r"google-services\.json|\"current_key\"|\"mobilesdk_app_id\"",
    "google-services.json Configuration",
    lambda x: True,
    5,
    "Verify API keys in google-services.json are restricted to app fingerprint.",
    tags=["firebase", "google-services", "configuration"]
)

add(
    "firebase",
    "firebase_database_url",
    r"\"firebase_url\"|\"databaseURL\"|https://[a-z0-9-]+\.firebaseio\.com",
    "Firebase Realtime Database URL",
    validate_url,
    6,
    "Check database rules are not open (read: true, write: true).",
    tags=["firebase", "database", "realtime", "url"]
)

add(
    "firebase",
    "firebase_storage_url",
    r"\"storageBucket\"|gs://[a-z0-9-]+\.appspot\.com",
    "Firebase Storage Bucket",
    lambda x: True,
    5,
    "Verify Storage security rules restrict access to authenticated users.",
    tags=["firebase", "storage", "bucket", "rules"]
)

add(
    "firebase",
    "firebase_cloud_messaging",
    r"\"messagingSenderId\"|\"gcm_sender_id\"",
    "Firebase Cloud Messaging",
    lambda x: True,
    3,
    "FCM sender ID is public but verify server keys are not in client.",
    tags=["firebase", "fcm", "messaging", "push"]
)

add(
    "firebase",
    "firebase_crashlytics",
    r"Fabric|Crashlytics|FirebaseCrashlytics|setCrashlyticsCollectionEnabled",
    "Firebase Crashlytics",
    lambda x: True,
    4,
    "Crash reports may contain sensitive data. Verify data masking.",
    tags=["firebase", "crashlytics", "logging", "privacy"]
)

add(
    "firebase",
    "firebase_performance",
    r"FirebasePerformance|PerformanceMonitoring",
    "Firebase Performance Monitoring",
    lambda x: True,
    3,
    "Performance traces may leak internal method names and network patterns.",
    tags=["firebase", "performance", "monitoring", "privacy"]
)

add(
    "firebase",
    "firebase_analytics",
    r"FirebaseAnalytics|logEvent|setUserProperty",
    "Firebase Analytics",
    lambda x: True,
    4,
    "Verify no PII or sensitive events are logged to Analytics.",
    tags=["firebase", "analytics", "privacy", "pii"]
)

add(
    "firebase",
    "firebase_auth",
    r"FirebaseAuth|signInWith|createUserWith|getCurrentUser",
    "Firebase Authentication",
    lambda x: True,
    4,
    "Verify auth state listeners don't expose sensitive user data.",
    tags=["firebase", "auth", "authentication", "user"]
)

add(
    "firebase",
    "firebase_remote_config",
    r"FirebaseRemoteConfig|remoteConfig|fetchAndActivate",
    "Firebase Remote Config",
    lambda x: True,
    5,
    "Remote config can be modified by attackers. Don't store security controls here.",
    tags=["firebase", "remote-config", "configuration", "tampering"]
)

add(
    "firebase",
    "firebase_dynamic_links",
    r"FirebaseDynamicLinks|getDynamicLink|createDynamicLink",
    "Firebase Dynamic Links",
    lambda x: True,
    4,
    "Verify deep link validation in dynamic links to prevent phishing.",
    tags=["firebase", "dynamic-links", "deeplink", "phishing"]
)

add(
    "firebase",
    "firebase_ml",
    r"FirebaseML|FirebaseModelInterpreter|FirebaseVision",
    "Firebase Machine Learning",
    lambda x: True,
    3,
    "ML models may be extracted from APK. Protect intellectual property.",
    tags=["firebase", "ml", "machine-learning", "model-theft"]
)

add(
    "firebase",
    "firebase_app_check",
    r"FirebaseAppCheck|SafetyNetAppCheckProviderFactory|PlayIntegrityAppCheckProviderFactory",
    "Firebase App Check",
    lambda x: True,
    4,
    "App Check helps prevent abuse. Ensure it's enforced on backend.",
    tags=["firebase", "appcheck", "integrity", "abuse"]
)


# ============================================================
# 12. JWT & TOKEN HANDLING (Expanded)
# ============================================================

add(
    "jwt",
    "jwt_hardcoded",
    r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
    "Hardcoded JWT Token",
    is_jwt,
    8,
    "JWTs should not be hardcoded. They expire and should be generated server-side.",
    tags=["jwt", "token", "hardcoded", "authentication"]
)

add(
    "jwt",
    "jwt_weak_secret",
    r"(?:jwt|token)[_-]?(?:secret|key)\s*[=:]\s*[\"']([a-zA-Z0-9_-]{4,20})[\"']",
    "Weak JWT Secret",
    lambda x: len(x) < 32,
    9,
    "JWT secrets must be strong (256+ bits). Weak secrets can be brute forced.",
    tags=["jwt", "secret", "weak", "brute-force"]
)

add(
    "jwt",
    "jwt_none_algorithm",
    r"\"alg\":\s*\"none\"|Algorithm\.none",
    "JWT 'none' Algorithm (Unsecured)",
    lambda x: True,
    10,
    "CRITICAL: 'none' algorithm allows token forgery. Reject alg=none.",
    tags=["jwt", "algorithm", "none", "forgery", "critical"]
)

add(
    "jwt",
    "jwt_hs256_to_rs256",
    r"\"alg\":\s*\"HS256\".*\"RSA|RS256",
    "JWT Algorithm Confusion (RS256/HS256)",
    lambda x: True,
    8,
    "RS256 public key used as HS256 secret enables forgery. Use separate keys.",
    tags=["jwt", "algorithm", "confusion", "rs256", "hs256"]
)

add(
    "jwt",
    "jwt_decode_no_verify",
    r"JWT\.decode|decodeJwt|parseJwt.*(?!verify)",
    "JWT Decoding without Verification",
    lambda x: True,
    9,
    "CRITICAL: Decoding JWT without signature verification allows forgery.",
    tags=["jwt", "decode", "verification", "forgery", "critical"]
)

add(
    "jwt",
    "jwt_library",
    r"io\.jsonwebtoken|com\.auth0\.java-jwt|com\.nimbusds\.jose",
    "JWT Library Usage",
    lambda x: True,
    3,
    "Verify JWT library is up-to-date and properly configured.",
    tags=["jwt", "library", "dependency"]
)

add(
    "jwt",
    "oauth_state_param",
    r"state\s*[=:]\s*[\"']([a-zA-Z0-9_-]{10,})[\"']",
    "OAuth State Parameter",
    lambda x: len(x) >= 10,
    5,
    "State parameter must be random and verified to prevent CSRF.",
    tags=["jwt", "oauth", "state", "csrf", "parameter"]
)

add(
    "jwt",
    "oauth_code_intercept",
    r"onActivityResult.*requestCode|handleAuthorizationResponse",
    "OAuth Authorization Code Handling",
    lambda x: True,
    6,
    "Verify OAuth code exchange uses PKCE to prevent interception attacks.",
    tags=["jwt", "oauth", "code", "pkce", "interception"]
)


# ============================================================
# 13. NATIVE CODE / JNI (Expanded)
# ============================================================

add(
    "native",
    "native_library_loading",
    r"System\.loadLibrary\s*\(\s*\"([^\"]+)\"|System\.load\s*\(\s*\"([^\"]+)\"",
    "Native Library Loading",
    lambda x: len(x) > 0,
    5,
    "Native libraries (.so) can be extracted and analyzed. Check for hardcoded secrets in JNI.",
    tags=["native", "jni", "library", "so", "loading"]
)

add(
    "native",
    "jni_method_call",
    r"native\s+\w+|JNIEXPORT|JNICALL|Java_com_",
    "JNI Method Declaration",
    lambda x: True,
    4,
    "JNI bridges Java to native code. Verify input validation in native methods.",
    tags=["native", "jni", "method", "declaration"]
)

add(
    "native",
    "native_activity",
    r"NativeActivity|android\.app\.NativeActivity",
    "Native Activity",
    lambda x: True,
    4,
    "NativeActivity runs C/C++ main(). Check for buffer overflows and memory corruption.",
    tags=["native", "activity", "nativeactivity", "cpp"]
)

add(
    "native",
    "unsafe_coding",
    r"strcpy|strcat|sprintf|gets|scanf|memcpy|memmove|alloca",
    "Unsafe C Functions",
    lambda x: True,
    7,
    "Unsafe C functions enable buffer overflows. Use strncpy, strncat, snprintf.",
    tags=["native", "c", "unsafe", "buffer-overflow", "memory"]
)

add(
    "native",
    "exec_family",
    r"execl|execlp|execle|execv|execvp|execvpe|system\(",
    "Process Execution (exec/system)",
    lambda x: True,
    8,
    "Executing shell commands from native code is dangerous. Command injection possible.",
    tags=["native", "exec", "system", "command-injection", "shell"]
)

add(
    "native",
    "ptrace_usage",
    r"ptrace\s*\(",
    "Ptrace System Call (Anti-Debug)",
    lambda x: True,
    5,
    "Ptrace used for anti-debugging or process injection. Verify legitimate use.",
    tags=["native", "ptrace", "anti-debug", "injection"]
)

add(
    "native",
    "frida_detection",
    r"frida|FRIDA|frida-gadget|frida-server",
    "Frida Detection",
    lambda x: True,
    4,
    "App attempts to detect Frida instrumentation. Verify bypasses don't exist.",
    tags=["native", "frida", "detection", "instrumentation", "anti-tamper"]
)

add(
    "native",
    "root_detection",
    r"su|Superuser|SuperSU|Magisk|root|RootTools|isDeviceRooted",
    "Root Detection",
    lambda x: True,
    3,
    "Root detection present. Verify it's not easily bypassed.",
    tags=["native", "root", "detection", "jailbreak", "anti-tamper"]
)

add(
    "native",
    "obfuscation_native",
    r"OLLVM|obfuscator|flatten|bogus|opaque",
    "Native Code Obfuscation",
    lambda x: True,
    3,
    "Native code obfuscation detected. May indicate sensitive logic worth protecting.",
    tags=["native", "obfuscation", "ollvm", "protection"]
)

add(
    "native",
    "openssl_usage",
    r"OpenSSL|SSL_CTX|SSL_new|SSL_connect",
    "OpenSSL Usage",
    lambda x: True,
    4,
    "Verify OpenSSL version is up-to-date (no Heartbleed, POODLE).",
    tags=["native", "openssl", "ssl", "tls", "crypto"]
)

add(
    "native",
    "crypto_native",
    r"AES_encrypt|AES_decrypt|RSA_public_encrypt|RSA_private_decrypt|EVP_CipherInit",
    "Native Cryptography",
    lambda x: True,
    5,
    "Native crypto implementation. Verify no padding oracle or side-channel vulnerabilities.",
    tags=["native", "crypto", "aes", "rsa", "implementation"]
)


# ============================================================
# 14. LOGGING & DEBUGGING (New Category)
# ============================================================

add(
    "logging",
    "android_log",
    r"Log\.v\s*\(|Log\.d\s*\(|Log\.i\s*\(|Log\.w\s*\(|Log\.e\s*\(",
    "Android Log Usage",
    lambda x: True,
    3,
    "Logs are readable on rooted devices. Don't log sensitive data.",
    tags=["logging", "android", "logcat", "verbose"]
)

add(
    "logging",
    "system_out_print",
    r"System\.out\.print|System\.err\.print",
    "System Output Logging",
    lambda x: True,
    4,
    "System.out is logged. Remove in production builds.",
    tags=["logging", "system", "output", "production"]
)

add(
    "logging",
    "print_stack_trace",
    r"printStackTrace\s*\(\s*\)|\.getStackTrace\(\)",
    "Stack Trace Printing",
    lambda x: True,
    5,
    "Stack traces reveal internal code structure. Remove in production.",
    tags=["logging", "stacktrace", "information-disclosure"]
)

add(
    "logging",
    "debug_log_sensitive",
    r"Log\.[vdiew]\s*\([^)]*(?:password|secret|key|token|credential|auth|session)",
    "Sensitive Data in Logs",
    lambda x: True,
    9,
    "CRITICAL: Logging sensitive data. This is a severe security risk.",
    tags=["logging", "sensitive", "password", "secret", "critical"]
)

add(
    "logging",
    "timber_logging",
    r"Timber\.d|Timber\.e|Timber\.i|Timber\.v|Timber\.w",
    "Timber Logging Library",
    lambda x: True,
    3,
    "Timber logging detected. Ensure no sensitive data is logged.",
    tags=["logging", "timber", "library"]
)

add(
    "logging",
    "firebase_crashlytics_log",
    r"Crashlytics\.log|FirebaseCrashlytics\.getInstance\(\)\.log",
    "Crashlytics Custom Logging",
    lambda x: True,
    5,
    "Crashlytics logs persist to disk. Don't log sensitive user data.",
    tags=["logging", "crashlytics", "crash", "persistent"]
)

add(
    "logging",
    "debug_mode_enabled",
    r"BuildConfig\.DEBUG\s*&&|if\s*\(\s*BuildConfig\.DEBUG\s*\)",
    "Debug Mode Conditional",
    lambda x: True,
    4,
    "Debug-only code paths. Ensure these don't bypass security in production.",
    tags=["logging", "debug", "buildconfig", "conditional"]
)

add(
    "logging",
    "strict_mode_enabled",
    r"StrictMode\.setThreadPolicy|StrictMode\.setVmPolicy|detectAll\(\)",
    "StrictMode Enabled",
    lambda x: True,
    3,
    "StrictMode detects policy violations. Should be disabled in production.",
    tags=["logging", "strictmode", "debug", "development"]
)


# ============================================================
# 15. OVERLAY & ACCESSIBILITY ATTACKS (New Category)
# ============================================================

add(
    "overlay",
    "system_alert_window",
    r"SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY|TYPE_PHONE|TYPE_SYSTEM_ALERT",
    "System Alert Window Permission",
    lambda x: True,
    7,
    "Overlay permission enables tapjacking and UI spoofing attacks.",
    tags=["overlay", "system-alert-window", "permission", "tapjacking"]
)

add(
    "overlay",
    "window_manager_add_view",
    r"WindowManager\.addView|addView\s*\(\s*view,\s*WindowManager\.LayoutParams",
    "Window Manager Add View",
    lambda x: True,
    6,
    "Adding views to WindowManager. Verify not used for malicious overlays.",
    tags=["overlay", "windowmanager", "addview", "ui"]
)

add(
    "overlay",
    "filter_touch_events",
    r"FLAG_NOT_TOUCH_MODAL|FLAG_WATCH_OUTSIDE_TOUCH",
    "Touch Event Filtering Flags",
    lambda x: True,
    5,
    "These flags may allow touch events to pass through overlays (tapjacking).",
    tags=["overlay", "touch", "filter", "tapjacking", "flags"]
)

add(
    "overlay",
    "toast_custom_view",
    r"Toast\.setView|Toast\.makeText.*\.setView",
    "Custom Toast Views",
    lambda x: True,
    4,
    "Custom Toasts can be used for UI spoofing on older Android versions.",
    tags=["overlay", "toast", "custom", "ui-spoofing"]
)

add(
    "overlay",
    "activity_transparent",
    r"android:theme\s*=\s*\"@android:style/Theme\.Translucent|android:background\s*=\s*\"@android:color/transparent",
    "Transparent Activity Theme",
    lambda x: True,
    5,
    "Transparent activities can be used for phishing overlays.",
    tags=["overlay", "transparent", "activity", "theme", "phishing"]
)

add(
    "accessibility",
    "accessibility_service",
    r"AccessibilityService|onAccessibilityEvent|AccessibilityEvent",
    "Accessibility Service",
    lambda x: True,
    6,
    "Accessibility services can read screen content and perform actions. Malware vector.",
    tags=["accessibility", "service", "accessibilityservice", "screen-reader"]
)

add(
    "accessibility",
    "bind_accessibility_service",
    r"android\.accessibilityservice\.AccessibilityService|BIND_ACCESSIBILITY_SERVICE",
    "Accessibility Service Binding",
    lambda x: True,
    7,
    "App binds to accessibility service. Verify this is not a banking trojan behavior.",
    tags=["accessibility", "bind", "service", "malware"]
)

add(
    "accessibility",
    "perform_global_action",
    r"performGlobalAction\s*\(\s*GLOBAL_ACTION_|performAction\s*\(",
    "Global Action Performance",
    lambda x: True,
    6,
    "Performing global actions (back, home, recent). Malware uses this to prevent uninstall.",
    tags=["accessibility", "global-action", "perform", "malware"]
)

add(
    "accessibility",
    "accessibility_node_info",
    r"AccessibilityNodeInfo|findAccessibilityNodeInfosByText|getText\(\)",
    "Accessibility Node Info Access",
    lambda x: True,
    5,
    "Reading node info enables screen scraping. Banking malware uses this to steal credentials.",
    tags=["accessibility", "nodeinfo", "screen-scraping", "credential-theft"]
)


# ============================================================
# 16. BACKUP & DATA EXPOSURE (New Category)
# ============================================================

add(
    "backup",
    "allow_backup_true",
    r"android:allowBackup\s*=\s*\"true\"",
    "Allow Backup Enabled",
    lambda x: True,
    6,
    "App data backed up to Google Cloud unencrypted. Set to false for sensitive apps.",
    tags=["backup", "allowbackup", "cloud", "data-exposure"]
)

add(
    "backup",
    "full_backup_only",
    r"android:fullBackupOnly\s*=\s*\"true\"",
    "Full Backup Only",
    lambda x: True,
    5,
    "Auto Backup to Google Drive. Verify backup rules exclude sensitive files.",
    tags=["backup", "fullbackup", "cloud", "auto-backup"]
)

add(
    "backup",
    "backup_agent",
    r"android:backupAgent\s*=\s*\"[^\"]*\"",
    "Custom Backup Agent",
    lambda x: True,
    5,
    "Custom backup agent handles backup/restore. Verify no sensitive data leakage.",
    tags=["backup", "agent", "custom", "implementation"]
)

add(
    "backup",
    "restore_any_version",
    r"android:restoreAnyVersion\s*=\s*\"true\"",
    "Restore Any Version",
    lambda x: True,
    7,
    "Allows restore from older app versions. May restore vulnerable code paths.",
    tags=["backup", "restore", "version", "downgrade"]
)

add(
    "backup",
    "kill_after_restore",
    r"android:killAfterRestore\s*=\s*\"[^\"]*\"",
    "Kill After Restore",
    lambda x: True,
    4,
    "Process killed after restore. Verify state handling doesn't expose data.",
    tags=["backup", "restore", "kill", "process"]
)

add(
    "backup",
    "auto_backup_exclusions",
    r"<exclude\s+domain\s*=\s*\"(sharedpref|database|file|root|external|cache)\"",
    "Auto Backup Exclusions",
    lambda x: True,
    4,
    "Verify exclusions properly protect sensitive data from backup.",
    tags=["backup", "exclude", "rules", "data-protection"]
)


# ============================================================
# 17. BIOMETRIC AUTHENTICATION (New Category)
# ============================================================

add(
    "biometric",
    "biometric_prompt",
    r"BiometricPrompt|BiometricPrompt\.PromptInfo|authenticate\s*\(",
    "BiometricPrompt Usage",
    lambda x: True,
    4,
    "Modern biometric auth. Verify CryptoObject is used for cryptographic binding.",
    tags=["biometric", "prompt", "authentication", "modern"]
)

add(
    "biometric",
    "fingerprint_manager",
    r"FingerprintManager|hasEnrolledFingerprints|authenticate",
    "Legacy FingerprintManager",
    lambda x: True,
    6,
    "FingerprintManager is deprecated. Use BiometricPrompt for consistency.",
    tags=["biometric", "fingerprint", "legacy", "deprecated"]
)

add(
    "biometric",
    "crypto_object",
    r"BiometricPrompt\.CryptoObject|Cipher\.getInstance|KeyGenParameterSpec",
    "CryptoObject for Biometrics",
    lambda x: True,
    3,
    "Good: CryptoObject binds biometric auth to cryptographic operation.",
    tags=["biometric", "cryptoobject", "cryptographic", "binding"]
)

add(
    "biometric",
    "set_user_authentication_required",
    r"setUserAuthenticationRequired\s*\(\s*true\s*\)",
    "Key Auth Required",
    lambda x: True,
    4,
    "Key requires user authentication. Verify duration is appropriate (biometric vs device credential).",
    tags=["biometric", "key", "authentication-required", "keystore"]
)

add(
    "biometric",
    "invalidated_by_biometric_enrollment",
    r"setInvalidatedByBiometricEnrollment\s*\(\s*true\s*\)",
    "Invalidated by Biometric Enrollment",
    lambda x: True,
    4,
    "Keys invalidated when new biometrics enrolled. Good security practice.",
    tags=["biometric", "invalidated", "enrollment", "security"]
)

add(
    "biometric",
    "biometric_weak",
    r"BIOMETRIC_WEAK|DEVICE_CREDENTIAL",
    "Weak Biometric Class",
    lambda x: True,
    5,
    "BIOMETRIC_WEAK includes face recognition which may be fooled by photos.",
    tags=["biometric", "weak", "face", "spoofing"]
)


# ============================================================
# 18. CLIPBOARD PROTECTION (New Category)
# ============================================================

add(
    "clipboard",
    "clipboard_primary_clip",
    r"setPrimaryClip\s*\(|getPrimaryClip\s*\(",
    "Primary Clipboard Access",
    lambda x: True,
    4,
    "Clipboard access detected. Sensitive data copied to clipboard is readable by other apps.",
    tags=["clipboard", "primary", "copy", "paste", "sensitive"]
)

add(
    "clipboard",
    "clipboard_manager",
    r"ClipboardManager|getSystemService\s*\(\s*Context\.CLIPBOARD_SERVICE",
    "Clipboard Manager Usage",
    lambda x: True,
    3,
    "ClipboardManager access. Clear sensitive data from clipboard after use.",
    tags=["clipboard", "manager", "access", "service"]
)

add(
    "clipboard",
    "clipboard_label",
    r"ClipData\.newPlainText\s*\(\s*[^,]+,\s*[^)]+|ClipDescription\.LABEL",
    "Clipboard Label Set",
    lambda x: True,
    3,
    "Labeling clipboard data. Doesn't prevent access by other apps.",
    tags=["clipboard", "label", "metadata", "clipdata"]
)

add(
    "clipboard",
    "password_input_type",
    r"InputType\.TYPE_TEXT_VARIATION_PASSWORD|transformationMethod\s*=\s*PasswordTransformationMethod",
    "Password Input Field",
    lambda x: True,
    3,
    "Password fields should disable copying. Check if long-press is disabled.",
    tags=["clipboard", "password", "input", "prevention"]
)


# ============================================================
# 19. SCREENSHOT PROTECTION (New Category)
# ============================================================

add(
    "screenshot",
    "flag_secure_missing",
    r"setContentView|onCreate|Activity",
    "FLAG_SECURE Check",
    lambda x: "FLAG_SECURE" not in x,
    6,
    "Window FLAG_SECURE not detected. Screenshots and screen recording allowed.",
    tags=["screenshot", "flag_secure", "protection", "missing"]
)

add(
    "screenshot",
    "flag_secure_present",
    r"FLAG_SECURE|LayoutParams\.FLAG_SECURE",
    "FLAG_SECURE Present",
    lambda x: True,
    2,
    "Good: FLAG_SECURE prevents screenshots and screen recording.",
    tags=["screenshot", "flag_secure", "protection", "present"]
)

add(
    "screenshot",
    "media_projection",
    r"MediaProjection|MediaProjectionManager|createScreenCaptureIntent",
    "Media Projection API",
    lambda x: True,
    5,
    "Screen capture API usage. Verify user consent is obtained and logged.",
    tags=["screenshot", "media-projection", "screen-capture", "api"]
)

add(
    "screenshot",
    "surface_view",
    r"SurfaceView|SurfaceHolder|setSecure\s*\(\s*true\s*\)",
    "Secure SurfaceView",
    lambda x: True,
    3,
    "setSecure(true) prevents screenshot of SurfaceView (video playback, etc).",
    tags=["screenshot", "surfaceview", "secure", "video"]
)


# ============================================================
# 20. EXPLOIT CHAIN & ADVANCED ATTACKS
# ============================================================

add(
    "exploit_chain",
    "webview_js_bridge_file_access",
    r"addJavascriptInterface.*setAllowFileAccess.*true|setAllowFileAccessFromFileURLs.*addJavascriptInterface",
    "WebView JS Bridge + File Access (Exploit Chain)",
    lambda x: True,
    10,
    "CRITICAL CHAIN: JS Bridge + File Access = Remote Code Execution via local file theft.",
    tags=["exploit-chain", "webview", "jsbridge", "file-access", "rce", "critical"]
)

add(
    "exploit_chain",
    "exported_provider_sql_traversal",
    r"android:exported.*ContentProvider|query.*selection.*uri",
    "Exported Provider + SQL Injection (Exploit Chain)",
    lambda x: True,
    9,
    "CRITICAL CHAIN: Exported provider with SQL injection = Data theft from all apps.",
    tags=["exploit-chain", "provider", "exported", "sql-injection", "data-theft"]
)

add(
    "exploit_chain",
    "deeplink_webview_injection",
    r"android:scheme.*browsable.*loadUrl|getDataString.*loadUrl",
    "Deep Link to WebView Injection (Exploit Chain)",
    lambda x: True,
    9,
    "CRITICAL CHAIN: Deep link -> WebView loadUrl = XSS, Phishing, File theft.",
    tags=["exploit-chain", "deeplink", "webview", "injection", "xss", "phishing"]
)

add(
    "exploit_chain",
    "intent_parcelable_traversal",
    r"getParcelableExtra.*Serializable|readObject.*Parcelable",
    "Intent Deserialization Chain (Exploit Chain)",
    lambda x: True,
    9,
    "CRITICAL CHAIN: Parcelable -> Deserialization = Arbitrary code execution.",
    tags=["exploit-chain", "intent", "parcelable", "deserialization", "ace"]
)

add(
    "exploit_chain",
    "backup_debuggable_extract",
    r"android:allowBackup.*android:debuggable|debuggable.*allowBackup",
    "Backup + Debuggable (Exploit Chain)",
    lambda x: True,
    8,
    "CHAIN: Backup extracts data, debuggable allows runtime manipulation = Full compromise.",
    tags=["exploit-chain", "backup", "debuggable", "extraction", "runtime"]
)

add(
    "exploit_chain",
    "cleartext_auth_basic",
    r"usesCleartextTraffic.*Authorization.*Basic|Basic.*usesCleartextTraffic",
    "Cleartext + Basic Auth (Exploit Chain)",
    lambda x: True,
    9,
    "CRITICAL CHAIN: HTTP + Basic Auth = Credential theft via MITM.",
    tags=["exploit-chain", "cleartext", "basic-auth", "mitm", "credential-theft"]
)

add(
    "exploit_chain",
    "webview_ssl_bypass",
    r"onReceivedSslError.*proceed|SslErrorHandler\.proceed",
    "WebView SSL Error Bypass (Exploit Chain)",
    lambda x: True,
    9,
    "CRITICAL: WebView ignores SSL errors = MITM attacks on HTTPS.",
    tags=["exploit-chain", "webview", "ssl", "mitm", "certificate"]
)

add(
    "exploit_chain",
    "task_affinity_hijacking",
    r"taskAffinity.*launchMode.*singleTask|singleTask.*taskAffinity",
    "Task Hijacking (Exploit Chain)",
    lambda x: True,
    8,
    "CHAIN: taskAffinity + singleTask = UI spoofing, phishing, token theft.",
    tags=["exploit-chain", "task", "affinity", "hijacking", "ui-spoofing"]
)


# ============================================================
# 21. MISCELLANEOUS PATTERNS
# ============================================================

add(
    "misc",
    "debuggable_flag",
    r"android:debuggable\s*=\s*\"true\"",
    "Debuggable Flag Enabled",
    lambda x: True,
    8,
    "App is debuggable. Remove in production. Allows runtime analysis.",
    tags=["misc", "debug", "debuggable", "production"]
)

add(
    "misc",
    "test_only_flag",
    r"android:testOnly\s*=\s*\"true\"",
    "Test Only Flag",
    lambda x: True,
    6,
    "Test-only apps can't be published to Play Store. May have debug backdoors.",
    tags=["misc", "test", "testonly", "production"]
)

add(
    "misc",
    "uses_permission_dangerous",
    r"<uses-permission\s+android:name\s*=\s*\"android\.permission\.(READ_CONTACTS|WRITE_CONTACTS|READ_SMS|SEND_SMS|READ_PHONE_STATE|CALL_PHONE|ACCESS_FINE_LOCATION|CAMERA|RECORD_AUDIO|READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE)\"",
    "Dangerous Permission Requested",
    lambda x: True,
    4,
    "Dangerous permission requested. Verify necessity and proper usage.",
    tags=["misc", "permission", "dangerous", "privacy"]
)

add(
    "misc",
    "custom_permission_protection",
    r"<permission\s+android:name\s*=\s*\"[^\"]*\"\s+android:protectionLevel\s*=\s*\"(normal|dangerous)\"",
    "Custom Permission Protection Level",
    lambda x: True,
    5,
    "Custom permissions should use 'signature' protection for inter-app communication.",
    tags=["misc", "permission", "custom", "protectionlevel"]
)

add(
    "misc",
    "broadcast_sticky_deprecated",
    r"sendStickyBroadcast|removeStickyBroadcast",
    "Sticky Broadcast (Deprecated)",
    lambda x: True,
    7,
    "Sticky broadcasts are deprecated and insecure. Use LocalBroadcastManager or explicit intents.",
    tags=["misc", "broadcast", "sticky", "deprecated", "insecure"]
)

add(
    "misc",
    "implicit_service_intent",
    r"startService\s*\(\s*new\s+Intent\s*\([^)]*\)\s*\)(?!.*setPackage)",
    "Implicit Service Intent",
    lambda x: True,
    6,
    "Implicit intents can be intercepted by malicious services. Use explicit intents or setPackage.",
    tags=["misc", "service", "intent", "implicit", "interception"]
)

add(
    "misc",
    "dynamic_broadcast_receiver",
    r"registerReceiver\s*\([^,]+,\s*new\s+IntentFilter",
    "Dynamic Broadcast Receiver",
    lambda x: True,
    5,
    "Dynamic receivers registered at runtime. Verify they're unregistered to prevent leaks.",
    tags=["misc", "broadcast", "receiver", "dynamic", "memory-leak"]
)

add(
    "misc",
    "local_file_include",
    r"openFileInput\s*\(|openFileOutput\s*\(|getFileStreamPath\s*\(",
    "Local File Operations",
    lambda x: True,
    4,
    "Local file I/O. Verify path traversal protections on filename parameters.",
    tags=["misc", "file", "local", "path-traversal"]
)

add(
    "misc",
    "reflection_usage",
    r"Class\.forName|getMethod\s*\(|getDeclaredMethod|invoke\s*\(|setAccessible\s*\(\s*true\s*\)",
    "Java Reflection",
    lambda x: True,
    5,
    "Reflection can bypass access controls and enable code injection. Verify usage.",
    tags=["misc", "reflection", "introspection", "bypass"]
)

add(
    "misc",
    "dynamic_dex_loading",
    r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader",
    "Dynamic DEX Loading",
    lambda x: True,
    7,
    "Loading DEX at runtime can execute untrusted code. Verify source integrity.",
    tags=["misc", "dex", "dynamic", "classloader", "code-execution"]
)

add(
    "misc",
    "package_manager_query",
    r"queryIntentActivities|queryBroadcastReceivers|queryContentProviders|queryIntentServices",
    "Package Manager Query",
    lambda x: True,
    3,
    "Querying installed apps. Privacy concern on Android 11+ (package visibility).",
    tags=["misc", "packagemanager", "query", "installed-apps", "privacy"]
)

add(
    "misc",
    "shared_user_id",
    r"android:sharedUserId\s*=\s*\"[^\"]*\"",
    "Shared User ID (Deprecated)",
    lambda x: True,
    6,
    "sharedUserId is deprecated in API 29+. Can lead to permission leakage between apps.",
    tags=["misc", "shareduserid", "deprecated", "permission-leakage"]
)

add(
    "misc",
    "uses_cleartext_traffic_sdk",
    r"usesCleartextTraffic.*targetSdkVersion.*(2[0-7])|targetSdkVersion.*(2[0-7]).*usesCleartextTraffic",
    "Cleartext Traffic with Low Target SDK",
    lambda x: True,
    7,
    "Low target SDK with cleartext traffic. Network security config may not be enforced.",
    tags=["misc", "cleartext", "targetsdk", "network-security"]
)

add(
    "misc",
    "intent_redirection",
    r"startActivity\s*\(\s*getIntent\(\)|startService\s*\(\s*getIntent\(\)",
    "Intent Redirection",
    lambda x: True,
    8,
    "Starting components with received intent can lead to arbitrary code execution.",
    tags=["misc", "intent", "redirection", "injection", "ace"]
)

add(
    "misc",
    "pending_intent_mutable",
    r"PendingIntent\.get.*FLAG_MUTABLE|PendingIntent\.get.*(?!FLAG_IMMUTABLE)",
    "Mutable PendingIntent",
    lambda x: True,
    7,
    "Mutable PendingIntents can be modified by receiving apps. Use FLAG_IMMUTABLE.",
    tags=["misc", "pendingintent", "mutable", "modification", "android12"]
)

add(
    "misc",
    "exported_property_read",
    r"PackageManager\.getPackageInfo|getApplicationInfo|getInstalledPackages",
    "Package Info Access",
    lambda x: True,
    3,
    "Reading package info. May leak app presence (privacy concern).",
    tags=["misc", "package", "info", "privacy", "fingerprinting"]
)


# ============================================================
# EXPORT
# ============================================================

__all__ = [
    "CATEGORIES",
    "entropy",
    "suspicious_string",
    "validate_url",
    "try_decode",
    "is_likely_password",
    "is_jwt",
    "is_hex_string",
    "contains_common_secret_keywords",
]