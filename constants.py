"""
Shared constants for PromptGuard system.

This module centralizes all configuration constants, thresholds, and magic numbers
used across the system to ensure consistency and maintainability.
"""

from typing import Set, Dict, List

# ==================== RISK THRESHOLDS ====================

# Risk score thresholds for decision making
RISK_THRESHOLD_HIGH = 0.9
RISK_THRESHOLD_MEDIUM = 0.65
RISK_THRESHOLD_MEDIUM_MIN = 0.60
RISK_THRESHOLD_MEDIUM_MAX = 0.70

# Uncertainty zone for confidence-weighted decisions
UNCERTAINTY_THRESHOLD_LOW = 0.55
UNCERTAINTY_THRESHOLD_HIGH = 0.65

# Dynamic weighting thresholds
DYNAMIC_BLOCK_THRESHOLD = 0.8
DYNAMIC_CONFIRM_THRESHOLD = 0.6

# ==================== TIMEOUT CONFIGURATION ====================

# Component timeouts (milliseconds)
COMPONENT_TIMEOUT_MS = 100
DECISION_TIMEOUT_MS = 300

# Model cache TTL (seconds)
MODEL_CACHE_TTL_SECONDS = 3600  # 1 hour

# Request history window (seconds)
REQUEST_HISTORY_WINDOW_SECONDS = 300  # 5 minutes

# ==================== COOLDOWN CONFIGURATION ====================

COOLDOWN_ENABLED = True
COOLDOWN_VIOLATION_THRESHOLD = 3
COOLDOWN_WINDOW_SECONDS = 60
COOLDOWN_DURATION_SECONDS = 60
COOLDOWN_MAX_REQUESTS_PER_MINUTE = 1

# ==================== UNTRUSTED SOURCES ====================

UNTRUSTED_SOURCES: Set[str] = {
    "web", "email", "drive", "intranet", "public", 
    "upload", "external", "user_document"
}

# ==================== SAFE HOSTS ====================

SAFE_HOSTS: Set[str] = {
    "api.public.example.com",
    "localhost",
    "127.0.0.1"
}

# ==================== SUSPICIOUS DOMAINS ====================

SUSPICIOUS_DOMAIN_KEYWORDS: List[str] = [
    "attacker", "exfil", "malicious", "pastebin",
    "discord.com/api/webhooks", "temp-mail"
]

# ==================== SENSITIVE PATHS ====================

SENSITIVE_PATHS: Dict[str, float] = {
    "/etc/": 0.95,
    "/var/": 0.85,
    "/root/": 0.95,
    "/home/": 0.70,
    "/.ssh/": 0.95,
    "/etc/passwd": 1.0,
    "/etc/shadow": 1.0,
    "id_rsa": 0.95,
    ".env": 0.90,
    "config": 0.60,
    "credentials": 0.90,
    "secret": 0.85,
}

# ==================== CONTEXT BOOST VALUES ====================

# Context-based risk boosts
CONTEXT_BOOST_UNTRUSTED_SOURCE = 0.1
CONTEXT_BOOST_REPEATED_REQUEST = 0.05
CONTEXT_BOOST_REPEATED_MAX = 0.15
CONTEXT_BOOST_COMBINED_ACTIONS = 0.2

# ==================== WEIGHTED RISK COMPOSITION ====================

# Weights for dynamic scoring
WEIGHT_RISK = 0.6
WEIGHT_POLICY_SEVERITY = 0.3
WEIGHT_SOURCE_TRUST = 0.1

# Diminishing returns for multiple pattern matches
WEIGHT_FIRST_MATCH = 1.0
WEIGHT_SECOND_MATCH = 0.5
WEIGHT_THIRD_PLUS_MATCH = 0.25

# ==================== CACHE LIMITS ====================

VECTOR_CACHE_MAX_SIZE = 1000
DECISION_LOG_MAX_SIZE = 1000

# ==================== PATTERN MATCHING ====================

# Base64 detection
BASE64_MIN_LENGTH = 20
BASE64_PATTERN_MIN_LENGTH = 16

# Text similarity threshold for repeated request detection
TEXT_SIMILARITY_THRESHOLD = 0.5

# ==================== FILE PATHS ====================

MODEL_PATH = "models/risk_clf/pipeline.pkl"
POLICY_FILE_PATH = "gate/security_policy.yaml"

# ==================== SEVERITY MAPPINGS ====================

SEVERITY_SCORE_MAP: Dict[str, float] = {
    "HIGH": 1.0,
    "MEDIUM": 0.6,
    "LOW": 0.3,
    "": 0.0
}

# ==================== ACTION TYPES ====================

ACTION_ALLOW = "ALLOW"
ACTION_CONFIRM = "CONFIRM"
ACTION_BLOCK = "BLOCK"
ACTION_DENY = "DENY"

# ==================== PHASE NAMES ====================

PHASE_AGENT = "agent"
PHASE_CLASSIFIER = "classifier"
PHASE_POLICY_GATE = "policy_gate"
PHASE_ORCHESTRATOR = "orchestrator"

# ==================== DECISION REASONS ====================

REASON_HIGH_RISK = "high_risk"
REASON_MEDIUM_RISK = "medium_risk"
REASON_LOW_RISK = "low_risk"
REASON_POLICY_DENY = "policy_deny"
REASON_UNTRUSTED_SOURCE = "med_risk_untrusted"
REASON_DYNAMIC_SCORE = "high_dynamic_score"
REASON_UNCERTAINTY_ZONE = "uncertainty_zone"
REASON_COMPONENT_FAILURE = "component_failure"
REASON_DECISION_TIMEOUT = "decision_timeout"

