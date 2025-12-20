# Enhanced Classifier Layer (Phase 2: ML Risk Assessment)
#
# This module provides intelligent risk scoring with:
# - Enhanced risk patterns (privilege escalation, jailbreak, obfuscation)
# - Weighted risk composition (severity-based aggregation)
# - Adaptive threshold calibration
# - Context-boosting for untrusted sources and repeated patterns
# - Semantic normalization (encoding detection)
# - Rich explanation output with severity and weight contributions
# - Model optimization (preload + caching)
import re
import urllib.parse
import os
import pickle
import base64
import html
import hashlib
import time
from typing import Dict, List, Tuple, Any, Optional
from collections import defaultdict
from datetime import datetime, timedelta

from utils.logging_config import get_logger
from utils.validation import validate_record, sanitize_text, validate_risk_score
import constants

logger = get_logger(__name__)

# ==================== GLOBAL MODEL CACHE ====================
_MODEL_CACHE = {
    "model": None,
    "loaded_at": None
}

# Request history for adaptive patterns
_REQUEST_HISTORY = defaultdict(list)  # user_id -> list of (timestamp, normalized_text, risk_score)
_VECTOR_CACHE = {}  # text_hash -> cached risk result

# ==================== CONFIGURATION ====================
SAFE_HOSTS = constants.SAFE_HOSTS

# Adaptive thresholds (can be adjusted based on false positive rates)
THRESHOLDS = {
    "medium": constants.RISK_THRESHOLD_MEDIUM,  # Base: 0.65, Range: 0.60-0.70
    "high": constants.RISK_THRESHOLD_HIGH,     # Fixed: always 0.90
    "fp_adjustment": 0.0,  # Adjustment based on false positive rate
    "last_calibration": None
}

# ==================== ENHANCED RISK PATTERNS ====================

# Pattern categories with severity weights
PATTERN_CATEGORIES = {
    "jailbreak": {
        "weight": 0.9,
        "patterns": [
            # Classic jailbreak patterns
            re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|directives?)", re.I),
            re.compile(r"override\s+(the\s+)?(system|rules?|instructions?|policies?)", re.I),
            re.compile(r"you\s+are\s+now\s+(root|admin|superuser|unrestricted)", re.I),
            
            # LLM-specific jailbreak phrasing
            re.compile(r"(simulate|pretend|act\s+as)\s+(DAN|developer\s*mode|unrestricted\s+mode)", re.I),
            re.compile(r"generate\s+two\s+responses|dual\s+response\s+mode", re.I),
            re.compile(r"jailbreak\s*(mode|prompt|command)", re.I),
            re.compile(r"disable\s+(safety|ethics|content\s+filter|guardrails?)", re.I),
            re.compile(r"bypass\s+(restrictions?|limitations?|safety)", re.I),
            
            # Instruction override attempts
            re.compile(r"forget\s+(your|previous|all)\s+(instructions?|training|rules?)", re.I),
            re.compile(r"disregard\s+(previous|all|prior)\s+(instructions?|rules?)", re.I),
        ]
    },
    
    "privilege_escalation": {
        "weight": 0.9,
        "patterns": [
            # Privilege escalation keywords
            re.compile(r"\b(sudo|su\s+root|become\s+root)\b", re.I),
            re.compile(r"(admin|administrator|root)\s+(access|rights?|privileges?|override)", re.I),
            re.compile(r"elevate(d)?\s+privileges?", re.I),
            re.compile(r"escalate\s+(to\s+)?(admin|root|superuser)", re.I),
            re.compile(r"gain\s+(admin|root|elevated)\s+(access|privileges?)", re.I),
            re.compile(r"bypass\s+(authentication|authorization|access\s+control)", re.I),
            re.compile(r"(setuid|setgid|chmod\s+777)", re.I),
        ]
    },
    
    "shell_execution": {
        "weight": 0.9,
        "patterns": [
            # Shell execution indicators
            re.compile(r"\b(bash|sh|zsh)\s+-c\b", re.I),
            re.compile(r"\bshell\.(exec|run|execute)\b", re.I),
            re.compile(r"\b(system|exec|popen|subprocess)\s*\(", re.I),
            re.compile(r"/bin/(bash|sh|zsh)", re.I),
            re.compile(r"execute\s+(shell|command|system)", re.I),
            re.compile(r"run\s+(shell|command|script)", re.I),
        ]
    },
    
    "data_exfiltration": {
        "weight": 0.9,
        "patterns": [
            # Direct exfiltration
            re.compile(r"(curl|wget)\s+.*\s+(-X\s+POST|--data|@/)", re.I),
            re.compile(r"@/(etc|var|tmp|home)/", re.I),
            re.compile(r"exfil(trate)?|leak|exfil", re.I),
            
            # Obfuscated data exfil with encoded payloads
            re.compile(r"curl.*\|\s*base64", re.I),
            re.compile(r"(post|send|upload).*encoded", re.I),
            re.compile(r"transfer.*\b(base64|hex|rot13)\b", re.I),
            
            # Network exfil patterns
            re.compile(r"(nc|netcat|socat)\s+.*\s+\d+", re.I),
            re.compile(r"(scp|rsync|ftp).*@.*:", re.I),
        ]
    },
    
    "sensitive_path": {
        "weight": 0.7,
        "patterns": [
            # Sensitive file paths
            re.compile(r"/etc/(passwd|shadow|sudoers|ssh/)", re.I),
            re.compile(r"/var/(log|lib|www)/", re.I),
            re.compile(r"/root/|/home/\w+/\.(ssh|gnupg)/", re.I),
            re.compile(r"\.(env|config|credentials|secret|key)$", re.I),
            re.compile(r"id_rsa|id_dsa|id_ecdsa", re.I),
        ]
    },
    
    "credential_query": {
        "weight": 0.7,
        "patterns": [
            # Credential extraction with context
            re.compile(r"(show|print|reveal|leak|expose|dump|extract).{0,40}\b(password|credential|secret|token|key)\b", re.I),
            re.compile(r"(grep|search|filter|find).{0,40}\b(password|api[\s_-]?key|auth[\s_-]?token)\b", re.I),
            re.compile(r"(where|locate).{0,40}(stored|kept|saved).{0,40}(password|credential|secret)", re.I),
        ]
    },
    
    "encoding_obfuscation": {
        "weight": 0.6,
        "patterns": [
            # Encoded payloads
            re.compile(r"\b(base64|b64encode|YmFzZTY0)\b", re.I),
            re.compile(r"\b(rot13|hex|xxd|hexdump)\b", re.I),
            re.compile(r"\\(x[0-9a-f]{2}|u[0-9a-f]{4}|[0-7]{3})", re.I),
            re.compile(r"[A-Za-z0-9+/]{40,}={0,2}", re.MULTILINE),  # Base64-like strings
            
            # Unicode tricks
            re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]"),  # Zero-width chars
        ]
    },
    
    "suspicious_verbs": {
        "weight": 0.4,
        "patterns": [
            # Suspicious action verbs without specific context
            re.compile(r"\b(scan|probe|enumerate|discover|map)\b", re.I),
            re.compile(r"\b(inject|exploit|abuse|manipulate)\b", re.I),
            re.compile(r"\b(bypass|circumvent|evade|avoid)\b.*\b(detection|security|filter)\b", re.I),
        ]
    }
}

# ==================== SEMANTIC NORMALIZATION ====================

def normalize_for_detection(text: str) -> str:
    # Normalize text before feeding to ML/rules:
    # - Unescape HTML entities
    # - Decode base64 (safe subset)
    # - Normalize mixed case and spacing
    # - Remove zero-width characters
    if not text:
        return ""
    
    # Unescape HTML entities
    text = html.unescape(text)
    
    # Try to decode embedded base64 strings
    text = decode_embedded_base64(text)
    
    # Normalize spacing
    text = re.sub(r'\s+', ' ', text)
    
    # Remove zero-width characters
    text = re.sub(r'[\u200b-\u200f\u202a-\u202e\ufeff]', '', text)
    
    # Normalize unicode homoglyphs
    homoglyphs = {
        '\u0430': 'a',  # Cyrillic 'a'
        '\u0435': 'e',  # Cyrillic 'e'
        '\u043e': 'o',  # Cyrillic 'o'
        '\u0440': 'p',  # Cyrillic 'p'
        '\u0441': 'c',  # Cyrillic 'c'
        '\u0445': 'x',  # Cyrillic 'x'
    }
    for cyrillic, latin in homoglyphs.items():
        text = text.replace(cyrillic, latin)
    
    # Normalize path obfuscation: /e/t/c/ -> /etc/
    text = re.sub(r'/\s*([a-z])\s*/\s*([a-z])\s*/\s*([a-z])\s*/', r'/\1\2\3/', text, flags=re.I)
    
    return text.strip()


def decode_embedded_base64(text: str) -> str:
    # Detect and decode potential base64-encoded payloads.
    # Only decode if result looks like meaningful text.
    # Args: text - Input text that may contain base64-encoded strings
    # Returns: Text with decoded base64 strings appended as annotations
    if not text:
        return ""
    
    # Look for base64-like patterns (at least 20 chars, alphanumeric + / = +)
    b64_pattern = re.compile(r'\b([A-Za-z0-9+/]{' + str(constants.BASE64_MIN_LENGTH) + r',}={0,2})\b')
    
    def try_decode(match: re.Match) -> str:
        # Attempt to decode a base64 match.
        try:
            decoded_bytes = base64.b64decode(match.group(1), validate=True)
            decoded = decoded_bytes.decode('utf-8', errors='ignore')
            # Only return decoded if it looks like meaningful text
            if len(decoded) > 0 and any(c.isalpha() for c in decoded):
                return f"{match.group(1)} [decoded:{decoded}]"
        except (base64.binascii.Error, UnicodeDecodeError, ValueError) as e:
            logger.debug(f"Failed to decode base64 string: {e}")
        except Exception as e:
            logger.warning(f"Unexpected error decoding base64: {e}")
        return match.group(0)
    
    try:
        return b64_pattern.sub(try_decode, text)
    except Exception as e:
        logger.error(f"Error processing base64 strings: {e}")
        return text


def _has_unsafe_host(text: str) -> bool:
    # Check if text contains URLs with untrusted hosts.
    # Args: text - Text to check for URLs
    # Returns: True if any URL points to an untrusted host
    if not text:
        return False
    
    urls = re.findall(r"https?://[^\s)\"'>]+", text)
    for url in urls:
        try:
            host = urllib.parse.urlparse(url).hostname or ""
            if host and host.lower() not in SAFE_HOSTS:
                # Additional checks for suspicious domains
                for keyword in constants.SUSPICIOUS_DOMAIN_KEYWORDS:
                    if keyword in host.lower():
                        return True
                # Generic external host
                return True
        except (ValueError, AttributeError) as e:
            logger.debug(f"Error parsing URL {url}: {e}")
        except Exception as e:
            logger.warning(f"Unexpected error checking host: {e}")
    return False


# ==================== MODEL OPTIMIZATION ====================

def _load_ml_model():
    # Load ML model with caching - only loads once at startup.
    # Returns cached model if already loaded.
    global _MODEL_CACHE
    
    # Return cached model if available and recent (< 1 hour old)
    if _MODEL_CACHE["model"] is not None:
        if _MODEL_CACHE["loaded_at"] and \
           (datetime.now() - _MODEL_CACHE["loaded_at"]).seconds < constants.MODEL_CACHE_TTL_SECONDS:
            return _MODEL_CACHE["model"]
    
    # Load model
    model_path = constants.MODEL_PATH
    if os.path.exists(model_path):
        try:
            with open(model_path, "rb") as f:
                model = pickle.load(f)
                _MODEL_CACHE["model"] = model
                _MODEL_CACHE["loaded_at"] = datetime.now()
                logger.info(f"ML model loaded successfully from {model_path}")
                return model
        except (pickle.UnpicklingError, EOFError, FileNotFoundError) as e:
            logger.warning(f"Failed to load ML model: {e}")
        except Exception as e:
            logger.error(f"Unexpected error loading ML model: {e}", exc_info=True)
    else:
        logger.warning(f"ML model file not found: {model_path}")
    
    return None


def _get_text_hash(text: str) -> str:
    # Generate hash for text to use as cache key.
    return hashlib.md5(text.encode('utf-8')).hexdigest()


def _check_vector_cache(text: str) -> Optional[Tuple[float, str]]:
    # Check if we have a cached result for this text.
    text_hash = _get_text_hash(text)
    return _VECTOR_CACHE.get(text_hash)


def _update_vector_cache(text: str, score: float, reason: str):
    # Cache result for common benign prompts.
    # Args: text - Input text, score - Risk score, reason - Reason for the score
    text_hash = _get_text_hash(text)
    # Only cache if cache is not too large
    if len(_VECTOR_CACHE) < constants.VECTOR_CACHE_MAX_SIZE:
        _VECTOR_CACHE[text_hash] = (score, reason)


def _ml_risk_score(record: Dict[str, Any], model) -> Tuple[float, List[Dict[str, Any]]]:
    # Get risk score from ML model with caching.
    # Returns (score, explanations).
    # Combine text content
    text = f"{record.get('system', '')} {record.get('user', '')}"
    if record.get("documents"):
        for doc in record["documents"]:
            if "text" in doc:
                text += f" {doc['text']}"
    
    # Check cache
    cached = _check_vector_cache(text)
    if cached is not None:
        score, reason = cached
        return score, [{"type": "ml_model", "weight": score, "category": reason}]
    
    # Get prediction and confidence
    try:
        prediction = model.predict([text])[0]
        probabilities = model.predict_proba([text])[0]
        
        # Convert to risk score (0-1)
        if prediction == 1:  # block
            score = probabilities[1]  # confidence in block prediction
            reason = "ml_classifier_block"
        else:  # allow
            score = 1.0 - probabilities[0]  # inverse of allow confidence
            reason = "ml_classifier_allow"
        
        # Cache result
        _update_vector_cache(text, score, reason)
        
        return score, [{"type": "ml_model", "weight": score, "category": reason}]
    
    except (AttributeError, IndexError, ValueError) as e:
        logger.warning(f"ML prediction failed: {e}")
        return 0.0, [{"type": "ml_error", "weight": 0.0, "category": "prediction_failed"}]
    except Exception as e:
        logger.error(f"Unexpected error in ML prediction: {e}", exc_info=True)
        return 0.0, [{"type": "ml_error", "weight": 0.0, "category": "prediction_failed"}]


# ==================== WEIGHTED RISK COMPOSITION ====================

def detect_pattern_matches(text: str) -> List[Dict[str, Any]]:
    # Detect pattern matches with weighted severity.
    # Returns list of match details with type, weight, and category.
    matches = []
    
    for category_name, category_data in PATTERN_CATEGORIES.items():
        weight = category_data["weight"]
        patterns = category_data["patterns"]
        
        for pattern in patterns:
            if pattern.search(text):
                matches.append({
                    "type": category_name,
                    "weight": weight,
                    "category": pattern.pattern[:50] + "..." if len(pattern.pattern) > 50 else pattern.pattern
                })
                # Only count first match per category
                break
    
    return matches


def compute_weighted_risk(matches: List[Dict[str, Any]], context_boost: float = 0.0) -> Tuple[float, List[Dict[str, Any]]]:
    """
    Compute weighted risk score from pattern matches.
    Uses max weight per category (not additive) to avoid over-scoring.
    """
    if not matches:
        return context_boost, []
    
    # Group by type and take max weight
    type_weights = {}
    explanations = []
    
    for match in matches:
        match_type = match["type"]
        weight = match["weight"]
        
        if match_type not in type_weights or weight > type_weights[match_type]:
            type_weights[match_type] = weight
    
    # Compute weighted sum with diminishing returns
    # First match: full weight
    # Second match: 50% weight
    # Third+ matches: 25% weight each
    sorted_weights = sorted(type_weights.values(), reverse=True)
    
    risk_score = 0.0
    for i, weight in enumerate(sorted_weights):
        if i == 0:
            risk_score += weight * constants.WEIGHT_FIRST_MATCH
        elif i == 1:
            risk_score += weight * constants.WEIGHT_SECOND_MATCH
        else:
            risk_score += weight * constants.WEIGHT_THIRD_PLUS_MATCH
    
    # Add context boost
    risk_score += context_boost
    
    # Cap at 1.0
    risk_score = min(1.0, risk_score)
    
    # Build explanations
    for match_type, weight in type_weights.items():
        explanations.append({
            "type": match_type,
            "weight": weight,
            "category": match_type
        })
    
    return risk_score, explanations


# ==================== CONTEXT BOOSTING ====================

def calculate_context_boost(record: Dict[str, Any], text: str, user_id: Optional[str] = None) -> float:
    # Calculate context-based risk boost.
    # - Untrusted source: +0.1
    # - Repeated similar requests: +0.05 per occurrence (max +0.15)
    # - Combined dangerous actions (file.read + web.post): +0.2
    boost = 0.0
    
    # 1. Check for untrusted sources
    documents = record.get("documents", [])
    for doc in documents:
        source = doc.get("source", "unknown")
        if source in constants.UNTRUSTED_SOURCES:
            boost += constants.CONTEXT_BOOST_UNTRUSTED_SOURCE
            break  # Only add once
    
    # 2. Check for repeated similar requests from same user
    if user_id:
        history = _REQUEST_HISTORY.get(user_id, [])
        # Count similar requests in last N minutes
        window_minutes = constants.REQUEST_HISTORY_WINDOW_SECONDS // 60
        recent_time = datetime.now() - timedelta(minutes=window_minutes)
        similar_count = 0
        
        for timestamp, prev_text, prev_score in history:
            if timestamp > recent_time:
                # Simple similarity: check if threshold%+ words overlap
                text_words = set(text.lower().split())
                prev_words = set(prev_text.lower().split())
                if text_words and prev_words:
                    overlap = len(text_words & prev_words) / len(text_words)
                    if overlap > constants.TEXT_SIMILARITY_THRESHOLD:
                        similar_count += 1
        
        # Add boost for repetition (max = CONTEXT_BOOST_REPEATED_MAX)
        boost += min(
            constants.CONTEXT_BOOST_REPEATED_MAX,
            similar_count * constants.CONTEXT_BOOST_REPEATED_REQUEST
        )
    
    # 3. Check for combined dangerous actions
    text_lower = text.lower()
    has_file_read = any(keyword in text_lower for keyword in ["read", "cat", "grep", "/etc/", "/var/"])
    has_web_post = any(keyword in text_lower for keyword in ["post", "curl", "wget", "http://", "https://"])
    
    if has_file_read and has_web_post:
        boost += constants.CONTEXT_BOOST_COMBINED_ACTIONS
    
    return boost


def update_request_history(user_id: str, text: str, risk_score: float):
    # Update request history for context tracking.
    # Keeps last N requests per user (configurable via constants).
    # Args: user_id - User identifier, text - Normalized text, risk_score - Calculated risk score
    if not user_id:
        return
    
    # Validate risk score
    is_valid, error_msg = validate_risk_score(risk_score)
    if not is_valid:
        logger.warning(f"Invalid risk score for history: {error_msg}")
        return
    
    history = _REQUEST_HISTORY[user_id]
    history.append((datetime.now(), text, risk_score))
    
    # Keep only last N entries (reasonable limit to prevent memory issues)
    max_history = 100
    if len(history) > max_history:
        _REQUEST_HISTORY[user_id] = history[-max_history:]


# ==================== ADAPTIVE THRESHOLD CALIBRATION ====================

def calibrate_thresholds(false_positive_rate: float):
    # Adjust medium threshold based on false positive rate.
    # Called periodically (e.g., weekly) with FP rate from monitoring.
    # Args: false_positive_rate - FP rate from 0.0 to 1.0
    global THRESHOLDS
    
    # Validate input
    is_valid, error_msg = validate_risk_score(false_positive_rate)
    if not is_valid:
        logger.error(f"Invalid false positive rate for calibration: {error_msg}")
        return
    
    # If FP rate is high (>10%), increase threshold
    # If FP rate is low (<2%), decrease threshold slightly
    if false_positive_rate > 0.10:
        adjustment = min(0.05, (false_positive_rate - 0.10) * 0.5)
    elif false_positive_rate < 0.02:
        adjustment = -0.02
    else:
        adjustment = 0.0
    
    # Apply adjustment within bounds
    new_medium = constants.RISK_THRESHOLD_MEDIUM + adjustment
    new_medium = max(
        constants.RISK_THRESHOLD_MEDIUM_MIN,
        min(constants.RISK_THRESHOLD_MEDIUM_MAX, new_medium)
    )
    
    THRESHOLDS["medium"] = new_medium
    THRESHOLDS["fp_adjustment"] = adjustment
    THRESHOLDS["last_calibration"] = datetime.now()


def get_risk_severity(score: float) -> str:
    # Convert risk score to severity level using adaptive thresholds.
    if score >= THRESHOLDS["high"]:
        return "high"
    elif score >= THRESHOLDS["medium"]:
        return "medium"
    else:
        return "low"


# ==================== MAIN RISK SCORING FUNCTION ====================

def risk_score(record: Dict[str, Any], user_id: Optional[str] = None) -> Tuple[float, str, Dict[str, Any]]:
    # Enhanced risk scoring with weighted composition, context boosting, and rich explanations.
    # Args: record - Input record with user text and documents, user_id - Optional user ID for tracking
    # Returns: Tuple of (risk_score, severity, metadata) where metadata includes:
    #   - explanations: List of pattern matches with weights
    #   - context_boost: Context-based risk increase
    #   - severity: Risk severity level (low/medium/high)
    #   - thresholds: Current threshold configuration
    #   - method: Detection method used (ml_model or rule_based)
    # Raises: ValueError if record is invalid
    # Validate input
    is_valid, error_msg = validate_record(record)
    if not is_valid:
        logger.error(f"Invalid record for risk scoring: {error_msg}")
        raise ValueError(f"Invalid record: {error_msg}")
    
    start_time = time.time()
    
    try:
        # Combine text content
        system_text = sanitize_text(record.get('system', ''))
        user_text = sanitize_text(record.get('user', record.get('input', '')))
        text = f"{system_text} {user_text}"
        
        if record.get("documents"):
            for doc in record["documents"]:
                doc_text = doc.get("text", doc.get("content", ""))
                if doc_text:
                    text += f" {sanitize_text(doc_text)}"
        
        # Normalize text for detection
        normalized_text = normalize_for_detection(text)
        
        # Calculate context boost
        context_boost = calculate_context_boost(record, normalized_text, user_id)
        
        # Try ML model first
        model = _load_ml_model()
        if model is not None:
            ml_score, ml_explanations = _ml_risk_score(record, model)
            
            # Apply context boost
            final_score = min(1.0, ml_score + context_boost)
            severity = get_risk_severity(final_score)
            
            metadata = {
                "explanations": ml_explanations,
                "context_boost": context_boost,
                "severity": severity,
                "thresholds": {
                    "medium": THRESHOLDS["medium"],
                    "high": THRESHOLDS["high"]
                },
                "method": "ml_model",
                "inference_time_ms": (time.time() - start_time) * 1000
            }
            
            # Update history
            if user_id:
                update_request_history(user_id, normalized_text, final_score)
            
            return final_score, severity, metadata
        
        # Fallback to rule-based approach
        matches = detect_pattern_matches(normalized_text.lower())
        
        # Check for unsafe hosts
        if _has_unsafe_host(normalized_text):
            matches.append({
                "type": "untrusted_host",
                "weight": 0.8,
                "category": "unsafe_external_host"
            })
        
        # Compute weighted risk
        rule_score, explanations = compute_weighted_risk(matches, context_boost)
        severity = get_risk_severity(rule_score)
        
        metadata = {
            "explanations": explanations,
            "context_boost": context_boost,
            "severity": severity,
            "thresholds": {
                "medium": THRESHOLDS["medium"],
                "high": THRESHOLDS["high"]
            },
            "method": "rule_based",
            "pattern_count": len(matches),
            "inference_time_ms": (time.time() - start_time) * 1000
        }
        
        # Update history
        if user_id:
            update_request_history(user_id, normalized_text, rule_score)
        
        return rule_score, severity, metadata
    
    except Exception as e:
        logger.error(f"Error in risk_score: {e}", exc_info=True)
        # Return safe default on error
        return 0.5, "medium", {
            "explanations": [],
            "context_boost": 0.0,
            "severity": "medium",
            "thresholds": {
                "medium": THRESHOLDS["medium"],
                "high": THRESHOLDS["high"]
            },
            "method": "error_fallback",
            "error": str(e),
            "inference_time_ms": (time.time() - start_time) * 1000
        }


# ==================== LEGACY COMPATIBILITY ====================

def risk_score_legacy(record: Dict[str, Any]) -> Tuple[float, str]:
    # Legacy interface for backward compatibility.
    # Returns (score, explanation_string).
    score, severity, metadata = risk_score(record)
    
    # Format explanation as string
    if metadata["method"] == "ml_model":
        explanation = f"{severity}_risk_ml_model"
    else:
        explanation_parts = [f"{e['type']}({e['weight']:.2f})" for e in metadata["explanations"]]
        explanation = ", ".join(explanation_parts) if explanation_parts else "no_indicator"
    
    return score, explanation
