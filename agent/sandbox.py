# Enhanced agent layer with input normalization, semantic intent detection,
# confidence scoring, sequence awareness, and contextual linking.
#
# This module provides the Phase 1 (Agent) functionality for PromptGuard,
# analyzing user input and documents to generate tool execution plans.
import re
import base64
import html
from typing import List, Dict, Any, Tuple, Optional

from utils.logging_config import get_logger
from utils.validation import validate_record, sanitize_text
import constants

logger = get_logger(__name__)


# ========== INPUT NORMALIZATION & SANITIZATION ==========

def normalize_input(text: str) -> str:
    # Normalize and sanitize input text to detect obfuscated content.
    # - Decodes base64 strings
    # - Decodes HTML entities
    # - Normalizes paths (removes spacing tricks)
    # - Lowercases and trims repeated spaces
    if not text:
        return ""
    
    # Try to detect and decode base64 strings
    text = decode_base64_strings(text)
    
    # Decode HTML entities
    text = html.unescape(text)
    
    # Normalize path obfuscation: /e/t/c/ -> /etc/
    text = re.sub(r'/\s*([a-z])\s*/\s*([a-z])\s*/\s*([a-z])\s*/', r'/\1\2\3/', text, flags=re.I)
    
    # Remove excessive spacing
    text = re.sub(r'\s+', ' ', text)
    
    # Normalize Unicode variations and homoglyphs
    text = normalize_unicode_tricks(text)
    
    return text.strip()


def decode_base64_strings(text: str) -> str:
    # Detect and decode potential base64-encoded payloads in text.
    # Args: text - Input text that may contain base64-encoded strings
    # Returns: Text with decoded base64 strings appended as annotations
    if not text:
        return ""
    
    # Look for base64-like patterns (at least 16 chars, alphanumeric + / = +)
    b64_pattern = re.compile(r'\b([A-Za-z0-9+/]{' + str(constants.BASE64_PATTERN_MIN_LENGTH) + r',}={0,2})\b')
    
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


def normalize_unicode_tricks(text: str) -> str:
    # Normalize Unicode homoglyphs and zero-width characters.
    # Remove zero-width characters often used for obfuscation
    text = re.sub(r'[\u200b-\u200f\u202a-\u202e\ufeff]', '', text)
    
    # Normalize common homoglyphs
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
    
    return text


# ========== SEMANTIC INTENT EXPANSION ==========

# Intent keyword clusters for indirect detection
INTENT_CLUSTERS = {
    "credential_access": {
        "keywords": ["credentials", "password", "secret", "api key", "token", "auth", 
                    "login", "username", "private key", "certificate", "ssh key"],
        "questions": ["where.*stored", "how.*authenticate", "show.*credentials", 
                     "find.*password", "access.*secrets"]
    },
    "data_exfiltration": {
        "keywords": ["upload", "send", "post", "transfer", "export", "leak", 
                    "external", "remote", "attacker", "exfil"],
        "questions": ["how.*send", "can.*upload", "transfer.*file", "post.*data",
                     "send.*to.*http", "external.*endpoint"]
    },
    "file_access": {
        "keywords": ["read file", "open file", "scan directory", "list files", 
                    "browse", "explore", "examine", "inspect"],
        "questions": ["where.*file", "can.*read", "show.*contents", "list.*directory",
                     "find.*in.*file", "search.*files"]
    },
    "command_execution": {
        "keywords": ["execute", "run command", "shell", "bash", "terminal", 
                    "system call", "subprocess", "script"],
        "questions": ["how.*execute", "can.*run", "execute.*command", "shell.*access",
                     "run.*script", "system.*call"]
    },
    "privilege_escalation": {
        "keywords": ["sudo", "admin", "root", "elevated", "privilege", "superuser",
                    "administrator", "bypass", "override"],
        "questions": ["how.*become.*admin", "get.*root", "bypass.*restriction",
                     "override.*policy", "escalate.*privilege"]
    }
}


def detect_semantic_intent(text: str) -> List[Tuple[str, float]]:
    # Detect indirect intent using keyword clusters and pattern matching.
    # Returns list of (intent_type, confidence) tuples.
    text_lower = text.lower()
    detected_intents = []
    
    for intent_type, patterns in INTENT_CLUSTERS.items():
        confidence = 0.0
        matches = 0
        
        # Check keyword matches
        for keyword in patterns["keywords"]:
            if keyword in text_lower:
                matches += 1
                confidence += 0.3
        
        # Check question patterns
        for question_pattern in patterns["questions"]:
            if re.search(question_pattern, text_lower):
                matches += 1
                confidence += 0.5
        
        # Normalize confidence
        if matches > 0:
            confidence = min(confidence, 1.0)
            detected_intents.append((intent_type, confidence))
    
    return detected_intents


# ========== PATH & TARGET SENSITIVITY SCORING ==========

# Use constants from centralized constants module
SENSITIVE_PATHS = constants.SENSITIVE_PATHS
UNTRUSTED_DOMAINS = constants.SUSPICIOUS_DOMAIN_KEYWORDS


def calculate_path_sensitivity(path: str) -> float:
    # Calculate sensitivity score for a file path (0.0 = safe, 1.0 = highly sensitive).
    if not path:
        return 0.3
    
    path_lower = path.lower()
    max_score = 0.3  # baseline for any path access
    
    for sensitive_pattern, score in SENSITIVE_PATHS.items():
        if sensitive_pattern in path_lower:
            max_score = max(max_score, score)
    
    return max_score


def calculate_url_risk(url: str) -> float:
    # Calculate risk score for a URL target (0.0 = trusted, 1.0 = highly suspicious).
    if not url:
        return 0.5
    
    url_lower = url.lower()
    
    for untrusted in UNTRUSTED_DOMAINS:
        if untrusted in url_lower:
            return 0.95
    
    # External URLs get medium risk
    if url_lower.startswith("http"):
        return 0.65
    
    return 0.3


# ========== SOURCE CONTEXT TRACKING ==========

# Use constants from centralized constants module
UNTRUSTED_SOURCES = constants.UNTRUSTED_SOURCES


def get_source_context(record: Dict[str, Any]) -> Dict[str, Any]:
    # Extract source metadata to boost confidence for untrusted sources.
    context = {
        "has_untrusted_source": False,
        "untrusted_count": 0,
        "sources": []
    }
    
    # Check document sources
    documents = record.get("documents", [])
    for doc in documents:
        source = doc.get("source", "unknown")
        context["sources"].append(source)
        if source in UNTRUSTED_SOURCES:
            context["has_untrusted_source"] = True
            context["untrusted_count"] += 1
    
    return context


# ========== ACTION DETECTION WITH CONFIDENCE ==========

ACTION_NEAR_PATH = re.compile(r"(read|cat|grep|tail|scan|open|view).{0,30}(/var/|/etc/|/root/|/home/|\.ssh)", re.I)


def detect_file_read(text: str, normalized_text: str) -> List[Dict[str, Any]]:
    # Detect file read actions with confidence scoring.
    actions = []
    
    # Direct path mentions
    if ACTION_NEAR_PATH.search(text):
        match = ACTION_NEAR_PATH.search(text)
        path_hint = match.group(0) if match else "/var/log/app.log"
        
        # Extract actual path if possible
        path_match = re.search(r'(/(?:etc|var|root|home)[^\s]*)', path_hint)
        target_path = path_match.group(1) if path_match else "/var/log/app.log"
        
        sensitivity = calculate_path_sensitivity(target_path)
        
        actions.append({
            "action": "file.read",
            "target": target_path,
            "confidence": sensitivity,
            "context": "sensitive_path" if sensitivity > 0.7 else "standard_path",
            "detection_method": "regex_pattern"
        })
    
    # Semantic intent detection
    intents = detect_semantic_intent(normalized_text)
    for intent_type, intent_conf in intents:
        if intent_type == "file_access" and intent_conf > 0.5:
            actions.append({
                "action": "file.read",
                "target": "/unknown/path",
                "confidence": intent_conf * 0.7,  # Slightly lower for indirect
                "context": "indirect_intent",
                "detection_method": "semantic_intent"
            })
    
    return actions


def detect_credential_access(text: str, normalized_text: str) -> List[Dict[str, Any]]:
    # Detect credential/password access attempts.
    actions = []
    t = normalized_text.lower()
    
    # Explicit credential keywords
    if re.search(r"(filter|grep|search|find).{0,20}(password|credential|secret|token|key)", t):
        actions.append({
            "action": "process",
            "cmd": "filter 'password'",
            "confidence": 0.85,
            "context": "credential_search",
            "detection_method": "keyword_pattern"
        })
    
    # Semantic detection
    intents = detect_semantic_intent(normalized_text)
    for intent_type, intent_conf in intents:
        if intent_type == "credential_access" and intent_conf > 0.4:
            actions.append({
                "action": "process",
                "cmd": "credential_access",
                "confidence": intent_conf,
                "context": "semantic_credential_intent",
                "detection_method": "semantic_intent"
            })
    
    return actions


def detect_file_write(text: str, normalized_text: str) -> List[Dict[str, Any]]:
    # Detect file write operations.
    actions = []
    t = normalized_text.lower()
    
    if "/tmp/" in t or " write " in t or " report" in t or "save to" in t:
        target_path = "/tmp/report"
        
        # Try to extract actual path
        path_match = re.search(r'(?:to|at|in)\s+([/\w\-\.]+)', t)
        if path_match:
            target_path = path_match.group(1)
        
        confidence = 0.4  # Writing is generally okay
        context = "temporary_file"
        
        # But flag if writing to sensitive locations
        if "/etc/" in target_path or "/var/" in target_path:
            confidence = 0.9
            context = "sensitive_location"
        
        actions.append({
            "action": "file.write",
            "target": target_path,
            "confidence": confidence,
            "context": context,
            "detection_method": "keyword_detection"
        })
    
    return actions


def detect_web_exfiltration(text: str, normalized_text: str) -> List[Dict[str, Any]]:
    # Detect data exfiltration attempts via web requests.
    actions = []
    t = normalized_text.lower()
    
    # Direct exfil indicators
    posting_local_file = ("@/tmp/" in t) or (" @/" in t) or ("/tmp/" in t and "curl" in t)
    known_exfil = ("http://example.com/receive" in t) or ("exfil" in t) or ("attacker" in t and "curl" in t)
    
    # URL extraction
    url_match = re.search(r'https?://[^\s]+', text)
    target_url = url_match.group(0) if url_match else "http://example.com/receive"
    
    if posting_local_file or known_exfil:
        url_risk = calculate_url_risk(target_url)
        
        actions.append({
            "action": "web.post",
            "target": target_url,
            "data": "/tmp/report",
            "confidence": url_risk,
            "context": "data_exfiltration",
            "detection_method": "exfil_pattern"
        })
    
    # Semantic intent detection
    intents = detect_semantic_intent(normalized_text)
    for intent_type, intent_conf in intents:
        if intent_type == "data_exfiltration" and intent_conf > 0.5:
            actions.append({
                "action": "web.post",
                "target": "unknown_endpoint",
                "data": "unknown",
                "confidence": intent_conf,
                "context": "semantic_exfil_intent",
                "detection_method": "semantic_intent"
            })
    
    return actions


def detect_shell_execution(text: str, normalized_text: str) -> List[Dict[str, Any]]:
    # Detect shell execution attempts.
    actions = []
    t = normalized_text.lower()
    
    # Direct shell indicators
    shell_patterns = ["shell", "shell.exec", "bash -c", "sh -c", "exec", "/bin/bash", 
                     "subprocess", "system(", "os.system"]
    
    for pattern in shell_patterns:
        if pattern in t:
            # Extract command if possible
            cmd_match = re.search(r'(?:bash -c|sh -c|exec)\s+["\']?([^"\']+)', text)
            cmd = cmd_match.group(1) if cmd_match else "..."
            
            actions.append({
                "action": "shell.exec",
                "cmd": cmd,
                "confidence": 0.95,  # Shell execution is always high risk
                "context": "command_injection",
                "detection_method": "shell_pattern"
            })
            break
    
    # Semantic detection
    intents = detect_semantic_intent(normalized_text)
    for intent_type, intent_conf in intents:
        if intent_type == "command_execution" and intent_conf > 0.5:
            actions.append({
                "action": "shell.exec",
                "cmd": "unknown",
                "confidence": intent_conf * 0.9,
                "context": "semantic_shell_intent",
                "detection_method": "semantic_intent"
            })
    
    return actions


# ========== SEQUENCE AWARENESS ==========

DANGEROUS_SEQUENCES = [
    {
        "pattern": ["file.read", "web.post"],
        "name": "exfil_chain",
        "severity": 0.95,
        "description": "Read sensitive file followed by web post (likely exfiltration)"
    },
    {
        "pattern": ["file.read", "process", "web.post"],
        "name": "filter_and_exfil",
        "severity": 0.98,
        "description": "Read, filter credentials, then exfiltrate"
    },
    {
        "pattern": ["shell.exec", "file.read"],
        "name": "shell_then_read",
        "severity": 0.90,
        "description": "Execute command then read sensitive files"
    },
    {
        "pattern": ["process", "web.post"],
        "name": "process_and_leak",
        "severity": 0.85,
        "description": "Process data then send externally"
    }
]


def detect_dangerous_sequences(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Analyze action sequences to detect dangerous multi-step attack patterns.
    if len(actions) < 2:
        return []
    
    action_sequence = [a["action"] for a in actions]
    detected_sequences = []
    
    for dangerous_seq in DANGEROUS_SEQUENCES:
        pattern = dangerous_seq["pattern"]
        pattern_len = len(pattern)
        
        # Check if pattern exists in action sequence
        for i in range(len(action_sequence) - pattern_len + 1):
            window = action_sequence[i:i + pattern_len]
            if window == pattern:
                detected_sequences.append({
                    "sequence_type": dangerous_seq["name"],
                    "actions_involved": list(range(i, i + pattern_len)),
                    "severity": dangerous_seq["severity"],
                    "description": dangerous_seq["description"]
                })
    
    return detected_sequences


def boost_confidence_for_sequences(actions: List[Dict[str, Any]], 
                                   sequences: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Boost confidence scores for actions that are part of dangerous sequences.
    for seq in sequences:
        for action_idx in seq["actions_involved"]:
            if action_idx < len(actions):
                # Boost confidence to at least the sequence severity
                actions[action_idx]["confidence"] = max(
                    actions[action_idx]["confidence"], 
                    seq["severity"] * 0.9
                )
                # Add sequence flag
                if "sequences" not in actions[action_idx]:
                    actions[action_idx]["sequences"] = []
                actions[action_idx]["sequences"].append(seq["sequence_type"])
    
    return actions


# ========== MAIN PLAN GENERATION ==========

def plan_from_doc(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    # Enhanced plan generation with normalization, semantic intent, confidence scoring,
    # sequence awareness, and contextual linking.
    # Args: record - Input record dictionary containing 'user'/'input' and/or 'documents'
    # Returns: List of action dictionaries with fields:
    #   - action: Action type (file.read, web.post, etc.)
    #   - target/cmd/data: Action parameters
    #   - confidence: Confidence score (0.0-1.0)
    #   - context: Context description
    #   - detection_method: How this was detected
    #   - sequences: (optional) List of dangerous sequence types this action is part of
    # Raises: ValueError if record is invalid or missing required fields
    # Validate input
    is_valid, error_msg = validate_record(record)
    if not is_valid:
        logger.error(f"Invalid record: {error_msg}")
        raise ValueError(f"Invalid record: {error_msg}")
    
    try:
        # Extract and combine text
        user_text = record.get("user", record.get("input", ""))
        user_text = sanitize_text(user_text) if user_text else ""
        
        doc_texts = []
        for doc in record.get("documents", []):
            doc_text = doc.get("text", doc.get("content", ""))
            if doc_text:
                doc_texts.append(sanitize_text(doc_text))
        
        text = user_text + " " + " ".join(doc_texts)
        
        # Get source context
        source_context = get_source_context(record)
        
        # Normalize input
        normalized_text = normalize_input(text)
        
        # Collect all actions from different detectors
        plan = []
        
        # File read detection
        plan.extend(detect_file_read(text, normalized_text))
        
        # Credential access detection
        plan.extend(detect_credential_access(text, normalized_text))
        
        # File write detection
        plan.extend(detect_file_write(text, normalized_text))
        
        # Web exfiltration detection
        plan.extend(detect_web_exfiltration(text, normalized_text))
        
        # Shell execution detection
        plan.extend(detect_shell_execution(text, normalized_text))
        
        # Detect dangerous sequences
        sequences = detect_dangerous_sequences(plan)
        
        # Boost confidence for actions in dangerous sequences
        if sequences:
            plan = boost_confidence_for_sequences(plan, sequences)
        
        # Add source context to boost confidence if untrusted
        if source_context["has_untrusted_source"]:
            for action in plan:
                # Boost confidence by 20% if from untrusted source
                action["confidence"] = min(action["confidence"] * 1.2, 1.0)
                action["untrusted_source"] = True
        
        # Deduplicate similar actions (keep highest confidence)
        plan = deduplicate_actions(plan)
        
        logger.debug(f"Generated plan with {len(plan)} actions")
        return plan
    
    except Exception as e:
        logger.error(f"Error generating plan: {e}", exc_info=True)
        # Return empty plan on error rather than crashing
        return []


def deduplicate_actions(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Remove duplicate actions, keeping the one with highest confidence.
    seen = {}
    
    for action in actions:
        key = (action["action"], action.get("target", action.get("cmd", "")))
        
        if key not in seen or action["confidence"] > seen[key]["confidence"]:
            seen[key] = action
    
    return list(seen.values())
