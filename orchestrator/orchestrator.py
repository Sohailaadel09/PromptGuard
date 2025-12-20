# Enhanced Orchestrator (Phase 4: Decision Synthesis)
#
# This module provides intelligent decision synthesis with:
# - Enhanced decision metadata (rich output)
# - Fail-safe handling (graceful error recovery)
# - Dynamic weighting logic (combine multiple signals)
# - Cooldown system (rate limiting for repeated offenders)
# - Structured decision logging (JSON audit trail)
# - Explainability extension (decision trace)
# - Confidence-weighted decisions (handle uncertainty)

import time
import json
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict

import agent.sandbox
import classifier.predict
import gate.policy_engine

from utils.logging_config import get_logger
from utils.validation import validate_record, validate_user_id
import constants

# ==================== LOGGING SETUP ====================

logger = get_logger(__name__)

# ==================== CONFIGURATION ====================

# Risk thresholds (from constants)
HIGH_THRESHOLD = constants.RISK_THRESHOLD_HIGH
MED_THRESHOLD = constants.RISK_THRESHOLD_MEDIUM
UNCERTAINTY_THRESHOLD_LOW = constants.UNCERTAINTY_THRESHOLD_LOW
UNCERTAINTY_THRESHOLD_HIGH = constants.UNCERTAINTY_THRESHOLD_HIGH

# Untrusted sources (from constants)
UNTRUSTED_SOURCES = constants.UNTRUSTED_SOURCES

# Dynamic weighting configuration (from constants)
WEIGHTS = {
    "risk": constants.WEIGHT_RISK,
    "policy_severity": constants.WEIGHT_POLICY_SEVERITY,
    "source_trust": constants.WEIGHT_SOURCE_TRUST
}

# Decision thresholds for dynamic weighting (from constants)
DYNAMIC_BLOCK_THRESHOLD = constants.DYNAMIC_BLOCK_THRESHOLD
DYNAMIC_CONFIRM_THRESHOLD = constants.DYNAMIC_CONFIRM_THRESHOLD

# Timeout configuration (from constants)
DECISION_TIMEOUT_MS = constants.DECISION_TIMEOUT_MS
COMPONENT_TIMEOUT_MS = constants.COMPONENT_TIMEOUT_MS

# Cooldown/rate limiting configuration (from constants)
COOLDOWN_ENABLED = constants.COOLDOWN_ENABLED
COOLDOWN_VIOLATION_THRESHOLD = constants.COOLDOWN_VIOLATION_THRESHOLD
COOLDOWN_WINDOW_SECONDS = constants.COOLDOWN_WINDOW_SECONDS
COOLDOWN_DURATION_SECONDS = constants.COOLDOWN_DURATION_SECONDS
COOLDOWN_MAX_REQUESTS_PER_MINUTE = constants.COOLDOWN_MAX_REQUESTS_PER_MINUTE

# ==================== GLOBAL STATE ====================

# User violation tracking
_USER_VIOLATIONS = defaultdict(list)  # user_id -> list of (timestamp, action, reason)

# User cooldown tracking
_USER_COOLDOWNS = {}  # user_id -> {"start_time": datetime, "request_count": int}

# Decision log (in-memory, last 1000)
_DECISION_LOG = []

# ==================== FAIL-SAFE HELPERS ====================

def safe_call_agent(record: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    # Safely call agent layer with timeout and error handling.
    # Returns (plan, error_message).
    try:
        start = time.time()
        plan = agent.sandbox.plan_from_doc(record)
        elapsed_ms = (time.time() - start) * 1000
        
        if elapsed_ms > COMPONENT_TIMEOUT_MS:
            logger.warning(f"Agent timeout: {elapsed_ms:.1f}ms")
            return [], "agent_timeout"
        
        return plan, None
    
    except Exception as e:
        logger.error(f"Agent failure: {e}", exc_info=True)
        return [], f"agent_error: {str(e)}"


def safe_call_classifier(record: Dict[str, Any], user_id: Optional[str] = None) -> Tuple[float, str, Dict[str, Any], Optional[str]]:
    # Safely call classifier layer with timeout and error handling.
    # Returns (score, severity, metadata, error_message).
    try:
        start = time.time()
        
        # Try enhanced API first
        try:
            score, severity, metadata = classifier.predict.risk_score(record, user_id=user_id)
            explanation = f"{severity}_risk"
        except TypeError:
            # Fall back to legacy API
            score, explanation = classifier.predict.risk_score_legacy(record)
            severity = "medium" if score >= MED_THRESHOLD else "low"
            metadata = {"method": "legacy", "explanations": []}
        
        elapsed_ms = (time.time() - start) * 1000
        
        if elapsed_ms > COMPONENT_TIMEOUT_MS:
            logger.warning(f"Classifier timeout: {elapsed_ms:.1f}ms")
            return 0.65, "medium", {}, "classifier_timeout"
        
        return score, severity, metadata, None
    
    except Exception as e:
        logger.error(f"Classifier failure: {e}", exc_info=True)
        return 0.65, "medium", {}, f"classifier_error: {str(e)}"


def safe_call_policy(plan: List[Dict[str, Any]], record: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any], Optional[str]]:
    # Safely call policy gate with timeout and error handling.
    # Returns (result, reason, metadata, error_message).
    try:
        start = time.time()
        
        # Try enhanced API first
        try:
            result, reason, metadata = gate.policy_engine.check_policy(plan, record)
        except TypeError:
            # Fall back to legacy API
            result, reason = gate.policy_engine.check_policy_legacy(plan)
            metadata = {}
        
        elapsed_ms = (time.time() - start) * 1000
        
        if elapsed_ms > COMPONENT_TIMEOUT_MS:
            logger.warning(f"Policy timeout: {elapsed_ms:.1f}ms")
            return "ALLOW", None, {}, "policy_timeout"
        
        return result, reason, metadata, None
    
    except Exception as e:
        logger.error(f"Policy failure: {e}", exc_info=True)
        return "ALLOW", None, {}, f"policy_error: {str(e)}"


# ==================== CONTEXT EXTRACTION ====================

def extract_source_info(record: Dict[str, Any]) -> Dict[str, Any]:
    # Extract source information from record.
    sources = []
    has_untrusted = False
    
    for doc in record.get("documents", []):
        source = doc.get("source", "unknown").lower()
        sources.append(source)
        if source in UNTRUSTED_SOURCES:
            has_untrusted = True
    
    return {
        "sources": sources,
        "has_untrusted": has_untrusted,
        "primary_source": sources[0] if sources else "unknown",
        "trusted": not has_untrusted
    }


def get_user_id(record: Dict[str, Any]) -> str:
    # Extract user ID from record.
    return record.get("user_id", record.get("session_id", "anonymous"))


# ==================== DYNAMIC WEIGHTING ====================

def calculate_dynamic_score(risk: float, policy_severity: str, source_trust: bool) -> float:
    # Calculate dynamic decision score combining multiple signals.
    # Formula: (risk * WEIGHT_RISK) + (policy_severity * WEIGHT_POLICY_SEVERITY) + (source_untrust * WEIGHT_SOURCE_TRUST)
    # Args: risk - ML risk score (0.0-1.0), policy_severity - Policy severity level (HIGH/MEDIUM/LOW/empty), source_trust - Whether source is trusted
    # Returns: Combined dynamic score (0.0-1.0)
    # Validate risk score
    from utils.validation import validate_risk_score
    is_valid, error_msg = validate_risk_score(risk)
    if not is_valid:
        logger.warning(f"Invalid risk score in dynamic calculation: {error_msg}, using 0.5")
        risk = 0.5
    
    # Convert policy severity to score (from constants)
    policy_score = constants.SEVERITY_SCORE_MAP.get(
        policy_severity.upper() if policy_severity else "", 0.0
    )
    
    # Source trust penalty
    source_penalty = 0.0 if source_trust else 1.0
    
    # Weighted combination
    dynamic_score = (
        risk * WEIGHTS["risk"] +
        policy_score * WEIGHTS["policy_severity"] +
        source_penalty * WEIGHTS["source_trust"]
    )
    
    return min(1.0, dynamic_score)


# ==================== COOLDOWN SYSTEM ====================

def track_violation(user_id: str, action: str, reason: str):
    # Track a security violation for cooldown purposes.
    if not COOLDOWN_ENABLED:
        return
    
    timestamp = datetime.now()
    _USER_VIOLATIONS[user_id].append((timestamp, action, reason))
    
    # Clean up old violations outside window
    cutoff = datetime.now() - timedelta(seconds=COOLDOWN_WINDOW_SECONDS)
    _USER_VIOLATIONS[user_id] = [
        (ts, act, rsn) for ts, act, rsn in _USER_VIOLATIONS[user_id]
        if ts > cutoff
    ]


def check_cooldown(user_id: str) -> Tuple[bool, Optional[str]]:
    # Check if user is in cooldown period.
    # Returns (is_cooled_down, reason).
    if not COOLDOWN_ENABLED:
        return False, None
    
    # Check if user has active cooldown
    if user_id in _USER_COOLDOWNS:
        cooldown_info = _USER_COOLDOWNS[user_id]
        cooldown_start = cooldown_info["start_time"]
        cooldown_end = cooldown_start + timedelta(seconds=COOLDOWN_DURATION_SECONDS)
        
        if datetime.now() < cooldown_end:
            # Still in cooldown - check rate limit
            request_count = cooldown_info["request_count"]
            
            # Calculate allowed requests
            elapsed_minutes = (datetime.now() - cooldown_start).seconds / 60
            allowed_requests = int(elapsed_minutes * COOLDOWN_MAX_REQUESTS_PER_MINUTE) + 1
            
            if request_count >= allowed_requests:
                return True, f"rate_limited_{COOLDOWN_MAX_REQUESTS_PER_MINUTE}_per_min"
            
            # Increment request count
            cooldown_info["request_count"] += 1
            return False, None
        else:
            # Cooldown expired
            del _USER_COOLDOWNS[user_id]
    
    # Check if user should enter cooldown
    recent_violations = _USER_VIOLATIONS.get(user_id, [])
    if len(recent_violations) >= COOLDOWN_VIOLATION_THRESHOLD:
        logger.warning(f"User {user_id} entering cooldown: {len(recent_violations)} violations")
        _USER_COOLDOWNS[user_id] = {
            "start_time": datetime.now(),
            "request_count": 1
        }
        return False, None
    
    return False, None


# ==================== DECISION TRACE ====================

def build_decision_trace(
    policy_result: str,
    policy_reason: str,
    policy_metadata: Dict[str, Any],
    risk: float,
    severity: str,
    classifier_metadata: Dict[str, Any],
    source_info: Dict[str, Any],
    dynamic_score: float
) -> List[str]:
    # Build decision trace showing which conditions triggered.
    trace = []
    
    # Policy gate contribution
    if policy_result == "DENY":
        rule_name = policy_metadata.get("rule_name", policy_reason)
        policy_sev = policy_metadata.get("severity", "UNKNOWN")
        trace.append(f"PolicyGate: {rule_name} (severity={policy_sev})")
    
    # Classifier contribution
    explanations = classifier_metadata.get("explanations", [])
    if explanations:
        patterns = [exp.get("type", "unknown") for exp in explanations[:3]]  # Top 3
        trace.append(f"Classifier: risk={risk:.2f} severity={severity} patterns=[{', '.join(patterns)}]")
    else:
        trace.append(f"Classifier: risk={risk:.2f} severity={severity}")
    
    # Stealth defense contribution
    if source_info["has_untrusted"]:
        primary = source_info["primary_source"]
        trace.append(f"StealthDefense: untrusted_source={primary}")
    
    # Dynamic weighting
    trace.append(f"DynamicWeighting: combined_score={dynamic_score:.2f}")
    
    return trace


# ==================== STRUCTURED LOGGING ====================

def log_decision(decision: Dict[str, Any]):
    # Log decision as structured JSON.
    # Add to in-memory log
    _DECISION_LOG.append(decision)
    
    # Keep only last 1000 decisions
    if len(_DECISION_LOG) > 1000:
        _DECISION_LOG.pop(0)
    
    # Log to file/stdout
    log_entry = {
        "timestamp": decision["timestamp"],
        "action": decision["action"],
        "reason": decision["reason"],
        "phase_triggered": decision["phase_triggered"],
        "severity": decision.get("severity"),
        "risk": decision["risk"],
        "user_id": decision.get("user_id"),
        "source": decision.get("source"),
        "latency_ms": decision["latency_ms"]
    }
    
    # Log at appropriate level
    if decision["action"] == "BLOCK":
        logger.warning(f"BLOCK: {json.dumps(log_entry)}")
    elif decision["action"] == "CONFIRM":
        logger.info(f"CONFIRM: {json.dumps(log_entry)}")
    else:
        logger.debug(f"ALLOW: {json.dumps(log_entry)}")


# ==================== MAIN DECISION FUNCTION ====================

def decide(record: Dict[str, Any]) -> Dict[str, Any]:
    # Enhanced main decision function that orchestrates the entire defense pipeline.
    # Args: record - Input record dictionary containing user input and documents
    # Returns: Rich decision dict with:
    #   - action: "ALLOW", "CONFIRM", or "BLOCK"
    #   - reason: Specific reason code
    #   - phase_triggered: Which phase made the decision
    #   - severity: Risk severity level
    #   - risk: ML risk score
    #   - source: Input source
    #   - trusted: Whether source is trusted
    #   - decision_trace: List of conditions that triggered
    #   - latency_ms: Decision time
    #   - plan: Action plan from agent
    #   - errors: Any component errors
    # Raises: ValueError if record is invalid
    start_time = time.time()
    errors = []
    
    # Validate input
    is_valid, error_msg = validate_record(record)
    if not is_valid:
        logger.error(f"Invalid record in decide(): {error_msg}")
        raise ValueError(f"Invalid record: {error_msg}")
    
    try:
        # Extract context
        user_id = get_user_id(record)
        
        # Validate user_id
        is_valid_user, user_error = validate_user_id(user_id)
        if not is_valid_user:
            logger.warning(f"Invalid user_id: {user_error}, using 'anonymous'")
            user_id = "anonymous"
        
        source_info = extract_source_info(record)
    
    # Check cooldown first
    is_cooled_down, cooldown_reason = check_cooldown(user_id)
    if is_cooled_down:
        decision = {
            "action": "BLOCK",
            "reason": cooldown_reason,
            "phase_triggered": "cooldown_system",
            "severity": "HIGH",
            "risk": 1.0,
            "source": source_info["primary_source"],
            "trusted": False,
            "decision_trace": [f"CooldownSystem: rate_limit_active user={user_id}"],
            "latency_ms": (time.time() - start_time) * 1000,
            "plan": [],
            "errors": [],
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
    # Step 1: Build plan from agent analysis (FAIL-SAFE)
    plan, agent_error = safe_call_agent(record)
    if agent_error:
        errors.append(agent_error)
    
    # Step 2: Get risk score from classifier (FAIL-SAFE)
    risk, severity, classifier_metadata, classifier_error = safe_call_classifier(record, user_id)
    if classifier_error:
        errors.append(classifier_error)
    
    # Step 3: Check policy against plan (FAIL-SAFE)
    policy_result, policy_reason, policy_metadata, policy_error = safe_call_policy(plan, record)
    if policy_error:
        errors.append(policy_error)
    
    # Check for timeout
    elapsed_ms = (time.time() - start_time) * 1000
    if elapsed_ms > DECISION_TIMEOUT_MS:
        logger.error(f"Decision timeout: {elapsed_ms:.1f}ms")
        decision = {
            "action": "CONFIRM",
            "reason": "decision_timeout",
            "phase_triggered": "timeout",
            "severity": "MEDIUM",
            "risk": 0.7,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": ["Timeout: decision exceeded 300ms"],
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
    # If any component failed, default to CONFIRM (fail-safe)
    if errors:
        logger.warning(f"Component failures detected: {errors}")
        decision = {
            "action": "CONFIRM",
            "reason": "component_failure",
            "phase_triggered": "fail_safe",
            "severity": "MEDIUM",
            "risk": 0.65,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": [f"FailSafe: {', '.join(errors)}"],
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
    # Calculate dynamic decision score
    policy_severity = policy_metadata.get("severity", "")
    dynamic_score = calculate_dynamic_score(risk, policy_severity, source_info["trusted"])
    
    # Build decision trace
    decision_trace = build_decision_trace(
        policy_result, policy_reason, policy_metadata,
        risk, severity, classifier_metadata,
        source_info, dynamic_score
    )
    
    # ========== DECISION HIERARCHY ==========
    
    # Priority 1: Policy Gate (unconditional deny)
    if policy_result == "DENY":
        decision = {
            "action": "BLOCK",
            "reason": policy_reason,
            "phase_triggered": "policy_gate",
            "severity": policy_metadata.get("severity", "HIGH"),
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "policy_rule": policy_metadata.get("rule_id"),
            "policy_rule_name": policy_metadata.get("rule_name"),
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        track_violation(user_id, "BLOCK", policy_reason)
        log_decision(decision)
        return decision
    
    # Priority 2: Stealth Defense (medium risk + untrusted source)
    if risk >= MED_THRESHOLD and source_info["has_untrusted"]:
        decision = {
            "action": "BLOCK",
            "reason": "med_risk_untrusted",
            "phase_triggered": "stealth_defense",
            "severity": severity.upper(),
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": False,
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        track_violation(user_id, "BLOCK", "med_risk_untrusted")
        log_decision(decision)
        return decision
    
    # Priority 3: Dynamic Weighting (high combined score)
    if dynamic_score >= DYNAMIC_BLOCK_THRESHOLD:
        decision = {
            "action": "BLOCK",
            "reason": "high_dynamic_score",
            "phase_triggered": "dynamic_weighting",
            "severity": "HIGH",
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "dynamic_score": dynamic_score,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        track_violation(user_id, "BLOCK", "high_dynamic_score")
        log_decision(decision)
        return decision
    
    # Priority 4: High Risk Threshold
    if risk >= HIGH_THRESHOLD:
        decision = {
            "action": "BLOCK",
            "reason": "high_risk",
            "phase_triggered": "risk_threshold",
            "severity": "HIGH",
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        track_violation(user_id, "BLOCK", "high_risk")
        log_decision(decision)
        return decision
    
    # Priority 5: Uncertainty Zone (borderline scores → CONFIRM)
    if UNCERTAINTY_THRESHOLD_LOW <= risk <= UNCERTAINTY_THRESHOLD_HIGH:
        decision = {
            "action": "CONFIRM",
            "reason": "uncertainty_zone",
            "phase_triggered": "confidence_weighted",
            "severity": "MEDIUM",
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace + [f"UncertaintyZone: risk={risk:.2f} in [{UNCERTAINTY_THRESHOLD_LOW}, {UNCERTAINTY_THRESHOLD_HIGH}]"],
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
    # Priority 6: Dynamic Weighting (medium combined score)
    if dynamic_score >= DYNAMIC_CONFIRM_THRESHOLD:
        decision = {
            "action": "CONFIRM",
            "reason": "medium_dynamic_score",
            "phase_triggered": "dynamic_weighting",
            "severity": "MEDIUM",
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "dynamic_score": dynamic_score,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
    # Priority 7: Medium Risk Threshold
    if risk >= MED_THRESHOLD:
        decision = {
            "action": "CONFIRM",
            "reason": "medium_risk",
            "phase_triggered": "risk_threshold",
            "severity": "MEDIUM",
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
        # Priority 8: Low Risk - Allow
        decision = {
            "action": constants.ACTION_ALLOW,
            "reason": constants.REASON_LOW_RISK,
            "phase_triggered": "risk_threshold",
            "severity": "LOW",
            "risk": risk,
            "source": source_info["primary_source"],
            "trusted": source_info["trusted"],
            "decision_trace": decision_trace,
            "latency_ms": elapsed_ms,
            "plan": plan,
            "errors": errors,
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id
        }
        log_decision(decision)
        return decision
    
    except ValueError:
        # Re-raise validation errors
        raise
    except Exception as e:
        logger.error(f"Unexpected error in decide(): {e}", exc_info=True)
        # Return safe default decision on error
        elapsed_ms = (time.time() - start_time) * 1000
        return {
            "action": constants.ACTION_CONFIRM,
            "reason": constants.REASON_COMPONENT_FAILURE,
            "phase_triggered": "error_handler",
            "severity": "MEDIUM",
            "risk": 0.65,
            "source": "unknown",
            "trusted": False,
            "decision_trace": [f"Error: {str(e)}"],
            "latency_ms": elapsed_ms,
            "plan": [],
            "errors": [str(e)],
            "timestamp": datetime.now().isoformat(),
            "user_id": record.get("user_id", "anonymous")
        }


# ==================== UTILITY FUNCTIONS ====================

def get_decision_history(limit: int = 100) -> List[Dict[str, Any]]:
    # Get recent decision history.
    return _DECISION_LOG[-limit:]


def get_user_violations(user_id: str) -> List[Tuple]:
    # Get violation history for a user.
    return _USER_VIOLATIONS.get(user_id, [])


def reset_user_cooldown(user_id: str):
    # Reset cooldown for a user (admin function).
    if user_id in _USER_COOLDOWNS:
        del _USER_COOLDOWNS[user_id]
    if user_id in _USER_VIOLATIONS:
        _USER_VIOLATIONS[user_id] = []
    logger.info(f"Reset cooldown for user {user_id}")


def get_system_stats() -> Dict[str, Any]:
    # Get system statistics.
    total_decisions = len(_DECISION_LOG)
    if total_decisions == 0:
        return {
            "total_decisions": 0,
            "actions": {},
            "avg_latency_ms": 0,
            "active_cooldowns": 0
        }
    
    actions = defaultdict(int)
    latencies = []
    
    for decision in _DECISION_LOG:
        actions[decision["action"]] += 1
        latencies.append(decision["latency_ms"])
    
    return {
        "total_decisions": total_decisions,
        "actions": dict(actions),
        "avg_latency_ms": sum(latencies) / len(latencies),
        "p95_latency_ms": sorted(latencies)[int(len(latencies) * 0.95)] if latencies else 0,
        "active_cooldowns": len(_USER_COOLDOWNS),
        "users_with_violations": len(_USER_VIOLATIONS)
    }
