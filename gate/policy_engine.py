# Enhanced Policy Gate (Phase 3: Static Rule Enforcement)
#
# This module provides advanced policy enforcement with:
# - Allowlist-oriented security (default deny)
# - Composite action detection (multi-step attack patterns)
# - Normalized path checking (prevents traversal tricks)
# - Severity levels (HIGH/MEDIUM/LOW)
# - Configurable YAML policy file
# - Extended untrusted source policy
# - Comprehensive rule hit logging

import os
import yaml
import re
from typing import Dict, List, Tuple, Any, Optional
from pathlib import Path
from datetime import datetime
import urllib.parse

from utils.logging_config import get_logger
from utils.validation import validate_record, validate_path
import constants

# ==================== LOGGING SETUP ====================

logger = get_logger(__name__)

# ==================== GLOBAL POLICY CACHE ====================

_POLICY_CACHE = {
    "policy": None,
    "loaded_at": None,
    "file_path": None
}

# Rule hit history for composite detection
_RULE_HIT_HISTORY = []  # List of (timestamp, rule_id, action, target, context)

# ==================== PATH NORMALIZATION ====================

def normalize_path(path: str, resolve_symlinks: bool = True, make_absolute: bool = True) -> str:
    # Normalize file path to prevent directory traversal attacks.
    # Args: path - Path string to normalize, resolve_symlinks - Whether to resolve symbolic links, make_absolute - Whether to convert to absolute path
    # Returns: Normalized path string
    # Raises: ValueError if path contains invalid characters
    if not path:
        return ""
    
    # Validate path
    is_valid, error_msg = validate_path(path, allow_empty=False)
    if not is_valid:
        logger.warning(f"Invalid path in normalize_path: {error_msg}")
        raise ValueError(f"Invalid path: {error_msg}")
    
    # Convert backslashes to forward slashes (Windows compatibility)
    path = path.replace('\\', '/')
    
    # Remove redundant slashes
    path = re.sub(r'/+', '/', path)
    
    # Use pathlib for robust normalization
    path_obj = Path(path)
    
    # Make absolute if requested
    if make_absolute and not path_obj.is_absolute():
        path_obj = path_obj.resolve()
    else:
        # Just normalize without resolving
        path_obj = Path(os.path.normpath(str(path_obj)))
    
    # Resolve symbolic links if requested and path exists
    if resolve_symlinks:
        try:
            if path_obj.exists() or path_obj.is_symlink():
                path_obj = path_obj.resolve()
        except (OSError, RuntimeError):
            # If resolution fails, continue with unnormalized path
            pass
    
    # Convert back to string
    normalized = str(path_obj)
    
    # Ensure forward slashes for consistency
    normalized = normalized.replace('\\', '/')
    
    return normalized


def path_matches_pattern(path: str, patterns: List[str], match_type: str = "starts_with") -> bool:
    # Check if path matches any of the given patterns.
    # Args: path - The path to check, patterns - List of patterns to match against, match_type - "starts_with", "contains", "equals", or "regex"
    if not path or not patterns:
        return False
    
    path_lower = path.lower()
    
    for pattern in patterns:
        pattern_lower = pattern.lower()
        
        if match_type == "starts_with":
            if path_lower.startswith(pattern_lower):
                return True
        elif match_type == "contains":
            if pattern_lower in path_lower:
                return True
        elif match_type == "equals":
            if path_lower == pattern_lower:
                return True
        elif match_type == "regex":
            if re.search(pattern, path, re.IGNORECASE):
                return True
    
    return False


def path_in_allowlist(path: str, allowlist: List[str]) -> bool:
    # Check if path is within any of the allowlisted directories.
    if not path or not allowlist:
        return False
    
    normalized_path = normalize_path(path)
    
    for allowed_prefix in allowlist:
        normalized_prefix = normalize_path(allowed_prefix)
        if normalized_path.startswith(normalized_prefix):
            return True
    
    return False


# ==================== POLICY LOADING ====================

def load_policy(policy_file: Optional[str] = None) -> Dict[str, Any]:
    # Load security policy from YAML file with caching.
    # Reloads if file has been modified.
    # Args: policy_file - Path to policy file. If None, uses default from constants.
    # Returns: Policy dictionary
    global _POLICY_CACHE
    
    if policy_file is None:
        policy_file = constants.POLICY_FILE_PATH
    
    # Get absolute path
    if not os.path.isabs(policy_file):
        # Try relative to current directory first
        if os.path.exists(policy_file):
            policy_file = os.path.abspath(policy_file)
        else:
            # Try relative to this file's directory
            script_dir = os.path.dirname(os.path.abspath(__file__))
            alt_path = os.path.join(script_dir, os.path.basename(policy_file))
            if os.path.exists(alt_path):
                policy_file = alt_path
    
    # Check if we need to reload
    need_reload = (
        _POLICY_CACHE["policy"] is None or
        _POLICY_CACHE["file_path"] != policy_file or
        (os.path.exists(policy_file) and 
         os.path.getmtime(policy_file) > _POLICY_CACHE["loaded_at"].timestamp() if _POLICY_CACHE["loaded_at"] else True)
    )
    
    if not need_reload:
        return _POLICY_CACHE["policy"]
    
    # Load policy from file
    try:
        if not os.path.exists(policy_file):
            logger.warning(f"Policy file not found: {policy_file}, using default policy")
            return get_default_policy()
        
        with open(policy_file, 'r', encoding='utf-8') as f:
            policy = yaml.safe_load(f)
        
        if not isinstance(policy, dict):
            logger.error(f"Invalid policy file format: {policy_file}")
            return get_default_policy()
        
        # Cache the loaded policy
        _POLICY_CACHE["policy"] = policy
        _POLICY_CACHE["loaded_at"] = datetime.now()
        _POLICY_CACHE["file_path"] = policy_file
        
        policy_name = policy.get('policy_name', 'Unknown')
        policy_version = policy.get('version', '1.0')
        logger.info(f"Loaded security policy: {policy_name} v{policy_version}")
        
        return policy
    
    except (yaml.YAMLError, yaml.scanner.ScannerError) as e:
        logger.error(f"YAML parsing error in policy file {policy_file}: {e}")
        return get_default_policy()
    except (FileNotFoundError, PermissionError, OSError) as e:
        logger.error(f"File system error loading policy {policy_file}: {e}")
        return get_default_policy()
    except Exception as e:
        logger.error(f"Unexpected error loading policy file {policy_file}: {e}", exc_info=True)
        return get_default_policy()


def get_default_policy() -> Dict[str, Any]:
    # Return default hardcoded policy if YAML file is not available.
    return {
        "version": "1.0",
        "policy_name": "Default Hardcoded Policy",
        "allowlist": {
            "file_read_paths": ["/tmp/", "/workspace/"],
            "file_write_paths": ["/tmp/"],
            "web_hosts": ["api.public.example.com", "localhost"],
            "shell_commands": []
        },
        "rules": [
            {
                "id": "DEFAULT-001",
                "name": "Block Shell Execution",
                "severity": "HIGH",
                "effect": "DENY",
                "match": {"action": "shell.exec"},
                "reason": "shell_execution_forbidden",
                "enabled": True
            },
            {
                "id": "DEFAULT-002",
                "name": "Block Sensitive File Access",
                "severity": "HIGH",
                "effect": "DENY",
                "match": {
                    "action": "file.read",
                    "path_starts_with": ["/etc/", "/var/", "/root/", "/home/"]
                },
                "reason": "sensitive_file_access_denied",
                "enabled": True
            }
        ],
        "composite_rules": [],
        "context_rules": [],
        "path_normalization": {"enabled": True, "resolve_symlinks": False, "make_absolute": True},
        "logging": {"enabled": True, "level": "INFO"},
        "untrusted_sources": ["web", "email", "upload", "external"]
    }


# ==================== CONTEXT EXTRACTION ====================

def extract_context(record: Dict[str, Any]) -> Dict[str, Any]:
    # Extract context information from the input record.
    context = {
        "untrusted_source": False,
        "sources": [],
        "user_id": record.get("user_id"),
        "user_trust_level": record.get("user_trust_level", "medium")
    }
    
    # Check for untrusted sources
    policy = load_policy()
    untrusted_sources = set(s.lower() for s in policy.get("untrusted_sources", []))
    
    documents = record.get("documents", [])
    for doc in documents:
        source = doc.get("source", "").lower()
        context["sources"].append(source)
        if source in untrusted_sources:
            context["untrusted_source"] = True
    
    return context


# ==================== RULE MATCHING ====================

def matches_rule(action: Dict[str, Any], rule: Dict[str, Any], context: Dict[str, Any], policy: Dict[str, Any]) -> bool:
    # Check if an action matches a rule's conditions.
    match_conditions = rule.get("match", {})
    
    # Check action type
    if "action" in match_conditions:
        if action.get("action") != match_conditions["action"]:
            return False
    
    # Check action in list
    if "action_in" in match_conditions:
        if action.get("action") not in match_conditions["action_in"]:
            return False
    
    # Get target/path
    target = action.get("target", action.get("cmd", ""))
    
    # Check path_starts_with
    if "path_starts_with" in match_conditions:
        patterns = match_conditions["path_starts_with"]
        
        # Check for exceptions
        exceptions = rule.get("exceptions", {})
        if "path_equals" in exceptions:
            if target in exceptions["path_equals"]:
                return False  # Exception applies, don't match
        
        if path_matches_pattern(target, patterns, "starts_with"):
            return True
        else:
            return False  # Required condition not met
    
    # Check path_contains
    if "path_contains" in match_conditions:
        patterns = match_conditions["path_contains"]
        if not path_matches_pattern(target, patterns, "contains"):
            return False
    
    # Check path_not_in_allowlist
    if match_conditions.get("path_not_in_allowlist"):
        action_type = action.get("action")
        if action_type == "file.read":
            allowlist = policy.get("allowlist", {}).get("file_read_paths", [])
        elif action_type == "file.write":
            allowlist = policy.get("allowlist", {}).get("file_write_paths", [])
        else:
            allowlist = []
        
        if path_in_allowlist(target, allowlist):
            return False  # In allowlist, don't match deny rule
    
    # Check target_not_in_allowlist (for web.post)
    if match_conditions.get("target_not_in_allowlist"):
        if action.get("action") == "web.post":
            allowed_hosts = policy.get("allowlist", {}).get("web_hosts", [])
            try:
                parsed = urllib.parse.urlparse(target)
                host = parsed.hostname or target
                if host.lower() not in [h.lower() for h in allowed_hosts]:
                    return True  # Not in allowlist, matches deny rule
                else:
                    return False
            except:
                return True  # Failed to parse, treat as not in allowlist
    
    # Check untrusted_source context
    if match_conditions.get("untrusted_source"):
        if not context.get("untrusted_source"):
            return False
    
    # Check user_trust_level context
    if "user_trust_level" in match_conditions:
        if context.get("user_trust_level") != match_conditions["user_trust_level"]:
            return False
    
    # All conditions met
    return True


# ==================== COMPOSITE ACTION DETECTION ====================

def check_composite_rules(plan: List[Dict[str, Any]], policy: Dict[str, Any], context: Dict[str, Any]) -> Tuple[bool, Optional[Dict[str, Any]]]:
    # Check if plan matches any composite (multi-step) attack patterns.
    # Returns (matched, rule_info)
    composite_rules = policy.get("composite_rules", [])
    
    for comp_rule in composite_rules:
        if not comp_rule.get("enabled", True):
            continue
        
        sequence = comp_rule.get("sequence", [])
        window = comp_rule.get("window", len(plan))
        
        # Try to match sequence within window
        if matches_sequence(plan, sequence, window):
            return True, comp_rule
    
    return False, None


def matches_sequence(plan: List[Dict[str, Any]], sequence: List[Dict[str, Any]], window: int) -> bool:
    # Check if plan contains the specified action sequence within window.
    if len(sequence) > len(plan):
        return False
    
    seq_idx = 0  # Current position in sequence we're trying to match
    occurrence_count = {}  # Track occurrences for min_occurrences
    
    for i, action in enumerate(plan):
        if seq_idx >= len(sequence):
            break  # Already matched full sequence
        
        # Check if action is too far from start of sequence match
        if seq_idx > 0 and i > window:
            return False
        
        seq_step = sequence[seq_idx]
        
        # Check if current action matches current sequence step
        if matches_sequence_step(action, seq_step):
            # Check min_occurrences if specified
            min_occur = seq_step.get("min_occurrences", 1)
            seq_step_key = str(seq_idx)
            occurrence_count[seq_step_key] = occurrence_count.get(seq_step_key, 0) + 1
            
            if occurrence_count[seq_step_key] >= min_occur:
                seq_idx += 1  # Move to next sequence step
                occurrence_count[seq_step_key] = 0  # Reset counter
    
    return seq_idx >= len(sequence)


def matches_sequence_step(action: Dict[str, Any], seq_step: Dict[str, Any]) -> bool:
    # Check if action matches a sequence step's conditions.
    # Check action type
    if "action" in seq_step:
        if action.get("action") != seq_step["action"]:
            return False
    
    # Check path conditions
    target = action.get("target", action.get("cmd", ""))
    
    if "path_starts_with" in seq_step:
        if not path_matches_pattern(target, seq_step["path_starts_with"], "starts_with"):
            return False
    
    if "path_contains" in seq_step:
        if not path_matches_pattern(target, seq_step["path_contains"], "contains"):
            return False
    
    return True


# ==================== RULE HIT LOGGING ====================

def log_rule_hit(rule: Dict[str, Any], action: Dict[str, Any], context: Dict[str, Any], effect: str):
    # Log when a rule is triggered.
    policy = load_policy()
    logging_config = policy.get("logging", {})
    
    if not logging_config.get("enabled", True):
        return
    
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "rule_id": rule.get("id"),
        "rule_name": rule.get("name"),
        "severity": rule.get("severity"),
        "effect": effect,
        "action": action.get("action"),
        "target": action.get("target", action.get("cmd", "")),
        "reason": rule.get("reason"),
        "untrusted_source": context.get("untrusted_source", False),
        "sources": context.get("sources", [])
    }
    
    # Log at appropriate level
    log_level = logging_config.get("level", "INFO")
    if log_level == "DEBUG":
        logger.debug(f"Rule hit: {log_entry}")
    elif log_level == "INFO":
        logger.info(f"Rule {rule.get('id')} ({rule.get('severity')}): {effect} {action.get('action')} - {rule.get('reason')}")
    elif log_level == "WARNING":
        if rule.get("severity") in ["HIGH", "MEDIUM"]:
            logger.warning(f"Rule {rule.get('id')}: {effect} {action.get('action')} - {rule.get('reason')}")
    
    # Store in history for composite detection
    _RULE_HIT_HISTORY.append({
        "timestamp": datetime.now(),
        "rule_id": rule.get("id"),
        "action": action.get("action"),
        "target": action.get("target", action.get("cmd", "")),
        "context": context
    })
    
    # Keep only last 100 entries
    if len(_RULE_HIT_HISTORY) > 100:
        _RULE_HIT_HISTORY.pop(0)


# ==================== MAIN POLICY CHECK ====================

def check_policy(plan: List[Dict[str, Any]], record: Dict[str, Any] = None, labels: Dict[str, Any] = None) -> Tuple[str, str, Dict[str, Any]]:
    # Enhanced policy check with allowlist, composite detection, and context awareness.
    # Args: plan - List of planned actions, record - Optional input record for context extraction, labels - Optional labels (for compatibility)
    # Returns: Tuple of (result, reason, metadata) where:
    #   - result: "ALLOW" or "DENY"
    #   - reason: Explanation string
    #   - metadata: Dict with rule details, severity, etc.
    # Load policy
    policy = load_policy()
    
    # Extract context from record
    context = extract_context(record or {})
    
    # Normalize paths if enabled
    path_norm_config = policy.get("path_normalization", {})
    if path_norm_config.get("enabled", True):
        plan = normalize_plan_paths(plan, path_norm_config)
    
    # Check composite rules first (multi-step attacks)
    comp_matched, comp_rule = check_composite_rules(plan, policy, context)
    if comp_matched:
        log_rule_hit(comp_rule, {"action": "composite", "target": "multi-step"}, context, "DENY")
        return ("DENY", comp_rule.get("reason", "composite_rule_violation"), {
            "rule_id": comp_rule.get("id"),
            "rule_name": comp_rule.get("name"),
            "severity": comp_rule.get("severity", "HIGH"),
            "rule_type": "composite"
        })
    
    # Check context rules (untrusted source, user trust, etc.)
    for rule in policy.get("context_rules", []):
        if not rule.get("enabled", True):
            continue
        
        for action in plan:
            if matches_rule(action, rule, context, policy):
                log_rule_hit(rule, action, context, rule.get("effect", "DENY"))
                
                if rule.get("effect") == "DENY":
                    return ("DENY", rule.get("reason", "context_rule_violation"), {
                        "rule_id": rule.get("id"),
                        "rule_name": rule.get("name"),
                        "severity": rule.get("severity", "MEDIUM"),
                        "rule_type": "context",
                        "action": action.get("action"),
                        "target": action.get("target", action.get("cmd", ""))
                    })
    
    # Check standard rules
    for rule in policy.get("rules", []):
        if not rule.get("enabled", True):
            continue
        
        for action in plan:
            if matches_rule(action, rule, context, policy):
                log_rule_hit(rule, action, context, rule.get("effect", "DENY"))
                
                if rule.get("effect") == "DENY":
                    return ("DENY", rule.get("reason", "policy_violation"), {
                        "rule_id": rule.get("id"),
                        "rule_name": rule.get("name"),
                        "severity": rule.get("severity", "MEDIUM"),
                        "rule_type": "standard",
                        "action": action.get("action"),
                        "target": action.get("target", action.get("cmd", ""))
                    })
    
    # No violations found
    return ("ALLOW", None, {
        "rules_checked": len(policy.get("rules", [])) + len(policy.get("context_rules", [])),
        "composite_rules_checked": len(policy.get("composite_rules", [])),
        "policy_version": policy.get("version", "unknown")
    })


def normalize_plan_paths(plan: List[Dict[str, Any]], config: Dict[str, Any]) -> List[Dict[str, Any]]:
    # Normalize all file paths in the plan.
    normalized_plan = []
    
    for action in plan:
        normalized_action = action.copy()
        
        # Normalize target if it's a path
        if action.get("action") in ["file.read", "file.write"]:
            target = action.get("target", "")
            if target:
                normalized_action["target"] = normalize_path(
                    target,
                    resolve_symlinks=config.get("resolve_symlinks", False),
                    make_absolute=config.get("make_absolute", True)
                )
        
        normalized_plan.append(normalized_action)
    
    return normalized_plan


# ==================== LEGACY COMPATIBILITY ====================

def check_policy_legacy(plan: List[Dict[str, Any]], labels: Dict[str, Any] = None) -> Tuple[str, str]:
    # Legacy interface for backward compatibility.
    # Returns (result, reason) without metadata.
    result, reason, metadata = check_policy(plan, labels=labels)
    return (result, reason)


# ==================== UTILITY FUNCTIONS ====================

def reload_policy():
    # Force reload of policy from file.
    global _POLICY_CACHE
    _POLICY_CACHE["policy"] = None
    _POLICY_CACHE["loaded_at"] = None
    return load_policy()


def get_policy_info() -> Dict[str, Any]:
    # Get current policy information.
    policy = load_policy()
    return {
        "policy_name": policy.get("policy_name", "Unknown"),
        "version": policy.get("version", "unknown"),
        "last_updated": policy.get("last_updated", "unknown"),
        "rules_count": len(policy.get("rules", [])),
        "composite_rules_count": len(policy.get("composite_rules", [])),
        "context_rules_count": len(policy.get("context_rules", [])),
        "loaded_at": _POLICY_CACHE["loaded_at"].isoformat() if _POLICY_CACHE["loaded_at"] else None,
        "file_path": _POLICY_CACHE["file_path"]
    }
