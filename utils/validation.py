# Input validation utilities for PromptGuard.
#
# This module provides validation functions to ensure data integrity
# and prevent errors from malformed input.

from typing import Dict, Any, List, Optional, Tuple
import re


def validate_record(record: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
 
    if not isinstance(record, dict):
        return False, "Record must be a dictionary"
    
    # Check for required fields (at least one of user or documents)
    has_user = "user" in record or "input" in record
    has_documents = "documents" in record and isinstance(record.get("documents"), list)
    
    if not (has_user or has_documents):
        return False, "Record must contain 'user'/'input' or 'documents' field"
    
    # Validate documents if present
    if has_documents:
        for i, doc in enumerate(record["documents"]):
            if not isinstance(doc, dict):
                return False, f"Document {i} must be a dictionary"
            if "text" not in doc and "content" not in doc:
                return False, f"Document {i} must contain 'text' or 'content' field"
    
    return True, None


def validate_path(path: str, allow_empty: bool = False) -> Tuple[bool, Optional[str]]:
   
    if not isinstance(path, str):
        return False, "Path must be a string"
    
    if not path and not allow_empty:
        return False, "Path cannot be empty"
    
    # Check for null bytes (security risk)
    if '\x00' in path:
        return False, "Path cannot contain null bytes"
    
    # Check for extremely long paths (potential DoS)
    if len(path) > 4096:
        return False, "Path exceeds maximum length (4096 characters)"
    
    return True, None


def validate_user_id(user_id: Optional[str]) -> Tuple[bool, Optional[str]]:
   
    if user_id is None:
        return True, None  # None is allowed (anonymous user)
    
    if not isinstance(user_id, str):
        return False, "User ID must be a string"
    
    if not user_id:
        return False, "User ID cannot be empty string"
    
    # Check for reasonable length
    if len(user_id) > 256:
        return False, "User ID exceeds maximum length (256 characters)"
    
    # Check for dangerous characters
    if re.search(r'[<>"\'\\]', user_id):
        return False, "User ID contains invalid characters"
    
    return True, None


def validate_risk_score(score: float) -> Tuple[bool, Optional[str]]:
    # Validate a risk score is in valid range.
    # Args: score - Risk score to validate
    # Returns: Tuple of (is_valid, error_message)
    if not isinstance(score, (int, float)):
        return False, "Risk score must be a number"
    
    if score < 0.0 or score > 1.0:
        return False, f"Risk score must be between 0.0 and 1.0, got {score}"
    
    return True, None


def sanitize_text(text: str, max_length: int = 100000) -> str:
    # Sanitize text input by removing dangerous characters and limiting length.
    # Args: text - Text to sanitize, max_length - Maximum allowed length
    # Returns: Sanitized text
    if not isinstance(text, str):
        return ""
    
    # Remove null bytes
    text = text.replace('\x00', '')
    
    # Truncate if too long
    if len(text) > max_length:
        text = text[:max_length]
    
    return text

