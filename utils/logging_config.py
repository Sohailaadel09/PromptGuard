# Centralized logging configuration for PromptGuard.
#
# This module provides consistent logging setup across all components.

import logging
import sys
from typing import Optional

# Global logger instances cache
_LOGGERS: dict[str, logging.Logger] = {}


def setup_logging(
    level: int = logging.INFO,
    format_string: Optional[str] = None,
    enable_file_logging: bool = False,
    log_file: str = "promptguard.log"
) -> None:


    if format_string is None:
        format_string = (
            '%(asctime)s - %(name)s - %(levelname)s - '
            '[%(filename)s:%(lineno)d] - %(message)s'
        )
    
    handlers = [logging.StreamHandler(sys.stdout)]
    
    if enable_file_logging:
        file_handler = logging.FileHandler(log_file)
        handlers.append(file_handler)
    
    logging.basicConfig(
        level=level,
        format=format_string,
        handlers=handlers,
        force=True  # Override any existing configuration
    )


def get_logger(name: str) -> logging.Logger:
  
    if name not in _LOGGERS:
        _LOGGERS[name] = logging.getLogger(name)
    return _LOGGERS[name]

