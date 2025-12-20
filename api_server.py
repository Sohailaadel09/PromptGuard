#!/usr/bin/env python3
# REST API server for PromptGuard system
#
# Provides HTTP endpoints to use PromptGuard as a service.
# Usage: python api_server.py [--host HOST] [--port PORT]

import argparse
import json
from flask import Flask, request, jsonify
from flask_cors import CORS
import traceback

from orchestrator.orchestrator import decide, get_system_stats
from utils.logging_config import setup_logging, get_logger

# Setup logging
setup_logging()
logger = get_logger(__name__)

# Create Flask app
app = Flask(__name__)
CORS(app)  # Enable CORS for cross-origin requests

# ==================== API ENDPOINTS ====================

@app.route('/health', methods=['GET'])
def health_check():
    # Health check endpoint
    return jsonify({
        "status": "healthy",
        "service": "PromptGuard",
        "version": "1.0.0"
    }), 200


@app.route('/decide', methods=['POST'])
def decide_endpoint():
    # Main decision endpoint - analyzes input and returns decision
    try:
        # Get JSON payload
        data = request.get_json()
        
        if not data:
            return jsonify({
                "error": "No JSON payload provided"
            }), 400
        
        # Validate required fields
        if "input" not in data and "user" not in data and "documents" not in data:
            return jsonify({
                "error": "Missing required field: 'input', 'user', or 'documents'"
            }), 400
        
        # Call orchestrator
        decision = decide(data)
        
        # Return decision
        return jsonify(decision), 200
    
    except ValueError as e:
        # Validation error
        logger.warning(f"Validation error: {e}")
        return jsonify({
            "error": "Invalid input",
            "message": str(e)
        }), 400
    
    except Exception as e:
        # Unexpected error
        logger.error(f"Error in decide endpoint: {e}", exc_info=True)
        return jsonify({
            "error": "Internal server error",
            "message": str(e)
        }), 500


@app.route('/stats', methods=['GET'])
def stats_endpoint():
    # Get system statistics
    try:
        stats = get_system_stats()
        return jsonify(stats), 200
    except Exception as e:
        logger.error(f"Error in stats endpoint: {e}", exc_info=True)
        return jsonify({
            "error": "Internal server error",
            "message": str(e)
        }), 500


@app.route('/batch', methods=['POST'])
def batch_endpoint():
    # Batch processing endpoint - process multiple records at once
    try:
        data = request.get_json()
        
        if not data or "records" not in data:
            return jsonify({
                "error": "Missing 'records' array in payload"
            }), 400
        
        records = data["records"]
        if not isinstance(records, list):
            return jsonify({
                "error": "'records' must be an array"
            }), 400
        
        # Process each record
        results = []
        for i, record in enumerate(records):
            try:
                decision = decide(record)
                results.append({
                    "index": i,
                    "status": "success",
                    "decision": decision
                })
            except Exception as e:
                results.append({
                    "index": i,
                    "status": "error",
                    "error": str(e)
                })
        
        return jsonify({
            "total": len(records),
            "results": results
        }), 200
    
    except Exception as e:
        logger.error(f"Error in batch endpoint: {e}", exc_info=True)
        return jsonify({
            "error": "Internal server error",
            "message": str(e)
        }), 500


# ==================== ERROR HANDLERS ====================

@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "error": "Not found",
        "message": "The requested endpoint does not exist"
    }), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({
        "error": "Internal server error",
        "message": "An unexpected error occurred"
    }), 500


# ==================== MAIN ====================

def main():
    parser = argparse.ArgumentParser(description='PromptGuard API Server')
    parser.add_argument('--host', default='0.0.0.0', help='Host to bind to (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=5000, help='Port to bind to (default: 5000)')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    
    args = parser.parse_args()
    
    logger.info(f"Starting PromptGuard API server on {args.host}:{args.port}")
    logger.info("Endpoints:")
    logger.info("  GET  /health - Health check")
    logger.info("  POST /decide - Single decision")
    logger.info("  POST /batch  - Batch processing")
    logger.info("  GET  /stats  - System statistics")
    
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()

