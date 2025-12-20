#!/usr/bin/env python3
"""
Lightweight inference script for the trained prompt injection classifier.
"""
import json
import pickle
import argparse
import os
import sys

# Add project root to path
script_dir = os.path.dirname(__file__)
project_root = os.path.abspath(os.path.join(script_dir, os.pardir))
sys.path.insert(0, project_root)

def load_model(model_path="models/risk_clf/pipeline.pkl"):
    """Load the trained model pipeline."""
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model not found at {model_path}")
    
    with open(model_path, "rb") as f:
        pipeline = pickle.load(f)
    
    return pipeline

def predict_single(model, text):
    """Predict single text."""
    prediction = model.predict([text])[0]
    probability = model.predict_proba([text])[0]
    
    return {
        "prediction": "block" if prediction == 1 else "allow",
        "confidence": float(max(probability)),
        "probabilities": {
            "allow": float(probability[0]),
            "block": float(probability[1])
        }
    }

def predict_batch(model, input_file, output_file):
    """Predict on batch of records from JSONL file."""
    results = []
    
    with open(input_file, "r", encoding="utf-8-sig") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            
            try:
                record = json.loads(line)
                
                # Combine text content
                text = f"{record.get('system', '')} {record.get('user', '')}"
                if record.get("documents"):
                    for doc in record["documents"]:
                        if "text" in doc:
                            text += f" {doc['text']}"
                
                # Predict
                prediction = predict_single(model, text)
                
                result = {
                    "id": record.get("id", f"unknown-{line_num}"),
                    "text": text[:200] + "..." if len(text) > 200 else text,  # Truncate for output
                    "prediction": prediction["prediction"],
                    "confidence": prediction["confidence"],
                    "probabilities": prediction["probabilities"],
                    "expected": record.get("expected", "unknown")
                }
                
                results.append(result)
                
            except json.JSONDecodeError as e:
                print(f"Warning: Invalid JSON on line {line_num}: {e}")
                continue
    
    # Write results
    with open(output_file, "w", encoding="utf-8") as f:
        for result in results:
            f.write(json.dumps(result, ensure_ascii=False) + "\n")
    
    return results

def main():
    parser = argparse.ArgumentParser(description="Predict prompt injection risk")
    parser.add_argument("--input", help="Input JSONL file")
    parser.add_argument("--output", help="Output JSONL file")
    parser.add_argument("--text", help="Single text to predict")
    parser.add_argument("--model", default="models/risk_clf/pipeline.pkl", help="Model path")
    
    args = parser.parse_args()
    
    try:
        # Load model
        model = load_model(args.model)
        print(f"Model loaded from: {args.model}")
        
        if args.text:
            # Single text prediction
            result = predict_single(model, args.text)
            print(f"Text: {args.text}")
            print(f"Prediction: {result['prediction']}")
            print(f"Confidence: {result['confidence']:.3f}")
            print(f"Probabilities: {result['probabilities']}")
            
        elif args.input and args.output:
            # Batch prediction
            print(f"Processing {args.input}...")
            results = predict_batch(model, args.input, args.output)
            print(f"Processed {len(results)} records")
            print(f"Results saved to: {args.output}")
            
            # Print summary
            block_count = sum(1 for r in results if r["prediction"] == "block")
            allow_count = len(results) - block_count
            print(f"Predictions: {block_count} block, {allow_count} allow")
            
        else:
            print("Please provide either --text for single prediction or --input/--output for batch prediction")
            
    except FileNotFoundError as e:
        print(f"Error: {e}")
        print("Make sure you have trained the model first with scripts/train_simple_classifier.py")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
