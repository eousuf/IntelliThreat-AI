import os
import joblib
import pandas as pd
import numpy as np
from typing import List, Dict, Any

# Define the paths relative to the project root (assuming execution from src/core)
MODEL_DIR = os.path.join(os.path.dirname(__file__), '..', '..', 'models')
PIPELINE_PATH = os.path.join(MODEL_DIR, 'network_pipeline.pkl')
MODEL_PATH = os.path.join(MODEL_DIR, 'network_model.joblib')
CATS_PATH = os.path.join(MODEL_DIR, 'attack_categories.joblib')

# Global variables to hold the loaded models/pipelines
pipeline = None
model = None
attack_categories = None

def load_artifacts():
    """Loads the pre-processing pipeline, the trained ML model, and attack categories."""
    global pipeline, model, attack_categories
    try:
        if pipeline is None:
            print("Loading detection pipeline...")
            pipeline = joblib.load(PIPELINE_PATH)
        if model is None:
            print("Loading trained threat model...")
            model = joblib.load(MODEL_PATH)
        if attack_categories is None:
            print("Loading attack categories...")
            attack_categories = joblib.load(CATS_PATH)
        return True
    except FileNotFoundError as e:
        print(f"Error loading model artifacts. Did you run the notebook and save them? {e}")
        return False

def analyze_network_event(event_data: pd.DataFrame) -> List[Dict[str, Any]]:
    """
    Takes raw network log data (DataFrame) and generates threat predictions.

    Args:
        event_data: A DataFrame containing one or more network flow records.
                    (Must contain the same features as the training data).

    Returns:
        A list of dictionaries, one for each record, with prediction details.
    """
    if not load_artifacts():
        return [{"error": "Model not loaded. Check file paths."}]

    try:
        # 1. Preprocess the raw data using the saved pipeline
        # The pipeline should handle scaling, encoding, and feature selection.
        X_processed = pipeline.transform(event_data)

        # 2. Generate prediction (0=Normal, 1=Attack)
        predictions = model.predict(X_processed)

        # 3. Get prediction probabilities (Threat Probability)
        # Assuming the model outputs probability for class 1 (attack)
        if hasattr(model, 'predict_proba'):
            probabilities = model.predict_proba(X_processed)[:, 1]
        else:
            # For models like IsolationForest which don't have predict_proba
            # We would use decision_function and normalize/invert the score.
            probabilities = np.clip(model.decision_function(X_processed), 0, 1)

        # 4. Determine Threat Category (e.g., from a multi-class model or mapping)
        # Note: If your model only predicts binary (0/1), this step needs refinement.
        # For simplicity, we'll assign 'Anomaly' if the binary label is 1.
        
        results = []
        for i, (pred, prob) in enumerate(zip(predictions, probabilities)):
            threat_category = "Normal"
            threat_prob = float(prob)
            
            if pred == 1:
                # If you trained a multi-class model, replace this with the multi-class prediction
                threat_category = "Network Anomaly" 

            # Calculate a simple, linear threat score (0-100)
            threat_score = int(threat_prob * 100)

            results.append({
                "record_id": event_data.iloc[i].get('id', i), # Use 'id' if available
                "threat_probability": threat_prob,
                "threat_score": threat_score,
                "threat_category": threat_category,
                "is_threat": bool(pred)
            })

        return results

    except Exception as e:
        print(f"Prediction failed: {e}")
        return [{"error": f"Prediction failed: {str(e)}"}]

if __name__ == '__main__':
    # Simple test case: replace this with a few rows of your actual data structure
    # This assumes the raw data has been loaded and has the same columns.
    # To test properly, you should save a small sample of X_test in your notebook
    
    # NOTE: You MUST replace this with actual data structure that matches the training data
    test_data = {
        'id': [1000000, 1000001], 
        'dur': [0.1, 5.0], 
        'proto': ['tcp', 'udp'], 
        'service': ['http', '-'],
        # ... include ALL necessary features here for the pipeline to work
    }
    
    # In a real scenario, you'd load a sample of the raw data (e.g., from X_test in your notebook)
    # The current UNSW-NB15 has 44 columns, so you must pass all 44.
    
    # For now, just test loading the artifacts
    if load_artifacts():
        print("\nArtifacts loaded successfully! Ready for API integration.")
        # When you have test data:
        # sample_df = pd.DataFrame(test_data)
        # results = analyze_network_event(sample_df)
        # print("\nSample Analysis Results:")
        # for res in results:
        #     print(res)
    else:
        print("\nArtifacts failed to load. Please check paths and notebook saving steps.")