from pathlib import Path
import pickle

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


# Module-level model storage
_model = None
_scaler = None
_is_trained = False


def detect(sequences: list[tuple[str, ...]]) -> dict:
    """
    Detect anomalous behavioral patterns using ML

    Args:
        sequences: List of behavioral sequence tuples

    Returns:
        dict: Detection verdict with score and details
    """
    print("→ Running Isolation Forest anomaly detection.")

    # Load model if not already loaded
    _load_model()

    # Check for known suspicious patterns first (rule-based)
    rule_based_result = _rule_based_detection(sequences)
    if rule_based_result["verdict"] == "Suspicious":
        print(f"  ✓ Rule-based detection: {rule_based_result['verdict']}")
        return rule_based_result

    # Try ML-based detection if model is available
    if _is_trained and _model is not None:
        ml_result = _ml_based_detection(sequences)
        print(f"  ✓ ML-based detection: {ml_result['verdict']}")
        return ml_result

    # Fallback to heuristic detection
    print("  ⚠ Using heuristic detection (model not trained)")
    return _heuristic_detection(sequences)


def _rule_based_detection(sequences: list[tuple]) -> dict:
    """
    Rule-based detection using known malicious patterns
    Fast and interpretable
    """
    suspicious_patterns = [
        ("READ_CONTACTS", "CONNECT_REMOTE_SERVER"),
        ("READ_CONTACTS", "CONNECT_NETWORK"),
        ("ACCESS_SMS", "CONNECT_REMOTE_SERVER"),
        ("ACCESS_LOCATION", "CONNECT_REMOTE_SERVER"),
        ("ACCESS_CAMERA", "CONNECT_NETWORK"),
        ("ACCESS_PHONE_STATE", "CONNECT_NETWORK"),
        # New Frida patterns
        ("FRIDA_SMS", "FRIDA_NETWORK"),
        ("FRIDA_FILE", "FRIDA_NETWORK"),
        ("FRIDA_SHELL", "FRIDA_NETWORK"),
    ]

    # Check if any suspicious pattern exists
    for seq in sequences:
        if any(set(pattern).issubset(set(seq)) for pattern in suspicious_patterns):
            # Calculate confidence based on how many times it appears
            count = sequences.count(seq)
            score = min(0.70 + (count * 0.05), 0.99)

            return {
                "verdict": "Suspicious",
                "score": round(score, 2),
                "method": "rule_based",
                "matched_pattern": " → ".join(seq),
                "pattern_count": count,
                "confidence": "HIGH",
            }

    return {
        "verdict": "Benign",
        "score": 0.15,
        "method": "rule_based",
        "confidence": "MEDIUM",
    }


def _heuristic_detection(sequences: list[tuple]) -> dict:
    """
    Heuristic-based detection using behavioral indicators
    More flexible than pure rule-based
    """
    score = 0.0
    indicators = []

    # Convert sequences to strings for easier checking
    seq_strings = [" ".join(seq) for seq in sequences]
    all_events = " ".join(seq_strings)

    # Check for data access + network combinations
    if ("CONTACTS" in all_events or "FRIDA_FILE" in all_events) and ("CONNECT" in all_events or "FRIDA_NETWORK" in all_events):
        score += 0.25
        indicators.append("Sensitive data access with network activity")

    if ("LOCATION" in all_events) and ("CONNECT" in all_events or "FRIDA_NETWORK" in all_events):
        score += 0.20
        indicators.append("Location access with network activity")

    if ("SMS" in all_events or "FRIDA_SMS" in all_events) and ("CONNECT" in all_events or "FRIDA_NETWORK" in all_events):
        score += 0.35
        indicators.append("SMS activity with network activity")

    if ("CAMERA" in all_events) and ("NETWORK" in all_events or "FRIDA_NETWORK" in all_events):
        score += 0.15
        indicators.append("Camera access with network activity")

    if "FRIDA_CRYPTO" in all_events:
        score += 0.10
        indicators.append("Cryptographic operations detected via Frida")

    if "FRIDA_SHELL" in all_events:
        score += 0.20
        indicators.append("Suspicious shell command execution via Frida")

    # Check for high network activity
    network_count = sum(1 for s in seq_strings if "CONNECT" in s or "NETWORK" in s or "FRIDA_NETWORK" in s)
    if network_count > 5:
        score += 0.10
        indicators.append(f"High network activity ({network_count} events)")

    # Determine verdict
    verdict = "Suspicious" if score >= 0.50 else "Benign"
    confidence = "HIGH" if score >= 0.70 else "MEDIUM" if score >= 0.50 else "LOW"

    result = {
        "verdict": verdict,
        "score": round(score, 2),
        "method": "heuristic",
        "confidence": confidence,
        "indicators": indicators,
    }

    return result


def _ml_based_detection(sequences: list[tuple]) -> dict:
    """
    ML-based detection using Isolation Forest
    Requires trained model
    """
    global _model, _scaler

    try:
        # Extract features from sequences
        features = _extract_features(sequences)
        feature_vector = np.array(list(features.values())).reshape(1, -1)

        # Scale features
        if _scaler:
            feature_vector = _scaler.transform(feature_vector)

        # Predict
        prediction = _model.predict(feature_vector)
        # decision_function: positive is normal, negative is anomaly
        decision_score = _model.decision_function(feature_vector)[0]

        # Convert to Threat Score (0-1) where Higher = More Dangerous
        # Typical decision_scores are between -0.5 and 0.5
        # We want to map this so:
        # 0.5 (Very Normal) -> 0.1 Threat
        # 0.0 (Boundary) -> 0.5 Threat
        # -0.5 (Very Anomaly) -> 0.9 Threat
        
        raw_score = 0.5 - decision_score
        score = max(0.05, min(0.99, raw_score))

        # Determine verdict
        is_anomaly = prediction[0] == -1
        verdict = "Suspicious" if is_anomaly or score >= 0.6 else "Benign"
        confidence = "HIGH" if abs(decision_score) > 0.3 else "MEDIUM"

        return {
            "verdict": verdict,
            "score": round(score, 2),
            "method": "isolation_forest",
            "confidence": confidence,
            "decision_score": round(float(decision_score), 3),
            "features": features,
        }

    except Exception as e:
        print(f"  ⚠ ML detection error: {str(e)}, falling back to heuristic")
        return _heuristic_detection(sequences)


def _extract_features(sequences: list[tuple]) -> dict[str, float]:
    """Extract numerical features from sequences for ML model"""

    if not sequences:
        return {
            "seq_count": 0,
            "unique_count": 0,
            "diversity": 0,
            "contacts_network": 0,
            "location_network": 0,
            "sms_network": 0,
            "camera_network": 0,
            "network_frequency": 0,
        }

    seq_strings = [" ".join(seq) for seq in sequences]
    all_text = " ".join(seq_strings)

    # Calculate features
    unique_count = len(set(sequences))
    diversity = unique_count / len(sequences)

    # Pattern features
    contacts_network = 1 if ("CONTACTS" in all_text and "CONNECT" in all_text) else 0
    location_network = 1 if ("LOCATION" in all_text and "CONNECT" in all_text) else 0
    sms_network = 1 if ("SMS" in all_text and "CONNECT" in all_text) else 0
    camera_network = 1 if ("CAMERA" in all_text and "NETWORK" in all_text) else 0

    # Network frequency
    network_count = sum(1 for s in seq_strings if "CONNECT" in s or "NETWORK" in s)
    network_frequency = network_count / len(sequences)

    return {
        "seq_count": len(sequences),
        "unique_count": unique_count,
        "diversity": round(diversity, 3),
        "contacts_network": contacts_network,
        "location_network": location_network,
        "sms_network": sms_network,
        "camera_network": camera_network,
        "network_frequency": round(network_frequency, 3),
    }


def _load_model():
    """Load pre-trained model if available"""
    global _model, _scaler, _is_trained

    if _is_trained:  # Already loaded
        return

    model_path = Path("models/anomaly_detector.pkl")

    if model_path.exists():
        try:
            with open(model_path, "rb") as f:
                data = pickle.load(f)
                _model = data.get("model")
                _scaler = data.get("scaler")
                _is_trained = True
            print("  ✓ Loaded pre-trained model")
        except Exception as e:
            print(f"  ⚠ Could not load model: {str(e)}")
            _initialize_default_model()
    else:
        _initialize_default_model()


def _initialize_default_model():
    """Initialize default model for training"""
    global _model, _scaler, _is_trained

    _model = IsolationForest(contamination=0.1, random_state=42, n_estimators=100)
    _scaler = StandardScaler()
    _is_trained = False


def train_model(
    benign_sequences_list: list[list[tuple]],
    save_path: str = "models/anomaly_detector.pkl",
):
    """
    Train anomaly detection model on benign APK sequences

    Args:
        benign_sequences_list: List of sequence lists from benign APKs
        save_path: Path to save trained model
    """
    global _model, _scaler, _is_trained

    print(f"Training model on {len(benign_sequences_list)} benign samples...")

    # Extract features from all benign samples
    feature_vectors = []
    for sequences in benign_sequences_list:
        features = _extract_features(sequences)
        feature_vectors.append(list(features.values()))

    X = np.array(feature_vectors)

    # Initialize and train
    _initialize_default_model()

    # Fit scaler
    _scaler.fit(X)
    X_scaled = _scaler.transform(X)

    # Train model
    _model.fit(X_scaled)

    # Save model
    Path(save_path).parent.mkdir(parents=True, exist_ok=True)
    with open(save_path, "wb") as f:
        pickle.dump({"model": _model, "scaler": _scaler}, f)

    _is_trained = True
    print(f"✓ Model trained and saved to {save_path}")
