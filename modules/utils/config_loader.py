import json
from pathlib import Path


class ConfigLoader:
    """Loads and validates configuration"""

    @staticmethod
    def load(config_path: str) -> dict:
        """Load configuration from JSON file"""
        path = Path(config_path)

        if not path.exists():
            return ConfigLoader.get_default_config()

        with open(path, "r") as f:
            return json.load(f)

    @staticmethod
    def get_default_config() -> dict:
        """Return default configuration"""
        return {
            "emulator": {
                "device_id": "emulator-5554",
                "adb_path": "adb",
                "wait_timeout": 60,
            },
            "dynamic_analysis": {
                "use_frida": False,
                "interaction_duration": 60,
                "collection_timeout": 120,
            },
            "behavioral_modeling": {"n_gram_size": 3, "max_sequences": 1000},
            "anomaly_detection": {
                "model": "isolation_forest",
                "contamination": 0.1,
                "model_path": "models/anomaly_detector.pkl",
            },
            "logging": {"level": "INFO", "log_file": "logs/analysis.log"},
        }
