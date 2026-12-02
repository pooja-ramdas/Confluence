"""
leaked_config.py — Controlled fixture with synthetic credential patterns for secret scanner verification.
DO NOT USE REAL CREDENTIALS.
"""

import os

# Synthetic AWS Access Key pattern for testing Gitleaks detection
AWS_ACCESS_KEY_ID = "AKIA1234567890ABCDEF"

# Synthetic Generic API Secret for testing pattern matching
API_SECRET_KEY = "secops_demo_secret_key_9876543210_abcdef"

def get_database_connection():
    # Hardcoded credential pattern
    password = "SuperSecretPassword123!"
    return f"postgres://admin:{password}@localhost:5432/production"
