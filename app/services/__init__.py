"""Service layer for the Password Security Analyzer.

Each module has a single responsibility:
  - analyzer:        orchestrates a full, sanitized analysis
  - pattern_detector: safe pattern/dictionary findings (no token leakage)
  - entropy:         theoretical entropy vs. estimated guesswork
  - attack_estimator: educational guessing-time estimates
  - policy_checker:  configurable policy evaluation (independent of strength)
  - breach_checker:  optional HIBP k-anonymity breach check
  - generator:       secrets-based password & passphrase generation
  - report_builder:  sanitized report assembly
"""
