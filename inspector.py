#!/usr/bin/env python3
"""
DEEPBYTO User-Agent Inspector

A lightweight, zero-dependency tool for analyzing User-Agent strings.
Provides browser/OS detection, automation pattern recognition, and risk scoring.
Designed for security research and bot detection education.

Copyright (c) 2026 DEEPBYTO
MIT License - See LICENSE file for details
"""

import sys
import re
from typing import Dict, List, Union, Optional

# Type alias for the inspection result
UAInspectionResult = Dict[str, Union[str, bool, int, List[str]]]


class UAPatterns:
    """Container class for User-Agent pattern definitions."""
    
    # Browser patterns (order matters - more specific first)
    BROWSERS = [
        (re.compile(r'edg/(\d+)', re.I), 'Edge'),
        (re.compile(r'chrome/(\d+)', re.I), 'Chrome'),
        (re.compile(r'firefox/(\d+)', re.I), 'Firefox'),
        (re.compile(r'safari/(\d+)', re.I), 'Safari'),
    ]
    
    # OS patterns
    OS = [
        (re.compile(r'windows nt', re.I), 'Windows'),
        (re.compile(r'iphone|ipad|ipod', re.I), 'iOS'),
        (re.compile(r'mac os x|macintosh', re.I), 'MacOS'),
        (re.compile(r'android', re.I), 'Android'),
        (re.compile(r'linux', re.I), 'Linux'),
    ]
    
    # Automation patterns that trigger high risk
    AUTOMATION_HIGH = [
        'headless',
        'phantomjs',
        'selenium',
        'puppeteer',
        'playwright',
    ]
    
    # Library/Script patterns (medium risk)
    AUTOMATION_MEDIUM = [
        'python-requests',
        'curl/',
        'wget',
        'axios',
        'go-http-client',
        'httpx',
        'java/',
        'okhttp',
    ]
    
    # Legitimate bots (low risk - for future use)
    LEGITIMATE_BOTS = [
        'googlebot',
        'bingbot',
        'slurp',
        'duckduckbot',
        'baiduspider',
        'yandexbot',
    ]


class UAInspector:
    """
    Main inspector class for analyzing User-Agent strings.
    
    This class encapsulates all detection logic and scoring mechanisms
    for User-Agent analysis.
    """
    
    def __init__(self):
        """Initialize the inspector with default patterns."""
        self.patterns = UAPatterns()
    
    def inspect(self, user_agent: Optional[str]) -> UAInspectionResult:
        """
        Analyze a User-Agent string and return structured results.
        
        Args:
            user_agent: The raw User-Agent string to analyze.
            
        Returns:
            A dictionary containing:
            - browser: Detected browser family
            - os: Detected operating system
            - is_headless: Boolean indicating automation tools
            - risk_score: Integer from 0-100
            - suspicious: Boolean flag for high-risk agents
            - reasons: List of scoring factors
        """
        # Initialize result with defaults
        result: UAInspectionResult = {
            "browser": "Unknown",
            "os": "Unknown",
            "is_headless": False,
            "risk_score": 0,
            "suspicious": False,
            "reasons": []
        }
        
        # Handle empty or invalid input
        if not user_agent or not isinstance(user_agent, str):
            self._add_reason(result, "Empty or invalid User-Agent", 10)
            return self._finalize_result(result)
        
        ua_lower = user_agent.lower().strip()
        
        # Perform detections
        self._detect_browser(result, user_agent, ua_lower)
        self._detect_os(result, ua_lower)
        self._calculate_risk_score(result, ua_lower)
        
        return self._finalize_result(result)
    
    def _detect_browser(self, result: UAInspectionResult, ua_raw: str, ua_lower: str) -> None:
        """Detect browser from User-Agent string."""
        for pattern, browser_name in self.patterns.BROWSERS:
            if pattern.search(ua_lower):
                result["browser"] = browser_name
                return
        
        # If no pattern matched, it's unknown
        if result["browser"] == "Unknown":
            self._add_reason(result, "Unknown browser", 10)
    
    def _detect_os(self, result: UAInspectionResult, ua_lower: str) -> None:
        """Detect operating system from User-Agent string."""
        for pattern, os_name in self.patterns.OS:
            if pattern.search(ua_lower):
                result["os"] = os_name
                return
    
    def _calculate_risk_score(self, result: UAInspectionResult, ua_lower: str) -> None:
        """
        Calculate risk score based on detected patterns.
        
        Scoring rules:
        - Headless detection: +40 (automatic suspicious)
        - High automation: +40
        - Medium automation: +30
        - Unknown browser: +10
        - Missing Mozilla prefix: +10
        """
        
        # Check for headless (highest risk)
        if any(term in ua_lower for term in self.patterns.AUTOMATION_HIGH):
            self._add_reason(result, "Headless browser detected", 40)
            result["is_headless"] = True
            # Headless automatically makes it suspicious
            result["suspicious"] = True
        
        # Check for medium automation (libraries, crawlers)
        elif any(term in ua_lower for term in self.patterns.AUTOMATION_MEDIUM):
            detected = next((term for term in self.patterns.AUTOMATION_MEDIUM 
                           if term in ua_lower), None)
            if detected:
                self._add_reason(result, f"Automation library: {detected}", 30)
        
        # Check for missing Mozilla prefix (common in scripts)
        if not ua_lower.startswith("mozilla/"):
            self._add_reason(result, "Missing Mozilla/5.0 prefix", 10)
    
    def _add_reason(self, result: UAInspectionResult, reason: str, points: int) -> None:
        """Add a reason and increase risk score."""
        reasons = result.get("reasons", [])
        if isinstance(reasons, list):
            reasons.append(reason)
            result["reasons"] = reasons
        
        current_score = result.get("risk_score", 0)
        if isinstance(current_score, int):
            result["risk_score"] = min(current_score + points, 100)
    
    def _finalize_result(self, result: UAInspectionResult) -> UAInspectionResult:
        """
        Finalize the result by ensuring all fields are properly set.
        
        - Cap risk score at 100
        - Set suspicious flag if score >= 60 OR headless detected
        - Ensure reasons list exists
        """
        # Cap risk score
        if isinstance(result["risk_score"], int):
            result["risk_score"] = min(result["risk_score"], 100)
        
        # Set suspicious flag (already set for headless, but ensure for high scores)
        if not result["suspicious"] and result["risk_score"] >= 60:
            result["suspicious"] = True
        
        # Ensure reasons is always a list
        if "reasons" not in result or not isinstance(result["reasons"], list):
            result["reasons"] = []
        
        return result


def format_output(result: UAInspectionResult, verbose: bool = False) -> str:
    """
    Format inspection result for display.
    
    Args:
        result: The inspection result dictionary
        verbose: If True, show all fields; if False, show summary
        
    Returns:
        Formatted string for display
    """
    if verbose:
        lines = [
            f"Browser: {result['browser']}",
            f"OS: {result['os']}",
            f"Headless: {result['is_headless']}",
            f"Risk Score: {result['risk_score']}/100",
            f"Suspicious: {result['suspicious']}",
        ]
        if result['reasons']:
            lines.append("Reasons:")
            for reason in result['reasons']:
                lines.append(f"  - {reason}")
        return "\n".join(lines)
    else:
        # Compact format
        suspicious_flag = "⚠️" if result['suspicious'] else "✓"
        return f"[{suspicious_flag}] {result['browser']} on {result['os']} | Risk: {result['risk_score']}/100"


def run_tests() -> None:
    """Run built-in test cases."""
    inspector = UAInspector()
    
    test_cases = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:109.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (compatible; Python-requests/2.31.0)",
        "curl/8.1.2",
        "",
        "Random nonsense string",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    ]
    
    print("🔍 DEEPBYTO UA-Inspector v0.1 - Test Suite")
    print("=" * 60)
    
    for i, ua in enumerate(test_cases, 1):
        print(f"\nTest Case {i}:")
        print(f"UA: {ua[:80]}..." if len(ua) > 80 else f"UA: {ua}")
        
        result = inspector.inspect(ua)
        print(format_output(result, verbose=True))
        print("-" * 40)


def main() -> None:
    """Main entry point for CLI usage."""
    inspector = UAInspector()
    
    # Check for command line arguments
    if len(sys.argv) > 1 and sys.argv[1] in ['-h', '--help']:
        print("DEEPBYTO UA-Inspector v0.1")
        print("\nUsage:")
        print("  python inspector.py [OPTIONS]")
        print("\nOptions:")
        print("  --ua <string>    Analyze a specific User-Agent string")
        print("  --test           Run built-in test suite")
        print("  --help           Show this help message")
        print("\nExamples:")
        print("  python inspector.py --ua \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0\"")
        print("  python inspector.py --test")
        return
    
    if len(sys.argv) > 2 and sys.argv[1] == '--ua':
        user_agent = sys.argv[2]
        result = inspector.inspect(user_agent)
        print(format_output(result, verbose=True))
    
    elif len(sys.argv) > 1 and sys.argv[1] == '--test':
        run_tests()
    
    else:
        # Default: show help
        main.__code__ = main.__code__  # Trick to avoid recursion
        sys.argv.append('--help')
        main()


if __name__ == "__main__":
    main()