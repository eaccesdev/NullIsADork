"""
mobile_app_scanner.py — Phase 7f Mobile App Vulnerability Scanning

Autonomous mobile app security assessment for Android and iOS apps.

Discovers and analyzes:
- Hardcoded API keys, tokens, secrets in APK files
- Mobile payment app detection (PayPal, Apple Pay, Google Pay)
- Mobile shopping apps (Amazon, eBay, Shopify, WooCommerce native apps)
- Sensitive data in manifest files and resources
- Insecure data storage and transmission
- API endpoints exposed in mobile apps (not in web)
- Payment processing logic vulnerabilities
- Authentication/authorization bypasses unique to mobile

Phase 7f: Extends v8.4.0 exfiltration pipeline with mobile app targets
"""

import os
import re
import json
import asyncio
import hashlib
import base64
import zipfile
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime
from dataclasses import dataclass, asdict
from loguru import logger


# ═════════════════════════════════════════════════════════════════════════════
# Data Classes
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class MobileSecret:
    """Detected secret in mobile app"""
    secret_type: str  # api_key, token, password, url, etc.
    value: str
    file_source: str  # AndroidManifest.xml, strings.xml, classes.dex, etc.
    confidence: float  # 0-1
    context: str  # surrounding code
    severity: str  # critical, high, medium, low
    
    def to_dict(self):
        return asdict(self)


@dataclass
class MobileAppAnalysis:
    """Complete mobile app security analysis result"""
    app_name: str
    package_name: str
    app_type: str  # android, ios, cross-platform
    version: str
    analysis_time: str
    secrets_found: List[MobileSecret]
    vulnerabilities: List[str]
    payment_indicators: Dict[str, Any]
    api_endpoints: List[str]
    network_security_issues: List[str]
    data_storage_issues: List[str]
    risk_score: float  # 0-100
    is_shopping_app: bool
    is_payment_app: bool
    exploitable: bool  # Can this app be exploited for card data?
    
    def to_dict(self):
        return {
            "app_name": self.app_name,
            "package_name": self.package_name,
            "app_type": self.app_type,
            "version": self.version,
            "analysis_time": self.analysis_time,
            "secrets_found": [s.to_dict() for s in self.secrets_found],
            "vulnerabilities": self.vulnerabilities,
            "payment_indicators": self.payment_indicators,
            "api_endpoints": self.api_endpoints,
            "network_security_issues": self.network_security_issues,
            "data_storage_issues": self.data_storage_issues,
            "risk_score": self.risk_score,
            "is_shopping_app": self.is_shopping_app,
            "is_payment_app": self.is_payment_app,
            "exploitable": self.exploitable,
        }


# ═════════════════════════════════════════════════════════════════════════════
# Android APK Scanner
# ═════════════════════════════════════════════════════════════════════════════

class AndroidAPKScanner:
    """Analyzes Android APK files for secrets and vulnerabilities"""
    
    # Secret patterns to detect
    SECRET_PATTERNS = {
        "api_key_stripe": r"(?:sk_live_|pk_live_|sk_test_|pk_test_)[A-Za-z0-9_]{20,}",
        "api_key_generic": r"(?:api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        "aws_key": r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        "google_api": r"AIza[0-9A-Za-z\-_]{35}",
        "firebase": r"(?:firebase|firebaseio)[_\-\.]?(?:secret|key|url|token)",
        "oauth_token": r"(?:oauth|token|access_token)['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{32,})['\"]?",
        "jwt_token": r"eyJ[A-Za-z0-9_-]{10,}",
        "private_key_pem": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
        "password": r"(?:password|passwd|pwd)['\"]?\s*[:=]\s*['\"]([^'\"]{6,})['\"]",
        "database_url": r"(?:mysql|postgres|mongodb|redis)://[A-Za-z0-9_:@\.\-]+",
        "github_token": r"ghp_[0-9A-Za-z]{36}",
    }
    
    # Payment app indicators
    PAYMENT_APP_KEYWORDS = [
        "stripe", "paypal", "square", "braintree", "adyen", "payment",
        "checkout", "billing", "card", "credit", "transaction",
        "authorize.net", "2checkout", "wepay"
    ]
    
    # Shopping app indicators
    SHOPPING_APP_KEYWORDS = [
        "shopify", "woocommerce", "amazon", "ebay", "etsy", "shop",
        "store", "product", "cart", "checkout", "order", "commerce"
    ]
    
    def __init__(self):
        """Initialize Android APK scanner"""
        self.logger = logger
        self.temp_dir = None
    
    async def analyze_apk(self, apk_path: str) -> Optional[MobileAppAnalysis]:
        """Analyze an APK file for secrets and vulnerabilities"""
        import shutil
        temp_dir: Optional[str] = None
        try:
            # Extract APK (it's a ZIP file) — use local var to avoid race
            temp_dir = tempfile.mkdtemp()
            self.logger.info(f"[Mobile 7f] Extracting APK: {apk_path}")
            
            await asyncio.to_thread(self._extract_apk_sync, apk_path, temp_dir)
            
            # Read AndroidManifest.xml
            manifest_content = await asyncio.to_thread(self._extract_manifest_sync, temp_dir)
            app_name, package_name, version = self._parse_manifest(manifest_content)
            
            # Scan for secrets
            secrets = await asyncio.to_thread(self._scan_for_secrets_sync, temp_dir)
            
            # Detect app type
            is_payment, is_shopping = self._detect_app_type(manifest_content, secrets)
            
            # Extract API endpoints
            api_endpoints = await asyncio.to_thread(self._extract_api_endpoints_sync, temp_dir)
            
            # Detect vulnerabilities
            vulnerabilities = self._detect_vulnerabilities(manifest_content)
            
            # Analyze payment processing
            payment_indicators = self._analyze_payment_processing(manifest_content, secrets)
            
            # Calculate risk score
            risk_score = self._calculate_risk(secrets, vulnerabilities, is_payment, is_shopping)
            
            # Network / storage checks require I/O
            network_issues = await asyncio.to_thread(self._check_network_security_sync, temp_dir)
            storage_issues = await asyncio.to_thread(self._check_data_storage_sync, temp_dir)
            
            analysis = MobileAppAnalysis(
                app_name=app_name or "Unknown",
                package_name=package_name or "",
                app_type="android",
                version=version or "Unknown",
                analysis_time=datetime.now().isoformat(),
                secrets_found=secrets,
                vulnerabilities=vulnerabilities,
                payment_indicators=payment_indicators,
                api_endpoints=api_endpoints,
                network_security_issues=network_issues,
                data_storage_issues=storage_issues,
                risk_score=risk_score,
                is_shopping_app=is_shopping,
                is_payment_app=is_payment,
                exploitable=risk_score >= 60,  # Exploitable if risk >= 60
            )
            
            self.logger.info(f"[Mobile 7f] APK analysis complete: {app_name} "
                           f"(Risk: {risk_score:.0f}%, Secrets: {len(secrets)})")
            
            return analysis
        
        except Exception as e:
            self.logger.error(f"[Mobile 7f] Error analyzing APK {apk_path}: {e}")
            return None
        
        finally:
            # Cleanup temp directory
            if temp_dir and os.path.exists(temp_dir):
                shutil.rmtree(temp_dir, ignore_errors=True)
    
    @staticmethod
    def _extract_apk_sync(apk_path: str, temp_dir: str) -> None:
        with zipfile.ZipFile(apk_path, 'r') as zf:
            zf.extractall(temp_dir)
    
    def _extract_manifest_sync(self, temp_dir: str) -> str:
        """Extract AndroidManifest.xml content (sync — runs in thread)"""
        manifest_path = os.path.join(temp_dir, "AndroidManifest.xml")
        try:
            with open(manifest_path, 'r', errors='ignore') as f:
                return f.read()
        except Exception as e:
            self.logger.warning(f"Could not read manifest: {e}")
            return ""
    
    def _parse_manifest(self, manifest: str) -> Tuple[str, str, str]:
        """Extract app name, package, and version from manifest"""
        app_name = "Unknown"
        package_name = ""
        version = "Unknown"
        
        # Extract package name
        pkg_match = re.search(r'package="([^"]+)"', manifest)
        if pkg_match:
            package_name = pkg_match.group(1)
        
        # Extract version
        ver_match = re.search(r'android:versionName="([^"]+)"', manifest)
        if ver_match:
            version = ver_match.group(1)
        
        # Try to extract app label
        label_match = re.search(r'android:label="([^"]+)"', manifest)
        if label_match:
            app_name = label_match.group(1).replace("@string/", "").replace("_", " ").title()
        
        return app_name, package_name, version
    
    def _scan_for_secrets_sync(self, temp_dir: str) -> List[MobileSecret]:
        """Scan all files in APK for hardcoded secrets (sync — runs in thread)"""
        secrets: List[MobileSecret] = []
        
        # Scan all files
        for root, dirs, files in os.walk(temp_dir):
            for file in files:
                filepath = os.path.join(root, file)
                try:
                    with open(filepath, 'r', errors='ignore') as f:
                        content = f.read()
                    
                    # Check each pattern
                    for secret_type, pattern in self.SECRET_PATTERNS.items():
                        matches = re.finditer(pattern, content, re.IGNORECASE)
                        for match in matches:
                            secret_value = match.group(0) if match.lastindex is None else match.group(1)
                            
                            # Skip obvious false positives
                            if secret_value and len(secret_value) > 8:
                                secret = MobileSecret(
                                    secret_type=secret_type,
                                    value=secret_value,
                                    file_source=os.path.relpath(filepath, temp_dir),
                                    confidence=self._calculate_confidence(secret_type, secret_value),
                                    context=content[max(0, match.start()-50):match.end()+50],
                                    severity=self._determine_severity(secret_type)
                                )
                                secrets.append(secret)
                
                except Exception as e:
                    pass  # Skip files that can't be read
        
        # Remove duplicates
        unique_secrets = {}
        for secret in secrets:
            key = (secret.secret_type, secret.value)
            if key not in unique_secrets or unique_secrets[key].confidence < secret.confidence:
                unique_secrets[key] = secret
        
        return list(unique_secrets.values())
    
    def _calculate_confidence(self, secret_type: str, value: str) -> float:
        """Calculate confidence score for detected secret"""
        confidence = 0.5
        
        # Stripe/payment keys very high confidence
        if secret_type.startswith("api_key_stripe"):
            confidence = 0.95
        elif secret_type == "jwt_token":
            confidence = 0.85
        elif secret_type in ["google_api", "aws_key", "github_token"]:
            confidence = 0.90
        elif "password" in secret_type:
            confidence = 0.70
        
        return min(0.99, confidence)
    
    def _determine_severity(self, secret_type: str) -> str:
        """Determine severity of detected secret type"""
        if "stripe" in secret_type or "aws" in secret_type or "google" in secret_type:
            return "critical"
        elif "token" in secret_type or "key" in secret_type:
            return "high"
        elif "password" in secret_type:
            return "high"
        else:
            return "medium"
    
    def _detect_app_type(self, manifest: str, secrets: List[MobileSecret]) -> Tuple[bool, bool]:
        """Detect if app is payment or shopping app"""
        is_payment = False
        is_shopping = False
        
        content_lower = manifest.lower()
        secret_values = " ".join([s.value.lower() for s in secrets])
        
        # Check for payment indicators
        for keyword in self.PAYMENT_APP_KEYWORDS:
            if keyword in content_lower or keyword in secret_values:
                is_payment = True
                break
        
        # Check for shopping indicators
        for keyword in self.SHOPPING_APP_KEYWORDS:
            if keyword in content_lower or keyword in secret_values:
                is_shopping = True
                break
        
        return is_payment, is_shopping
    
    def _extract_api_endpoints_sync(self, temp_dir: str) -> List[str]:
        """Extract API endpoints from APK files (sync — runs in thread)"""
        endpoints: List[str] = []
        
        # Scan for URL patterns
        url_pattern = r"(?:https?://)?(?:api\.|[a-z]+\.)?[a-zA-Z0-9\-]+\.[a-z]{2,}(?:/[^\s\"\']*)?"
        
        for root, dirs, files in os.walk(temp_dir):
            for file in files:
                if file.endswith(('.java', '.xml', '.strings', '.properties', '.json')):
                    filepath = os.path.join(root, file)
                    try:
                        with open(filepath, 'r', errors='ignore') as f:
                            content = f.read()
                            for match in re.finditer(url_pattern, content):
                                url = match.group(0)
                                if "api" in url.lower() or "/v1/" in url or "/v2/" in url:
                                    endpoints.append(url)
                    except Exception:
                        pass
        
        # Remove duplicates
        return list(set(endpoints))[:50]  # Top 50
    
    def _detect_vulnerabilities(self, manifest: str) -> List[str]:
        """Detect common mobile vulnerabilities"""
        vulns = []
        
        # Check for debuggable apps
        if "android:debuggable=\"true\"" in manifest:
            vulns.append("App is debuggable (allows code injection/inspection)")
        
        # Check for backup agent
        if "android:allowBackup=\"false\"" not in manifest:
            vulns.append("Backup not disabled (sensitive data can be backed up)")
        
        # Check for exported components without permissions
        for pattern in [r'<activity.*?android:exported="true"',
                       r'<service.*?android:exported="true"',
                       r'<receiver.*?android:exported="true"']:
            if re.search(pattern, manifest, re.IGNORECASE):
                vulns.append("Exported component found without proper permissions")
        
        return vulns
    
    def _analyze_payment_processing(self, manifest: str, secrets: List[MobileSecret]) -> Dict[str, Any]:
        """Analyze payment processing in app"""
        indicators = {
            "payment_gateways": [],
            "hardcoded_keys": [],
            "api_clients": [],
            "secure_storage_used": False,
        }
        
        # Check for payment gateway libraries
        for gw in ["stripe", "paypal", "square", "braintree", "adyen"]:
            if gw in manifest.lower():
                indicators["payment_gateways"].append(gw)
        
        # Check for hardcoded keys
        payment_secrets = [s for s in secrets 
                          if "stripe" in s.secret_type or "api_key" in s.secret_type]
        if payment_secrets:
            indicators["hardcoded_keys"] = [s.value[:10] + "..." for s in payment_secrets]
        
        # Check for secure storage
        if "SharedPreferences" not in manifest:
            indicators["secure_storage_used"] = True
        
        return indicators
    
    def _check_network_security_sync(self, temp_dir: str) -> List[str]:
        """Check network security configuration (sync — runs in thread)"""
        issues = []
        
        # Look for network_security_config.xml
        nsc_path = os.path.join(temp_dir, "res", "xml", "network_security_config.xml")
        if os.path.exists(nsc_path):
            with open(nsc_path, 'r', errors='ignore') as f:
                nsc = f.read()
                if "domain-config" not in nsc:
                    issues.append("No domain-specific network security config")
                if "cleartext-traffic" not in nsc:
                    issues.append("May allow cleartext (unencrypted) traffic")
        else:
            issues.append("No explicit network security configuration")
        
        return issues
    
    def _check_data_storage_sync(self, temp_dir: str) -> List[str]:
        """Check data storage security (sync — runs in thread)"""
        issues = []
        
        # Look for SharedPreferences, SQLite, etc.
        shared_prefs_found = False
        for root, dirs, files in os.walk(temp_dir):
            for file in files:
                if "shared_prefs" in root or file.endswith('.db'):
                    shared_prefs_found = True
                    issues.append("SharedPreferences or SQLite database found")
        
        # If no encryption found, flag it
        if not shared_prefs_found:
            issues.append("Local data storage mechanism unclear")
        
        return issues
    
    def _calculate_risk(self, secrets: List[MobileSecret], vulnerabilities: List[str],
                       is_payment: bool, is_shopping: bool) -> float:
        """Calculate overall risk score (0-100)"""
        risk = 0.0
        
        # Hardcoded secrets (major risk)
        risk += len(secrets) * 10
        
        # Critical secrets even more risky
        critical_secrets = [s for s in secrets if s.severity == "critical"]
        risk += len(critical_secrets) * 20
        
        # Vulnerabilities
        risk += len(vulnerabilities) * 8
        
        # Payment/shopping apps are higher risk if they have issues
        if (is_payment or is_shopping) and (secrets or vulnerabilities):
            risk += 25
        
        return min(100.0, risk)


# ═════════════════════════════════════════════════════════════════════════════
# App Store Enumeration
# ═════════════════════════════════════════════════════════════════════════════

class AppStoreEnumerator:
    """Discovers mobile shopping and payment apps from app stores"""
    
    # Popular shopping apps to target
    SHOPPING_APPS = [
        ("com.amazon.mShop.android.shopping", "Amazon Shopping"),
        ("com.ebay.mobile", "eBay"),
        ("com.etsy.android", "Etsy"),
        ("com.shopify.mobile", "Shopify"),  # If it exists
        ("com.woocommerce.android", "WooCommerce"),
        ("com.alibaba.intl.android.apps.poseidon", "AliExpress"),
        ("com.android.vending", "Google Play Store"),
        ("com.wish", "Wish"),
        ("com.aliexpress.retail", "AliExpress Lite"),
        ("com.shein.app", "Shein"),
    ]
    
    # Popular payment apps
    PAYMENT_APPS = [
        ("com.paypal.android.pp", "PayPal"),
        ("com.google.android.apps.walletnfcrel", "Google Pay"),
        ("com.apple.Wallet", "Apple Wallet"),  # iOS only
        ("com.square.cash", "Square Cash"),
        ("com.venmo", "Venmo"),
        ("com.stripe.android", "Stripe"),
        ("com.braintree.v2", "Braintree"),
        ("air.com.adyen.app", "Adyen"),
    ]
    
    def __init__(self):
        self.logger = logger
    
    async def enumerate_installed_apps(self) -> List[Tuple[str, str]]:
        """Enumerate installed shopping/payment apps on device"""
        # This would require ADB or frida to enumerate actually installed apps
        # For now, return the known list
        return self.SHOPPING_APPS + self.PAYMENT_APPS


# ═════════════════════════════════════════════════════════════════════════════
# iOS App Scanner (Placeholder for future implementation)
# ═════════════════════════════════════════════════════════════════════════════

class iOSAppScanner:
    """Scanner for iOS .ipa files (future implementation)"""
    
    def __init__(self):
        self.logger = logger
    
    async def analyze_ipa(self, ipa_path: str) -> Optional[MobileAppAnalysis]:
        """Analyze iOS IPA file"""
        # TODO: Implement iOS app analysis
        # - Extract IPA (ZIP)
        # - Analyze Info.plist
        # - Scan Frameworks for secrets
        # - Extract embedded URLs and API endpoints
        # - Detect payment frameworks
        self.logger.warning("[Mobile 7f] iOS app scanning not yet implemented")
        return None


# ═════════════════════════════════════════════════════════════════════════════
# Main Mobile Scanner Orchestrator
# ═════════════════════════════════════════════════════════════════════════════

class MobileAppScanner:
    """Orchestrator for mobile app vulnerability scanning - Phase 7f"""
    
    def __init__(self):
        self.logger = logger
        self.android_scanner = AndroidAPKScanner()
        self.ios_scanner = iOSAppScanner()
        self.app_store = AppStoreEnumerator()
        self.results: Dict[str, MobileAppAnalysis] = {}
    
    async def scan_apk_file(self, apk_path: str) -> Optional[MobileAppAnalysis]:
        """Scan a local APK file"""
        self.logger.info(f"[Mobile 7f] Starting APK analysis: {apk_path}")
        analysis = await self.android_scanner.analyze_apk(apk_path)
        if analysis:
            self.results[analysis.package_name] = analysis
        return analysis
    
    async def scan_ipa_file(self, ipa_path: str) -> Optional[MobileAppAnalysis]:
        """Scan a local IPA file"""
        self.logger.info(f"[Mobile 7f] Starting IPA analysis: {ipa_path}")
        analysis = await self.ios_scanner.analyze_ipa(ipa_path)
        if analysis:
            self.results[analysis.package_name] = analysis
        return analysis
    
    async def get_high_value_targets(self) -> List[Tuple[str, str, str]]:
        """Get list of high-value shopping/payment apps to target"""
        targets = []
        
        # Shopping apps
        for pkg, name in self.app_store.SHOPPING_APPS:
            targets.append((pkg, name, "shopping"))
        
        # Payment apps
        for pkg, name in self.app_store.PAYMENT_APPS:
            targets.append((pkg, name, "payment"))
        
        return targets
    
    def get_analysis_report(self, package_name: str) -> Optional[dict]:
        """Get analysis report for a package"""
        if package_name in self.results:
            return self.results[package_name].to_dict()
        return None
    
    def get_all_high_risk_apps(self) -> List[dict]:
        """Get all apps with high risk score"""
        high_risk = [
            result.to_dict() for result in self.results.values()
            if result.risk_score >= 60 and (result.is_shopping_app or result.is_payment_app)
        ]
        return sorted(high_risk, key=lambda x: x['risk_score'], reverse=True)
    
    def get_exploitable_apps(self) -> List[dict]:
        """Get apps that are exploitable for data extraction"""
        exploitable = [
            result.to_dict() for result in self.results.values()
            if result.exploitable and result.secrets_found
        ]
        return exploitable


# Export main scanner
mobile_scanner = MobileAppScanner()
