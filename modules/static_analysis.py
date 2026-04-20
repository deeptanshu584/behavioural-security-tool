import os
import re
import shutil
import subprocess
import tempfile

from androguard.core import dex
from androguard.misc import AnalyzeAPK
from androguard.util import set_log

SENSITIVE_PERMISSIONS = {
    "android.permission.READ_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.INTERNET",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}

# Regex for URL and IP detection
URL_PATTERN = r"https?://[^\s/$.?#].[^\s]*"
IP_PATTERN = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

# Secrets Patterns
SECRET_PATTERNS = {
    "Google_API_Key": r"AIza[0-9A-Za-z-_]{35}",
    "AWS_Access_Key": r"AKIA[0-9A-Z]{16}",
    "Firebase_URL": r"https://.*\.firebaseio\.com",
    "Slack_Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "Generic_Secret": r"(?i)(key|secret|password|token|auth)[^a-zA-Z0-9].{0,20}[a-zA-Z0-9]{20,}",
}


def run(apk_path) -> dict:
    """
    Extract static features from APK using Androguard and Apktool

    Args:
        apk_path: Path to APK file

    Returns:
        dict: Static analysis results
    """
    print("→ Extracting manifest details and hardcoded indicators.")

    try:
        # Silence Androguard warnings for newer API levels
        set_log("CRITICAL")
        apk, dvm_list, dx = AnalyzeAPK(apk_path)

        package_name = apk.get_package()
        app_name = apk.get_app_name()

        all_permissions = apk.get_permissions()
        sensitive_perms = [
            perm for perm in all_permissions if perm in SENSITIVE_PERMISSIONS
        ]

        activities = apk.get_activities()
        services = apk.get_services()
        receivers = apk.get_receivers()
        providers = apk.get_providers()

        sensitive_apis = _detect_sensitive_apis(dvm_list)
        network_indicators = _extract_network_indicators(dvm_list)
        certificate_info = _extract_certificate_info(apk)
        
        # New Deep Static Analysis via Apktool
        secrets = _scan_for_secrets(apk_path)
        
        risk_score = _calculate_risk_score(all_permissions, sensitive_apis, network_indicators, certificate_info, secrets)

        result = {
            "package_name": package_name,
            "app_name": app_name,
            "permissions": all_permissions,
            "sensitive_permissions": sensitive_perms,
            "permission_count": len(all_permissions),
            "sensitive_permission_count": len(sensitive_perms),
            "activities": activities,
            "services": services,
            "receivers": receivers,
            "providers": providers,
            "component_count": len(activities) + len(services) + len(receivers),
            "sensitive_apis": sensitive_apis,
            "network_indicators": network_indicators,
            "certificate_info": certificate_info,
            "secrets": secrets,
            "static_risk_score": risk_score,
            "risk_level": _get_risk_level(risk_score),
        }

        print(f"  ✓ Package: {package_name}")
        print(f"  ✓ App Name: {app_name}")
        print(f"  ✓ Permissions: {len(all_permissions)} ({len(sensitive_perms)} sensitive)")
        print(f"  ✓ Network: Found {len(network_indicators['urls'])} URLs and {len(network_indicators['ips'])} IPs")
        print(f"  ✓ Secrets: Found {len(secrets)} potential secrets/keys")
        print(f"  ✓ Signature: {certificate_info['issuer']} ({'Trusted' if not certificate_info['is_suspicious'] else '⚠️ SUSPICIOUS'})")
        print(f"  ✓ Static Risk Score: {risk_score}/100 ({result['risk_level']})")

        return result
    except Exception as exception:
        print(f"  ✗ Error analyzing APK: {str(exception)}")

        # Return minimal data on error
        return {
            "package_name": "unknown",
            "app_name": "unknown",
            "permissions": [],
            "sensitive_permissions": [],
            "network_indicators": {"urls": [], "ips": []},
            "certificate_info": {"issuer": "unknown", "is_suspicious": True},
            "secrets": [],
            "activities": [],
            "services": [],
            "receivers": [],
            "error": str(exception),
        }


def _scan_for_secrets(apk_path: str) -> list[dict]:
    """Decompile APK using apktool and scan for secrets in resources and code"""
    print("  → Running Deep Secret Scanning (Apktool)...")
    secrets_found = []
    
    # Create temporary directory for decompilation
    temp_dir = tempfile.mkdtemp()
    
    try:
        # Run apktool
        subprocess.run(
            ["apktool", "d", apk_path, "-o", temp_dir, "-f"],
            capture_output=True,
            timeout=120
        )
        
        # Walk through the decompiled files
        for root, dirs, files in os.walk(temp_dir):
            for file in files:
                if file.endswith((".xml", ".smali", ".json", ".txt")):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, "r", errors="ignore") as f:
                            content = f.read()
                            
                            for label, pattern in SECRET_PATTERNS.items():
                                matches = re.findall(pattern, content)
                                for match in matches:
                                    # Basic deduplication and cleanup
                                    secrets_found.append({
                                        "type": label,
                                        "file": os.path.relpath(file_path, temp_dir),
                                        "value": match[:10] + "..." # Mask for privacy/security
                                    })
                    except:
                        continue
                        
    except Exception as e:
        print(f"    ⚠ Secret scanning failed: {e}")
    finally:
        # Cleanup
        shutil.rmtree(temp_dir, ignore_errors=True)
        
    # Deduplicate results
    unique_secrets = []
    seen = set()
    for s in secrets_found:
        key = (s["type"], s["value"])
        if key not in seen:
            seen.add(key)
            unique_secrets.append(s)
            
    return unique_secrets[:15] # Return top 15


def _extract_certificate_info(apk) -> dict:
    """Extract and analyze the app's developer certificate"""
    issuer = "Unknown"
    is_suspicious = False
    
    try:
        # Get signature information
        certs = apk.get_certificates()
        if certs:
            # Look at the first certificate
            issuer = str(certs[0].issuer.human_friendly)
            
            # Check for suspicious patterns
            suspicious_keywords = ["Android Debug", "test", "demo", "example", "localhost"]
            if any(kw.lower() in issuer.lower() for kw in suspicious_keywords):
                is_suspicious = True
                
            # If the issuer name is too short or just random hex, it's suspicious
            if len(issuer) < 5 or re.match(r"^[0-9a-fA-F]{8,}$", issuer):
                is_suspicious = True
        else:
            is_suspicious = True
            issuer = "UNSIGNED / NO CERTIFICATE"
            
    except Exception:
        pass
        
    return {
        "issuer": issuer,
        "is_suspicious": is_suspicious
    }


def _extract_network_indicators(dvm_list: list[dex.DEX]) -> dict:
    """Extract hardcoded URLs and IPs from the string pool"""
    urls = set()
    ips = set()

    for d in dvm_list:
        # Get all strings from the DEX file
        for string in d.get_strings():
            # Find URLs
            found_urls = re.findall(URL_PATTERN, string)
            for url in found_urls:
                # Basic cleaning
                clean_url = url.split('"')[0].split("'")[0].split(">")[0]
                if len(clean_url) > 10 and "." in clean_url:
                    urls.add(clean_url)

            # Find IPs
            found_ips = re.findall(IP_PATTERN, string)
            for ip in found_ips:
                # Ignore common local IPs
                if not ip.startswith(("127.", "0.0.", "255.")):
                    ips.add(ip)

    return {
        "urls": sorted(list(urls))[:15],  # Limit to top 15
        "ips": sorted(list(ips))[:10],   # Limit to top 10
        "url_count": len(urls),
        "ip_count": len(ips)
    }


def _detect_sensitive_apis(dvm_list: list[dex.DEX]) -> dict[str, list[str]]:
    """Detect usage of sensitive APIs in bytecode"""
    sensitive_apis = {
        "telephony": [],
        "location": [],
        "contacts": [],
        "sms": [],
        "network": [],
        "camera": [],
    }

    try:
        for d in dvm_list:
            for method in d.get_methods():
                class_name = method.get_class_name()
                method_name = method.get_name()

                # Telephony
                if "TelephonyManager" in class_name:
                    sensitive_apis["telephony"].append(method_name)

                # Location
                if "LocationManager" in class_name or "Location" in class_name:
                    sensitive_apis["location"].append(method_name)

                # Contacts
                if "ContactsContract" in class_name:
                    sensitive_apis["contacts"].append(method_name)

                # SMS
                if "SmsManager" in class_name:
                    sensitive_apis["sms"].append(method_name)

                # Network
                if "HttpURLConnection" in class_name or "Socket" in class_name:
                    sensitive_apis["network"].append(method_name)

                # Camera
                if "Camera" in class_name:
                    sensitive_apis["camera"].append(method_name)

        # Remove duplicates and limit list size
        for key in sensitive_apis:
            sensitive_apis[key] = list(set(sensitive_apis[key]))[:5]
    except Exception as exception:
        print(f"  ⚠ Could not analyse DEX method listing: {str(exception)}")

    return sensitive_apis


def _calculate_risk_score(
    permissions: list[str], sensitive_apis: dict[str, list[str]], network_indicators: dict, certificate_info: dict, secrets: list[dict]
) -> int:
    """Calculate static risk score (0-100) with improved sensitivity"""
    score = 0

    # Certificate scoring
    if certificate_info["is_suspicious"]:
        score += 25  # Big penalty for debug/untrusted certs

    # Secret scanning scoring (New!)
    if secrets:
        score += len(secrets) * 15 # 15 points for every hardcoded secret/API key

    # Individual permission scoring
    sensitive_list = [p for p in permissions if p in SENSITIVE_PERMISSIONS]
    score += len(sensitive_list) * 5  # 5 points for every sensitive permission

    # High-risk combinations
    has_internet = "android.permission.INTERNET" in permissions
    has_contacts = "android.permission.READ_CONTACTS" in permissions
    has_location = any(p in permissions for p in ["android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"])
    has_sms = any(p in permissions for p in ["android.permission.READ_SMS", "android.permission.SEND_SMS"])

    if has_internet and has_contacts: score += 15
    if has_internet and has_location: score += 10
    if has_sms: score += 20

    # Network Indicator scoring (New!)
    if network_indicators["ip_count"] > 0:
        score += 15  # Hardcoded IPs are very suspicious
    
    if network_indicators["url_count"] > 10:
        score += 10  # Excessive hardcoded URLs

    # Too many permissions (Lowered threshold from 15 to 8)
    if len(permissions) > 8:
        score += 15

    # API usage
    api_count = sum(len(apis) for apis in sensitive_apis.values())
    if api_count > 5:
        score += 20

    return min(score, 100)


def _get_risk_level(score: int) -> str:
    """Convert risk score to level"""
    if score >= 70:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    else:
        return "LOW"



def _get_risk_level(score: int) -> str:
    """Convert risk score to level"""
    if score >= 70:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    else:
        return "LOW"
