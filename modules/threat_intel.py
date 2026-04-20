
import os
import requests
import hashlib

# Configuration for API Keys (Should be set in environment variables)
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSE_IP_KEY = os.getenv("ABUSEIPDB_API_KEY")

def get_file_hash(file_path):
    """Calculate SHA-256 hash of a file"""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def check_vt_hash(file_hash):
    """Check a file hash on VirusTotal"""
    if not VT_API_KEY:
        return {"error": "VirusTotal API Key missing"}
    
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            return {
                "malicious": stats['malicious'],
                "suspicious": stats['suspicious'],
                "undetected": stats['undetected'],
                "link": f"https://www.virustotal.com/gui/file/{file_hash}"
            }
        return {"error": f"VT Error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

def check_ip_reputation(ip):
    """Check IP reputation on AbuseIPDB"""
    if not ABUSE_IP_KEY:
        return {"error": "AbuseIPDB API Key missing"}
    
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {
        'ipAddress': ip,
        'maxAgeInDays': '90'
    }
    headers = {
        'Accept': 'application/json',
        'Key': ABUSE_IP_KEY
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            data = response.json()
            return {
                "ip": ip,
                "abuseScore": data['data']['abuseConfidenceScore'],
                "country": data['data']['countryCode'],
                "usageType": data['data']['usageType'],
                "isp": data['data']['isp']
            }
        return {"error": f"AbuseIPDB Error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

def run_intel_report(apk_path, ips=None):
    """Generate a combined Threat Intelligence report"""
    report = {
        "file_hash": get_file_hash(apk_path),
        "vt_result": None,
        "ip_results": []
    }
    
    # 1. Check APK Hash
    if VT_API_KEY:
        print(f"  → Checking hash on VirusTotal...")
        report["vt_result"] = check_vt_hash(report["file_hash"])
    
    # 2. Check extracted IPs
    if ABUSE_IP_KEY and ips:
        print(f"  → Checking {len(ips)} IPs on AbuseIPDB...")
        for ip in ips[:5]: # Limit to first 5 for performance
            res = check_ip_reputation(ip)
            if "error" not in res:
                report["ip_results"].append(res)
                
    return report
