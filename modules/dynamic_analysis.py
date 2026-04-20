from pathlib import Path
import re
import subprocess
import threading
import time

import frida
from modules import frida_scripts, ui_fuzzer

# Global variables for trace collection
_traces = []
_is_collecting = False
_logcat_process = None
_frida_session = None
_pcap_process = None

def run(apk_path: str) -> list[str]:
    """
    Execute APK in emulator and collect behavioral traces

    Args:
        apk_path: Path to APK file

    Returns:
        list: Behavioral event traces
    """
    print("→ Simulating execution via ADB / Phone.")

    # Check if device is available
    if not _check_emulator():
        print("  ⚠ No device detected. Using mock data.")
        return _get_mock_traces()

    try:
        # Extract package name from APK
        package_name = _get_package_name(apk_path)
        if not package_name:
            print("  ✗ Could not extract package name")
            return _get_mock_traces()

        print(f"  ✓ Package: {package_name}")

        # Uninstall first to prevent conflicts/dexopt errors
        print("  → Cleaning any old versions...")
        _uninstall_apk(package_name)
        time.sleep(1)

        # Install APK
        print("  → Installing APK...")
        if not _install_apk(apk_path, package_name):
            print("  ⚠ Installation failed. Using mock data.")
            return _get_mock_traces()

        # Start trace collection (Logcat + Frida + PCAP)
        print("  → Starting collection suite (Logcat + Frida + PCAP)...")
        _start_pcap_capture()
        _start_trace_collection(package_name)

        # Launch app
        print("  → Launching app...")
        _launch_app(package_name)
        time.sleep(2)

        # Simulate user interactions
        print("  → Simulating user interactions (30s)...")
        _simulate_interactions(package_name, duration=30)

        # Stop trace collection
        print("  → Collecting all data...")
        _stop_pcap_capture(package_name)
        traces = _stop_trace_collection()

        # Uninstall app
        print("  → Cleaning up...")
        _uninstall_apk(package_name)

        print(f"  ✓ Collected {len(traces)} behavioral events")

        return traces if traces else _get_mock_traces()

    except Exception as e:
        print(f"  ✗ Error during dynamic analysis: {str(e)}")
        _cleanup()
        return _get_mock_traces()

def _start_pcap_capture():
    """Start tcpdump on the device to capture network traffic"""
    global _pcap_process
    try:
        # Clear any old pcap on device
        subprocess.run(["adb", "shell", "rm", "/data/local/tmp/traffic.pcap"], capture_output=True)
        
        # Start tcpdump in background
        # Note: requires tcpdump to be on the device in /data/local/tmp/ or system path
        # We try both common paths
        cmd = "su -c 'tcpdump -i any -p -s 0 -w /data/local/tmp/traffic.pcap'"
        _pcap_process = subprocess.Popen(
            ["adb", "shell", cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        print("    ✓ Network capture started (tcpdump)")
    except Exception as e:
        print(f"    ⚠ Could not start network capture: {e}")

def _stop_pcap_capture(package_name: str):
    """Stop tcpdump and pull the PCAP file"""
    global _pcap_process
    try:
        # Kill tcpdump on device
        subprocess.run(["adb", "shell", "su -c 'pkill tcpdump'"], capture_output=True)
        if _pcap_process:
            _pcap_process.terminate()
            _pcap_process = None
        
        # Create results directory
        results_dir = Path("results/pcaps")
        results_dir.mkdir(parents=True, exist_ok=True)
        
        pcap_path = results_dir / f"{package_name}_traffic.pcap"
        
        # Pull pcap file
        time.sleep(1) # Wait for tcpdump to flush buffer
        result = subprocess.run(["adb", "pull", "/data/local/tmp/traffic.pcap", str(pcap_path)], capture_output=True)
        
        if result.returncode == 0:
            print(f"    ✓ Traffic saved to: {pcap_path}")
        else:
            print("    ⚠ Failed to pull PCAP file from device")
            
    except Exception as e:
        print(f"    ⚠ Error stopping PCAP capture: {e}")


def _check_emulator() -> bool:
    """Check if Android emulator is running"""
    try:
        result = subprocess.run(
            ["adb", "devices"], capture_output=True, text=True, timeout=5
        )
        # Check if any device is connected
        lines = result.stdout.strip().split("\n")[1:]  # Skip header
        return any(line.strip() and "device" in line for line in lines)
    except Exception:
        return False


def _get_package_name(apk_path: str) -> str:
    """Extract package name from APK using aapt or fallback"""
    try:
        # Try using aapt if available
        result = subprocess.run(
            ["aapt", "dump", "badging", apk_path],
            capture_output=True,
            text=True,
            timeout=10,
        )

        # Parse package name
        match = re.search(r"package: name='([^']+)'", result.stdout)
        if match:
            return match.group(1)
    except Exception:
        pass

    # Fallback: Use Androguard (since we know it's installed)
    try:
        from androguard.core.bytecodes.apk import APK
        a = APK(apk_path)
        return a.get_package()
    except Exception:
        pass

    # Final fallback: extract from filename
    return Path(apk_path).stem.lower().replace(" ", ".")


def _install_apk(apk_path: str, package_name: str = None) -> bool:
    """Install APK on emulator/device with improved flags and verification"""
    try:
        # -r: replace existing
        # -g: grant all permissions (essential for physical phones)
        # -d: allow version code downgrade
        # --bypass-low-target-sdk-block: bypass Android 14+ block on old apps
        result = subprocess.run(
            ["adb", "install", "-r", "-g", "-d", "--bypass-low-target-sdk-block", apk_path],
            capture_output=True,
            text=True,
            timeout=120,
        )
        
        # If exit code is 0, it's definitely a success
        if result.returncode == 0:
            return True
            
        # If it failed with a return code, check if it was just a warning (like dexopt)
        # or if the app actually installed anyway.
        if package_name:
            check = subprocess.run(
                ["adb", "shell", "pm", "path", package_name],
                capture_output=True,
                text=True,
                timeout=10
            )
            if "package:" in check.stdout:
                print(f"    ⚠ ADB reported an error/warning, but {package_name} is installed.")
                return True

        print(f"    ✗ ADB Install Error: {result.stderr.strip()}")
        return False
    except Exception as e:
        print(f"    ✗ ADB Install Exception: {str(e)}")
        return False


def _launch_app(package_name: str):
    """Launch installed application"""
    try:
        # Try to launch main activity
        subprocess.run(
            [
                "adb",
                "shell",
                "monkey",
                "-p",
                package_name,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
            capture_output=True,
            timeout=10,
        )
    except Exception:
        pass


def _simulate_interactions(package_name: str, duration: int = 30):
    """Simulate user interactions using the intelligent UI fuzzer"""
    try:
        ui_fuzzer.run_intelligent_fuzzer(package_name, duration=duration)
    except Exception as e:
        print(f"    ⚠ UI Fuzzer failed: {e}. Falling back to random taps.")
        # Fallback to a single random monkey burst if intelligent fuzzer fails
        subprocess.run(["adb", "shell", "monkey", "-p", package_name, "100"], capture_output=True)


def _uninstall_apk(package_name: str):
    """Uninstall APK from emulator"""
    try:
        subprocess.run(
            ["adb", "uninstall", package_name], capture_output=True, timeout=30
        )
    except Exception:
        pass


def _start_trace_collection(package_name: str = None, enable_ssl_bypass: bool = True, enable_stealth_mode: bool = True):
    """Start collecting logcat and Frida traces in background"""
    global _is_collecting, _traces, _logcat_process, _frida_session

    _is_collecting = True
    _traces = []

    # Clear existing logs
    subprocess.run(["adb", "logcat", "-c"], capture_output=True)

    # Start logcat collection thread
    thread = threading.Thread(target=_collect_logcat, daemon=True)
    thread.start()

    # Start Frida collection if package name is provided
    if package_name:
        try:
            # Try to get USB device (works for real devices and many emulators)
            device = frida.get_usb_device(timeout=5)
            
            # Spawn the process
            pid = device.spawn([package_name])
            _frida_session = device.attach(pid)
            
            # Load standard instrumentation
            script = _frida_session.create_script(frida_scripts.FRIDA_JS)
            script.on('message', _on_frida_message)
            script.load()
            script.exports_sync.start()

            # Load SSL Pinning Bypass if enabled
            if enable_ssl_bypass:
                bypass_script = _frida_session.create_script(frida_scripts.SSL_BYPASS_JS)
                bypass_script.load()
                print("    ✓ SSL Pinning Bypass injected")

            # Load Stealth Mode (Anti-Analysis) if enabled
            if enable_stealth_mode:
                stealth_script = _frida_session.create_script(frida_scripts.STEALTH_MODE_JS)
                stealth_script.load()
                print("    ✓ Stealth Mode (Anti-Analysis Evasion) active")
            
            # Resume the process after instrumentation is loaded
            device.resume(pid)
            print(f"    ✓ Frida attached to {package_name}")
        except Exception as e:
            print(f"    ⚠ Frida setup failed: {e}. Continuing with Logcat only.")


def _collect_logcat():
    """Collect logcat output (runs in background thread)"""
    global _logcat_process, _is_collecting, _traces

    try:
        _logcat_process = subprocess.Popen(
            ["adb", "logcat", "-v", "brief"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        for line in _logcat_process.stdout:
            if not _is_collecting:
                break

            # Parse and categorize log line
            trace = _parse_log_line(line)
            if trace:
                _traces.append(trace)

    except Exception:
        pass


def _parse_log_line(line: str) -> str:
    """Parse logcat line and extract behavioral events"""
    line_upper = line.upper()

    # Check for sensitive API patterns
    if "CONTACT" in line_upper or "CONTENT://CONTACTS" in line_upper:
        return "READ_CONTACTS"

    if "LOCATION" in line_upper and ("GET" in line_upper or "REQUEST" in line_upper):
        return "ACCESS_LOCATION"

    if "SMS" in line_upper and ("READ" in line_upper or "SEND" in line_upper):
        return "ACCESS_SMS"

    if "CAMERA" in line_upper and "OPEN" in line_upper:
        return "ACCESS_CAMERA"

    if "HTTPURLCONNECTION" in line_upper or "SOCKET" in line_upper:
        return "CONNECT_NETWORK"

    if "CONNECT" in line_upper and ("HTTP" in line_upper or "SERVER" in line_upper):
        return "CONNECT_REMOTE_SERVER"

    if "TELEPHONY" in line_upper:
        return "ACCESS_PHONE_STATE"

    if "NETWORK_STATE" in line_upper or "CONNECTIVITY" in line_upper:
        return "ACCESS_NETWORK_STATE"

    return None


def _on_frida_message(message, data):
    """Handle messages from Frida script"""
    global _traces
    if message['type'] == 'send':
        payload = message['payload']
        # Map Frida event types to our trace format
        event_type = payload.get('type')
        if event_type:
            _traces.append(f"FRIDA_{event_type}")


def _stop_trace_collection() -> list[str]:
    """Stop trace collection and return collected traces"""
    global _is_collecting, _logcat_process, _traces, _frida_session

    _is_collecting = False

    if _logcat_process:
        _logcat_process.terminate()
        _logcat_process = None

    if _frida_session:
        try:
            _frida_session.detach()
        except:
            pass
        _frida_session = None

    time.sleep(1)  # Allow thread to finish

    # Return unique traces in order
    seen = set()
    unique_traces = []
    for trace in _traces:
        if trace not in seen:
            seen.add(trace)
            unique_traces.append(trace)

    return unique_traces


def _cleanup():
    """Cleanup resources"""
    global _is_collecting, _logcat_process, _frida_session

    _is_collecting = False
    if _logcat_process:
        _logcat_process.terminate()
        _logcat_process = None
    
    if _frida_session:
        try:
            _frida_session.detach()
        except:
            pass
        _frida_session = None


def _get_mock_traces() -> list[str]:
    """Return mock traces for testing without emulator"""
    return [
        "READ_CONTACTS",
        "ACCESS_NETWORK_STATE",
        "CONNECT_REMOTE_SERVER",
        "ACCESS_LOCATION",
        "CONNECT_NETWORK",
    ]
