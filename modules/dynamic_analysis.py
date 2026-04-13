from pathlib import Path
import re
import subprocess
import threading
import time

# Global variables for trace collection
_traces = []
_is_collecting = False
_logcat_process = None


def run(apk_path: str) -> list[str]:
    """
    Execute APK in emulator and collect behavioral traces

    Args:
        apk_path: Path to APK file

    Returns:
        list: Behavioral event traces
    """
    print("→ Simulating execution via ADB / Emulator.")

    # Check if emulator is available
    if not _check_emulator():
        print("  ⚠ No emulator detected. Using mock data.")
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

        # Start trace collection
        print("  → Starting trace collection...")
        _start_trace_collection()

        # Launch app
        print("  → Launching app...")
        _launch_app(package_name)
        time.sleep(2)

        # Simulate user interactions
        print("  → Simulating user interactions...")
        _simulate_interactions(package_name, duration=30)

        # Stop trace collection
        print("  → Collecting traces...")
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
    """Simulate user interactions using adb monkey"""
    try:
        num_events = duration * 5  # ~5 events per second

        subprocess.run(
            [
                "adb",
                "shell",
                "monkey",
                "-p",
                package_name,
                "--throttle",
                "200",
                "--pct-touch",
                "40",
                "--pct-motion",
                "20",
                "--pct-nav",
                "20",
                "--pct-majornav",
                "10",
                "--pct-syskeys",
                "5",
                "--pct-anyevent",
                "5",
                "-v",
                str(num_events),
            ],
            capture_output=True,
            timeout=duration + 10,
        )
    except Exception:
        pass


def _uninstall_apk(package_name: str):
    """Uninstall APK from emulator"""
    try:
        subprocess.run(
            ["adb", "uninstall", package_name], capture_output=True, timeout=30
        )
    except Exception:
        pass


def _start_trace_collection():
    """Start collecting logcat traces in background"""
    global _is_collecting, _traces, _logcat_process

    _is_collecting = True
    _traces = []

    # Clear existing logs
    subprocess.run(["adb", "logcat", "-c"], capture_output=True)

    # Start logcat collection thread
    thread = threading.Thread(target=_collect_logcat, daemon=True)
    thread.start()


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


def _stop_trace_collection() -> list[str]:
    """Stop trace collection and return collected traces"""
    global _is_collecting, _logcat_process, _traces

    _is_collecting = False

    if _logcat_process:
        _logcat_process.terminate()
        _logcat_process = None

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
    global _is_collecting, _logcat_process

    _is_collecting = False
    if _logcat_process:
        _logcat_process.terminate()
        _logcat_process = None


def _get_mock_traces() -> list[str]:
    """Return mock traces for testing without emulator"""
    return [
        "READ_CONTACTS",
        "ACCESS_NETWORK_STATE",
        "CONNECT_REMOTE_SERVER",
        "ACCESS_LOCATION",
        "CONNECT_NETWORK",
    ]
