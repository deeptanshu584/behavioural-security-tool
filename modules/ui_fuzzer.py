
import subprocess
import re
import time
import xml.etree.ElementTree as ET
import os

def run_intelligent_fuzzer(package_name, duration=30):
    """
    Intelligently interacts with the app by finding and clicking 
    important UI elements (Buttons, Permissions, etc.)
    """
    print(f"    → Starting Intelligent UI Fuzzer for {duration}s...")
    start_time = time.time()
    
    # Critical keywords to look for
    TARGET_KEYWORDS = ["ALLOW", "ACCEPT", "OK", "AGREE", "START", "NEXT", "LOGIN", "SIGN IN", "GRANT"]
    
    while time.time() - start_time < duration:
        try:
            # 1. Dump UI Hierarchy
            subprocess.run(["adb", "shell", "uiautomator", "dump", "/data/local/tmp/view.xml"], capture_output=True)
            subprocess.run(["adb", "pull", "/data/local/tmp/view.xml", "results/current_ui.xml"], capture_output=True)
            
            if not os.path.exists("results/current_ui.xml"):
                continue

            # 2. Parse XML to find clickable elements
            tree = ET.parse("results/current_ui.xml")
            root = tree.getroot()
            
            clickable_elements = []
            for node in root.iter('node'):
                text = node.attrib.get('text', '').upper()
                content_desc = node.attrib.get('content-desc', '').upper()
                is_clickable = node.attrib.get('clickable') == 'true'
                
                if is_clickable:
                    bounds = node.attrib.get('bounds') # Format: [x1,y1][x2,y2]
                    coords = _parse_bounds(bounds)
                    
                    priority = 0
                    if any(kw in text or kw in content_desc for kw in TARGET_KEYWORDS):
                        priority = 10 # High priority for "Allow" etc.
                    
                    clickable_elements.append({"coords": coords, "priority": priority, "text": text})

            # 3. Decision Engine: Click the highest priority element
            if clickable_elements:
                # Sort by priority
                clickable_elements.sort(key=lambda x: x['priority'], reverse=True)
                target = clickable_elements[0]
                
                x, y = target['coords']
                # print(f"      * Clicking: {target['text'] or '[ID]'} at {x},{y}")
                subprocess.run(["adb", "shell", "input", "tap", str(x), str(y)], capture_output=True)
            else:
                # Fallback: Random tap in center of screen
                subprocess.run(["adb", "shell", "input", "tap", "500", "1000"], capture_output=True)

            time.sleep(2) # Wait for UI to update

        except Exception as e:
            # print(f"      ⚠ Fuzzer error: {e}")
            time.sleep(2)
            
    # Cleanup
    if os.path.exists("results/current_ui.xml"):
        os.remove("results/current_ui.xml")

def _parse_bounds(bounds_str):
    """Converts '[x1,y1][x2,y2]' to center coordinates (x,y)"""
    nums = re.findall(r'\d+', bounds_str)
    if len(nums) == 4:
        x1, y1, x2, y2 = map(int, nums)
        return (x1 + x2) // 2, (y1 + y2) // 2
    return (500, 1000)
