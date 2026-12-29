"""Goes through Firefox's welcome pages on the emulator, as its owner would have done long ago. Never used on a real phone.

Takes the folder for a picture and the content of each page.
"""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree

FIREFOX = "org.mozilla.firefox"
# The first of these that is on the page is chosen.
CHOICES = ["Not now", "Skip", "No thanks", "Maybe later", "Don’t allow", "Don't allow", "Continue", "Start browsing", "Save and start browsing", "Get started", "Cancel"]


def adb(*words: str) -> bytes:
    return subprocess.run(["adb", *words], stdin=subprocess.DEVNULL, capture_output=True, timeout=90).stdout


def page(number: int) -> list[ElementTree.Element]:
    for _ in range(5):
        adb("shell", "uiautomator dump /data/local/tmp/window.xml")
        text = adb("exec-out", "cat /data/local/tmp/window.xml; rm -f /data/local/tmp/window.xml")
        if text.startswith(b"<?xml"):
            open(f"{sys.argv[1]}/firefox-{number}.xml", "wb").write(text)
            open(f"{sys.argv[1]}/firefox-{number}.png", "wb").write(adb("exec-out", "screencap -p"))
            return list(ElementTree.fromstring(text).iter("node"))
        time.sleep(2)
    sys.exit("The screen could not be read")


width = int(re.findall(rb"(\d+)x\d+", adb("shell", "wm size"))[-1])
adb("shell", f"monkey -p {FIREFOX} -c android.intent.category.LAUNCHER 1")
time.sleep(15)
for number in range(12):
    nodes = page(number)
    places = {}
    for node in nodes:
        left, top, right, bottom = map(int, re.findall(r"-?\d+", node.get("bounds")))
        middle = (left + right) // 2
        # The next page already shows at the edge.
        if width // 4 < middle < width * 3 // 4 and bottom > top:
            places.setdefault(node.get("text"), (middle, (top + bottom) // 2))
    choice = next((words for words in CHOICES if words in places), None)
    if choice is None:
        if any("toolbar" in node.get("resource-id", "").lower() or "Search or enter address" in node.get("text", "") for node in nodes):
            break
        print(f"Nothing to choose on page {number}: {sorted(filter(None, places))}")
    else:
        print(f"Page {number}: {choice}")
        adb("shell", "input tap {} {}".format(*places[choice]))
    time.sleep(4)
adb("shell", "input keyevent KEYCODE_HOME")
