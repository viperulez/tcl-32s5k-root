#!/usr/bin/env python3
"""
TCL TV OTA Firmware Fetcher — tries multiple version strings to get download URLs.
"""

import hashlib
import uuid
import time
import sys
import xml.etree.ElementTree as ET

try:
    import requests
except ImportError:
    print("pip install requests", file=sys.stderr)
    sys.exit(1)

DNUM = "684505051"
DEVMODEL = "TCL-EU-MT9221-01"
PROJECT_ID = 2752
SYSTEM_VER = "11"
DID_TOKEN = "0"
REGION = "IT"
LANGUAGE = "it_IT"
TIMEZONE = "+0100"

HOST = "https://eu-filter-upgrade.huan.tv"
UPDATE_PATH = "/service/upmp/upgradeIncrInterface"
UPDATE_URL = HOST + UPDATE_PATH

HUAN_APP_ID = "upmp-eu"
HUAN_APP_KEY = "4b93841c48eb1af1dfbe2c82384136c9"


def build_body(fw_version, increment="1"):
    appid = fw_version[:fw_version.rfind("-")].replace("-", "")

    root = ET.Element("upgradeIncrRequest")
    ET.SubElement(root, "apiversion").text = "1.0"
    ET.SubElement(root, "upmptype").text = ""

    parameter = ET.SubElement(root, "parameter")
    ET.SubElement(parameter, "callid").text = "0"

    client = ET.SubElement(parameter, "client")
    ET.SubElement(client, "devmodel").text = DEVMODEL
    ET.SubElement(client, "didtoken").text = DID_TOKEN
    ET.SubElement(client, "dnum").text = DNUM
    ET.SubElement(client, "projectid").text = str(PROJECT_ID)
    ET.SubElement(client, "systemver").text = SYSTEM_VER

    ET.SubElement(parameter, "https").text = "true"
    ET.SubElement(parameter, "language").text = LANGUAGE
    ET.SubElement(parameter, "region").text = REGION
    ET.SubElement(parameter, "timezone").text = TIMEZONE

    app = ET.SubElement(root, "app")
    ET.SubElement(app, "appid").text = appid
    ET.SubElement(app, "increment").text = increment
    ET.SubElement(app, "ver").text = fw_version
    ET.SubElement(app, "verid").text = "0"

    return ET.tostring(root, encoding="unicode", short_empty_elements=False)


def sign_and_send(body, label=""):
    request_id = uuid.uuid4().hex
    timestamp = str(int(time.time()))

    raw = HUAN_APP_KEY + request_id + timestamp + "POST" + UPDATE_PATH + body
    sign = hashlib.md5(raw.encode("utf-8")).hexdigest()

    headers = {
        "Content-Type": "application/xml;charset=UTF-8",
        "HUAN-Sign": sign,
        "HUAN-Timestamp": timestamp,
        "HUAN-AppId": HUAN_APP_ID,
        "HUAN-RequestId": request_id,
    }

    resp = requests.post(UPDATE_URL, data=body.encode("utf-8"), headers=headers, timeout=30)

    # Parse response
    text = resp.text
    state = "?"
    note = ""
    fileurl = ""
    version = ""
    size = ""
    md5 = ""

    try:
        rroot = ET.fromstring(text)
        state_el = rroot.find("state")
        if state_el is not None:
            state = state_el.text
        note_el = rroot.find("note")
        if note_el is not None:
            note = note_el.text
        upgrade = rroot.find("upgrade")
        if upgrade is not None:
            fu = upgrade.find("fileurl")
            if fu is not None:
                fileurl = fu.text or ""
            ve = upgrade.find("version")
            if ve is not None:
                version = ve.text or ""
            sz = upgrade.find("size")
            if sz is not None:
                size = sz.text or ""
            m5 = upgrade.find("md5")
            if m5 is not None:
                md5 = m5.text or ""
    except ET.ParseError:
        pass

    has_update = state == "0000" and fileurl

    status_char = "✓ UPDATE" if has_update else ("✓ no-update" if state == "0000" else f"✗ {state}")
    print(f"  [{status_char}] {label}")
    if has_update:
        print(f"    URL: {fileurl}")
        print(f"    Version: {version}")
        print(f"    Size: {size}")
        print(f"    MD5: {md5}")
    elif state != "0000":
        print(f"    Note: {note}")

    return {"state": state, "fileurl": fileurl, "version": version, "text": text}


if __name__ == "__main__":
    current = "V8-T221T05-LF1V361"

    # Version strings to try — go backwards from current
    # Format: V8-T221T05-LF1V<build>
    # Current is V361, try earlier builds
    versions = [
        # Current version, increment=0 (request full image instead of delta)
        (current, "0", "current ver, full (increment=0)"),
        # Older build numbers
        ("V8-T221T05-LF1V360", "1", "V360 incr"),
        ("V8-T221T05-LF1V360", "0", "V360 full"),
        ("V8-T221T05-LF1V359", "1", "V359 incr"),
        ("V8-T221T05-LF1V350", "1", "V350 incr"),
        ("V8-T221T05-LF1V340", "1", "V340 incr"),
        ("V8-T221T05-LF1V330", "1", "V330 incr"),
        ("V8-T221T05-LF1V320", "1", "V320 incr"),
        ("V8-T221T05-LF1V310", "1", "V310 incr"),
        ("V8-T221T05-LF1V300", "1", "V300 incr"),
        ("V8-T221T05-LF1V200", "1", "V200 incr"),
        ("V8-T221T05-LF1V100", "1", "V100 incr"),
        # Try the format from "Ultimo FW update": V8-0003T05-LF1V361
        ("V8-0003T05-LF1V361", "1", "alt format V8-0003T05"),
        ("V8-0003T05-LF1V360", "1", "alt V8-0003T05 V360"),
        # Try without region suffix
        ("V8-T221T05-LF1V001", "1", "V001 (factory?)"),
        # MF format from OS version
        ("V8-2603110-MF1V520", "1", "MF1V520 (OS ver)"),
        ("V8-2603110-MF1V519", "1", "MF1V519"),
        ("V8-2603110-MF1V500", "1", "MF1V500"),
    ]

    print(f"Probing {len(versions)} version strings against {HOST}")
    print(f"Device: {DEVMODEL}, DNUM: {DNUM}")
    print()

    found_urls = []

    for ver, incr, label in versions:
        body = build_body(ver, increment=incr)
        result = sign_and_send(body, label=f"ver={ver} incr={incr} ({label})")
        if result["fileurl"]:
            found_urls.append(result)
        time.sleep(0.3)  # be gentle

    print()
    if found_urls:
        print(f"Found {len(found_urls)} firmware URL(s)!")
        for r in found_urls:
            print(f"  {r['version']}: {r['fileurl']}")
    else:
        print("No firmware URLs found. All queries returned no-update or error.")
        print("The TV may be on the latest available firmware.")
