#!/usr/bin/env python3
"""
TCL TV OTA Update Checker — derived from decompiled ttvs.apk (com.tcl.ttvs)

Replicates the exact protocol used by the TV to check for firmware updates.
All values verified against:
  - RequestsXmlUtils.createUpdateRequestXml()
  - UpdateRequestXml.java (Gson @SerializedName fields)
  - SystemInterceptor.java (HUAN-Sign computation)
  - ProtocolAddrChanger.java (endpoints, app keys)
  - LocalDeviceInfo.java (device parameter extraction)
  - JsonToXml.java + Node.java (XML serialization)
"""

import hashlib
import uuid
import time
import sys
import xml.etree.ElementTree as ET
from io import BytesIO

try:
    import requests
except ImportError:
    print("pip install requests", file=sys.stderr)
    sys.exit(1)

# --- Device parameters (extracted via adb from TCL 32S5K) ---

DNUM = "684505051"                       # persist.sys.device.dnum
DEVMODEL = "TCL-EU-MT9221-01"            # persist.tcl.client_type
PROJECT_ID = 2752                        # TDeviceInfo.getProjectID()
SYSTEM_VER = "11"                        # Build.VERSION.RELEASE (Android 11)
DID_TOKEN = "0"                          # DeviceUtils.getDidToken() — empty → "0"
REGION = "IT"                            # settings get system tcl_sys_country_code
LANGUAGE = "it_IT"                       # persist.sys.locale
TIMEZONE = "+0100"                       # String.format("%tz", Calendar) for CET winter

# Firmware version: ro.software.version_id = "V8-T221T05-LF1V361"
# (getSystemVersion() truncates at first dot from TDeviceInfo.getSoftwareVersion())
FW_VERSION = "V8-T221T05-LF1V361"

# appid = version up to last "-", then remove all "-"
# "V8-T221T05-LF1V361" → "V8-T221T05" → "V8T221T05"
APP_ID = FW_VERSION[:FW_VERSION.rfind("-")].replace("-", "")

# --- Server parameters (from ProtocolAddrChanger.java) ---

HOST = "https://eu-filter-upgrade.huan.tv"
UPDATE_PATH = "/service/upmp/upgradeIncrInterface"
UPDATE_URL = HOST + UPDATE_PATH

HUAN_APP_ID = "upmp-eu"
HUAN_APP_KEY = "4b93841c48eb1af1dfbe2c82384136c9"


def build_xml_body(upmptype="", increment="1"):
    """
    Replicates Android's KXmlSerializer output from JsonToXml conversion.

    The app does: Gson.toJson(bean) → new JSONObject(json) → JsonToXml(json, {}, {}).toString()
    With empty attribute/text HashSets, all fields become child elements.
    KXmlSerializer outputs: <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    followed by elements without whitespace.
    """
    # Build the XML tree matching the exact structure from UpdateRequestXml.java
    # Field order in XML doesn't matter for the server parser (XML is unordered),
    # but we match Gson's default field-declaration order for fidelity.

    root = ET.Element("upgradeIncrRequest")

    ET.SubElement(root, "apiversion").text = "1.0"
    ET.SubElement(root, "upmptype").text = upmptype if upmptype else ""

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
    ET.SubElement(app, "appid").text = APP_ID
    ET.SubElement(app, "increment").text = increment
    ET.SubElement(app, "ver").text = FW_VERSION
    ET.SubElement(app, "verid").text = "0"

    # KXmlSerializer output format: single quotes in declaration, standalone='yes'
    buf = BytesIO()
    tree = ET.ElementTree(root)

    # Python's ET doesn't output standalone='yes' or use single quotes.
    # We must manually construct the declaration to match KXmlSerializer exactly.
    ET.indent(tree, space="", level=0)  # no whitespace
    tree.write(buf, encoding="unicode" if sys.version_info >= (3,8) else "UTF-8",
               xml_declaration=False)

    # Get the raw XML without declaration
    if isinstance(buf.getvalue(), bytes):
        xml_body = buf.getvalue().decode("utf-8")
    else:
        xml_body = buf.getvalue()

    # Wait — BytesIO with encoding="unicode" won't work. Let me redo this.
    # Actually let me just use a StringIO approach.
    return xml_body


def build_xml_body_v2(upmptype="", increment="1"):
    """Build XML body matching KXmlSerializer output exactly."""
    root = ET.Element("upgradeIncrRequest")

    ET.SubElement(root, "apiversion").text = "1.0"
    # upmptype: empty string in element (not self-closing)
    upmp_el = ET.SubElement(root, "upmptype")
    upmp_el.text = upmptype if upmptype else ""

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
    ET.SubElement(app, "appid").text = APP_ID
    ET.SubElement(app, "increment").text = increment
    ET.SubElement(app, "ver").text = FW_VERSION
    ET.SubElement(app, "verid").text = "0"

    # Serialize without declaration, no whitespace
    xml_str = ET.tostring(root, encoding="unicode", short_empty_elements=False)

    # Prepend KXmlSerializer-style declaration
    declaration = "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
    return declaration + xml_str


def compute_huan_sign(request_id, timestamp, method, path, body):
    """
    HUAN-Sign = MD5(appKey + requestId + timestamp + method + path + body)
    From SystemInterceptor.java line 39.
    """
    raw = HUAN_APP_KEY + request_id + timestamp + method + path + body
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


def check_update(verbose=True):
    """Send OTA check request and return response."""
    request_id = uuid.uuid4().hex  # UUID without dashes, matching u.b()
    timestamp = str(int(time.time()))
    method = "POST"
    path = UPDATE_PATH

    body = build_xml_body_v2()

    sign = compute_huan_sign(request_id, timestamp, method, path, body)

    headers = {
        "Content-Type": "application/xml;charset=UTF-8",
        "HUAN-Sign": sign,
        "HUAN-Timestamp": timestamp,
        "HUAN-AppId": HUAN_APP_ID,
        "HUAN-RequestId": request_id.strip(),
    }

    if verbose:
        print("=" * 60)
        print("OTA Update Check — TCL 32S5K")
        print("=" * 60)
        print(f"URL: {UPDATE_URL}")
        print(f"AppId: {HUAN_APP_ID}")
        print(f"RequestId: {request_id}")
        print(f"Timestamp: {timestamp}")
        print(f"Sign: {sign}")
        print()
        print("--- Request Body ---")
        # Pretty print for readability
        try:
            parsed = ET.fromstring(body.split("?>", 1)[1] if "?>" in body else body)
            ET.indent(parsed)
            print(ET.tostring(parsed, encoding="unicode"))
        except Exception:
            print(body[:500])
        print()

    resp = requests.post(UPDATE_URL, data=body.encode("utf-8"), headers=headers, timeout=30)

    if verbose:
        print(f"--- Response [{resp.status_code}] ---")
        print(resp.text[:2000])
        print()

    return resp


def try_without_declaration():
    """Try sending body without XML declaration (some servers strip it)."""
    request_id = uuid.uuid4().hex
    timestamp = str(int(time.time()))
    method = "POST"
    path = UPDATE_PATH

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
    ET.SubElement(app, "appid").text = APP_ID
    ET.SubElement(app, "increment").text = "1"
    ET.SubElement(app, "ver").text = FW_VERSION
    ET.SubElement(app, "verid").text = "0"

    body = ET.tostring(root, encoding="unicode", short_empty_elements=False)

    sign = compute_huan_sign(request_id, timestamp, method, path, body)

    headers = {
        "Content-Type": "application/xml;charset=UTF-8",
        "HUAN-Sign": sign,
        "HUAN-Timestamp": timestamp,
        "HUAN-AppId": HUAN_APP_ID,
        "HUAN-RequestId": request_id.strip(),
    }

    print("=" * 60)
    print("Attempt: without XML declaration")
    print("=" * 60)
    print(f"Body (first 300): {body[:300]}")
    print()

    resp = requests.post(UPDATE_URL, data=body.encode("utf-8"), headers=headers, timeout=30)
    print(f"Response [{resp.status_code}]: {resp.text[:1000]}")
    print()
    return resp


def try_different_field_orders():
    """
    JSON field order from Gson depends on field declaration order in Java classes.
    JSONObject's keys() iterator order depends on HashMap implementation.
    Try the most likely field orders.
    """
    # Order matching the Gson serialization of the Java bean hierarchy:
    # Gson serializes fields in declaration order within each class.
    # JSONObject(String) on Android uses a LinkedHashMap → preserves insertion order.
    # But on standard Java it's HashMap → unpredictable.
    # The server should parse by tag name, not position.
    # If it doesn't, we're stuck. But let's try anyway.

    # Variation: Gson field order (declaration order in Java source)
    # UpgradeIncrRequestBean fields: apiversion, app, parameter, upmptype
    # Note: Gson serializes in FIELD DECLARATION ORDER, alphabetical within each class
    # unless @SerializedName changes the name.
    # The actual field order in the Java source (from jadx):
    #   apiversion, app, parameter, upmptype  (line 17-26 of UpdateRequestXml.java)

    request_id = uuid.uuid4().hex
    timestamp = str(int(time.time()))
    method = "POST"
    path = UPDATE_PATH

    # Build XML with Gson field-declaration order
    decl = "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
    body_parts = [
        decl,
        "<upgradeIncrRequest>",
        "<apiversion>1.0</apiversion>",
        "<app>",
        f"<appid>{APP_ID}</appid>",
        "<increment>1</increment>",
        f"<ver>{FW_VERSION}</ver>",
        "<verid>0</verid>",
        "</app>",
        "<parameter>",
        "<callid>0</callid>",
        "<client>",
        f"<devmodel>{DEVMODEL}</devmodel>",
        f"<didtoken>{DID_TOKEN}</didtoken>",
        f"<dnum>{DNUM}</dnum>",
        f"<projectid>{PROJECT_ID}</projectid>",
        f"<systemver>{SYSTEM_VER}</systemver>",
        "</client>",
        "<https>true</https>",
        f"<language>{LANGUAGE}</language>",
        f"<region>{REGION}</region>",
        f"<timezone>{TIMEZONE}</timezone>",
        "</parameter>",
        "<upmptype></upmptype>",
        "</upgradeIncrRequest>",
    ]
    body = "".join(body_parts)

    sign = compute_huan_sign(request_id, timestamp, method, path, body)

    headers = {
        "Content-Type": "application/xml;charset=UTF-8",
        "HUAN-Sign": sign,
        "HUAN-Timestamp": timestamp,
        "HUAN-AppId": HUAN_APP_ID,
        "HUAN-RequestId": request_id.strip(),
    }

    print("=" * 60)
    print("Attempt: Gson declaration-order fields")
    print("=" * 60)
    print(f"Body: {body[:400]}")
    print()

    resp = requests.post(UPDATE_URL, data=body.encode("utf-8"), headers=headers, timeout=30)
    print(f"Response [{resp.status_code}]: {resp.text[:1000]}")
    print()
    return resp


if __name__ == "__main__":
    print(f"Device: TCL 32S5K ({DEVMODEL})")
    print(f"Firmware: {FW_VERSION}")
    print(f"AppID: {APP_ID}")
    print(f"DNUM: {DNUM}")
    print(f"Region: {REGION} / {LANGUAGE}")
    print()

    # Attempt 1: with XML declaration (matching KXmlSerializer)
    resp1 = check_update()

    # Attempt 2: without XML declaration
    resp2 = try_without_declaration()

    # Attempt 3: Gson field declaration order
    resp3 = try_different_field_orders()

    print("=" * 60)
    print("Summary")
    print("=" * 60)
    for i, r in enumerate([resp1, resp2, resp3], 1):
        try:
            j = r.json() if "json" in r.headers.get("content-type", "") else None
            status = j.get("state", "?") if j else "XML/other"
        except Exception:
            status = "parse-error"
        print(f"  Attempt {i}: HTTP {r.status_code}, state={status}")
