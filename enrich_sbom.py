import hashlib
import json
import os
import re
import sys

SDK_PATH = sys.argv[1]
SDK_VERSION = sys.argv[2]
INPUT_JSON = sys.argv[3]
OUTPUT_JSON = sys.argv[4]


def find_file(base_dir, filename):
    for root, _, files in os.walk(base_dir):
        if filename in files:
            return os.path.join(root, filename)
    return None


def parse_regex(filepath, pattern, default="NOASSERTION"):
    if filepath and os.path.isfile(filepath):
        with open(filepath, encoding="utf-8", errors="ignore") as f:
            txt = f.read()
        m = re.search(pattern, txt, re.DOTALL)
        if m:
            return ".".join(m.groups())
    return default


def compute_verification_code(sha1_list):
    if not sha1_list:
        return "0000000000000000000000000000000000000000"
    sorted_hashes = sorted(h.lower() for h in sha1_list if h)
    return hashlib.sha1("".join(sorted_hashes).encode("utf-8")).hexdigest()


def aggregate_licenses(license_set):
    cleaned = set()
    for lic in license_set:
        if not lic or lic in ("NOASSERTION", "NONE"):
            continue
        parts = [p.strip() for p in re.split(r"\s+AND\s+", lic) if p.strip()]
        for part in parts:
            if " OR " in part and not (part.startswith("(") and part.endswith(")")):
                part = f"({part})"
            cleaned.add(part)
    if not cleaned:
        return "NOASSERTION"
    return " AND ".join(sorted(cleaned))


def detect_versions(sdk_root, sdk_ver):
    src = os.path.join(sdk_root, "source")
    tp = os.path.join(src, "third_party")

    # CMSIS
    cmsis_ver = parse_regex(
        find_file(tp, "cmsis_version.h"),
        r"#define\s+__CM_CMSIS_VERSION_MAIN\s+\(?(\d+)U?\)?.*?#define\s+__CM_CMSIS_VERSION_SUB\s+\(?(\d+)U?\)?",
        default=None,
    )
    if not cmsis_ver:
        cmsis_ver = parse_regex(
            find_file(tp, "core_cm0plus.h"),
            r"#define\s+__CM0PLUS_CMSIS_VERSION_MAIN\s+\(?(\d+)U?\)?.*?#define\s+__CM0PLUS_CMSIS_VERSION_SUB\s+\(?(\d+)U?\)?",
            default="5.9.0",
        )
    elif cmsis_ver.count(".") == 1:
        cmsis_ver += ".0"

    # FreeRTOS
    freertos_ver = parse_regex(
        find_file(tp, "task.h"),
        r'#define\s+tskKERNEL_VERSION_NUMBER\s+"V?([^"]+)"',
        default="10.5.1",
    )

    # FatFs (ChaN)
    fatfs_ver = parse_regex(
        find_file(tp, "ff.h"),
        r"FatFs\s+module\s+R(\d+\.\d+[a-z]?)",
        default="0.15",
    )

    # TinyUSB
    tusb_h = find_file(tp, "tusb_option.h")
    tusb_ver = "0.16.0"
    if tusb_h and os.path.isfile(tusb_h):
        with open(tusb_h, encoding="utf-8", errors="ignore") as f:
            txt = f.read()
        maj = re.search(r"#define\s+TUSB_VERSION_MAJOR\s+(\d+)", txt)
        min_v = re.search(r"#define\s+TUSB_VERSION_MINOR\s+(\d+)", txt)
        rev = re.search(r"#define\s+TUSB_VERSION_REVISION\s+(\d+)", txt)
        if maj and min_v and rev:
            tusb_ver = f"{maj.group(1)}.{min_v.group(1)}.{rev.group(1)}"

    # MCUboot
    mcuboot_ver = parse_regex(
        find_file(tp, "bootutil.h"),
        r"MCUBOOT_VERSION.*?(\d+\.\d+\.\d+)",
        default="1.10.0",
    )

    # IQmath
    iqmath_ver = parse_regex(
        find_file(src, "IQmathLib.h"),
        r"Version[:\s]+v?(\d+\.\d+(?:\.\d+)?)",
        default=sdk_ver,
    )

    return {
        "cmsis": cmsis_ver,
        "freertos": freertos_ver,
        "fatfs": fatfs_ver,
        "tinyusb": tusb_ver,
        "mcuboot": mcuboot_ver,
        "iqmath": iqmath_ver,
    }


VERSIONS = detect_versions(SDK_PATH, SDK_VERSION)

KNOWN_COMPONENTS = [
    {
        "spdx_id": "SPDXRef-Package-CMSIS",
        "name": "ARM-CMSIS",
        "version": VERSIONS["cmsis"],
        "supplier": "Organization: ARM",
        "license": "Apache-2.0",
        "download": "https://github.com",
        "purl": f"pkg:github/ARM-software/CMSIS_5@{VERSIONS['cmsis']}",
        "match_paths": ["third_party/CMSIS/", "CMSIS/"],
    },
    {
        "spdx_id": "SPDXRef-Package-FreeRTOS",
        "name": "FreeRTOS-Kernel",
        "version": VERSIONS["freertos"],
        "supplier": "Organization: Amazon Web Services",
        "license": "MIT",
        "download": "https://github.com",
        "purl": f"pkg:github/FreeRTOS/FreeRTOS-Kernel@{VERSIONS['freertos']}",
        "match_paths": ["third_party/FreeRTOS/", "FreeRTOS/"],
    },
    {
        "spdx_id": "SPDXRef-Package-FatFs",
        "name": "FatFs",
        "version": VERSIONS["fatfs"],
        "supplier": "Person: ChaN (elm-chan.org)",
        "license": "BSD-1-Clause",
        "download": "http://elm-chan.org",
        "purl": f"pkg:generic/fatfs@{VERSIONS['fatfs']}",
        "match_paths": ["third_party/fatfs/", "fatfs/"],
    },
    {
        "spdx_id": "SPDXRef-Package-TinyUSB",
        "name": "TinyUSB",
        "version": VERSIONS["tinyusb"],
        "supplier": "Organization: Ha Thach (TinyUSB)",
        "license": "MIT",
        "download": "https://github.com",
        "purl": f"pkg:github/hathach/tinyusb@{VERSIONS['tinyusb']}",
        "match_paths": ["third_party/tinyusb/", "tinyusb/"],
    },
    {
        "spdx_id": "SPDXRef-Package-MCUboot",
        "name": "MCUboot",
        "version": VERSIONS["mcuboot"],
        "supplier": "Organization: Linaro / Trusted Firmware",
        "license": "Apache-2.0",
        "download": "https://github.com",
        "purl": f"pkg:github/mcu-tools/mcuboot@{VERSIONS['mcuboot']}",
        "match_paths": ["third_party/mcuboot/", "mcuboot/"],
    },
    {
        "spdx_id": "SPDXRef-Package-IQmath",
        "name": "TI-IQmathLib",
        "version": VERSIONS["iqmath"],
        "supplier": "Organization: Texas Instruments",
        "license": "BSD-3-Clause",
        "download": "https://ti.com",
        "purl": f"pkg:generic/ti-iqmathlib@{VERSIONS['iqmath']}",
        "match_paths": ["ti/iqmath/", "third_party/iqmath/"],
    },
    {
        "spdx_id": "SPDXRef-Package-TI-DriverLib",
        "name": "TI-MSPM0-DriverLib",
        "version": SDK_VERSION,
        "supplier": "Organization: Texas Instruments",
        "license": "BSD-3-Clause",
        "download": "https://ti.com",
        "purl": f"pkg:generic/ti-mspm0-driverlib@{SDK_VERSION}",
        "match_paths": ["ti/driverlib/", "ti/devices/"],
    },
    {
        "spdx_id": "SPDXRef-Package-TI-Middleware",
        "name": "TI-MSPM0-Middleware-Stacks",
        "version": SDK_VERSION,
        "supplier": "Organization: Texas Instruments",
        "license": "BSD-3-Clause",
        "download": "https://ti.com",
        "purl": f"pkg:generic/ti-mspm0-middleware@{SDK_VERSION}",
        "match_paths": [
            "ti/lin/",
            "ti/mcan/",
            "ti/motor_control",
            "ti/energy_metrology/",
            "ti/dali/",
            "ti/smbus/",
            "ti/pmbus/",
            "ti/boot_manager/",
        ],
    },
]

# Load ScanCode JSON
with open(INPUT_JSON, encoding="utf-8") as f:
    doc = json.load(f)

seen_lic = set()
doc["hasExtractedLicensingInfos"] = [
    x
    for x in doc.get("hasExtractedLicensingInfos", [])
    if not (x["licenseId"] in seen_lic or seen_lic.add(x["licenseId"]))
]

root_pkg = doc["packages"][0]
root_id = "SPDXRef-Package-MSPM0-SDK"
root_pkg.update(
    {
        "SPDXID": root_id,
        "name": "mspm0_sdk",
        "versionInfo": SDK_VERSION,
        "supplier": "Organization: Texas Instruments",
        "downloadLocation": "https://ti.com",
        "filesAnalyzed": True,
        "licenseDeclared": "BSD-3-Clause AND Apache-2.0 AND MIT",
        "licenseConcluded": "BSD-3-Clause AND Apache-2.0 AND MIT",
    }
)

dynamic_components = {c["spdx_id"]: c for c in KNOWN_COMPONENTS}
comp_files = {c["spdx_id"]: [] for c in KNOWN_COMPONENTS}
comp_sha1s = {c["spdx_id"]: [] for c in KNOWN_COMPONENTS}
comp_licenses = {c["spdx_id"]: set() for c in KNOWN_COMPONENTS}
root_files = []
root_sha1s = []

for file_entry in doc.get("files", []):
    rel_name = file_entry["fileName"].lstrip("./")
    norm_path = rel_name.replace("\\", "/")

    full_path = os.path.join(SDK_PATH, "source", rel_name)
    if not os.path.isfile(full_path):
        full_path = os.path.join(SDK_PATH, rel_name)

    sha1 = None
    if os.path.isfile(full_path):
        with open(full_path, "rb") as fb:
            sha1 = hashlib.sha1(fb.read()).hexdigest()
        file_entry["checksums"] = [{"algorithm": "SHA1", "checksumValue": sha1}]
    else:
        for cs in file_entry.get("checksums", []):
            if cs.get("algorithm") == "SHA1":
                sha1 = cs.get("checksumValue")
                break

    matched_id = None
    for comp in KNOWN_COMPONENTS:
        if any(p.lower() in norm_path.lower() for p in comp["match_paths"]):
            matched_id = comp["spdx_id"]
            break

    if not matched_id:
        m = re.search(r"(?:^|/)third_party/([^/]+)/", norm_path, re.IGNORECASE)
        if m:
            folder_name = m.group(1)
            safe_id = "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", folder_name)
            if safe_id not in dynamic_components:
                dynamic_components[safe_id] = {
                    "spdx_id": safe_id,
                    "name": folder_name,
                    "version": SDK_VERSION,
                    "supplier": "NOASSERTION",
                    "license": None,
                    "download": "NOASSERTION",
                    "purl": f"pkg:generic/{folder_name.lower()}@{SDK_VERSION}",
                }
                comp_files[safe_id] = []
                comp_sha1s[safe_id] = []
                comp_licenses[safe_id] = set()
            matched_id = safe_id

    if matched_id:
        comp_files[matched_id].append(file_entry["SPDXID"])
        if sha1:
            comp_sha1s[matched_id].append(sha1)
        file_lic = file_entry.get("licenseConcluded")
        if file_lic:
            comp_licenses[matched_id].add(file_lic)
    else:
        root_files.append(file_entry["SPDXID"])
        if sha1:
            root_sha1s.append(sha1)

root_pkg["packageVerificationCode"] = {
    "packageVerificationCodeValue": compute_verification_code(root_sha1s)
}

final_packages = [root_pkg]
final_relationships = [
    {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_id,
    }
]

for fid in root_files:
    final_relationships.append(
        {
            "spdxElementId": root_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": fid,
        }
    )

for spdx_id, comp in dynamic_components.items():
    matched_fids = comp_files.get(spdx_id, [])
    if not matched_fids:
        continue

    resolved_license = comp["license"] or aggregate_licenses(
        comp_licenses.get(spdx_id, set())
    )

    final_packages.append(
        {
            "name": comp["name"],
            "SPDXID": comp["spdx_id"],
            "versionInfo": comp["version"],
            "supplier": comp["supplier"],
            "downloadLocation": comp["download"],
            "filesAnalyzed": True,
            "packageVerificationCode": {
                "packageVerificationCodeValue": compute_verification_code(
                    comp_sha1s.get(spdx_id, [])
                )
            },
            "licenseConcluded": resolved_license,
            "licenseDeclared": resolved_license,
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": comp["purl"],
                }
            ],
        }
    )

    final_relationships.append(
        {
            "spdxElementId": root_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": comp["spdx_id"],
        }
    )

    for fid in matched_fids:
        final_relationships.append(
            {
                "spdxElementId": comp["spdx_id"],
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": fid,
            }
        )

doc["packages"] = final_packages
doc["relationships"] = final_relationships

with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
