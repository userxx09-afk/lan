"""What kind of device a MAC address is: a printer, a phone, a PC, a camera, a medical device...

classify() weighs everything known about the device, strongest first:
  - what NetInventory already knows for certain: it's one of our computers (AD / inventory / Intune), it's on the
    Printers list, it's a network device that answered SNMP, the switch port's LLDP/CDP neighbour says phone or AP;
  - its DHCP / DNS hostname, when it still has the maker's default name: HP printers call themselves NPI1A2B3C or
    HP1A2B3C, Brother BRN/BRW..., Cisco phones SEP<MAC>, iPhones "iPhone", Windows PCs DESKTOP-/LAPTOP-...;
  - the maker of its network card, from the IEEE registry (macvendor.py), and what that maker sells: a Sharp, Lexmark
    or Ricoh MAC on a hospital LAN is a printer, a Polycom or Spectralink one is a phone, an Axis one a camera. Makers
    that sell many kinds of device (HP: PCs and printers; Apple: Macs and iPhones) only give a weak guess;
  - a locally administered (randomised) MAC: phones, tablets and laptops use one per Wi-Fi network.
Each signal says "type T, p% sure, because ..."; signals for the same type add up (1 - prod(1 - p)), and the type
with the highest total wins.

Types (lowercase keys, shared with the Devices list): computer, server, phone, tablet, printer, network, other,
and finer kinds that the Devices list may show as "other": voip_phone, camera, medical, av, ups, iot, vm.
"""
from __future__ import annotations

import re

TYPES = {
    "computer": "Computer", "server": "Server", "vm": "Virtual machine", "phone": "Phone / mobile", "tablet": "Tablet",
    "voip_phone": "Desk / VoIP phone", "printer": "Printer", "network": "Network gear", "camera": "Camera",
    "medical": "Medical device", "av": "AV / conferencing", "ups": "UPS / power", "iot": "IoT / building", "other": "Other",
    "unknown": "Unknown",
}
# For the Devices list, which shows only the broad kinds
BROAD = {"voip_phone": "phone", "vm": "server", "camera": "other", "medical": "other", "av": "other", "ups": "other",
         "iot": "other", "unknown": "other"}

# (canonical maker, IEEE organisation name patterns (regex, lower case), type, % sure, what they make)
# % sure is for an otherwise unknown device on a corporate LAN: high where the maker sells (almost) only that kind
# of networked device, low where it sells several.
MAKERS: list[tuple[str, str, str, int, str]] = [
    # printers and copiers
    ("Sharp", r"\bsharp corp", "printer", 80, "Sharp's networked devices on a LAN are MFPs/copiers"),
    ("Lexmark", r"\blexmark", "printer", 92, "Lexmark makes printers"),
    ("Ricoh", r"\bricoh\b", "printer", 88, "Ricoh's networked devices are printers/MFPs"),
    ("Kyocera", r"\bkyocera (corporation|document|mita)", "printer", 85, "Kyocera's networked devices are printers/MFPs"),
    ("Konica Minolta", r"\bkonica minolta", "printer", 88, "Konica Minolta makes bizhub MFPs"),
    ("Xerox", r"\bxerox\b|fujifilm business innovation|fuji xerox", "printer", 90, "Xerox makes printers/MFPs"),
    ("Brother", r"\bbrother industries", "printer", 88, "Brother's networked devices are printers/label printers"),
    ("Canon", r"\bcanon inc|canon finetech", "printer", 75, "Canon's networked devices are mostly printers (also cameras)"),
    ("Epson", r"seiko epson", "printer", 80, "Epson's networked devices are mostly printers (also projectors)"),
    ("Toshiba TEC", r"toshiba tec", "printer", 85, "Toshiba TEC makes e-STUDIO MFPs and label printers"),
    ("Zebra", r"zebra technologies", "printer", 55, "Zebra makes label printers (and handheld scanners)"),
    ("OKI", r"\boki (electric|data)|okidata", "printer", 70, "OKI's networked devices are mostly printers"),
    ("Pantum", r"\bpantum", "printer", 90, "Pantum makes printers"),
    ("Sato", r"\bsato (corp|holdings)", "printer", 80, "SATO makes label printers"),
    ("HP", r"^hp inc\b|^hewlett[- ]packard$|^hewlett packard$", "printer", 30,
     "HP makes PCs and printers: an HP MAC that isn't one of the PCs is often a printer"),
    # desk phones, wireless phones, badges
    ("Polycom", r"\bpolycom\b", "voip_phone", 85, "Polycom makes desk and conference phones"),
    ("Yealink", r"yealink", "voip_phone", 90, "Yealink makes IP phones"),
    ("Spectralink", r"spectralink", "voip_phone", 95, "Spectralink makes wireless hospital phones"),
    ("Vocera", r"\bvocera", "voip_phone", 95, "Vocera makes clinical communication badges and phones"),
    ("Ascom", r"\bascom (tateco|wireless|infrasys)", "voip_phone", 85, "Ascom makes wireless hospital phones"),
    ("Mitel", r"\bmitel (corp|networks)", "voip_phone", 85, "Mitel makes IP phones"),
    ("Avaya", r"\bavaya\b", "voip_phone", 75, "Avaya makes IP phones (and some network gear)"),
    ("Grandstream", r"grandstream", "voip_phone", 85, "Grandstream makes IP phones"),
    # mobile phones and tablets
    ("Apple", r"^apple,? inc", "phone", 40, "Apple: an iPhone or iPad on Wi-Fi, a Mac when wired"),
    ("Samsung", r"samsung electronics", "phone", 55, "Samsung's networked devices are mostly phones and tablets"),
    ("Google", r"^google,? inc", "phone", 50, "Google: Pixel phones, Chromecasts, Nest"),
    ("Motorola", r"motorola mobility|motorola \(wuhan\)", "phone", 85, "Motorola Mobility makes phones"),
    ("Xiaomi", r"xiaomi", "phone", 80, "Xiaomi makes phones"),
    ("OnePlus", r"oneplus", "phone", 90, "OnePlus makes phones"),
    ("OPPO", r"guangdong oppo", "phone", 90, "OPPO makes phones"),
    ("vivo", r"^vivo mobile", "phone", 90, "vivo makes phones"),
    ("Huawei", r"huawei device", "phone", 70, "Huawei Device makes phones and tablets"),
    ("LG", r"lg electronics \(mobile", "phone", 85, "LG Mobile made phones"),
    # computers (or the Wi-Fi / network chips inside them)
    ("Dell", r"^dell( inc| technologies|$)", "computer", 65, "Dell makes PCs and servers"),
    ("Lenovo", r"^lenovo$|lenovo\(beijing\)|^lcfc\(hefei\)", "computer", 75, "Lenovo / LCFC make PCs"),
    ("Intel", r"^intel corporat", "computer", 70, "Intel network and Wi-Fi chips are in PCs"),
    ("Liteon", r"liteon", "computer", 55, "Lite-On Wi-Fi cards are in laptops"),
    ("AzureWave", r"azurewave", "computer", 50, "AzureWave Wi-Fi cards are in laptops"),
    ("Hon Hai (Foxconn)", r"hon hai precision|^foxconn", "computer", 40, "Foxconn builds PCs, Wi-Fi cards and more"),
    ("Quanta", r"quanta computer", "computer", 60, "Quanta builds laptops"),
    ("Compal", r"compal information|compal electronics", "computer", 60, "Compal builds laptops"),
    ("Wistron", r"^wistron (corporation|infocomm)", "computer", 60, "Wistron builds PCs"),
    ("Pegatron", r"pegatron", "computer", 55, "Pegatron builds PCs"),
    ("ASUS", r"asustek", "computer", 55, "ASUS makes PCs (and routers)"),
    ("Acer", r"^acer (inc|incorporated|computer)", "computer", 70, "Acer makes PCs"),
    ("MSI", r"micro-star", "computer", 70, "MSI makes PCs and boards"),
    ("Microsoft", r"^microsoft( corp|$)", "computer", 45, "Microsoft: Surface PCs, or a Hyper-V VM (00:15:5D)"),
    ("Panasonic", r"panasonic (mobile|connect|corporation)", "computer", 40, "Panasonic: Toughbook laptops, phones"),
    ("Wyse", r"wyse technology", "computer", 85, "Wyse thin clients"),
    ("Realtek", r"realtek", "computer", 30, "Realtek network chips: PCs and many other devices"),
    ("Super Micro", r"super micro computer", "server", 85, "Supermicro makes servers"),
    ("Nutanix", r"^nutanix", "vm", 85, "Nutanix AHV virtual machines"),
    ("VMware", r"^vmware", "vm", 90, "VMware virtual machines"),
    ("Citrix", r"^xensource|^citrix systems", "vm", 80, "Xen / Citrix virtual machines"),
    ("Parallels", r"^parallels", "vm", 85, "Parallels virtual machines"),
    # network gear
    ("Cisco Meraki", r"cisco meraki", "network", 85, "Meraki makes switches, APs and firewalls"),
    ("Cisco", r"^cisco systems", "network", 60, "Cisco makes network gear (and IP phones)"),
    ("Aruba", r"aruba, a hewlett packard", "network", 90, "Aruba makes APs and switches"),
    ("HPE", r"hewlett packard enterprise", "network", 75, "HPE makes switches, APs and servers"),
    ("Juniper", r"juniper networks", "network", 90, "Juniper makes network gear"),
    ("Fortinet", r"fortinet", "network", 90, "Fortinet makes firewalls and APs"),
    ("Palo Alto Networks", r"palo alto networks", "network", 95, "Palo Alto makes firewalls"),
    ("Ubiquiti", r"ubiquiti", "network", 85, "Ubiquiti makes APs and switches"),
    ("Extreme", r"extreme networks", "network", 90, "Extreme makes switches and APs"),
    ("Ruckus", r"ruckus", "network", 90, "Ruckus makes APs"),
    ("Arista", r"arista network", "network", 95, "Arista makes switches"),
    ("Netgear", r"^netgear", "network", 75, "Netgear makes switches and routers"),
    ("TP-Link", r"tp-link", "network", 55, "TP-Link makes routers, switches and smart plugs"),
    ("Juniper Mist", r"mist systems", "network", 90, "Mist makes APs"),
    # cameras, AV, building, power
    ("Axis", r"axis communications", "camera", 90, "Axis makes IP cameras"),
    ("Hikvision", r"hikvision", "camera", 90, "Hikvision makes IP cameras"),
    ("Dahua", r"dahua", "camera", 85, "Dahua makes IP cameras"),
    ("Hanwha", r"hanwha (techwin|vision)", "camera", 90, "Hanwha makes IP cameras"),
    ("Avigilon", r"avigilon", "camera", 90, "Avigilon makes IP cameras"),
    ("Vivotek", r"vivotek", "camera", 90, "Vivotek makes IP cameras"),
    ("Verkada", r"verkada", "camera", 85, "Verkada makes cameras and access control"),
    ("Crestron", r"crestron", "av", 90, "Crestron makes AV control"),
    ("Extron", r"^extron", "av", 90, "Extron makes AV switching"),
    ("Barco", r"^barco nv|barco control", "av", 80, "Barco makes displays and ClickShare"),
    ("Logitech", r"logitech", "av", 60, "Logitech conference room gear"),
    ("Roku", r"^roku", "av", 90, "Roku streaming players"),
    ("Sonos", r"^sonos", "av", 90, "Sonos speakers"),
    ("Amazon", r"amazon technologies|^amazon\.com", "iot", 70, "Amazon Echo / Fire devices"),
    ("Espressif", r"espressif", "iot", 85, "Espressif Wi-Fi chips are in IoT gadgets"),
    ("Raspberry Pi", r"raspberry pi", "iot", 70, "Raspberry Pi"),
    ("Honeywell", r"^honeywell", "iot", 50, "Honeywell building controls and scanners"),
    ("Johnson Controls", r"johnson controls", "iot", 85, "Johnson Controls building automation"),
    ("Siemens", r"^siemens ag", "iot", 50, "Siemens building and industrial controls"),
    ("Schneider Electric", r"^schneider electric|american power conversion", "ups", 70, "APC / Schneider UPSes and PDUs"),
    ("Eaton", r"^eaton corp", "ups", 80, "Eaton UPSes"),
    ("Vertiv", r"vertiv|liebert|emerson network power|avocent", "ups", 75, "Vertiv / Liebert UPSes and KVMs"),
    ("Lantronix", r"^lantronix", "iot", 70, "Lantronix serial device servers"),
    ("Moxa", r"^moxa", "iot", 75, "Moxa serial and industrial gear"),
    # medical
    ("GE Healthcare", r"ge healthcare|ge medical", "medical", 90, "GE Healthcare monitors and imaging"),
    ("Philips Healthcare", r"philips (medical|healthcare)", "medical", 90, "Philips patient monitors"),
    ("Baxter", r"baxter", "medical", 90, "Baxter infusion pumps"),
    ("BD / CareFusion", r"carefusion|becton,? dickinson", "medical", 90, "BD / CareFusion (Alaris, Pyxis)"),
    ("Welch Allyn", r"welch allyn", "medical", 90, "Welch Allyn vital signs monitors"),
    ("Hill-Rom", r"hill-rom", "medical", 90, "Hill-Rom beds and nurse call"),
    ("Mindray", r"mindray", "medical", 90, "Mindray patient monitors"),
    ("Spacelabs", r"spacelabs", "medical", 90, "Spacelabs patient monitors"),
    ("Masimo", r"masimo", "medical", 90, "Masimo pulse oximetry"),
    ("Dräger", r"dr(ä|a)gerwerk", "medical", 90, "Dräger anaesthesia and monitors"),
    ("Stryker", r"stryker", "medical", 85, "Stryker medical devices"),
    ("Smiths Medical", r"smiths medical", "medical", 90, "Smiths Medical pumps"),
    ("ICU Medical", r"icu medical|hospira", "medical", 90, "ICU Medical / Hospira pumps"),
    ("B. Braun", r"b\.? ?braun", "medical", 90, "B. Braun pumps"),
    ("Fresenius", r"fresenius", "medical", 90, "Fresenius dialysis and pumps"),
    ("Nihon Kohden", r"nihon kohden", "medical", 90, "Nihon Kohden monitors"),
    ("Omnicell", r"omnicell", "medical", 90, "Omnicell medication cabinets"),
]
_MAKERS = [(n, re.compile(p), t, pct, why) for n, p, t, pct, why in MAKERS]

# Default hostnames makers give their devices: (regex on the hostname, type, %, maker or None, why)
HOSTNAMES: list[tuple[str, str, int, str | None, str]] = [
    (r"^npi[0-9a-f]{6}", "printer", 92, "HP", "HP printer default hostname (NPIxxxxxx)"),
    (r"^hp[0-9a-f]{6}\b", "printer", 90, "HP", "HP printer default hostname (HPxxxxxx)"),
    (r"^brn|^brw[0-9a-f]{6}", "printer", 90, "Brother", "Brother printer default hostname (BRN/BRW...)"),
    (r"^rnp[0-9a-f]{6}", "printer", 92, "Ricoh", "Ricoh default hostname (RNP...)"),
    (r"^et[0-9a-f]{12}", "printer", 85, "Lexmark", "Lexmark default hostname (ET + MAC)"),
    (r"^xrx[0-9a-f]{6}", "printer", 92, "Xerox", "Xerox default hostname (XRX...)"),
    (r"^kmb?[0-9a-f]{6}", "printer", 80, "Konica Minolta", "Konica Minolta default hostname (KM...)"),
    (r"^(sharp|mx-?[0-9]{4}|bp-?[0-9]{2,4})", "printer", 85, "Sharp", "Sharp MFP hostname"),
    (r"^epson[0-9a-f]{6}", "printer", 90, "Epson", "Epson default hostname"),
    (r"^kmc|^kyocera", "printer", 85, "Kyocera", "Kyocera hostname"),
    (r"^canon|^ir-?adv", "printer", 70, "Canon", "Canon hostname"),
    (r"^(zbr|zebra)", "printer", 80, "Zebra", "Zebra printer hostname"),
    (r"(^|[-_.])(prt|prn|printer|print|mfp|mfd|copier|copy|laser)([-_.0-9]|$)", "printer", 60, None, "hostname says printer"),
    (r"^sep[0-9a-f]{12}$", "voip_phone", 97, "Cisco", "Cisco IP phone hostname (SEP + MAC)"),
    (r"^(polycom|plcm)", "voip_phone", 90, "Polycom", "Polycom phone hostname"),
    (r"^(yealink|sip-t)", "voip_phone", 90, "Yealink", "Yealink phone hostname"),
    (r"iphone", "phone", 95, "Apple", "hostname says iPhone"),
    (r"ipad", "tablet", 95, "Apple", "hostname says iPad"),
    (r"(macbook|imac|mac-?mini|mac-?pro|mac-?studio)", "computer", 92, "Apple", "hostname says Mac"),
    (r"(^|[-_])(android|galaxy|pixel)([-_]|$)|^sm-[a-z][0-9]", "phone", 85, None, "hostname says Android phone"),
    (r"(galaxy-?tab|^sm-t[0-9])", "tablet", 85, "Samsung", "hostname says Galaxy Tab"),
    (r"^(desktop|laptop)-[0-9a-z]{7}$", "computer", 90, None, "Windows default PC name"),
    (r"^(axis-|ipcam|camera|cam[-_0-9])", "camera", 80, None, "hostname says camera"),
    (r"(chromecast|roku|appletv|apple-tv|firetv|echo-)", "av", 85, None, "hostname says media device"),
    (r"^(ap|wap)[-_0-9]|-ap[0-9]*$", "network", 55, None, "hostname says access point"),
    (r"^(sw|switch)[-_0-9]|-sw[0-9]*$", "network", 55, None, "hostname says switch"),
    (r"^(ups|pdu)[-_0-9]", "ups", 80, None, "hostname says UPS / PDU"),
]
_HOSTNAMES = [(re.compile(p, re.I), t, pct, mk, why) for p, t, pct, mk, why in HOSTNAMES]

# network_devices.kind and the port's LLDP/CDP neighbour kind -> type
KIND_MAP = {"printer": "printer", "switch": "network", "router": "network", "ap": "network", "firewall": "network",
            "phone": "voip_phone", "camera": "camera", "ups": "ups", "server": "server", "computer": "computer"}
# Intune / Entra deviceType and operating system -> type
INTUNE_MAP = {"iphone": "phone", "ipad": "tablet", "android": "phone", "androidforwork": "phone", "androidenterprise": "phone",
              "windowsphone": "phone", "macmdm": "computer", "windowsrt": "computer", "desktop": "computer",
              "windows": "computer", "mac": "computer", "surfacehub": "av", "holoLens": "other", "linux": "computer"}


def maker_of(org: str | None) -> tuple[str | None, str | None, int, str]:
    """(canonical maker, its usual type, % sure, why) for an IEEE organisation name."""
    if not org:
        return None, None, 0, ""
    o = " ".join(str(org).lower().split())
    for name, rx, t, pct, why in _MAKERS:
        if rx.search(o):
            return name, t, pct, why
    # unknown maker: a readable short name ("Shenzhen Foo Technology Co.,Ltd" -> "Shenzhen Foo Technology")
    short = re.split(r",|\b(co\.|corp\b|corporation|inc\b|inc\.|ltd|llc|gmbh|s\.a\.|ag\b|limited)", str(org), flags=re.I)[0].strip()
    return short or str(org), None, 0, ""


def _hostname_signals(host: str | None) -> list[tuple[str, int, str, str | None]]:
    h = (host or "").strip().split(".")[0]
    if not h:
        return []
    out = []
    for rx, t, pct, mk, why in _HOSTNAMES:
        if rx.search(h):
            out.append((t, pct, f"{why}: {h}", mk))
    return out


def classify(mac: str | None = None, org: str | None = None, hostname: str | None = None, hints: dict | None = None) -> dict:
    """The likely type of a device. org = IEEE owner of the MAC (looked up when not given).
    hints (all optional): is_computer, os, printer, network_kind, lldp_kind, intune_type, wired (seen on a switch port),
    wifi (seen on an AP / the wireless controller), not_printer (a printer check of its IP found none).
    Returns {"type", "broad", "label", "maker", "oui_org", "pct", "why": [reasons, strongest first], "random_mac"}."""
    from . import macvendor
    h = dict(hints or {})
    random_mac = bool(mac) and macvendor.is_random(mac)
    if org is None and mac:
        org = macvendor.lookup(mac)
    maker, mtype, mpct, mwhy = maker_of(org)
    sig: list[tuple[str, int, str]] = []

    if h.get("printer"):
        sig.append(("printer", 99, "on the Printers list"))
    if h.get("is_computer"):
        server = "server" in str(h.get("os") or "").lower()
        sig.append(("server" if server else "computer", 98, "one of the computers in AD / inventory"))
    nk = str(h.get("network_kind") or "").lower()
    if nk:
        sig.append((KIND_MAP.get(nk, "network"), 95, f"answers SNMP as a {nk}"))
    lk = str(h.get("lldp_kind") or "").lower()
    if lk and lk != "computer":
        sig.append((KIND_MAP.get(lk, "network"), 90, f"the switch port's LLDP/CDP neighbour is a {lk}"))
    it = str(h.get("intune_type") or "").replace(" ", "").lower()
    if it:
        t = INTUNE_MAP.get(it) or ("tablet" if "ipad" in it else "phone" if ("iphone" in it or "android" in it) else "computer")
        sig.append((t, 90, f"Intune says {h.get('intune_type')}"))
    host_maker = None
    for t, pct, why, mk in _hostname_signals(hostname):
        if mk and maker and mk != maker and not (mk == "Cisco" and maker.startswith("Cisco")):
            pct = pct * 2 // 3                         # a name that doesn't fit the NIC maker counts less
        sig.append((t, pct, why))
        host_maker = host_maker or mk
    if mtype:
        p, why = mpct, f"MAC registered to {org} ({mwhy})"
        if maker == "Apple":
            if h.get("wired"):
                mtype, p, why = "computer", 55, f"MAC registered to {org}, wired: probably a Mac"
            elif h.get("wifi") or random_mac:
                p = 55
        if maker == "Cisco" and lk == "phone":
            mtype, p = "voip_phone", 85
        if maker == "Microsoft" and (mac or "").lower().replace("-", ":").startswith("00:15:5d"):
            mtype, p, why = "vm", 95, "MAC 00:15:5D is Hyper-V's range: a virtual machine"
        if maker == "Samsung" and h.get("wired"):
            p = 25                                     # wired Samsung: monitors, TVs, printers
        if maker == "HP" and h.get("wired") is False:
            p = 20
        sig.append((mtype, p, why))
    if random_mac and not any(s[1] >= 90 for s in sig):
        hx = macvendor.norm_hex(mac)
        if hx.startswith("0242"):
            sig.append(("vm", 70, "MAC 02:42:... is a Docker container's"))
        else:
            sig.append(("phone", 50, "randomised (private) MAC: phones, tablets and some laptops use one per Wi-Fi network"))

    if h.get("not_printer") and not h.get("printer"):
        sig = [(t, p // 3 if t == "printer" else p, w) for t, p, w in sig]
        if any(t == "printer" for t, _, _ in sig):
            sig.append(("unknown", 30, "an automatic printer check found no printer at its IP"))
    if not sig:
        return {"type": "unknown", "broad": "other", "label": TYPES["unknown"], "maker": maker if org else host_maker,
                "oui_org": org, "pct": 0, "why": ["maker unknown" if not org else f"MAC registered to {org}: no usual device type"],
                "random_mac": random_mac}
    totals: dict[str, float] = {}
    for t, p, _ in sig:
        totals[t] = 1 - (1 - totals.get(t, 0.0)) * (1 - p / 100)
    best = max(totals, key=lambda t: (totals[t], -list(TYPES).index(t)))
    # signals that disagree with the winner pull it down a little
    # (certain facts, such as "one of our computers", aren't argued with)
    against = 0 if totals[best] >= 0.95 else max((p for t, p, _ in sig if t != best), default=0)
    pct = round(100 * totals[best] * (1 - against / 400))
    why = [w for t, p, w in sorted(sig, key=lambda s: -s[1]) if t == best] + \
          [f"(but {w})" for t, p, w in sorted(sig, key=lambda s: -s[1]) if t != best and p >= 50 and against][:2]
    return {"type": best, "broad": BROAD.get(best, best), "label": TYPES[best], "maker": maker or host_maker,
            "oui_org": org, "pct": max(1, min(99, pct)), "why": why, "random_mac": random_mac}
