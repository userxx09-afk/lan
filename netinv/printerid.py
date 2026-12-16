"""Printer identification: who made it, which model, its serial and MAC, and how sure we are that it is a printer.

Every discovery source (printerprobe.py: SNMP, IPP, mDNS/DNS-SD, JetDirect PJL, HTTP/HTTPS, SSDP/UPnP, SSH, Telnet,
FTP and SMTP banners, WMI on print servers, the MAC's maker from its OUI) reports *evidence*: a dict with

    source    which probe said it ("snmp", "ipp", "mdns", "pjl", "http", "https", "ssdp", "ssh", "telnet", "ftp",
              "smtp", "wmi", "oui", "ports")
    printer   0-100: how strongly this alone says "this address is a printer"
    vendor, model, serial, mac, name, uuid, location   what it said about the device (any may be missing)
    detail    one line for people ("IPP: HP LaserJet Pro M404dn, idle")

merge() combines them:

* Printer confidence = 1 - product(1 - p_i): independent hints add up (an open 9100 port alone is 25, Printer-MIB
  alone 70, both together 78) and no single weak hint makes a printer.
* Each identity field (make, model, serial, MAC, name) is a weighted vote. Values are normalised first (maker
  aliases such as "Hewlett-Packard" and "HP Inc." are HP; "HP LaserJet Pro M404dn" and "LaserJet Pro M404-M405 PCL-6"
  are the same model family M404; MACs and serials ignore case and separators), each source votes with its
  reliability (SOURCE_WEIGHT), the value with most weight wins. The field's confidence is the agreeing sources'
  combined weight scaled by the share of the vote it won, so two sources that agree beat one, and a disagreement
  lowers it. Which sources backed each value is kept, so the UI can show them.
* identity key = the printer's serial (with its maker), else its IPP/UPnP UUID, else its MAC. Two addresses with the
  same key are the same printer (wired + Wi-Fi, IPv4 + IPv6, a changed DHCP lease) and are listed once.
"""
from __future__ import annotations

import re
from functools import lru_cache

# How much a source's word counts for identity fields (0-1). Protocols that answer with the printer's own idea of
# its model (IPP, SNMP, PJL, mDNS TXT) count most; web pages and banners are scraped text; a print server's driver
# name is close but often a family ("HP Universal Printing PCL 6") and the OUI names only the NIC's maker.
SOURCE_WEIGHT = {"ipp": 0.95, "snmp": 0.9, "pjl": 0.9, "mdns": 0.85, "ssdp": 0.8, "arp": 0.8, "wmi": 0.55,
                 "https": 0.6, "http": 0.6, "ftp": 0.45, "telnet": 0.45, "smtp": 0.4, "ssh": 0.35, "oui": 0.5,
                 "ports": 0.0}
SOURCE_LABEL = {"ipp": "IPP", "snmp": "SNMP", "pjl": "JetDirect (PJL)", "mdns": "Bonjour / mDNS", "ssdp": "UPnP / SSDP",
                "arp": "ARP / DHCP", "wmi": "WMI (print server)", "https": "HTTPS", "http": "HTTP", "ftp": "FTP banner",
                "telnet": "Telnet banner", "smtp": "SMTP banner", "ssh": "SSH banner", "oui": "MAC maker (OUI)",
                "ports": "Open printer ports"}
FIELDS = ("vendor", "model", "serial", "mac", "name", "uuid", "location")

# Canonical maker, the patterns that name it (searched in lower case), and whether a device of that maker on a LAN is
# almost always a printer (a Lexmark MAC is a printer; an HP MAC may be a PC).
VENDORS = [
    ("HP", ("hewlett-packard", "hewlett packard", "hp inc", "hp ", "laserjet", "officejet", "deskjet", "pagewide",
            "designjet", "jetdirect", "hp-"), False),
    ("Sharp", ("sharp",), True),
    ("Ricoh", ("ricoh", "aficio", "savin", "lanier", "nrg"), True),
    ("Kyocera", ("kyocera", "ecosys", "taskalfa", "copystar"), True),
    ("Lexmark", ("lexmark",), True),
    ("Brother", ("brother",), True),
    ("Canon", ("canon", "imagerunner", "imageclass", "i-sensys"), True),
    ("Xerox", ("xerox", "fuji xerox", "fujifilm business", "workcentre", "versalink", "altalink", "phaser"), True),
    ("Konica Minolta", ("konica", "minolta", "bizhub", "develop ineo"), True),
    ("Epson", ("epson", "seiko epson"), True),
    ("Toshiba", ("toshiba tec", "e-studio", "toshiba"), False),
    ("Zebra", ("zebra",), True),
    ("OKI", ("oki data", "okidata", "oki electric", "oki "), True),
    ("Samsung", ("samsung",), False),
    ("Dell", ("dell",), False),
    ("Pantum", ("pantum",), True),
    ("Sato", ("sato ",), True),
    ("Honeywell", ("honeywell", "intermec", "datamax"), False),
    ("TSC", ("tsc auto id", "taiwan semiconductor"), True),
]
# netaddr's IEEE names that look like a printer maker but are not (HPE makes switches and APs)
NOT_PRINTER_MAKERS = ("hewlett packard enterprise", "aruba", "hpe ")

# Model numbers by maker: the part that names the model family, used to tell whether two strings are the same model
MODEL_RES = [
    re.compile(r"\b(mx-?[a-z]?\d{3,4}|bp-?\d{2,4}|ar-?[a-z]?\d{3,4})", re.I),            # Sharp
    re.compile(r"\b((?:im|mp|sp|p|m|pro)\s?c?\d{3,4})", re.I),                            # Ricoh
    re.compile(r"\b((?:ecosys|taskalfa)\s?[a-z]*\d{3,4}\w*)", re.I),                     # Kyocera
    re.compile(r"\b((?:hl|mfc|dcp|ql|pt|td)-?[a-z]*\d{3,5})", re.I),                      # Brother
    re.compile(r"\b((?:ir-?adv|ir|mf|lbp|ipf|g)\s?c?\d{3,5})", re.I),                     # Canon
    re.compile(r"\b(bizhub\s?c?\d{3,4}i?)", re.I),                                         # Konica Minolta
    re.compile(r"\b((?:workcentre|versalink|altalink|phaser|primelink)\s?[a-z]?\d{3,5})", re.I),   # Xerox
    re.compile(r"\b(e-?studio\s?\d{3,4})", re.I),                                          # Toshiba
    re.compile(r"\b((?:zt|zd|gk|gx|zm|zq|zc|zxp)\d{3})", re.I),                            # Zebra
    re.compile(r"\b((?:wf|et|l|xp)-?[a-z]?\d{3,5})", re.I),                                # Epson
    re.compile(r"\b([a-z]{1,2}\d{3,5})(?=[a-z]{0,4}\b|-)", re.I),                          # HP M404dn, E60165, Lexmark MS621
]
DRIVER_NOISE = re.compile(r"\b(pcl[\s-]?6|pcl[\s-]?5e?|pcl|ps3?|postscript|xl|kx|ufr ?ii|ufr|fax|series|class driver|"
                          r"\(v[34]\)|v[34]|universal( printing)?|upd|gdi|xps|mfp ?pcl|driver|printer|ews)\b", re.I)
# Words in web pages, banners and service names that point at a printer (lower case)
PRINTER_WORDS = ("laserjet", "officejet", "deskjet", "pagewide", "jetdirect", "printer", "mfp", "multifunction",
                 "embedded web server", "web image monitor", "command center", "centreware", "pagescope", "remote ui",
                 "topaccess", "bizhub", "workcentre", "versalink", "altalink", "imagerunner", "ecosys", "taskalfa",
                 "e-studio", "phaser", "print server", "printing", "toner", "zebra", "web jetadmin", "sharp mx-",
                 "ricoh", "lexmark", "brother", "kyocera", "colorqube", "copier", "scan to")


# ------------------------------------------------------------------ normalising
def norm_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    h = "".join(c for c in str(mac).lower() if c in "0123456789abcdef")
    if len(h) != 12 or h in ("000000000000", "ffffffffffff"):
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def mac_hex(q: str | None) -> str:
    """The hex digits of a (possibly partial) MAC as typed: "00-1B-A9", "001b.a911", "00:1b:a9:11:22:33"."""
    return "".join(c for c in (q or "").lower() if c in "0123456789abcdef")


def looks_like_mac(q: str) -> bool:
    q = q.strip()
    h = mac_hex(q)
    return len(h) >= 6 and len(re.sub(r"[0-9a-fA-F:.\-\s]", "", q)) == 0


def canon_vendor(text: str | None) -> str | None:
    """The maker named in any text (sysDescr, IPP make-and-model, IEEE OUI owner, a page title...), canonical."""
    if not text:
        return None
    t = f" {str(text).lower()} "
    if any(n in t for n in NOT_PRINTER_MAKERS):
        return None
    for name, keys, _ in VENDORS:
        if any(k in t for k in keys) or t.strip().startswith(name.lower()):
            return name
    return None


def printer_maker(vendor: str | None) -> bool:
    """A maker whose devices on a LAN are almost always printers."""
    return any(v == vendor and only for v, _, only in VENDORS)


def norm_serial(s: str | None) -> str | None:
    s = re.sub(r"[^0-9A-Za-z]", "", str(s or "")).upper()
    if len(s) < 4 or s in ("UNKNOWN", "NONE", "NULL", "0000", "NA") or len(set(s)) == 1:
        return None
    return s


MAKER_PREFIX = re.compile(r"^(sharp|ricoh|kyocera(\s+mita)?|lexmark|brother|canon|fuji\s?xerox|fujifilm|xerox|"
                          r"konica\s+minolta|seiko\s+epson|epson|toshiba(\s+tec)?|zebra(\s+technologies)?|oki(data)?|"
                          r"samsung|dell|pantum)\b[\s:,-]*", re.I)


def clean_model(model: str | None, vendor: str | None = None) -> str | None:
    """A model string as people write it: no maker prefix (except HP, which is part of the name), single spaces."""
    if not model:
        return None
    m = re.sub(r"[\x00-\x1f]", " ", str(model)).strip().strip('"').strip()
    m = re.sub(r"^(hewlett[- ]packard|hp inc\.?)\s+", "HP ", m, flags=re.I)
    m = MAKER_PREFIX.sub("", m) or m
    m = m.split(";")[0]
    m = re.sub(r"\s+", " ", m).strip(" -_/")
    return m[:120] or None


def model_key(model: str | None) -> str | None:
    """The model family, for comparing: "HP LaserJet Pro M404dn" / "LaserJet Pro M404-M405 PCL 6" -> "m404"."""
    if not model:
        return None
    m = DRIVER_NOISE.sub(" ", str(model).lower())
    for rx in MODEL_RES:
        hit = rx.search(m)
        if hit:
            return re.sub(r"[^a-z0-9]", "", hit.group(1).lower())
    k = re.sub(r"[^a-z0-9]", "", m)
    return k or None


def parse_device_id(s: str | None) -> dict:
    """IEEE 1284 device ID ("MFG:HP;MDL:LaserJet M404;CMD:PJL,PCL;CLS:PRINTER;SN:VNB3R12345;"), as sent by IPP
    (printer-device-id), mDNS TXT records and USB. Returns vendor, model, serial, command set, class."""
    out: dict = {}
    for part in str(s or "").split(";"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        k, v = k.strip().upper(), v.strip()
        if not v:
            continue
        if k in ("MFG", "MANUFACTURER"):
            out["mfg"] = v
        elif k in ("MDL", "MODEL"):
            out["model"] = v
        elif k in ("SN", "SERN", "SERIALNUMBER", "SERIAL"):
            out["serial"] = v
        elif k in ("CMD", "COMMAND SET"):
            out["cmd"] = v
        elif k in ("CLS", "CLASS"):
            out["cls"] = v
        elif k in ("DES", "DESCRIPTION"):
            out["descr"] = v
    if out.get("mfg") or out.get("model"):
        out["vendor"] = canon_vendor(f"{out.get('mfg', '')} {out.get('model', '')}")
    return out


_MODEL_IN_TEXT = [
    re.compile(r"\b((?:HP\s+)?(?:Color\s+)?(?:LaserJet|OfficeJet|DeskJet|PageWide|DesignJet|Neverstop|Smart Tank|ENVY)"
               r"(?:\s+(?:Pro|Enterprise|Managed|Flow|MFP|Color|Plus))*\s+(?:MFP\s+)?[A-Z]{0,2}\d{2,5}[a-z]{0,4}(?:\s?MFP)?)", re.I),
    re.compile(r"\b((?:MX|BP|AR)-[A-Z]?\d{3,4}[A-Z]{0,3})\b", re.I),
    re.compile(r"\b((?:ECOSYS|TASKalfa)\s+[A-Z]*\d{3,4}\w*)", re.I),
    re.compile(r"\b((?:HL|MFC|DCP|QL|PT|TD)-[A-Z]*\d{3,5}\w*)", re.I),
    re.compile(r"\b((?:imageRUNNER(?:\s+ADVANCE)?|iR-ADV|imageCLASS|i-SENSYS)\s+[A-Z]*\s?\d{3,5}\w*)", re.I),
    re.compile(r"\b(bizhub\s+[A-Z]?\d{3,4}i?)", re.I),
    re.compile(r"\b((?:WorkCentre|VersaLink|AltaLink|Phaser|PrimeLink|ColorQube)\s+[A-Z]?\d{3,5}\w*)", re.I),
    re.compile(r"\b(e-STUDIO\s?\d{3,4}\w*)", re.I),
    re.compile(r"\b((?:Aficio\s+)?(?:IM|MP|SP|P|M)\s+C?\d{3,4}\w*)\b", re.I),
    re.compile(r"\b(Lexmark\s+[A-Z]{1,3}\d{3,4}\w*)", re.I),
    re.compile(r"\b((?:ZT|ZD|GK|GX|ZM|ZQ)\d{3}\w*)", re.I),
    re.compile(r"\b((?:WF|ET|EcoTank)-?[A-Z]?\d{3,5}\w*)", re.I),
]


def model_in_text(text: str | None) -> str | None:
    """A printer model named in free text (page title, banner, sysDescr), or None."""
    if not text:
        return None
    for rx in _MODEL_IN_TEXT:
        m = rx.search(str(text))
        if m:
            return re.sub(r"\s+", " ", m.group(1)).strip()
    return None


def printer_words(text: str | None) -> list[str]:
    t = str(text or "").lower()
    return [w for w in PRINTER_WORDS if w in t]


@lru_cache(maxsize=4096)
def oui_vendor(mac: str | None) -> str | None:
    """The NIC maker registered with the IEEE for this MAC's OUI (netaddr's bundled copy of the registry), as the
    IEEE spells it. None for a locally administered (random) MAC or an unknown OUI."""
    mac = norm_mac(mac)
    if not mac:
        return None
    if int(mac[:2], 16) & 0x02:
        return None                                     # locally administered: not a maker's address
    try:
        from netaddr import EUI
        return str(EUI(mac).oui.registration().org).strip() or None
    except Exception:
        return None


def oui_evidence(mac: str | None, ip: str | None = None) -> dict | None:
    org = oui_vendor(mac)
    if not org:
        return None
    v = canon_vendor(org)
    return {"source": "oui", "ip": ip, "mac": norm_mac(mac), "vendor": v, "printer": 30 if printer_maker(v) else 0,
            "detail": f"MAC {norm_mac(mac)} is registered to {org}"}


# ------------------------------------------------------------------ merging
def _key(field: str, value, vendor: str | None = None):
    if value in (None, ""):
        return None
    if field == "vendor":
        return canon_vendor(value) or str(value).strip().lower()
    if field == "model":
        return model_key(value)
    if field == "serial":
        return norm_serial(value)
    if field == "mac":
        return norm_mac(value)
    if field == "uuid":
        u = re.sub(r"^(urn:)?uuid:", "", str(value).strip().lower())
        return u or None
    return str(value).strip().lower() or None


def _best_display(field: str, values: list[tuple[str, str, float]]):
    """The value to show for a winning group: the most reliable source's, preferring a specific model over a family."""
    if field == "mac":
        return norm_mac(values[0][1])
    if field == "vendor":
        return canon_vendor(values[0][1]) or values[0][1]
    if field == "model":
        # not a print-server driver name when the printer itself said it; then the longest (most specific)
        ranked = sorted(values, key=lambda x: (x[0] != "wmi", x[2], len(str(x[1]))), reverse=True)
        return ranked[0][1]
    return sorted(values, key=lambda x: x[2], reverse=True)[0][1]


def merge(evidence: list[dict]) -> dict:
    """Combine evidence for one address (or one printer). Returns
    {"printer_pct", "sources", "fields": {field: {"value", "pct", "sources", "others"}}, plus field values at top
    level (vendor, model, ...), "ident"}."""
    ev = [e for e in evidence if e]
    miss = 1.0
    for e in ev:
        miss *= 1 - max(0, min(100, int(e.get("printer") or 0))) / 100
    printer_pct = round((1 - miss) * 100)
    vendor_hint = None
    fields: dict[str, dict] = {}
    for f in FIELDS:
        groups: dict[str, list[tuple[str, str, float]]] = {}
        total = 0.0
        for e in ev:
            v = e.get(f)
            if f == "model" and v:
                v = clean_model(v, e.get("vendor") or vendor_hint)
            k = _key(f, v)
            if not k:
                continue
            w = SOURCE_WEIGHT.get(e.get("source"), 0.4)
            if f == "vendor" and e.get("source") == "oui" and not printer_maker(canon_vendor(v)):
                w *= 0.5                 # a mixed maker's NIC (HP) says less about the printer's own badge
            groups.setdefault(k, []).append((e.get("source"), v, w))
            total += w
        if not groups:
            continue
        win_k, win = max(groups.items(), key=lambda kv: sum(x[2] for x in kv[1]))
        miss_f = 1.0
        for _, _, w in win:
            miss_f *= 1 - min(w, 0.99)
        share = sum(x[2] for x in win) / total if total else 0
        srcs = list(dict.fromkeys(s for s, _, _ in win))
        others = [{"value": _best_display(f, vals), "sources": list(dict.fromkeys(s for s, _, _ in vals))}
                  for k, vals in groups.items() if k != win_k]
        fields[f] = {"value": _best_display(f, win), "pct": round((1 - miss_f) * share * 100), "sources": srcs,
                     "others": others}
        if f == "vendor":
            vendor_hint = fields[f]["value"]
    out = {"printer_pct": printer_pct, "fields": fields,
           "sources": list(dict.fromkeys(e.get("source") for e in ev if e.get("source") and (e.get("printer") or any(e.get(f) for f in FIELDS)))),
           **{f: fields[f]["value"] if f in fields else None for f in FIELDS}}
    if out.get("model") and out.get("vendor") == "HP" and not str(out["model"]).lower().startswith("hp"):
        out["model"] = f"HP {out['model']}" if re.match(r"(color\s+)?(laserjet|officejet|deskjet|pagewide|designjet)", str(out["model"]), re.I) else out["model"]
    out["ident"] = ident(out)
    return out


def ident(m: dict) -> str | None:
    """One printer, whatever its address: serial (with maker), else UUID, else MAC."""
    sn = norm_serial(m.get("serial"))
    if sn:
        return f"sn:{(m.get('vendor') or '').lower()}:{sn}"[:128]
    u = _key("uuid", m.get("uuid"))
    if u:
        return f"uuid:{u}"[:128]
    mac = norm_mac(m.get("mac"))
    return f"mac:{mac}" if mac else None


def describe(m: dict) -> str:
    """"HP LaserJet Pro M404dn (serial VNB3R12345), 92% sure it's a printer, from IPP, SNMP, mDNS"."""
    what = " ".join(x for x in (m.get("vendor") if m.get("vendor") and not str(m.get("model") or "").lower().startswith(str(m.get("vendor")).lower()) else None, m.get("model")) if x) or "unknown model"
    sn = f" (serial {m['serial']})" if m.get("serial") else ""
    src = ", ".join(SOURCE_LABEL.get(s, s) for s in m.get("sources") or [])
    return f"{what}{sn}, {m.get('printer_pct', 0)}% sure it's a printer" + (f", from {src}" if src else "")


# ------------------------------------------------------------------ finding
def matches(q: str, row: dict) -> bool:
    """Does a search ("00:1b:a9", "001BA9", "m404", "sharp mx-3071", "VNB3R") match this printer / sighting row?
    A MAC (or part of one) matches the MAC in any format, and a MAC prefix also matches the maker of that OUI.
    Words must all appear in maker, model, serial, name, hostname, IP or location (a model also by its family)."""
    q = q.strip()
    if not q:
        return True
    if looks_like_mac(q):
        h = mac_hex(q)
        mac = mac_hex(row.get("mac") or "")
        if mac and h in mac:
            return True
        return any(h in mac_hex(x or "") for x in row.get("macs") or [])
    hay = " ".join(str(row.get(k) or "") for k in ("vendor", "model", "serial", "name", "hostname", "ip", "location",
                                                     "oui_org", "queues")).lower() + " " + " ".join(row.get("other_ips") or [])
    mk = model_key(row.get("model"))
    for w in q.lower().split():
        if w in hay:
            continue
        if mk and model_key(w) == mk:
            continue
        if canon_vendor(w) and canon_vendor(w) == row.get("vendor"):
            continue
        return False
    return True
