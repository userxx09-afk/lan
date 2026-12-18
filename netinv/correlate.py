"""Correlation layer: SQL views that join AD, endpoint, logon and switch data.

The views are the reporting surface. The dashboard, the report builder and any BI
tool (Power BI, Excel, Metabase, Grafana) all read the same v_* views.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

VIEWS: dict[str, str] = {
    # Which computer owns a MAC: its NICs from the agent / WinRM inventory, else the DHCP leases of that PC's name
    # (so PCs that were only read from AD still get matched to the switch port their MAC is on).
    "v_mac_owner": """
        SELECT n.mac, d.hostname, 'inventory' AS matched_by
        FROM device_nics n JOIN devices d ON d.id = n.device_id WHERE n.mac IS NOT NULL
        UNION
        SELECT s.mac, d.hostname, 'DHCP' AS matched_by
        FROM ip_sightings s JOIN devices d ON d.hostname = s.hostname
        WHERE s.source LIKE 'dhcp:%' AND s.mac IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM device_nics n WHERE n.mac = s.mac)
    """,
    # Where each MAC physically is: latest sighting on an edge (non-uplink) port. matched_by says how the MAC was
    # tied to the computer; device_kind is 'computer', or 'phone' etc. when the MAC is the port's LLDP/CDP neighbour.
    # Where each MAC physically is: latest sighting on an edge (non-uplink) port. matched_by says how the MAC was
    # tied to the computer; device_kind is 'computer', or 'phone' etc. when the MAC is the port's LLDP/CDP neighbour.
    # Read from the port_map table, which portmap.refresh() fills from PORT_MAP_LIVE whenever the inputs change.
    "v_port_map": """
        SELECT mac, switch_name, switch_ip, port, port_alias, vlan, last_seen, first_seen, ip, hostname, matched_by,
               device_kind, phone, dhcp_ip, dhcp_name
        FROM port_map
    """,
    "v_user_devices": """
        SELECT username, hostname, MAX(time) AS last_logon, MIN(time) AS first_logon, COUNT(*) AS logon_count
        FROM logon_events WHERE hostname IS NOT NULL
        GROUP BY username, hostname
    """,
    "v_disks": """
        SELECT d.hostname, k.drive, k.size_gb, k.free_gb,
               ROUND(CAST(k.free_gb * 100.0 / NULLIF(k.size_gb, 0) AS NUMERIC), 1) AS pct_free
        FROM disks k JOIN devices d ON d.id = k.device_id
    """,
    "v_software": """
        SELECT d.hostname, s.name, s.version, s.publisher, s.install_date, s.scope, s.product_code,
               s.catalog_id, s.latest_version, s.sw_status AS status, s.match_method
        FROM software s JOIN devices d ON d.id = s.device_id
    """,
    "v_updates": """
        SELECT d.hostname, u.status, u.kb, u.title, u.severity, u.installed_on
        FROM updates u JOIN devices d ON d.id = u.device_id
    """,
    # hostname = the computer the user was on; dc = the domain controller that logged it (DC events only).
    "v_logons": """
        SELECT l.time, l.username, l.hostname, l.ip, l.logon_type, l.source, l.host_via AS matched_by,
               CASE WHEN l.source LIKE 'dc:%' THEN SUBSTR(l.source, 4) END AS dc,
               CASE WHEN EXISTS (SELECT 1 FROM devices d WHERE d.hostname = l.hostname) THEN 1 ELSE 0 END AS in_inventory
        FROM logon_events l
    """,
    # One row per port. port_type: uplink (switch/router/AP neighbour, or more MACs than the threshold), phone (IP phone,
    # usually with a PC behind it), access. neighbor_* are LLDP/CDP; neighbor_computer / neighbor_switch_ip link the
    # neighbour to the Computers list or a polled switch. computers = PCs whose MAC was last learned on this port.
    "v_switch_ports": """
        SELECT nd.sysname AS switch_name, nd.ip AS switch_ip, nd.vendor, sp.name AS port, sp.alias,
               sp.oper_up, sp.admin_up, sp.speed_mbps, sp.vlan, sp.is_uplink,
               CASE WHEN sp.admin_up = FALSE THEN 'disabled' WHEN sp.oper_up = TRUE THEN 'up'
                    WHEN sp.oper_up = FALSE THEN 'down' END AS status,
               sp.last_change AS status_since, sp.changed_since_boot, sp.last_up AS last_active,
               nd.uptime_s AS switch_uptime_s, nd.last_polled,
               CASE WHEN sp.is_uplink = TRUE THEN 'uplink' WHEN sp.neighbor_kind = 'phone' THEN 'phone' ELSE 'access' END AS port_type,
               sp.mac_count, sp.neighbor, sp.neighbor_port, sp.neighbor_kind, sp.neighbor_ip, sp.neighbor_mac,
               (SELECT d.hostname FROM devices d WHERE sp.neighbor IS NOT NULL
                  AND (d.hostname = UPPER(sp.neighbor) OR UPPER(sp.neighbor) LIKE d.hostname || '.%'
                       OR EXISTS (SELECT 1 FROM device_nics n WHERE n.device_id = d.id AND n.mac = sp.neighbor_mac))
                LIMIT 1) AS neighbor_computer,
               (SELECT n2.ip FROM network_devices n2 WHERE sp.neighbor IS NOT NULL AND n2.id <> nd.id
                  AND (n2.ip = sp.neighbor_ip OR LOWER(n2.sysname) = LOWER(sp.neighbor)
                       OR LOWER(sp.neighbor) LIKE LOWER(n2.sysname) || '.%' OR LOWER(sp.neighbor) LIKE LOWER(n2.sysname) || '(%')
                LIMIT 1) AS neighbor_switch_ip,
               (SELECT COUNT(*) FROM port_map pm WHERE pm.switch_ip = nd.ip AND pm.port = sp.name) AS devices_on_port,
               (SELECT STRING_AGG_(pm.hostname) FROM port_map pm WHERE pm.switch_ip = nd.ip AND pm.port = sp.name
                  AND pm.hostname IS NOT NULL) AS computers,
               (SELECT COUNT(*) FROM port_map pm WHERE pm.switch_ip = nd.ip AND pm.port = sp.name
                  AND pm.hostname IS NULL AND pm.device_kind IS NULL) AS unknown_devices
        FROM switch_ports sp JOIN network_devices nd ON nd.id = sp.switch_id
    """,
    "v_network_devices": """
        SELECT sysname, ip, vendor, location, sysdescr, uptime_s, last_polled, poll_error, poll_note, kind,
               (SELECT COUNT(*) FROM mac_sightings ms JOIN switch_ports p2 ON p2.id = ms.port_id WHERE p2.switch_id = nd.id) AS mac_count,
               (SELECT COUNT(*) FROM switch_ports p WHERE p.switch_id = nd.id) AS port_count
        FROM network_devices nd
    """,
    # One row per printer (printers.py): status and toner from its last poll; IP, MAC and hostname from the device;
    # the switch port from the port map (by the printer's MAC, else the MAC the ARP table has for its IP).
    "v_printers": """
        SELECT name, model, serial, vendor, status, status_detail, state, toner_min_pct, toner_low, toner_out,
               page_count, display, ip, mac, hostname, location,
               (SELECT pm.switch_name FROM port_map pm WHERE pm.mac = x.mac) AS switch_name,
               (SELECT pm.switch_ip FROM port_map pm WHERE pm.mac = x.mac) AS switch_ip,
               (SELECT pm.port FROM port_map pm WHERE pm.mac = x.mac) AS switch_port,
               (SELECT pm.port_alias FROM port_map pm WHERE pm.mac = x.mac) AS port_alias,
               (SELECT pm.vlan FROM port_map pm WHERE pm.mac = x.mac) AS vlan,
               (SELECT s.hostname FROM ip_sightings s WHERE s.mac = x.mac AND s.source LIKE 'dhcp:%' AND s.hostname IS NOT NULL
                 ORDER BY s.last_seen DESC LIMIT 1) AS dhcp_name,
               status_since, last_polled, poll_error, confidence, sources, ident, status_source
        FROM (
          SELECT p.name, p.model, p.serial, nd.vendor, p.status, p.status_detail, p.state, p.toner_min_pct, p.toner_low,
                 p.toner_out, p.page_count, p.display, nd.ip, nd.sysname AS hostname, nd.location, p.status_since,
                 p.updated AS last_polled, nd.poll_error, p.confidence, p.sources, p.ident, p.status_source,
                 COALESCE(nd.mac, (SELECT a.mac FROM arp_entries a WHERE a.ip = nd.ip ORDER BY a.last_seen DESC LIMIT 1)) AS mac
          FROM printers p JOIN network_devices nd ON nd.id = p.device_id
        ) x
    """,
    "v_domain_controllers": """
        SELECT hostname, fqdn, os, os_version, site, is_gc, fsmo_roles, last_seen FROM domain_controllers
    """,
    # One wide row per PC: the "pull this field and that" table.
    "v_devices": """
        SELECT d.hostname, d.fqdn,
               COALESCE(d.os_caption, d.ad_os) AS os, COALESCE(d.os_display_version, AD_DISPLAY_VERSION_) AS os_display_version,
               d.os_build,
               d.manufacturer, d.model, d.serial, d.cpu, d.ram_gb,
               d.ad_enabled, d.ad_last_logon, d.ad_created, d.ad_dn,
               d.current_user, d.connection, d.wifi_ssid, d.wifi_ap, d.wifi_seen, d.wifi_signal, d.wifi_bssid,
               -- straight from logon_events by (hostname, time): grouping every logon per PC is far too slow
               (SELECT l.username FROM logon_events l WHERE l.hostname = d.hostname
                 ORDER BY l.time DESC LIMIT 1) AS last_user,
               (SELECT MAX(l.time) FROM logon_events l WHERE l.hostname = d.hostname) AS last_user_logon,
               -- the last user's name from AD ("Jane Doe"): given name + surname, else the display name
               (SELECT COALESCE(CASE WHEN u.first_name IS NOT NULL AND u.last_name IS NOT NULL
                                     THEN u.first_name || ' ' || u.last_name END, u.display_name, u.first_name, u.last_name)
                  FROM ad_users u WHERE u.username = (SELECT l.username FROM logon_events l WHERE l.hostname = d.hostname
                                                       ORDER BY l.time DESC LIMIT 1)) AS last_user_name,
               d.last_boot, d.pending_updates, d.pending_reboot, d.last_patch_installed,
               (SELECT MIN(k.pct_free) FROM v_disks k WHERE k.hostname = d.hostname) AS min_disk_pct_free,
               (SELECT k.free_gb FROM v_disks k WHERE k.hostname = d.hostname AND k.drive = 'C:') AS c_free_gb,
               (SELECT COUNT(*) FROM software s WHERE s.device_id = d.id) AS software_count,
               COALESCE((SELECT n.mac FROM device_nics n WHERE n.device_id = d.id LIMIT 1),
                        (SELECT s.mac FROM ip_sightings s WHERE s.hostname = d.hostname AND s.source LIKE 'dhcp:%'
                          AND s.mac IS NOT NULL ORDER BY s.last_seen DESC LIMIT 1)) AS mac,
               COALESCE((SELECT n.ip FROM device_nics n WHERE n.device_id = d.id AND n.ip IS NOT NULL LIMIT 1),
                        (SELECT s.ip FROM ip_sightings s WHERE s.hostname = d.hostname AND s.source LIKE 'dhcp:%'
                          ORDER BY s.last_seen DESC LIMIT 1),
                        (SELECT s.ip FROM ip_sightings s WHERE s.hostname = d.hostname AND s.source = 'dns'
                          ORDER BY CASE WHEN s.ip LIKE '%:%' THEN 1 ELSE 0 END, s.last_seen DESC LIMIT 1)) AS ip,
               CASE WHEN EXISTS (SELECT 1 FROM device_nics n WHERE n.device_id = d.id AND n.ip IS NOT NULL) THEN 'inventory'
                    WHEN EXISTS (SELECT 1 FROM ip_sightings s WHERE s.hostname = d.hostname AND s.source LIKE 'dhcp:%') THEN 'DHCP'
                    WHEN EXISTS (SELECT 1 FROM ip_sightings s WHERE s.hostname = d.hostname AND s.source = 'dns') THEN 'DNS'
                    END AS ip_source,
               (SELECT pm.switch_name FROM port_map pm WHERE pm.hostname = d.hostname
                 ORDER BY pm.last_seen DESC LIMIT 1) AS switch_name,
               (SELECT pm.port FROM port_map pm WHERE pm.hostname = d.hostname
                 ORDER BY pm.last_seen DESC LIMIT 1) AS switch_port,
               (SELECT pm.vlan FROM port_map pm WHERE pm.hostname = d.hostname
                 ORDER BY pm.last_seen DESC LIMIT 1) AS vlan,
               (SELECT MAX(pm.last_seen) FROM port_map pm WHERE pm.hostname = d.hostname) AS port_last_seen,
               d.agent_last_report AS inventory_last_collected,
               d.gpu, d.state, d.asset_location, d.purchase_date, d.warranty_end, d.first_seen,
               GREATEST_(COALESCE(d.agent_last_report, '1900-01-01'), COALESCE(d.ad_last_logon, '1900-01-01'),
                   COALESCE((SELECT MAX(pm.last_seen) FROM port_map pm WHERE pm.hostname = d.hostname), '1900-01-01')) AS last_seen,
               (SELECT STRING_AGG_(g.name) FROM device_groups g WHERE g.device_id = d.id) AS groups,
               (SELECT COUNT(*) FROM logon_events l WHERE l.hostname = d.hostname) AS logon_events,
               CASE WHEN d.ad_dn IS NULL THEN NULL ELSE SUBSTR(d.ad_dn, STRPOS_(d.ad_dn, ',') + 1) END AS ou,
               DOMAIN_ AS domain,
               CASE WHEN LOWER(COALESCE(d.os_caption, d.ad_os, '')) LIKE '%server%' THEN 'Server' ELSE 'Workstation' END AS role,
               d.av_name, d.av_enabled, d.av_up_to_date, d.scan_error_kind, d.scan_error, d.scan_error_time,
               d.ad_description, d.ad_location,
               d.online, d.online_checked, d.online_changed, d.online_via, d.last_boot AS uptime,
               CASE WHEN EXISTS (SELECT 1 FROM agents a WHERE a.hostname = d.hostname AND a.status = 'active') THEN 'active'
                    WHEN EXISTS (SELECT 1 FROM agents a WHERE a.hostname = d.hostname AND a.status = 'pending') THEN 'pending'
                    WHEN EXISTS (SELECT 1 FROM deployments x WHERE x.hostname = d.hostname AND x.action = 'agent_install'
                                 AND x.status IN ('sending', 'running')) THEN 'installing'
                    WHEN EXISTS (SELECT 1 FROM deployments x WHERE x.hostname = d.hostname AND x.action = 'agent_install'
                                 AND x.status = 'queued') THEN 'waiting'
                    WHEN (SELECT x.status FROM deployments x WHERE x.hostname = d.hostname AND x.action = 'agent_install'
                          ORDER BY x.created DESC, x.id DESC LIMIT 1) IN ('failed', 'expired') THEN 'failed'
                    WHEN EXISTS (SELECT 1 FROM agents a WHERE a.hostname = d.hostname) THEN 'revoked'
                    ELSE NULL END AS agent_status,
               COALESCE((SELECT a.note FROM agents a WHERE a.hostname = d.hostname AND a.status = 'pending'
                         ORDER BY a.enrolled DESC LIMIT 1),
                        (SELECT x.message FROM deployments x WHERE x.hostname = d.hostname AND x.action = 'agent_install'
                         ORDER BY x.created DESC, x.id DESC LIMIT 1)) AS agent_note,
               (SELECT MAX(a.last_seen) FROM agents a WHERE a.hostname = d.hostname AND a.status <> 'revoked') AS agent_last_seen,
               (SELECT MAX(a.version) FROM agents a WHERE a.hostname = d.hostname AND a.status = 'active') AS agent_version,
               (SELECT MIN(k.free_gb) FROM disks k WHERE k.device_id = d.id) AS min_disk_free_gb,
               (SELECT COUNT(*) FROM physical_disks p WHERE p.device_id = d.id
                  AND (p.health NOT IN ('Healthy', 'OK', '0', '') OR p.predict_failure = TRUE)) AS disks_unhealthy,
               -- Microsoft Intune (intune.py): the managed device linked to this PC, newest sync first
               (SELECT i.compliance FROM intune_devices i WHERE i.device_id = d.id ORDER BY i.last_sync DESC LIMIT 1) AS intune_compliance,
               (SELECT i.last_sync FROM intune_devices i WHERE i.device_id = d.id ORDER BY i.last_sync DESC LIMIT 1) AS intune_last_sync,
               (SELECT i.user_upn FROM intune_devices i WHERE i.device_id = d.id ORDER BY i.last_sync DESC LIMIT 1) AS intune_user,
               (SELECT i.owner_type FROM intune_devices i WHERE i.device_id = d.id ORDER BY i.last_sync DESC LIMIT 1) AS intune_ownership,
               (SELECT i.os_version FROM intune_devices i WHERE i.device_id = d.id ORDER BY i.last_sync DESC LIMIT 1) AS intune_os_version,
               (SELECT i.encrypted FROM intune_devices i WHERE i.device_id = d.id ORDER BY i.last_sync DESC LIMIT 1) AS intune_encrypted
        FROM devices d
    """,
}

VIEWS["v_users"] = """
    SELECT u.username, u.domain, u.display_name, u.first_name, u.last_name, u.email, u.upn, u.title, u.department,
           u.company, u.office, u.phone, u.mobile, u.manager, u.description, u.enabled, u.locked,
           u.password_never_expires, u.password_last_set, u.last_logon, u.bad_pwd_count, u.created, u.changed,
           CASE WHEN u.dn IS NULL THEN NULL ELSE SUBSTR(u.dn, STRPOS_(u.dn, ',') + 1) END AS ou,
           u.logon_script, u.home_directory, u.sid,
           (SELECT l.hostname FROM logon_events l WHERE l.username = u.username AND l.hostname IS NOT NULL
             ORDER BY l.time DESC LIMIT 1) AS last_computer,
           (SELECT MAX(l.time) FROM logon_events l WHERE l.username = u.username AND l.hostname IS NOT NULL) AS last_computer_logon,
           (SELECT COUNT(DISTINCT l.hostname) FROM logon_events l WHERE l.username = u.username) AS computer_count,
           (SELECT STRING_AGG_(g.name) FROM user_groups g WHERE g.user_id = u.id) AS groups
    FROM ad_users u
"""

VIEWS["v_intune_devices"] = """
    SELECT i.name, d.hostname, i.match_method, i.compliance, i.os, i.os_version, i.serial, i.manufacturer, i.model,
           i.user_upn, i.user_name, i.user_email, i.owner_type, i.management_state, i.management_agent, i.enrolled,
           i.last_sync, i.encrypted, i.jailbroken, i.storage_total_gb, i.storage_free_gb, i.ram_gb, i.wifi_mac,
           i.ethernet_mac, i.imei, i.phone, i.category, i.enrollment_profile, i.azure_ad_device_id, i.intune_id,
           (SELECT COUNT(*) FROM intune_apps a WHERE a.intune_device_id = i.id) AS app_count, i.seen AS imported
    FROM intune_devices i LEFT JOIN devices d ON d.id = i.device_id
"""

VIEWS["v_intune_apps"] = """
    SELECT a.name, a.version, a.publisher, a.size_mb, i.name AS device_name, d.hostname, i.os, i.user_upn, i.last_sync
    FROM intune_apps a JOIN intune_devices i ON i.id = a.intune_device_id LEFT JOIN devices d ON d.id = i.device_id
"""

VIEWS["v_physical_disks"] = """
    SELECT d.hostname, p.model, p.serial, p.media, p.size_gb, p.health, p.predict_failure
    FROM physical_disks p JOIN devices d ON d.id = p.device_id
"""

VIEWS["v_audit"] = """
    SELECT time, actor, action, target, result, ip FROM audit_log
"""

VIEWS["v_changes"] = """
    SELECT c.time, d.hostname, c.kind, c.detail FROM change_events c JOIN devices d ON d.id = c.device_id
"""

# PCs that were only read from AD (no WinRM/agent inventory yet) have no DisplayVersion, only AD's
# operatingSystemVersion, e.g. "10.0 (22631)". Map the build number to the release name so reports
# like "Computers by OS and version" aren't blank for them. Builds missing here show AD's string as is.
AD_BUILDS = {
    "10240": "1507", "10586": "1511", "14393": "1607", "15063": "1703", "16299": "1709", "17134": "1803",
    "17763": "1809", "18362": "1903", "18363": "1909", "19041": "2004", "19042": "20H2", "19043": "21H1",
    "19044": "21H2", "19045": "22H2", "20348": "21H2", "22000": "21H2", "22621": "22H2", "22631": "23H2",
    "25398": "23H2", "26100": "24H2", "26200": "25H2",
}
AD_DISPLAY_VERSION = ("CASE " + " ".join(f"WHEN d.ad_os_version LIKE '%({b})%' THEN '{v}'" for b, v in AD_BUILDS.items())
                      + " WHEN d.ad_os_version LIKE '%(%)%' THEN d.ad_os_version END")
# The PC's AD domain: the DC= parts of its distinguished name (CN=PC1,OU=PCs,DC=corp,DC=example,DC=com ->
# corp.example.com), else the DNS suffix of its FQDN (pc1.corp.example.com -> corp.example.com).
DOMAIN = ("CASE WHEN STRPOS_(UPPER(COALESCE(d.ad_dn, '')), 'DC=') > 0 THEN "
          "LOWER(REPLACE(REPLACE(SUBSTR(UPPER(d.ad_dn), STRPOS_(UPPER(d.ad_dn), 'DC=')), ',DC=', '.'), 'DC=', '')) "
          "WHEN STRPOS_(COALESCE(d.fqdn, ''), '.') > 0 THEN LOWER(SUBSTR(d.fqdn, STRPOS_(d.fqdn, '.') + 1)) END")
VIEWS["v_devices"] = VIEWS["v_devices"].replace("AD_DISPLAY_VERSION_", AD_DISPLAY_VERSION).replace("DOMAIN_", DOMAIN)
# Same rule as v_mac_owner, written out as one scalar subquery per column. Not the view itself: a UNION view inside a
# correlated subquery is scanned whole for every MAC. Not COALESCE(a, b) either: a function around the column stops
# SQLite from indexing v_port_map.hostname, and v_devices then rebuilds the port map once per computer.
_OWNER = ("(SELECT {col} FROM ("
          "SELECT d.hostname AS h, 'inventory' AS via, 0 AS o, NULL AS t FROM device_nics n JOIN devices d ON d.id = n.device_id "
          "WHERE n.mac = ms.mac "
          "UNION ALL SELECT d.hostname, 'DHCP', 1, s.last_seen FROM ip_sightings s JOIN devices d ON d.hostname = s.hostname "
          "WHERE s.mac = ms.mac AND s.source LIKE 'dhcp:%') own ORDER BY o, t DESC LIMIT 1)")
MAC_OWNER_HOST, MAC_OWNER_VIA = _OWNER.format(col="h"), _OWNER.format(col="via")
PORT_MAP_LIVE = """
        SELECT mac, switch_name, switch_ip, port, port_alias, vlan, last_seen, first_seen, ip,
               hostname, matched_by,
               CASE WHEN hostname IS NOT NULL THEN 'computer' WHEN mac = neighbor_mac THEN neighbor_kind
                    WHEN mac IN (SELECT pn.mac FROM network_devices pn WHERE pn.kind = 'printer' AND pn.mac IS NOT NULL)
                    THEN 'printer' END AS device_kind,
               CASE WHEN neighbor_kind = 'phone' THEN neighbor END AS phone,
               -- for MACs that are not one of our computers: the DHCP lease's IP and the name the device asked for
               (SELECT s.ip FROM ip_sightings s WHERE s.mac = x.mac AND s.source LIKE 'dhcp:%'
                 ORDER BY s.last_seen DESC LIMIT 1) AS dhcp_ip,
               (SELECT s.hostname FROM ip_sightings s WHERE s.mac = x.mac AND s.source LIKE 'dhcp:%' AND s.hostname IS NOT NULL
                 ORDER BY s.last_seen DESC LIMIT 1) AS dhcp_name
        FROM (
          SELECT ms.mac, nd.sysname AS switch_name, nd.ip AS switch_ip, sp.name AS port,
                 sp.alias AS port_alias, COALESCE(ms.vlan, sp.vlan) AS vlan, ms.last_seen, ms.first_seen,
                 sp.neighbor, sp.neighbor_kind, sp.neighbor_mac,
                 (SELECT a.ip FROM arp_entries a WHERE a.mac = ms.mac ORDER BY a.last_seen DESC LIMIT 1) AS ip,
                 MAC_OWNER_HOST_ AS hostname, MAC_OWNER_VIA_ AS matched_by,
                 ROW_NUMBER() OVER (PARTITION BY ms.mac ORDER BY ms.last_seen DESC, sp.mac_count ASC) AS rn
          FROM mac_sightings ms
          JOIN switch_ports sp ON sp.id = ms.port_id
          JOIN network_devices nd ON nd.id = sp.switch_id
          WHERE sp.is_uplink = FALSE
        ) x WHERE rn = 1
    """.replace("MAC_OWNER_HOST_", MAC_OWNER_HOST).replace("MAC_OWNER_VIA_", MAC_OWNER_VIA)
PORT_MAP_COLS = ["mac", "switch_name", "switch_ip", "port", "port_alias", "vlan", "last_seen", "first_seen", "ip", "hostname",
                 "matched_by", "device_kind", "phone", "dhcp_ip", "dhcp_name"]

VIEW_ORDER = ["v_mac_owner", "v_port_map", "v_user_devices", "v_disks", "v_software", "v_updates", "v_logons",
              "v_switch_ports", "v_network_devices", "v_printers", "v_domain_controllers", "v_devices", "v_changes",
              "v_users", "v_physical_disks", "v_audit", "v_intune_devices", "v_intune_apps"]


def dialect_sql(sql: str, dialect: str) -> str:
    """The views are written once; this fills in the few spots where SQLite and PostgreSQL differ."""
    sql = sql.replace("STALE_CUTOFF_", f"datetime('now', '-{STALE_DAYS} days')" if dialect == "sqlite"
                      else f"(NOW() AT TIME ZONE 'UTC' - INTERVAL '{STALE_DAYS} days')")
    if dialect == "sqlite":
        sql = re.sub(r"STRING_AGG_\(([\w.]+)\)", r"GROUP_CONCAT(\1, ', ')", sql)
        return (sql.replace("= FALSE", "= 0").replace("AS NUMERIC", "AS REAL").replace("GREATEST_(", "MAX(")
                .replace("STRPOS_(", "INSTR(").replace("= TRUE", "= 1"))
    sql = re.sub(r"STRING_AGG_\(([\w.]+)\)", r"STRING_AGG(\1, ', ')", sql)
    return (sql.replace("GREATEST_(", "GREATEST(").replace("STRPOS_(", "STRPOS(")
            .replace("'1900-01-01'", "TIMESTAMP '1900-01-01'"))


# ----------------------------------------------------------------- v_all_devices: the Devices list
# Every device in one list: the computers (all of v_devices), Intune devices that match no computer (mostly phones and
# tablets), Entra ID devices that match no computer and no Intune record, and the printers and other gear on the
# Network tab. Built from v_devices' own column list, so a new v_devices column shows up here too; the other sources
# fill the columns they have and leave the rest blank. device_type uses the same keys as devtype.py.
STALE_DAYS = 90
_MOBILE_TYPE = """CASE
      WHEN LOWER(COALESCE({os}, '')) LIKE '%server%' THEN 'server'
      WHEN LOWER(COALESCE({os}, '')) LIKE 'ipados%' OR LOWER(COALESCE({model}, '')) LIKE '%ipad%' THEN 'tablet'
      WHEN LOWER(COALESCE({os}, '')) LIKE 'ios%' OR LOWER(COALESCE({model}, '')) LIKE '%iphone%' THEN 'phone'
      WHEN LOWER(COALESCE({os}, '')) LIKE 'android%' THEN
           CASE WHEN LOWER(COALESCE({model}, '')) LIKE '%tab%' OR LOWER(COALESCE({model}, '')) LIKE '%pad%' THEN 'tablet' ELSE 'phone' END
      WHEN LOWER(COALESCE({os}, '')) LIKE 'windows%' OR LOWER(COALESCE({os}, '')) LIKE 'mac%'
        OR LOWER(COALESCE({os}, '')) LIKE 'linux%' OR LOWER(COALESCE({os}, '')) LIKE 'chrome%' THEN 'computer'
      ELSE 'other' END"""
_JOIN = "CASE {t} WHEN 'AzureAd' THEN 'Entra joined' WHEN 'ServerAd' THEN 'Hybrid joined' WHEN 'Workplace' THEN 'Registered' ELSE {t} END"
ALL_DEVICE_EXTRA = ["device_type", "source", "source_ref", "entra_join", "entra_last_sign_in", "stale"]
_ALL_SOURCES = {
    "intune": ("intune_devices i", "i.device_id IS NULL", {
        "hostname": "COALESCE(i.name, i.serial, i.intune_id)", "os": "i.os", "os_display_version": "i.os_version",
        "manufacturer": "i.manufacturer", "model": "i.model", "serial": "i.serial", "ram_gb": "i.ram_gb",
        "last_user": "(SELECT u.username FROM ad_users u WHERE LOWER(u.upn) = LOWER(i.user_upn) LIMIT 1)",
        "last_user_name": "i.user_name", "mac": "COALESCE(i.wifi_mac, i.ethernet_mac)", "last_seen": "i.last_sync",
        "first_seen": "i.enrolled", "intune_compliance": "i.compliance", "intune_last_sync": "i.last_sync",
        "intune_user": "i.user_upn", "intune_ownership": "i.owner_type", "intune_os_version": "i.os_version",
        "intune_encrypted": "i.encrypted",
        "device_type": _MOBILE_TYPE.format(os="i.os", model="i.model"), "source": "'intune'", "source_ref": "i.intune_id",
        "entra_join": "(SELECT " + _JOIN.format(t="e.trust_type") + " FROM entra_devices e WHERE e.entra_device_id = i.azure_ad_device_id LIMIT 1)",
        "entra_last_sign_in": "(SELECT MAX(e.last_sign_in) FROM entra_devices e WHERE e.entra_device_id = i.azure_ad_device_id)",
        "stale": "CASE WHEN i.last_sync IS NULL OR i.last_sync < STALE_CUTOFF_ THEN 'Yes' ELSE 'No' END"}),
    "entra": ("entra_devices e", "e.device_id IS NULL AND NOT EXISTS (SELECT 1 FROM intune_devices i "
              "WHERE i.azure_ad_device_id IS NOT NULL AND LOWER(i.azure_ad_device_id) = LOWER(e.entra_device_id))", {
        "hostname": "COALESCE(e.name, e.entra_device_id)", "os": "e.os", "os_display_version": "e.os_version",
        "manufacturer": "e.manufacturer", "model": "e.model", "last_seen": "e.last_sign_in", "first_seen": "e.registered",
        "device_type": "CASE WHEN e.profile_type = 'Printer' THEN 'printer' ELSE "
                       + _MOBILE_TYPE.format(os="e.os", model="e.model") + " END",
        "source": "'entra'", "source_ref": "e.object_id", "entra_join": _JOIN.format(t="e.trust_type"),
        "entra_last_sign_in": "e.last_sign_in",
        "stale": "CASE WHEN e.last_sign_in IS NULL OR e.last_sign_in < STALE_CUTOFF_ THEN 'Yes' ELSE 'No' END"}),
    "network": ("network_devices nd LEFT JOIN printers p ON p.device_id = nd.id", "1 = 1", {
        "hostname": "COALESCE(p.name, nd.sysname, nd.ip)", "ip": "nd.ip", "ip_source": "'scan'",
        "mac": "COALESCE(nd.mac, (SELECT a.mac FROM arp_entries a WHERE a.ip = nd.ip ORDER BY a.last_seen DESC LIMIT 1))",
        "manufacturer": "nd.vendor", "model": "p.model", "serial": "p.serial", "last_seen": "nd.last_polled",
        "asset_location": "nd.location",
        "device_type": "CASE WHEN nd.kind = 'printer' THEN 'printer' ELSE 'network' END", "source": "'network'",
        "source_ref": "nd.ip", "stale": "'No'"}),
    # every other MAC on the network (macdevices.py): maker from the IEEE registry, likely type; not our computers,
    # not network devices / printers (listed above) and not Intune / Entra devices with that MAC
    "mac": ("mac_devices md", "(md.matched_computer IS NULL OR md.matched_computer = FALSE) "
            "AND NOT EXISTS (SELECT 1 FROM network_devices nd WHERE nd.mac = md.mac OR nd.ip = md.ip) "
            "AND NOT EXISTS (SELECT 1 FROM intune_devices i WHERE i.wifi_mac = md.mac OR i.ethernet_mac = md.mac)", {
        "hostname": "COALESCE(md.hostname, md.ip, md.mac)", "ip": "md.ip", "ip_source": "'mac'", "mac": "md.mac",
        "manufacturer": "md.maker", "last_seen": "md.last_seen", "first_seen": "md.first_seen",
        "device_type": "COALESCE(md.device_type, 'other')", "source": "'mac'", "source_ref": "md.mac",
        "stale": "CASE WHEN md.last_seen IS NULL OR md.last_seen < STALE_CUTOFF_ THEN 'Yes' ELSE 'No' END"}),
}


def all_devices_sql(device_cols: list[str], only: list[str] | None = None) -> str:
    """The UNION behind v_all_devices. device_cols = v_devices' columns. With only, just those output columns: PostgreSQL
    computes every column of every UNION ALL branch for every row, even ones the outer query never reads, so the Devices
    list builds this with the few columns it needs (see all_devices_query) instead of reading the whole view."""
    computer = {"device_type": "CASE WHEN v.role = 'Server' THEN 'server' ELSE 'computer' END", "source": "'computer'",
                "source_ref": "v.hostname",
                "entra_join": "(SELECT " + _JOIN.format(t="e.trust_type") + " FROM entra_devices e JOIN devices d2 ON d2.id = e.device_id "
                              "WHERE d2.hostname = v.hostname ORDER BY e.last_sign_in DESC LIMIT 1)",
                "entra_last_sign_in": "(SELECT MAX(e.last_sign_in) FROM entra_devices e JOIN devices d2 ON d2.id = e.device_id "
                                      "WHERE d2.hostname = v.hostname)",
                "stale": "'No'"}
    cols = [c for c in device_cols + ALL_DEVICE_EXTRA if only is None or c in only]
    parts = ["SELECT " + ", ".join(f"v.{c}" if c in device_cols else f"{computer[c]} AS {c}" for c in cols) + " FROM v_devices v"]
    for frm, where, src in _ALL_SOURCES.values():
        parts.append("SELECT " + ", ".join(f"{src.get(c, 'NULL')} AS {c}" for c in cols) + f" FROM {frm} WHERE {where}")
    return "\n    UNION ALL\n    ".join(parts)


_device_cols: list[str] = []


def device_cols(db: Session) -> list[str]:
    if not _device_cols:
        _device_cols.extend(db.execute(text("SELECT * FROM v_devices WHERE 1 = 0")).keys())
    return _device_cols


def all_devices_query(db: Session, only: list[str]) -> str:
    """A FROM-able subquery of v_all_devices with only these columns, in this database's SQL dialect."""
    return "(" + dialect_sql(all_devices_sql(device_cols(db), only), db.get_bind().dialect.name) + ") ad"


def create_views(db: Session) -> None:
    dialect = db.get_bind().dialect.name
    db.execute(text("DROP VIEW IF EXISTS v_all_devices" + (" CASCADE" if dialect == "postgresql" else "")))
    for name in reversed(VIEW_ORDER):
        db.execute(text(f"DROP VIEW IF EXISTS {name}" + (" CASCADE" if dialect == "postgresql" else "")))
    for name in VIEW_ORDER:
        db.execute(text(f"CREATE VIEW {name} AS {dialect_sql(VIEWS[name], dialect)}"))
    _device_cols.clear()
    db.execute(text(f"CREATE VIEW v_all_devices AS {dialect_sql(all_devices_sql(device_cols(db)), dialect)}"))
    db.commit()
    from . import portmap
    portmap.refresh(db)


_LOCAL_SQL = "('', '-', '127.0.0.1', '::1')"
NAMED_WINDOW = timedelta(hours=8)     # another event from the same IP this close in time names the PC
LEASE_SLACK = timedelta(days=8)       # Windows DHCP's default lease: a binding holds this long after its last renewal
RECHECK_DAYS = timedelta(days=14)     # unmatched DC logons this recent are tried again on every pass


def _as_dt(v):
    """text() queries on SQLite give DATETIME columns back as strings."""
    return datetime.fromisoformat(v) if isinstance(v, str) else v


def _intervals(sightings: list[tuple]) -> list[tuple[datetime, datetime, str]]:
    """DHCP sightings of one IP -> non-overlapping (start, end, host): each binding holds from its first grant
    until the next PC got the address, or its lease ran out."""
    rows = sorted(sightings, key=lambda r: r[1])
    out = []
    for i, (host, first, last, expires) in enumerate(rows):
        end = max(expires, last) if expires else last + LEASE_SLACK
        nxt = next((r[1] for r in rows[i + 1:] if r[0] != host), None)
        if nxt is not None:
            end = min(end, nxt)
        start = first - (LEASE_SLACK if i == 0 else timedelta(0))   # renewals in the log can start mid-lease
        out.append((start, end, host))
    return out


def _match_in_python(db: Session, open_: str, params: dict | None = None, batch: int = 20000) -> int:
    """DHCP binding at the time of the event, then another event from that IP close in time that named the PC
    (NTLM 4624/4776 carry WorkstationName; Kerberos 4768 only an IP). Works through the events in batches by id, so
    a large backlog of unmatched events doesn't have to fit in memory at once."""
    by_mac = dict(db.execute(text("SELECT n.mac, d.hostname FROM device_nics n JOIN devices d ON d.id = n.device_id")).all())
    dcs = {r[0] for r in db.execute(text("SELECT hostname FROM domain_controllers"))}
    n, after = 0, 0
    while True:
        rows = db.execute(text(f"SELECT id, ip, time FROM logon_events WHERE {open_} AND id > :after ORDER BY id LIMIT {batch}"),
                          {**(params or {}), "after": after}).all()
        if not rows:
            return n
        after = rows[-1][0]
        n += _match_batch(db, rows, by_mac, dcs)
        if len(rows) < batch:
            return n


def _match_batch(db: Session, rows: list, by_mac: dict, dcs: set) -> int:
    ips = sorted({r[1] for r in rows})
    times = [_as_dt(r[2]) for r in rows]
    lo, hi = min(times) - NAMED_WINDOW, max(times) + NAMED_WINDOW
    dhcp: dict[str, list] = {}
    named: dict[str, list] = {}
    for k in range(0, len(ips), 500):
        chunk = ips[k:k + 500]
        params = {f"i{n}": ip for n, ip in enumerate(chunk)}
        inl = ", ".join(f":i{n}" for n in range(len(chunk)))
        for ip, host, mac, first, last, exp in db.execute(text(
                f"SELECT ip, hostname, mac, first_seen, last_seen, expires FROM ip_sightings "
                f"WHERE source LIKE 'dhcp:%' AND ip IN ({inl})"), params):
            host = by_mac.get(mac) or host        # the PC that owns that MAC beats the name the client sent
            if host:
                dhcp.setdefault(ip, []).append((host, _as_dt(first), _as_dt(last), _as_dt(exp)))
        for ip, host, t in db.execute(text(
                f"SELECT ip, hostname, time FROM logon_events WHERE host_via = 'event' AND hostname IS NOT NULL "
                f"AND source LIKE 'dc:%' AND ip IN ({inl}) AND time BETWEEN :lo AND :hi"), {**params, "lo": lo, "hi": hi}):
            if host:
                named.setdefault(ip, []).append((_as_dt(t), host))
    win = {ip: _intervals(v) for ip, v in dhcp.items()}
    upd = []
    for rid, ip, t in rows:
        t = _as_dt(t)
        host = via = None
        for a, b, h in win.get(ip, ()):
            if a <= t <= b:
                host, via = h, "dhcp"
        if host is None and ip in named:
            near = [(abs(nt - t), h) for nt, h in named[ip] if h not in dcs]
            near = [x for x in near if x[0] <= NAMED_WINDOW]
            if near:
                host, via = min(near)[1], "named"
        if host:
            upd.append({"id": rid, "h": host[:64], "v": via})
    if upd:
        db.execute(text("UPDATE logon_events SET hostname = :h, host_via = :v WHERE id = :id"), upd)
    return len(upd)


def resolve_logon_hosts(db: Session, dns: bool = True, dns_budget_s: float = 30.0) -> int:
    """Fill in the computer for DC logon events, which mostly carry only the client IP.

    Tries, in order: the PC that held that IP in DHCP at the time of the event; a PC that another event from the
    same IP named within 8 hours (NTLM logons carry WorkstationName); a PC whose NIC has that IP today; a PC whose
    MAC the routers' ARP tables give for that IP; a PC whose DNS A/AAAA record is that IP; reverse DNS (PTR).
    The NIC/ARP/DNS steps use today's addresses, so they can be wrong for old events after a DHCP move."""
    from .db import get_setting, set_setting, utcnow
    n = 0
    if not get_setting(db, "migr:logon_client_v1"):
        # Before 0.22, network logons kept the DC's own name from WorkstationName as the computer.
        db.execute(text(f"""
            UPDATE logon_events SET hostname = NULL
            WHERE source LIKE 'dc:%' AND hostname IS NOT NULL AND ip IS NOT NULL AND ip NOT IN {_LOCAL_SQL}
              AND (UPPER(source) = 'DC:' || UPPER(hostname) OR UPPER(source) LIKE 'DC:' || UPPER(hostname) || '.%')
        """))
        set_setting(db, "migr:logon_client_v1", "1")
        db.commit()
    if not get_setting(db, "migr:logon_client_v2"):
        # Before 0.28 the computer of a Kerberos (4768) logon was guessed from today's IPs only, and nothing recorded
        # how. Guess again now that DHCP history and named events can say who had the address at the time.
        db.execute(text("UPDATE logon_events SET hostname = NULL WHERE source LIKE 'dc:%' AND logon_type = 0 "
                        "AND host_via IS NULL"))
        db.execute(text("UPDATE logon_events SET host_via = 'event' WHERE host_via IS NULL AND hostname IS NOT NULL"))
        set_setting(db, "migr:logon_client_v2", "1")
        db.commit()
    # Only events stored since the last pass, and the last two weeks again (DHCP history and named events for those
    # can still arrive). Older events that matched nothing then won't match now, and rescanning them on every DC logon
    # import kept the whole unmatched backlog in memory.
    mark = int(get_setting(db, "logon_match:last_id") or 0)
    top = db.execute(text("SELECT MAX(id) FROM logon_events")).scalar() or 0
    p = {"mark": mark, "since": utcnow() - RECHECK_DAYS}
    open_ = f"hostname IS NULL AND ip IS NOT NULL AND ip NOT IN {_LOCAL_SQL} AND (id > :mark OR time >= :since)"
    n += _match_in_python(db, open_, p)
    n += db.execute(text(f"""
        UPDATE logon_events SET host_via = 'nic', hostname = (
          SELECT d.hostname FROM device_nics n JOIN devices d ON d.id = n.device_id
          WHERE n.ip = logon_events.ip LIMIT 1)
        WHERE {open_} AND EXISTS (SELECT 1 FROM device_nics n WHERE n.ip = logon_events.ip)
    """), p).rowcount or 0
    arp = """FROM arp_entries a JOIN device_nics n ON n.mac = a.mac JOIN devices d ON d.id = n.device_id
             WHERE a.ip = logon_events.ip"""
    n += db.execute(text(f"""
        UPDATE logon_events SET host_via = 'arp', hostname = (SELECT d.hostname {arp} ORDER BY a.last_seen DESC LIMIT 1)
        WHERE {open_} AND EXISTS (SELECT 1 {arp})
    """), p).rowcount or 0
    fwd = "FROM ip_sightings s WHERE s.source = 'dns' AND s.ip = logon_events.ip AND s.hostname IS NOT NULL"
    n += db.execute(text(f"""
        UPDATE logon_events SET host_via = 'dns', hostname = (SELECT s.hostname {fwd} ORDER BY s.last_seen DESC LIMIT 1)
        WHERE {open_} AND EXISTS (SELECT 1 {fwd})
    """), p).rowcount or 0
    set_setting(db, "logon_match:last_id", str(top))
    db.commit()
    if dns:
        since = utcnow() - timedelta(days=30)
        ips = [r[0] for r in db.execute(text(f"SELECT DISTINCT ip FROM logon_events WHERE {open_} AND time >= :s"),
                                        {**p, "s": since}).all()][:1000]
        for ip, name in reverse_dns(ips, dns_budget_s).items():
            n += db.execute(text(f"UPDATE logon_events SET hostname = :h, host_via = 'ptr' WHERE {open_} AND ip = :ip"),
                            {**p, "h": name, "ip": ip}).rowcount or 0
        db.commit()
    return n


_GENERIC_PTR = re.compile(r"^(ip|host|dhcp|client|pool|dyn|static)?[-_]?\d{1,3}([-_.]\d{1,3}){3}\b", re.I)


def reverse_dns(ips: list[str], budget_s: float = 20.0) -> dict[str, str]:
    """PTR lookups in parallel, giving up on whatever hasn't answered within budget_s."""
    import socket
    from concurrent.futures import ThreadPoolExecutor, wait
    from .db import norm_host
    if not ips:
        return {}
    ex = ThreadPoolExecutor(max_workers=32)
    futs = {ex.submit(socket.gethostbyaddr, ip): ip for ip in ips}
    done, _ = wait(futs, timeout=budget_s)
    ex.shutdown(wait=False, cancel_futures=True)
    out = {}
    for f in done:
        try:
            full = f.result()[0]
        except Exception:
            continue
        name = norm_host(full)
        # skip "10-1-2-3"/"ip-10-1-2-3"-style generic PTRs, but keep real names that start with a digit (2FL-PC01)
        if name and not _GENERIC_PTR.match(full):
            out[futs[f]] = name[:64]
    return out


def track_port_moves(db: Session) -> int:
    """Record a history entry when a PC shows up on a different switch port than last time."""
    from .db import ChangeEvent, Device
    from . import portmap
    portmap.refresh(db)
    rows = db.execute(text("""
        SELECT d.id, d.last_switch_port, pm.switch_name || ' ' || pm.port AS now_port
        FROM devices d JOIN v_port_map pm ON pm.hostname = d.hostname
    """)).all()
    moved = 0
    for dev_id, old, new in rows:
        if old != new:
            if old:
                db.add(ChangeEvent(device_id=dev_id, kind="moved", detail=f"Switch port: {old} -> {new}"))
                moved += 1
            db.get(Device, dev_id).last_switch_port = new
    db.commit()
    return moved
