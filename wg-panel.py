#!/usr/bin/env python3
from flask import Flask, render_template_string, request, redirect, url_for, send_file, session
import subprocess
import os
import re
import time
import io
import json
import ipaddress
import tempfile
import threading
import signal
import logging
import secrets
import qrcode
import base64
import sys
import fcntl
from contextlib import contextmanager
from datetime import datetime, date

app = Flask(__name__)
def session_key():
    path = '/etc/wireguard/.panel_session_key'
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f: f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    with open(path) as f: return f.read().strip()

app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

@app.context_processor
def csrf_context():
    if 'csrf' not in session: session['csrf'] = secrets.token_hex(32)
    return {'csrf_token': session['csrf']}

@app.before_request
def check_csrf():
    if request.method == 'POST':
        expected = session.get('csrf', '')
        supplied = (
            request.headers.get('X-CSRF-Token')
            or request.headers.get('X-CSRFToken')
            or request.form.get('csrf_token', '')
            or ((request.get_json(silent=True) or {}).get('csrf_token', '') if request.is_json else '')
        )
        supplied = str(supplied).strip()
        if not expected or not secrets.compare_digest(expected.encode(), supplied.encode()):
            return 'Invalid or expired form token; reload the page.', 400


WG_CONF        = "/etc/wireguard/wg0.conf"
CLIENTS_DIR    = "/home/pardeew/wireguard-clients"
SERVER_PUB_FILE= "/etc/wireguard/server_public.key"
SERVER_ENDPOINT= "vpn.avicenna.ac.ir:51820"
VPN_NETWORK    = "10.10.0"
CREDS_FILE     = "/etc/wireguard/.panel_creds"
EXPIRY_FILE    = "/etc/wireguard/.expiry.json"
RANGES_FILE    = "/etc/wireguard/.ranges.json"
DEFAULT_RANGES = ["172.21.0.0/24"]

# ─────────────────────────────────────────
# Core helpers
# ─────────────────────────────────────────

def get_server_pubkey():
    try:
        with open(SERVER_PUB_FILE) as f: return f.read().strip()
    except: return ""

def get_creds():
    if os.path.exists(CREDS_FILE):
        with open(CREDS_FILE) as f:
            lines = f.read().strip().split('\n')
            if len(lines) >= 2: return lines[0], lines[1]
    raise RuntimeError("Management credentials missing or invalid")

def atomic_write(path, text, mode=0o600):
    directory = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(prefix='.wg-panel-', dir=directory)
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), mode)
            if os.path.exists(path):
                st = os.stat(path)
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(temp): os.unlink(temp)


def load_expiry():
    try:
        with open(EXPIRY_FILE) as f: data = json.load(f)
    except FileNotFoundError: return {}
    if not isinstance(data, dict): raise ValueError('Invalid expiry file')
    return data


def save_expiry(data):
    atomic_write(EXPIRY_FILE, json.dumps(data, indent=2))


def parse_ranges(raw):
    if len(raw) > 16000: raise ValueError('Too many rules')
    result = []
    for line in raw.splitlines():
        line = line.strip()
        if not line: continue
        dest, sep, ports = line.partition(':')
        net = ipaddress.IPv4Network(dest.strip(), strict=True)
        ports = ports.strip() if sep else '0'
        if ports == '0':
            value = f'{net}:0'
        else:
            tokens = []
            for token in ports.split(','):
                m = re.fullmatch(r'([0-9]{1,5})(?:-([0-9]{1,5}))?(?:/(tcp|udp))?', token.strip().lower())
                if not m: raise ValueError('Invalid port: ' + token)
                lo, hi = int(m[1]), int(m[2] or m[1])
                if not 1 <= lo <= hi <= 65535: raise ValueError('Invalid port range')
                tokens.append(str(lo) + (f'-{hi}' if hi != lo else '') + (f'/{m[3]}' if m[3] else ''))
            value = f'{net}:' + ','.join(dict.fromkeys(tokens))
        if value not in result: result.append(value)
    if not result: raise ValueError('At least one rule is required')
    return result

def route_ranges(ranges):
    return ', '.join(dict.fromkeys([r.split(':')[0] for r in parse_ranges('\n'.join(ranges))] + ['10.10.0.0/24']))

def load_ranges():
    try:
        with open(RANGES_FILE) as f: data = json.load(f)
    except FileNotFoundError: return {}
    if not isinstance(data, dict): raise ValueError('Invalid ranges file')
    if any(not isinstance(v, list) or not all(isinstance(x, str) for x in v) for v in data.values()):
        raise ValueError('Invalid ranges record')
    return {name: parse_ranges('\n'.join(rules)) for name, rules in data.items()}


def save_ranges(data):
    atomic_write(RANGES_FILE, json.dumps(data, indent=2))


FW_LOCK = threading.RLock()
LOCK_STATE = threading.local()

@contextmanager
def config_lock():
    # Serialize both web requests and the external cron/boot helper.
    with FW_LOCK:
        if getattr(LOCK_STATE, 'depth', 0):
            yield
            return
        fd = os.open(os.path.join(os.path.dirname(WG_CONF), '.panel-config.lock'), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            LOCK_STATE.depth = 1
            yield
        finally:
            LOCK_STATE.depth = 0
            os.close(fd)


def read_config():
    with open(WG_CONF) as f: return f.read()


def split_peers(content):
    parts = re.split(r'(?m)(?=^(?:#[ \t]*)?\[Peer\][ \t]*$)', content)
    header, blocks = parts[0], parts[1:]
    peers = []
    seen_names, seen_ips, seen_keys = set(), set(), set()
    for block in blocks:
        name_m = re.search(r'(?m)^#[ \t]*(?:(DISABLED):[ \t]*)?([a-zA-Z0-9_-]+)[ \t]*$', block)
        ip_m = re.search(r'(?m)^#?[ \t]*AllowedIPs[ \t]*=[ \t]*([\d.]+)/32[ \t]*$', block)
        pub_m = re.search(r'(?m)^#?[ \t]*PublicKey[ \t]*=[ \t]*([A-Za-z0-9+/]{43}=)[ \t]*$', block)
        if not (name_m and ip_m and pub_m): raise ValueError('Unrecognized peer format; refusing to change configuration')
        name, ip, pub = name_m[2], str(ipaddress.IPv4Address(ip_m[1])), pub_m[1]
        if ipaddress.IPv4Address(ip) not in ipaddress.IPv4Network(VPN_NETWORK + '.0/24') or ip.split('.')[-1] in ('0','1','255'):
            raise ValueError('Peer outside expected VPN subnet')
        if name in seen_names or ip in seen_ips or pub in seen_keys: raise ValueError('Duplicate peer identity')
        seen_names.add(name); seen_ips.add(ip); seen_keys.add(pub)
        disabled = bool(name_m[1]) or block.startswith('#')
        peers.append({'name':name,'ip':ip,'pubkey':pub,'disabled':disabled,'block':block})
    return header, peers


def toggle_block(peer, disabled):
    # All directives in a disabled peer must be comments, including its section header.
    # Preserve the old name/comment convention so the UI can still display disabled users.
    block = peer['block']
    name = peer['name']
    block = re.sub(r'(?m)^#?[ \t]*\[Peer\][ \t]*$', '#[Peer]' if disabled else '[Peer]', block, count=1)
    block = re.sub(r'(?m)^#[ \t]*(?:DISABLED:[ \t]*)?' + re.escape(name) + r'[ \t]*$',
                   '# DISABLED: ' + name if disabled else '# ' + name, block, count=1)
    block = re.sub(r'(?m)^#?[ \t]*((?:PublicKey|AllowedIPs|PresharedKey|Endpoint|PersistentKeepalive)[ \t]*=.*)$',
                   lambda m: ('#' if disabled else '') + m[1], block)
    return block


def normalized_config(content):
    header, peers = split_peers(content)
    return header + ''.join(toggle_block(p, True) if p['disabled'] else p['block'] for p in peers)


def firewall_payload(ranges_data=None, content=None, expiry_data=None, include_hooks=False):
    if ranges_data is None: ranges_data = load_ranges()
    if content is None: content = read_config()
    if expiry_data is None: expiry_data = load_expiry()
    _, peers = split_peers(content)
    lines = ['*filter', ':WG_PANEL_FWD - [0:0]', '-F WG_PANEL_FWD']
    for peer in peers:
        name, ip = peer['name'], peer['ip']
        if peer['disabled'] or expiry_status(expiry_data.get(name))[0] == 'expired': continue
        for rule in parse_ranges('\n'.join(ranges_data.get(name, DEFAULT_RANGES))):
            dest, ports = rule.split(':')
            base = f'-A WG_PANEL_FWD -s {ip}/32 -d {dest}'
            if ports == '0': lines.append(base + ' -j ACCEPT'); continue
            for token in ports.split(','):
                port, _, proto = token.partition('/')
                for protocol in ([proto] if proto else ['tcp','udp']):
                    lines.append(base + f' -p {protocol} --dport {port.replace("-", ":")} -j ACCEPT')
    lines.append('-A WG_PANEL_FWD -j DROP')
    if include_hooks:
        for chain in ('FORWARD', 'INPUT'):
            jump = f'-A {chain} -i wg0 -j WG_PANEL_FWD'
            existing = subprocess.run(['iptables','-w','-S',chain], capture_output=True, text=True, check=True).stdout.splitlines()
            # Reinsert exact managed jump at top inside the same filter transaction.
            for row in existing:
                if row == jump: lines.append(jump.replace('-A ', '-D ', 1))
            lines.append(f'-I {chain} 1 -i wg0 -j WG_PANEL_FWD')
    lines.append('COMMIT')
    if include_hooks:
        nat_rule = '-A POSTROUTING -s 10.10.0.0/24 -j MASQUERADE'
        existing = subprocess.run(['iptables','-w','-t','nat','-S','POSTROUTING'], capture_output=True, text=True, check=True).stdout.splitlines()
        if nat_rule not in existing:
            lines.extend(['*nat', nat_rule, 'COMMIT'])
    return '\n'.join(lines) + '\n'


def apply_iptables_rules(ranges_data=None, content=None, expiry_data=None, test_only=False):
    with config_lock():
        payload = firewall_payload(ranges_data, content, expiry_data, include_hooks=True)
        cmd = ['iptables-restore','-w','--noflush']
        subprocess.run(cmd + ['--test'], input=payload, text=True, check=True)
        if not test_only:
            subprocess.run(cmd, input=payload, text=True, check=True)


def sync_peers():
    stripped = subprocess.run(['wg-quick','strip',WG_CONF], capture_output=True, text=True, check=True).stdout
    subprocess.run(['wg','syncconf','wg0','/dev/stdin'], input=stripped, text=True, check=True)


def commit_config(content, ranges_data=None, expiry_data=None, sync=False):
    # Called under config_lock. Validate first, then replace files and policy; restore on error.
    old_conf = read_config()
    old_ranges, old_expiry = load_ranges(), load_expiry()
    new_conf = normalized_config(content)
    new_ranges = old_ranges if ranges_data is None else ranges_data
    new_expiry = old_expiry if expiry_data is None else expiry_data
    apply_iptables_rules(new_ranges, new_conf, new_expiry, test_only=True)
    if sync: get_wg_stats()
    try:
        if new_conf != old_conf: atomic_write(WG_CONF, new_conf)
        if ranges_data is not None: save_ranges(new_ranges)
        if expiry_data is not None: save_expiry(new_expiry)
        apply_iptables_rules(new_ranges, new_conf, new_expiry)
        if sync: sync_peers()
    except Exception:
        atomic_write(WG_CONF, old_conf)
        if ranges_data is not None: save_ranges(old_ranges)
        if expiry_data is not None: save_expiry(old_expiry)
        apply_iptables_rules(old_ranges, old_conf, old_expiry)
        if sync: sync_peers()
        raise
    finally:
        if sync: get_wg_stats()


def expiry_status(exp_str):
    if not exp_str: return 'none', None
    try:
        exp = datetime.strptime(exp_str, '%Y-%m-%d').date()
        diff = (exp - date.today()).days
        if diff < 0:  return 'expired', diff
        if diff <= 7: return 'soon', diff
        return 'ok', diff
    except: return 'none', None

STATS_FILE = '/etc/wireguard/.peer-stats.json'
STATS_INTERVAL = 30
STATS_LOCK = threading.RLock()
STATS_LOG = logging.getLogger('wg-panel.stats')

@contextmanager
def stats_file_lock():
    fd = os.open(STATS_FILE + '.lock', os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally: os.close(fd)


def stats_generation():
    with open('/proc/sys/kernel/random/boot_id') as f:
        boot = f.read().strip()
    with open('/sys/class/net/wg0/ifindex') as f:
        index = f.read().strip()
    return boot + ':' + index


def read_live_stats():
    generation = stats_generation()
    def read(field, columns):
        output = subprocess.run(['wg', 'show', 'wg0', field],
                                capture_output=True, text=True, check=True, timeout=5).stdout
        result = {}
        for line in output.splitlines():
            parts = line.split()
            if len(parts) != columns + 1 or parts[0] in result:
                raise ValueError('Invalid WireGuard statistics')
            values = [int(x) for x in parts[1:]]
            if min(values) < 0: raise ValueError('Negative WireGuard counter')
            result[parts[0]] = values
        return result
    transfers = read('transfer', 2)
    handshakes = read('latest-handshakes', 1)
    if transfers.keys() != handshakes.keys() or generation != stats_generation():
        raise RuntimeError('WireGuard changed during sampling')
    return generation, {key: {'rx': values[0], 'tx': values[1],
                             'handshake': handshakes[key][0]}
                        for key, values in transfers.items()}


def merge_stats(state, live, generation):
    # Cumulative history, keyed by public key rather than reusable username/IP.
    peers = {key: dict(value) for key, value in state.get('peers', {}).items()}
    for key, record in peers.items():
        if key not in live: record['present'] = False
    for key, sample in live.items():
        old = peers.get(key, {})
        same = old.get('present', False) and old.get('generation') == generation
        reset = not same or any(sample[d] < old.get('raw_'+d, 0) for d in ('rx','tx'))
        record = {'generation': generation, 'present': True,
                  'handshake': max(old.get('handshake', 0), sample['handshake'])}
        for d in ('rx','tx'):
            record['raw_'+d] = sample[d]
            record[d] = old.get(d, 0) + (sample[d] if reset else sample[d] - old['raw_'+d])
        peers[key] = record
    return {'version': 1, 'peers': peers}


def load_stats():
    try:
        with open(STATS_FILE) as f: state = json.load(f)
    except FileNotFoundError:
        return {'version': 1, 'peers': {}}
    if state.get('version') != 1 or not isinstance(state.get('peers'), dict):
        raise ValueError('Invalid statistics file; refusing to overwrite')
    for record in state['peers'].values():
        if not isinstance(record, dict) or any(type(record.get(k)) is not int or record[k] < 0
              for k in ('rx','tx','raw_rx','raw_tx','handshake')):
            raise ValueError('Invalid statistics record; refusing to overwrite')
    return state


def save_stats(state):
    directory = os.path.dirname(STATS_FILE)
    fd, path = tempfile.mkstemp(prefix='.peer-stats-', dir=directory)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(state, f, separators=(',', ':'))
            f.flush()
            os.fsync(f.fileno())
        os.replace(path, STATS_FILE)
        dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(dirfd)
        finally: os.close(dirfd)
    finally:
        if os.path.exists(path): os.unlink(path)


def get_wg_stats(strict=False):
    with STATS_LOCK, stats_file_lock():
        state = None
        live = {}
        try:
            state = load_stats()
            generation, live = read_live_stats()
            updated = merge_stats(state, live, generation)
            if updated != state or not os.path.exists(STATS_FILE): save_stats(updated)
            state = updated
        except Exception as exc:
            STATS_LOG.error('Statistics snapshot failed: %s', type(exc).__name__)
            if strict: raise
            # Never replace historical data with an empty/failed sample.
        result = {}
        for key, record in (state or {}).get('peers', {}).items():
            result[key] = {'rx': record['rx'], 'tx': record['tx'],
                           'handshake': record['handshake'], 'live_handshake': 0}
        for key, sample in live.items():
            if key not in result: result[key] = dict(sample)
            result[key]['live_handshake'] = sample['handshake']
        return result


def expire_peers():
    with config_lock():
        content = read_config()
        header, peers = split_peers(content)
        expiry = load_expiry()
        expired = [p for p in peers if not p['disabled'] and expiry_status(expiry.get(p['name']))[0] == 'expired']
        if not expired: return 0
        names = {p['name'] for p in expired}
        new = header + ''.join(toggle_block(p, True) if p['name'] in names else p['block'] for p in peers)
        commit_config(new, sync=True)
        STATS_LOG.info('Expired peers disabled: %d', len(expired))
        return len(expired)


def stats_worker():
    while True:
        try:
            expire_peers()
            get_wg_stats()
        except Exception as exc:
            STATS_LOG.error('Background maintenance failed: %s', type(exc).__name__)
        time.sleep(STATS_INTERVAL)


def stats_shutdown(signum, frame):
    get_wg_stats()
    raise SystemExit(0)

def format_bytes(b):
    if b == 0:         return "—"
    if b < 1024:       return f"{b} B"
    if b < 1048576:    return f"{b/1024:.1f} KB"
    if b < 1073741824: return f"{b/1048576:.1f} MB"
    return f"{b/1073741824:.2f} GB"

def format_handshake(ts):
    if not ts or ts == 0: return "هرگز"
    diff = int(time.time()) - ts
    if diff < 60:    return f"{diff} ثانیه پیش"
    if diff < 3600:  return f"{diff//60} دقیقه پیش"
    if diff < 86400: return f"{diff//3600} ساعت پیش"
    return f"{diff//86400} روز پیش"

def get_clients():
    clients = []
    stats = get_wg_stats()
    expiry_data, ranges_data = load_expiry(), load_ranges()
    _, peers = split_peers(read_config())
    for peer in peers:
        name, ip, pubkey = peer['name'], peer['ip'], peer['pubkey']
        s = stats.get(pubkey, {})
        exp_str = expiry_data.get(name, '')
        exp_status, days_left = expiry_status(exp_str)
        ranges = parse_ranges('\n'.join(ranges_data.get(name, DEFAULT_RANGES)))
        if peer['disabled'] or exp_status == 'expired': status = 'disabled'
        elif s.get('live_handshake', 0) and 0 <= int(time.time()) - s['live_handshake'] < 180: status = 'online'
        else: status = 'offline'
        clients.append({'name':name, 'ip':ip, 'pubkey':pubkey, 'status':status,
                        'handshake':format_handshake(s.get('handshake',0)),
                        'rx':format_bytes(s.get('rx',0)), 'tx':format_bytes(s.get('tx',0)),
                        'expiry':exp_str, 'exp_status':exp_status, 'days_left':days_left, 'ranges':ranges})
    return clients


def next_ip():
    _, peers = split_peers(read_config())
    used = {p['ip'] for p in peers}
    for host in range(2, 255):
        ip = f'{VPN_NETWORK}.{host}'
        if ip not in used: return ip
    raise ValueError('VPN subnet is full')


# ─────────────────────────────────────────
# Styles
# ─────────────────────────────────────────

BASE_STYLE = '''
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Tahoma,Arial,sans-serif;background:#0f172a;color:#e2e8f0}
.navbar{background:#1e293b;padding:15px 30px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #334155}
.navbar h1{color:#38bdf8;font-size:20px}
.navbar-links a{color:#94a3b8;text-decoration:none;font-size:14px;margin-left:20px}
.navbar-links a:hover{color:#f8fafc}
.container{max-width:1400px;margin:30px auto;padding:0 20px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:15px;margin-bottom:30px}
.stat-card{background:#1e293b;border-radius:10px;padding:20px;border:1px solid #334155}
.stat-card .num{font-size:30px;font-weight:bold;color:#38bdf8}
.stat-card .label{font-size:13px;color:#64748b;margin-top:5px}
.card{background:#1e293b;border-radius:10px;padding:25px;border:1px solid #334155;margin-bottom:20px}
.card h2{color:#38bdf8;margin-bottom:20px;font-size:16px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:right;padding:11px;color:#64748b;border-bottom:1px solid #334155;font-weight:normal}
td{padding:10px 11px;border-bottom:1px solid #1e293b;vertical-align:middle}
tr:hover td{background:#0f172a}
.badge{padding:3px 9px;border-radius:20px;font-size:12px}
.online {background:#064e3b;color:#34d399}
.offline{background:#1e293b;color:#64748b;border:1px solid #334155}
.disabled{background:#451a03;color:#f97316}
.exp-ok     {color:#34d399;font-size:12px}
.exp-soon   {color:#fbbf24;font-size:12px;font-weight:bold}
.exp-expired{color:#f87171;font-size:12px;font-weight:bold}
.exp-none   {color:#475569;font-size:12px}
.row-expired td{background:#1a0a0a !important}
.row-soon    td{background:#1a150a !important}
.range-tag{display:inline-block;background:#1e3a5f;color:#7dd3fc;border:1px solid #2563eb;border-radius:4px;padding:2px 7px;font-size:11px;margin:2px}
.btn{padding:6px 12px;border-radius:6px;border:none;cursor:pointer;font-size:12px;text-decoration:none;display:inline-block}
.btn-primary{background:#0ea5e9;color:white}
.btn-danger {background:#ef4444;color:white}
.btn-warning{background:#f59e0b;color:white}
.btn-success{background:#10b981;color:white}
.btn-purple {background:#8b5cf6;color:white}
.btn-teal   {background:#0d9488;color:white}
.btn:hover{opacity:.85}
.actions{display:flex;gap:4px;flex-wrap:wrap}
.form-row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.form-group{margin-bottom:15px}
.form-group label{display:block;margin-bottom:6px;color:#94a3b8;font-size:13px}
.form-group input,.form-group textarea{width:100%;padding:9px;background:#0f172a;border:1px solid #334155;border-radius:6px;color:#e2e8f0;font-size:14px}
.form-group input:focus,.form-group textarea:focus{outline:none;border-color:#38bdf8}
.alert{padding:12px 16px;border-radius:6px;margin-bottom:20px;font-size:14px}
.alert-success{background:#064e3b;color:#34d399;border:1px solid #065f46}
.alert-danger {background:#450a0a;color:#f87171;border:1px solid #7f1d1d}
.modal{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.75);z-index:100;align-items:center;justify-content:center}
.modal.show{display:flex}
.modal-box{background:#1e293b;border-radius:12px;padding:30px;width:90%;max-width:480px;border:1px solid #334155;text-align:center}
.modal-box h3{color:#38bdf8;margin-bottom:20px;font-size:16px}
.traffic{font-size:12px;color:#64748b}
.hint{font-size:12px;color:#475569;margin-top:5px}
</style>
'''

# ─────────────────────────────────────────
# Templates
# ─────────────────────────────────────────

LOGIN_HTML = '''<!DOCTYPE html>
<html dir="rtl" lang="fa">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ورود - WireGuard Panel</title>''' + BASE_STYLE + '''</head>
<body>
<div style="max-width:400px;margin:80px auto;padding:0 20px">
  <div class="card">
    <h2 style="text-align:center;margin-bottom:25px;font-size:20px">🔐 ورود به پنل WireGuard</h2>
    {% if error %}<div class="alert alert-danger">{{ error }}</div>{% endif %}
    <form method="POST" action="/login"><input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <div class="form-group"><label>نام کاربری</label><input type="text" name="username" autofocus></div>
      <div class="form-group"><label>رمز عبور</label><input type="password" name="password"></div>
      <button type="submit" class="btn btn-primary" style="width:100%;padding:12px;font-size:15px">ورود</button>
    </form>
  </div>
</div>
</body></html>'''

MAIN_HTML = '''<!DOCTYPE html>
<html dir="rtl" lang="fa">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>مدیریت WireGuard</title>''' + BASE_STYLE + '''</head>
<body>
<div class="navbar">
  <h1>🛡️ مدیریت WireGuard VPN</h1>
  <div class="navbar-links">
    <a href="/change-password">🔑 تغییر رمز</a>
    <a href="/logout">خروج</a>
  </div>
</div>
<div class="container">
  {% if msg %}<div class="alert alert-success">✔ {{ msg }}</div>{% endif %}
  {% if err %}<div class="alert alert-danger">✗ {{ err }}</div>{% endif %}

  <div class="stats">
    <div class="stat-card"><div class="num">{{ clients|length }}</div><div class="label">کل کاربران</div></div>
    <div class="stat-card"><div class="num" style="color:#34d399">{{ clients|selectattr("status","eq","online")|list|length }}</div><div class="label">آنلاین</div></div>
    <div class="stat-card"><div class="num" style="color:#64748b">{{ clients|selectattr("status","eq","offline")|list|length }}</div><div class="label">آفلاین</div></div>
    <div class="stat-card"><div class="num" style="color:#f97316">{{ clients|selectattr("status","eq","disabled")|list|length }}</div><div class="label">غیرفعال</div></div>
    <div class="stat-card"><div class="num" style="color:#f87171">{{ clients|selectattr("exp_status","eq","expired")|list|length }}</div><div class="label">منقضی</div></div>
  </div>

  <div class="card">
    <h2>➕ اضافه کردن کاربر جدید</h2>
    <form method="POST" action="/add"><input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <div class="form-row">
        <div class="form-group" style="flex:2;margin:0">
          <label>نام کاربر (فقط حروف انگلیسی، عدد، خط تیره)</label>
          <input type="text" name="name" placeholder="مثال: ali یا user01">
        </div>
        <div class="form-group" style="flex:1;margin:0">
          <label>تاریخ انقضا (اختیاری)</label>
          <input type="date" name="expiry" min="{{ today }}">
        </div>
      </div>
      <div class="form-group" style="margin-top:10px">
        <label>رنج‌های IP مجاز (هر رنج در یک خط — پیش‌فرض: 172.21.0.0/24)</label>
        <textarea name="ranges" rows="3" style="font-family:monospace;direction:ltr" placeholder="172.21.0.0/24&#10;192.168.1.0/24">172.21.0.0/24:0</textarea>
        <p class="hint">هر خط یک IP یا CIDR:port — بدون پورت یا 0 = همه پروتکل‌ها؛ پورت بدون پروتکل = TCP و UDP؛ مثال: 53/udp یا 8000-8100/tcp</p>
      </div>
      <button type="submit" class="btn btn-primary" style="padding:10px 25px">➕ اضافه کردن کاربر</button>
    </form>
  </div>

  <div class="card">
    <h2>👥 لیست کاربران</h2>
    <table>
      <tr>
        <th>#</th><th>نام</th><th>IP</th><th>وضعیت</th>
        <th>رنج‌های مجاز</th><th>انقضا</th>
        <th>آخرین اتصال</th><th>دریافت</th><th>ارسال</th><th>عملیات</th>
      </tr>
      {% for c in clients %}
      <tr class="{% if c.exp_status=='expired' %}row-expired{% elif c.exp_status=='soon' %}row-soon{% endif %}">
        <td>{{ loop.index }}</td>
        <td><strong>{{ c.name }}</strong></td>
        <td><code style="color:#38bdf8">{{ c.ip }}</code></td>
        <td><span class="badge {{ c.status }}">{{ {"online":"🟢 آنلاین","offline":"⚫ آفلاین","disabled":"🔴 غیرفعال"}[c.status] }}</span></td>
        <td>
          <button type="button" class="btn btn-primary" onclick='viewRanges({{ c.name|tojson }}, {{ c.ranges|tojson }})'>نمایش ({{ c.ranges|length }})</button>
        </td>
        <td>
          {% if c.exp_status == 'none' %}
            <span class="exp-none">بدون انقضا</span>
          {% elif c.exp_status == 'expired' %}
            <span class="exp-expired">⛔ منقضی ({{ c.expiry }})</span>
          {% elif c.exp_status == 'soon' %}
            <span class="exp-soon">⚠ {{ c.days_left }} روز ({{ c.expiry }})</span>
          {% else %}
            <span class="exp-ok">{{ c.expiry }} ({{ c.days_left }} روز)</span>
          {% endif %}
        </td>
        <td class="traffic">{{ c.handshake }}</td>
        <td class="traffic">{{ c.rx }}</td>
        <td class="traffic">{{ c.tx }}</td>
        <td>
          <div class="actions">
            <a href="/download/{{ c.name }}" class="btn btn-success" title="دانلود کانفیگ">⬇</a>



<a href="#" class="btn btn-primary" title="QR Code"
onclick='showQR({{ c.name|tojson }});return false'>📱</a>

<a href="#"
class="btn btn-teal"
title="ویرایش رنج‌ها"
onclick='showRanges({{ c.name|tojson }}, {{ c.ranges|join("\n")|tojson }});return false'>
🌐
</a>

<a href="#" class="btn btn-purple"
onclick='showExpiry({{ c.name|tojson }}, {{ c.expiry|tojson }});return false'>📅</a>



            {% if c.status == "disabled" %}
            <form method="POST" action="/enable/{{ c.name }}" style="display:inline"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn btn-success" title="فعال کردن">✔</button></form>
            {% else %}
            <form method="POST" action="/disable/{{ c.name }}" style="display:inline"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn btn-warning" title="غیرفعال کردن">⏸</button></form>
            {% endif %}
            <form method="POST" action="/delete/{{ c.name }}" style="display:inline" onsubmit="return confirm('حذف {{ c.name }}؟')"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn btn-danger" title="حذف">✕</button></form>
          </div>
        </td>
      </tr>
      {% endfor %}
    </table>
  </div>
</div>

<!-- QR Modal -->
<div class="modal" id="qrModal">
  <div class="modal-box">
    <h3>📱 QR Code اتصال</h3>
    <div id="qrContent" style="margin:15px 0"></div>
    <p id="qrName" style="color:#64748b;font-size:13px;margin-bottom:15px"></p>
    <button class="btn btn-danger" onclick="document.getElementById('qrModal').classList.remove('show')">بستن</button>
  </div>
</div>

<!-- Expiry Modal -->
<div class="modal" id="expiryModal">
  <div class="modal-box">
    <h3>📅 تنظیم تاریخ انقضا</h3>
    <form method="POST" action="/set-expiry" style="text-align:right"><input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <input type="hidden" name="name" id="expiryName">
      <div class="form-group" style="margin-bottom:20px">
        <label>تاریخ انقضا برای <strong id="expiryLabel"></strong></label>
        <input type="date" name="expiry" id="expiryDate" style="margin-top:8px">
      </div>
      <div style="display:flex;gap:10px;justify-content:center">
        <button type="submit" class="btn btn-primary">ذخیره</button>
        <button type="button" class="btn btn-warning" onclick="document.getElementById('expiryDate').value='';document.getElementById('expiryModal').querySelector('form').submit()">حذف انقضا</button>
        <button type="button" class="btn btn-danger" onclick="document.getElementById('expiryModal').classList.remove('show')">لغو</button>
      </div>
    </form>
  </div>
</div>

<div class="modal" id="viewRangesModal">
  <div class="modal-box" style="max-width:680px;max-height:85vh;overflow:auto">
    <h3>دسترسی‌های مجاز — <span id="viewRangesName"></span></h3>
    <table><thead><tr><th>IP / Network</th><th>Ports / Protocol</th></tr></thead><tbody id="viewRangesBody"></tbody></table>
    <button class="btn btn-danger" onclick="document.getElementById('viewRangesModal').classList.remove('show')">بستن</button>
  </div>
</div>
<!-- Ranges Modal -->
<div class="modal" id="rangesModal">
  <div class="modal-box">
    <h3>🌐 ویرایش رنج‌های مجاز</h3>
    <form method="POST" action="/set-ranges" style="text-align:right"><input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <input type="hidden" name="name" id="rangesName">
      <div class="form-group" style="margin-bottom:20px">
        <label>رنج‌های مجاز برای <strong id="rangesLabel"></strong></label>
        <textarea name="ranges" id="rangesInput" rows="5" style="font-family:monospace;direction:ltr;margin-top:8px"></textarea>
        <p class="hint">هر قانون در یک خط — مثال: 172.21.0.0/24:80,443 یا 192.168.100.5:0 — پورت بدون پروتکل = TCP و UDP</p>
      </div>
      <div style="display:flex;gap:10px;justify-content:center">
        <button type="submit" class="btn btn-primary">ذخیره و اعمال</button>
        <button type="button" class="btn btn-danger" onclick="document.getElementById('rangesModal').classList.remove('show')">لغو</button>
      </div>
    </form>
  </div>
</div>

<script>
function showQR(name) {
  document.getElementById('qrContent').innerHTML = '<p style="color:#64748b">در حال بارگذاری...</p>';
  document.getElementById('qrName').textContent = name;
  document.getElementById('qrModal').classList.add('show');
  fetch('/qr/' + name).then(r => r.text()).then(h => { document.getElementById('qrContent').innerHTML = h; });
}
function showExpiry(name, current) {
  document.getElementById('expiryName').value = name;
  document.getElementById('expiryLabel').textContent = name;
  document.getElementById('expiryDate').value = current || '';
  document.getElementById('expiryModal').classList.add('show');
}


function viewRanges(name, rules) {
  document.getElementById('viewRangesName').textContent = name;
  const body = document.getElementById('viewRangesBody'); body.replaceChildren();
  for (const rule of rules) {
    const [dest, ports='0'] = rule.split(':');
    const row = body.insertRow();
    row.insertCell().textContent = dest;
    row.insertCell().textContent = ports === '0' ? 'ALL' : ports;
    row.dir = 'ltr';
  }
  document.getElementById('viewRangesModal').classList.add('show');
}
function showRanges(name, current) {
    document.getElementById("rangesName").value = name;
    document.getElementById("rangesLabel").textContent = name;
    document.getElementById("rangesInput").value = current || "";
    document.getElementById("rangesModal").classList.add("show");
}


</script>

<script>
(async () => {
  try {
    const r = await fetch('/api/system-health', { credentials: 'same-origin' });
    if (!r.ok) return;
    const d = await r.json();
    if (!d.updates_count && !d.reboot_required) return;
    const bar = document.createElement('div');
    bar.id = 'sys-health-banner';
    bar.style.cssText = 'position:sticky;top:0;z-index:9999;padding:10px 16px;text-align:center;font-weight:600;background:#7f1d1d;color:#fef2f2;border-bottom:1px solid #fca5a5;';
    const parts = [];
    if (d.updates_count) parts.push(`${d.updates_count} به‌روزرسانی آماده (امنیتی: ${d.security_count || 0})`);
    if (d.reboot_required) parts.push(`نیاز به ریستارت سرور (${d.reboot_pkgs || 'کرنل/سیستم'})`);
    bar.textContent = '⚠️ هشدار سیستم: ' + parts.join(' | ');
    document.body.prepend(bar);
  } catch (_) {}
})();
</script>


<style id="wg-ui-pack-style">
  .wg-num { font-variant-numeric: tabular-nums; white-space: nowrap; }
  .wg-note-input {
    width: 130px; max-width: 100%; padding: 4px 7px; border-radius: 6px;
    border: 1px solid #cbd5e1; background: #ffffff; color: #0f172a; font-size: 12px;
  }
  body:not(.light-theme) .wg-note-input {
    background: #0f172a; color: #f8fafc; border-color: #334155;
  }
  th.wg-sortable { cursor: pointer !important; user-select: none !important; white-space: nowrap; }
  th.wg-sortable .wg-sort-ico { margin-right: 4px; font-size: 11px; opacity: 0.75; }
  th.wg-sortable .wg-sort-ico::before { content: "↕"; }
  th.wg-sort-asc .wg-sort-ico::before { content: "↑"; opacity: 1; }
  th.wg-sort-desc .wg-sort-ico::before { content: "↓"; opacity: 1; }

  #wg-sys-summary {
    display: flex; flex-wrap: wrap; gap: 10px 18px; align-items: center; justify-content: space-between;
    padding: 9px 14px; margin: 10px 0 14px; border-radius: 10px; font-size: 12px; font-weight: 600;
    border: 1px solid #22c55e; background: #dcfce7; color: #166534;
  }
  body:not(.light-theme) #wg-sys-summary {
    background: rgba(22, 163, 74, 0.22); border-color: #22c55e; color: #86efac;
  }
  #wg-sys-summary.wg-health-alert {
    background: #fee2e2; border-color: #ef4444; color: #991b1b;
  }
  body:not(.light-theme) #wg-sys-summary.wg-health-alert {
    background: rgba(220, 38, 38, 0.28); border-color: #f87171; color: #fecaca;
  }

  #wg-header-theme-btn {
    padding: 6px 12px; border-radius: 8px; border: 1px solid #94a3b8;
    background: #ffffff; color: #0f172a; font-family: inherit; font-size: 12px; font-weight: 600; cursor: pointer;
  }
  body:not(.light-theme) #wg-header-theme-btn {
    background: #1e293b; color: #f8fafc; border-color: #475569;
  }

  body.light-theme { background: #f1f5f9 !important; color: #0f172a !important; }
  body.light-theme .card, body.light-theme .box, body.light-theme .panel,
  body.light-theme .stat, body.light-theme .stat-card, body.light-theme [class*="stat"],
  body.light-theme .modal-content, body.light-theme table, body.light-theme tr,
  body.light-theme td, body.light-theme th, body.light-theme input,
  body.light-theme select, body.light-theme textarea {
    background-color: #ffffff !important; color: #0f172a !important; border-color: #cbd5e1 !important;
  }
  body.light-theme th { background-color: #e2e8f0 !important; }
  body.light-theme .badge, body.light-theme .status,
  body.light-theme [class*="badge"], body.light-theme [class*="offline"] {
    background-color: #e2e8f0 !important; color: #334155 !important; border-color: #cbd5e1 !important;
  }
</style>
<script id="wg-ui-pack-script">
(() => {
  const THEME_KEY = 'wg_panel_theme';
  const NOTES_KEY = 'wg_peer_notes_v1';

  const applyTheme = (mode) => {
    const isLight = mode === 'light';
    document.body.classList.toggle('light-theme', isLight);
    const btn = document.getElementById('wg-header-theme-btn');
    if (btn) btn.textContent = isLight ? '🌙 تم تیره' : '☀️ تم روشن';
  };

  const parseSize = (txt) => {
    const m = (txt || '').match(/([0-9.]+)[ ]*(B|KB|MB|GB|TB)/i);
    if (!m) return -1;
    const mult = { B: 1, KB: 1024, MB: 1024**2, GB: 1024**3, TB: 1024**4 };
    return parseFloat(m[1]) * (mult[m[2].toUpperCase()] || 1);
  };

  const parseAge = (txt) => {
    const t = (txt || '').trim();
    if (!t || t === '—' || t.includes('هرگز')) return 1e15;
    const num = parseFloat(t);
    if (Number.isNaN(num)) return 1e14;
    if (t.includes('ثانیه')) return num / 60;
    if (t.includes('دقیقه')) return num;
    if (t.includes('ساعت')) return num * 60;
    if (t.includes('روز')) return num * 1440;
    return num;
  };

  const parseIp = (txt) => {
    const m = (txt || '').match(/([0-9]+)[.]([0-9]+)[.]([0-9]+)[.]([0-9]+)/);
    if (!m) return 0;
    return (((+m[1]) << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + (+m[4]);
  };

  const init = () => {
    applyTheme(localStorage.getItem(THEME_KEY) || 'light');

    const header = document.querySelector('header, nav, .header, .topbar') || document.body.firstElementChild;
    if (header && !document.getElementById('wg-header-theme-btn')) {
      const btn = document.createElement('button');
      btn.id = 'wg-header-theme-btn';
      btn.type = 'button';
      btn.addEventListener('click', () => {
        const next = document.body.classList.contains('light-theme') ? 'dark' : 'light';
        localStorage.setItem(THEME_KEY, next);
        applyTheme(next);
      });
      header.appendChild(btn);
      applyTheme(localStorage.getItem(THEME_KEY) || 'light');
    }

    const table = document.querySelector('table');
    if (!table) return;

    if (!document.getElementById('wg-sys-summary') && table.parentElement) {
      const bar = document.createElement('div');
      bar.id = 'wg-sys-summary';
      bar.innerHTML = '<span id="wg-health-text">در حال دریافت وضعیت سیستم...</span><span id="wg-health-time"></span>';
      table.parentElement.insertBefore(bar, table);

      fetch('/api/system-health', { credentials: 'same-origin' })
        .then((r) => r.ok ? r.json() : null)
        .then((d) => {
          if (!d) return;
          const isAlert = Boolean(d.updates_count || d.reboot_required);
          bar.classList.toggle('wg-health-alert', isAlert);
          const parts = [
            d.updates_count ? `آپدیت: ${d.updates_count} (امنیتی: ${d.security_count || 0})` : 'سیستم به‌روز است',
            d.reboot_required ? `ریستارت لازم (${d.reboot_pkgs || 'کرنل'})` : 'نیاز به ریستارت نیست'
          ];
          const txt = document.getElementById('wg-health-text');
          const tm = document.getElementById('wg-health-time');
          if (txt) txt.textContent = 'وضعیت: ' + parts.join(' • ');
          if (tm && d.checked_at) tm.textContent = 'آخرین بررسی: ' + d.checked_at.replace('T', ' ').replace('Z', ' UTC');
        })
        .catch(() => {});
    }

    const textarea = document.querySelector('textarea');
    if (textarea && textarea.parentElement && !textarea.parentElement.querySelector('.wg-form-hint-details')) {
      const nextEl = textarea.nextElementSibling;
      if (nextEl && nextEl.textContent && nextEl.textContent.includes('CIDR')) {
        const det = document.createElement('details');
        det.className = 'wg-form-hint-details';
        det.style.marginTop = '6px';
        det.style.fontSize = '12px';
        const sum = document.createElement('summary');
        sum.textContent = 'راهنمای فرمت رنج‌ها و پورت‌ها';
        sum.style.cursor = 'pointer';
        const body = document.createElement('div');
        body.textContent = nextEl.textContent.trim();
        det.appendChild(sum);
        det.appendChild(body);
        nextEl.replaceWith(det);
      }
    }

    // پشتیبانی از جدول با یا بدون تگ thead
    const theadRow = table.querySelector('thead tr') || table.querySelector('tr');
    const tbody = table.querySelector('tbody') || table;
    if (!theadRow || !tbody) return;

    const getDataRows = () => Array.from(tbody.querySelectorAll('tr')).filter((r) => r !== theadRow && r.querySelector('td'));

    if (!theadRow.querySelector('th[data-wg-note]')) {
      const headers = Array.from(theadRow.children);
      const nameIdx = headers.findIndex((h) => h.textContent.includes('نام'));
      const notes = JSON.parse(localStorage.getItem(NOTES_KEY) || '{}');

      const noteTh = document.createElement('th');
      noteTh.dataset.wgNote = '1';
      noteTh.textContent = 'یادداشت';
      if (nameIdx >= 0 && nameIdx + 1 < headers.length) theadRow.insertBefore(noteTh, headers[nameIdx + 1]);
      else theadRow.appendChild(noteTh);

      getDataRows().forEach((tr) => {
        const tds = Array.from(tr.children);
        const peerName = (tds[nameIdx]?.textContent || '').trim();
        tds.forEach((td) => {
          const t = td.textContent.trim();
          if (/([0-9]+([.][0-9]+)?[ ]*(KB|MB|GB|TB)|[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+|^[0-9]+$)/.test(t)) {
            td.classList.add('wg-num');
          }
        });
        const tdNote = document.createElement('td');
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.className = 'wg-note-input';
        inp.placeholder = 'توضیح...';
        inp.value = notes[peerName] || '';
        inp.addEventListener('change', () => {
          notes[peerName] = inp.value.trim();
          localStorage.setItem(NOTES_KEY, JSON.stringify(notes));
        });
        tdNote.appendChild(inp);
        if (nameIdx >= 0 && nameIdx + 1 < tds.length) tr.insertBefore(tdNote, tds[nameIdx + 1]);
        else tr.appendChild(tdNote);
      });
    }

    if (!theadRow.dataset.wgSortBound) {
      theadRow.dataset.wgSortBound = '1';
      Array.from(theadRow.children).forEach((th) => {
        const label = th.textContent.trim();
        if (th.dataset.wgNote || label.includes('عملیات') || label.includes('رنج')) return;
        th.classList.add('wg-sortable');
        if (!th.querySelector('.wg-sort-ico')) {
          const ico = document.createElement('span');
          ico.className = 'wg-sort-ico';
          th.appendChild(ico);
        }
      });

      theadRow.addEventListener('click', (e) => {
        const th = e.target.closest('th.wg-sortable');
        if (!th) return;
        const allTh = Array.from(theadRow.children);
        const colIdx = allTh.indexOf(th);
        const label = th.textContent.replace(/[↕↑↓]/g, '').trim();
        const asc = !th.classList.contains('wg-sort-asc');
        allTh.forEach((x) => x.classList.remove('wg-sort-asc', 'wg-sort-desc'));
        th.classList.add(asc ? 'wg-sort-asc' : 'wg-sort-desc');

        const sorted = getDataRows().sort((a, b) => {
          const ta = (a.children[colIdx]?.textContent || '').trim();
          const tb = (b.children[colIdx]?.textContent || '').trim();
          let va, vb;
          if (label === '#') { va = parseFloat(ta) || 0; vb = parseFloat(tb) || 0; }
          else if (label === 'IP') { va = parseIp(ta); vb = parseIp(tb); }
          else if (label.includes('دریافت') || label.includes('ارسال')) { va = parseSize(ta); vb = parseSize(tb); }
          else if (label.includes('آخرین اتصال')) { va = parseAge(ta); vb = parseAge(tb); }
          else return asc ? ta.localeCompare(tb, 'fa') : tb.localeCompare(ta, 'fa');
          return asc ? va - vb : vb - va;
        });
        sorted.forEach((r) => tbody.appendChild(r));
      }, true);
    }
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
  setTimeout(init, 600);
})();
</script>


<script id="wg-ajax-notes-script">
(() => {
  const NOTES_KEY = 'wg_peer_notes_v1';
  let refreshTimer = null;

  const getCsrf = () => document.querySelector('input[name="csrf_token"]')?.value || '';

  const renderHealth = (d) => {
    if (!d) return;
    const bar = document.getElementById('wg-sys-summary');
    const txt = document.getElementById('wg-health-text');
    const tm = document.getElementById('wg-health-time');
    if (!bar) return;
    const isAlert = Boolean(d.updates_count || d.reboot_required);
    bar.classList.toggle('wg-health-alert', isAlert);
    const parts = [
      d.updates_count ? `آپدیت: ${d.updates_count} (امنیتی: ${d.security_count || 0})` : 'سیستم به‌روز است',
      d.reboot_required ? `ریستارت لازم (${d.reboot_pkgs || 'کرنل'})` : 'نیاز به ریستارت نیست'
    ];
    if (txt) txt.textContent = 'وضعیت: ' + parts.join(' • ');
    if (tm && d.checked_at) tm.textContent = 'آخرین بررسی: ' + d.checked_at.replace('T', ' ').replace('Z', ' UTC');
  };

  const fetchHealth = async (forceRefresh = false) => {
    const btn = document.getElementById('wg-refresh-health-btn');
    if (btn) { btn.disabled = true; btn.textContent = 'در حال بررسی...'; }
    try {
      const url = forceRefresh ? '/api/system-health/refresh' : '/api/system-health';
      const opts = forceRefresh
        ? { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': getCsrf() } }
        : { credentials: 'same-origin' };
      const r = await fetch(url, opts);
      if (r.ok) renderHealth(await r.json());
    } catch (_) {}
    finally {
      if (btn) { btn.disabled = false; btn.textContent = '↻ بروزرسانی فوری'; }
    }
  };

  const syncNotes = async () => {
    const table = document.querySelector('table');
    if (!table) return;
    const theadRow = table.querySelector('thead tr') || table.querySelector('tr');
    const headers = theadRow ? Array.from(theadRow.children) : [];
    const nameIdx = headers.findIndex((h) => h.textContent.includes('نام'));
    const noteIdx = headers.findIndex((h) => h.dataset && h.dataset.wgNote);

    let serverNotes = {};
    try {
      const r = await fetch('/api/peer-notes', { credentials: 'same-origin' });
      if (r.ok) serverNotes = await r.json();
    } catch (_) {}

    const localNotes = JSON.parse(localStorage.getItem(NOTES_KEY) || '{}');
    const merged = Object.assign({}, localNotes, serverNotes);
    localStorage.setItem(NOTES_KEY, JSON.stringify(merged));

    table.querySelectorAll('tbody tr').forEach((tr) => {
      const tds = Array.from(tr.children);
      const peer = (tds[nameIdx]?.textContent || '').trim();
      const inp = (noteIdx >= 0 ? tds[noteIdx]?.querySelector('input.wg-note-input') : tr.querySelector('input.wg-note-input'));
      if (!inp || !peer) return;
      if (merged[peer] && !inp.value) inp.value = merged[peer];
      if (inp.dataset.wgServerBound) return;
      inp.dataset.wgServerBound = '1';
      inp.addEventListener('change', async () => {
        const val = inp.value.trim();
        localNotes[peer] = val;
        localStorage.setItem(NOTES_KEY, JSON.stringify(localNotes));
        try {
          const csrfTok = getCsrf();
          const resp = await fetch('/api/peer-notes', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfTok },
            body: JSON.stringify({ peer, note: val, csrf_token: csrfTok })
          });
          if (resp.ok) {
            inp.style.outline = '1px solid #22c55e';
            setTimeout(() => { inp.style.outline = ''; }, 900);
          }
        } catch (_) {}
      });
    });
  };

  const init = () => {
    const bar = document.getElementById('wg-sys-summary');
    if (bar && !document.getElementById('wg-refresh-health-btn')) {
      const btn = document.createElement('button');
      btn.id = 'wg-refresh-health-btn';
      btn.type = 'button';
      btn.textContent = '↻ بروزرسانی فوری';
      btn.style.cssText = 'padding:4px 10px;border-radius:7px;border:1px solid currentColor;background:transparent;color:inherit;font-family:inherit;font-size:11px;font-weight:700;cursor:pointer;';
      btn.addEventListener('click', () => fetchHealth(true));
      bar.appendChild(btn);
    }
    syncNotes();
    fetchHealth(false);
    if (!refreshTimer) {
      refreshTimer = setInterval(() => fetchHealth(false), 60000);
    }
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
  setTimeout(init, 900);
})();
</script>

<script>window.__WG_CSRF__ = '{{ csrf_token }}';</script>
</body></html>'''

CHANGE_PASS_HTML = '''<!DOCTYPE html>
<html dir="rtl" lang="fa">
<head><meta charset="UTF-8"><title>تغییر رمز</title>''' + BASE_STYLE + '''</head>
<body>
<div class="navbar">
  <h1>🛡️ مدیریت WireGuard VPN</h1>
  <div class="navbar-links"><a href="/">بازگشت</a><a href="/logout">خروج</a></div>
</div>
<div style="max-width:420px;margin:50px auto;padding:0 20px">
  <div class="card">
    <h2>🔑 تغییر رمز عبور</h2>
    {% if err %}<div class="alert alert-danger">{{ err }}</div>{% endif %}
    {% if msg %}<div class="alert alert-success">{{ msg }}</div>{% endif %}
    <form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <div class="form-group"><label>رمز فعلی</label><input type="password" name="current" autofocus></div>
      <div class="form-group"><label>رمز جدید (حداقل ۶ کاراکتر)</label><input type="password" name="new_pass"></div>
      <div class="form-group"><label>تکرار رمز جدید</label><input type="password" name="confirm"></div>
      <button type="submit" class="btn btn-primary" style="width:100%;padding:12px">ذخیره</button>
    </form>
  </div>
</div>
</body></html>'''

# ─────────────────────────────────────────
# Routes
# ─────────────────────────────────────────

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('logged_in'): return redirect('/')
        with config_lock():
            return f(*args, **kwargs)
    return decorated

@app.route('/')
def index():
    if not session.get('logged_in'):
        return render_template_string(LOGIN_HTML, error=None)
    with config_lock():
        clients = get_clients()
    today   = date.today().isoformat()
    return render_template_string(MAIN_HTML, clients=clients, today=today,
                                  msg=request.args.get('msg'),
                                  err=request.args.get('err'))

@app.route('/login', methods=['POST'])
def login():
    user, passwd = get_creds()
    if secrets.compare_digest(request.form.get('username','').encode(), user.encode()) and secrets.compare_digest(request.form.get('password','').encode(), passwd.encode()):
        session.clear()
        session['logged_in'] = True
        return redirect('/')
    return render_template_string(LOGIN_HTML, error="نام کاربری یا رمز عبور اشتباهه!")

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')

@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        current  = request.form.get('current', '')
        new_pass = request.form.get('new_pass', '')
        confirm  = request.form.get('confirm', '')
        _, passwd = get_creds()
        if current != passwd:
            return render_template_string(CHANGE_PASS_HTML, err='رمز فعلی اشتباهه!', msg=None)
        if new_pass != confirm:
            return render_template_string(CHANGE_PASS_HTML, err='رمز جدید و تکرارش یکسان نیست!', msg=None)
        if len(new_pass) < 6:
            return render_template_string(CHANGE_PASS_HTML, err='رمز باید حداقل ۶ کاراکتر باشه!', msg=None)
        user, _ = get_creds()
        atomic_write(CREDS_FILE, f"{user}\n{new_pass}")
        return render_template_string(CHANGE_PASS_HTML, msg='رمز عبور با موفقیت تغییر کرد!', err=None)
    return render_template_string(CHANGE_PASS_HTML, err=None, msg=None)

def error_redirect(exc):
    app.logger.error('Management operation failed: %s', type(exc).__name__)
    return redirect(url_for('index', err='خطا در اجرای عملیات؛ گزارش سرویس را بررسی کنید.'))


def find_peer(name):
    header, peers = split_peers(read_config())
    peer = next((p for p in peers if p['name'] == name), None)
    if peer is None: raise ValueError('Unknown peer')
    return header, peers, peer


@app.route('/add', methods=['POST'])
@login_required
def add():
    name = request.form.get('name', '').strip()
    expiry = request.form.get('expiry', '').strip()
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', name):
        return redirect(url_for('index', err='نام کاربر نامعتبر است.'))
    try:
        ranges = parse_ranges(request.form.get('ranges', '172.21.0.0/24'))
        if expiry: date.fromisoformat(expiry)
        content = read_config()
        _, peers = split_peers(content)
        if any(p['name'] == name for p in peers): raise ValueError('User already exists')
        ip = next_ip()
        priv = subprocess.run(['wg','genkey'], capture_output=True, text=True, check=True).stdout.strip()
        pub = subprocess.run(['wg','pubkey'], input=priv+'\n', capture_output=True, text=True, check=True).stdout.strip()
        srv_pub = get_server_pubkey()
        if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', srv_pub): raise ValueError('Invalid server public key')
        paths = [f'/etc/wireguard/{name}_private.key', f'{CLIENTS_DIR}/{name}.conf']
        if any(os.path.exists(p) for p in paths): raise ValueError('Existing client file; refusing to overwrite')
        disabled = bool(expiry and date.fromisoformat(expiry) < date.today())
        block = f'\n[Peer]\n# {name}\nPublicKey = {pub}\nAllowedIPs = {ip}/32\n'
        if disabled:
            block = toggle_block(split_peers(content + block)[1][-1], True)
            block = '\n' + block
        conf = (f"[Interface]\nAddress = {ip}/24\nPrivateKey = {priv}\n\n"
                f"[Peer]\nPublicKey = {srv_pub}\nEndpoint = {SERVER_ENDPOINT}\n"
                f"AllowedIPs = {route_ranges(ranges)}\nPersistentKeepalive = 25\n")
        os.makedirs(CLIENTS_DIR, exist_ok=True)
        try:
            atomic_write(paths[0], priv+'\n')
            atomic_write(paths[1], conf)
            rd, ed = load_ranges(), load_expiry()
            rd[name] = ranges
            if expiry: ed[name] = expiry
            commit_config(content + block, rd, ed, sync=True)
        except Exception:
            # Do not destroy key material if rollback itself failed and peer remains in config.
            if not any(p['name'] == name for p in split_peers(read_config())[1]):
                for path in paths:
                    if os.path.exists(path): os.unlink(path)
            raise
    except ValueError as exc:
        return redirect(url_for('index', err=str(exc)))
    except Exception as exc: return error_redirect(exc)
    return redirect(url_for('index', msg=f'کاربر "{name}" با IP {ip} ساخته شد!'))


@app.route('/set-expiry', methods=['POST'])
@login_required
def set_expiry():
    name, expiry = request.form.get('name','').strip(), request.form.get('expiry','').strip()
    try:
        header, peers, peer = find_peer(name)
        data = load_expiry()
        if expiry:
            date.fromisoformat(expiry)
            data[name] = expiry
        else: data.pop(name, None)
        disable = bool(expiry and date.fromisoformat(expiry) < date.today() and not peer['disabled'])
        content = header + ''.join(toggle_block(p, True) if disable and p['name'] == name else p['block'] for p in peers)
        commit_config(content, expiry_data=data, sync=disable)
    except ValueError as exc: return redirect(url_for('index', err=str(exc)))
    except Exception as exc: return error_redirect(exc)
    return redirect(url_for('index', msg=f'تاریخ انقضای "{name}" ذخیره شد.'))


@app.route('/set-ranges', methods=['POST'])
@login_required
def set_ranges():
    name = request.form.get('name','').strip()
    try:
        find_peer(name)
        ranges = parse_ranges(request.form.get('ranges',''))
        rd = load_ranges(); old = dict(rd); rd[name] = ranges
        content = read_config()
        path = f'{CLIENTS_DIR}/{name}.conf'
        old_client = None
        if os.path.exists(path):
            with open(path) as f: old_client = f.read()
            new_client, n = re.subn(r'(?m)^AllowedIPs[ \t]*=.*$', 'AllowedIPs = '+route_ranges(ranges), old_client)
            if n != 1: raise ValueError('Invalid client configuration')
            if new_client != old_client: atomic_write(path, new_client)
        try: commit_config(content, ranges_data=rd)
        except Exception:
            if old_client is not None: atomic_write(path, old_client)
            raise
    except ValueError as exc: return redirect(url_for('index', err=str(exc)))
    except Exception as exc: return error_redirect(exc)
    return redirect(url_for('index', msg=f'رنج‌های دسترسی "{name}" آپدیت و اعمال شد!'))


@app.route('/delete/<name>', methods=['POST'])
@login_required
def delete(name):
    try:
        header, peers, peer = find_peer(name)
        rd, ed = load_ranges(), load_expiry(); rd.pop(name,None); ed.pop(name,None)
        commit_config(header + ''.join(p['block'] for p in peers if p['name'] != name), rd, ed, sync=True)
        for path in (f'/etc/wireguard/{name}_private.key', f'/etc/wireguard/{name}_public.key', f'{CLIENTS_DIR}/{name}.conf'):
            try: os.unlink(path)
            except FileNotFoundError: pass
    except Exception as exc: return error_redirect(exc)
    return redirect(url_for('index', msg=f'کاربر "{name}" حذف شد!'))


@app.route('/disable/<name>', methods=['POST'])
@login_required
def disable(name):
    try:
        header, peers, peer = find_peer(name)
        if not peer['disabled']:
            commit_config(header + ''.join(toggle_block(p, True) if p['name']==name else p['block'] for p in peers), sync=True)
    except Exception as exc: return error_redirect(exc)
    return redirect(url_for('index', msg=f'کاربر "{name}" غیرفعال شد!'))


@app.route('/enable/<name>', methods=['POST'])
@login_required
def enable(name):
    try:
        header, peers, peer = find_peer(name)
        if expiry_status(load_expiry().get(name))[0] == 'expired':
            return redirect(url_for('index', err='ابتدا تاریخ انقضای کاربر را اصلاح کنید.'))
        if peer['disabled']:
            commit_config(header + ''.join(toggle_block(p, False) if p['name']==name else p['block'] for p in peers), sync=True)
    except Exception as exc: return error_redirect(exc)
    return redirect(url_for('index', msg=f'کاربر "{name}" فعال شد!'))


@app.route('/download/<name>')
@login_required
def download(name):
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', name): return 'Invalid name', 400
    path = f'{CLIENTS_DIR}/{name}.conf'
    if not os.path.exists(path):
        return redirect(url_for('index', err='فایل کانفیگ پیدا نشد!'))
    return send_file(path, as_attachment=True, download_name=f'{name}.conf')

@app.route('/qr/<name>')
@login_required
def qr(name):
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', name): return 'Invalid name', 400
    path = f'{CLIENTS_DIR}/{name}.conf'
    if not os.path.exists(path):
        return '<p style="color:#f87171">فایل پیدا نشد!</p>'
    with open(path) as f: content = f.read()
    img = qrcode.make(content)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    b64 = base64.b64encode(buf.read()).decode()
    return f'<img src="data:image/png;base64,{b64}" style="max-width:280px;border-radius:8px">'

def migrate_boot_config(content):
    header, peers = split_peers(content)
    legacy = {
        'PostUp = iptables -A FORWARD -i wg0 -d 172.21.0.0/24 -j ACCEPT',
        'PostUp = iptables -A FORWARD -i wg0 -j DROP',
        'PostUp = iptables -t nat -A POSTROUTING -s 10.10.0.0/24 -d 172.21.0.0/24 -j MASQUERADE',
        'PostDown = iptables -D FORWARD -i wg0 -d 172.21.0.0/24 -j ACCEPT',
        'PostDown = iptables -D FORWARD -i wg0 -j DROP',
        'PostDown = iptables -t nat -D POSTROUTING -s 10.10.0.0/24 -d 172.21.0.0/24 -j MASQUERADE',
        'PostUp = iptables -A FORWARD -i wg0 -d 192.168.100.6 -j DROP',
        'PostDown = iptables -D FORWARD -i wg0 -d 192.168.100.6 -j DROP',
    }
    found = set()
    kept = []
    for line in header.splitlines():
        text = line.strip()
        if text in legacy:
            if text in found: raise ValueError('Duplicate legacy boot hook')
            found.add(text)
            continue
        if re.match(r'(?i)^SaveConfig\s*=\s*true', text): raise ValueError('SaveConfig=true would overwrite panel-managed config')
        if re.match(r'(?i)^(PreUp|PostUp|PreDown|PostDown)\s*=', text):
            raise ValueError('Unexpected boot hook; refusing migration')
        kept.append(line)
    if found != legacy: raise ValueError('Legacy boot hooks changed; refusing migration')
    if not any(x.strip() == '[Interface]' for x in kept): raise ValueError('Missing Interface header')
    kept.extend(['PreUp = /usr/bin/python3 /etc/wireguard/wg-panel.py --firewall',
                 'PreDown = /usr/bin/python3 /etc/wireguard/wg-panel.py --snapshot', ''])
    return '\n'.join(kept).rstrip() + '\n\n' + ''.join(toggle_block(p, True) if p['disabled'] else p['block'] for p in peers)


def selftest():
    import tempfile as _tmp
    key1, key2 = 'A'*43+'=', 'B'*43+'='
    sample = ('[Interface]\nAddress = 10.10.0.1/24\n\n'
              f'[Peer]\n# test1\nPublicKey = {key1}\nAllowedIPs = 10.10.0.2/32\n\n'
              f'[Peer]\n# test2\nPublicKey = {key2}\nAllowedIPs = 10.10.0.3/32\n')
    header, peers = split_peers(sample)
    assert len(peers) == 2 and not peers[0]['disabled']
    disabled = toggle_block(peers[1], True)
    assert disabled.startswith('#[Peer]') and '#AllowedIPs' in disabled and '#PublicKey' in disabled
    parsed = split_peers(header + peers[0]['block'] + disabled)[1][1]
    assert parsed['disabled'] and toggle_block(parsed, False) == peers[1]['block']
    legacy_disabled = sample.replace('# test2\nPublicKey', '# DISABLED: test2\n#PublicKey')
    assert '#[Peer]\n# DISABLED: test2' in normalized_config(legacy_disabled)
    try: split_peers(sample.replace('10.10.0.3/32','10.10.0.2/32'))
    except ValueError: pass
    else: raise AssertionError('duplicate IP accepted')
    rules = parse_ranges('172.21.0.0/24:80,443\n192.168.100.140:3389,145,21,22\n192.168.36.5:0\n192.168.100.10:53/udp,8000-8100/tcp')
    assert rules[1].startswith('192.168.100.140/32:') and rules[2].endswith(':0')
    assert parse_ranges('172.21.0.0/24') == ['172.21.0.0/24:0']
    assert route_ranges(['192.168.100.140:3389']) == '192.168.100.140/32, 10.10.0.0/24'
    for invalid in ('','300.0.0.1:80','172.21.0.5/24:80','10.0.0.1:65536','10.0.0.1:0,80','10.0.0.1:100-80','10.0.0.1:22;id','10.0.0.1:53/sctp'):
        try: parse_ranges(invalid)
        except ValueError: pass
        else: raise AssertionError('invalid rule accepted')
    payload = firewall_payload({'test1':rules}, sample, {'test2':'2000-01-01'})
    assert '-s 10.10.0.2/32 -d 172.21.0.0/24 -p tcp --dport 443 -j ACCEPT' in payload
    assert '-s 10.10.0.2/32 -d 172.21.0.0/24 -p udp --dport 443 -j ACCEPT' in payload
    assert '-d 192.168.100.10/32 -p udp --dport 53 -j ACCEPT' in payload
    assert '-d 192.168.100.10/32 -p tcp --dport 53 ' not in payload
    assert '--dport 8000:8100' in payload and '10.10.0.3/32' not in payload
    assert payload.endswith('-A WG_PANEL_FWD -j DROP\nCOMMIT\n')
    # Stats: first sample, repeated sample, growth, reboot, same-boot peer removal and re-add.
    def snap(rx,tx,hs): return {key1:{'rx':rx,'tx':tx,'handshake':hs}}
    st = merge_stats({},snap(100,200,50),'boot1:1')
    assert merge_stats(st,snap(100,200,50),'boot1:1') == st
    st = merge_stats(st,snap(130,250,60),'boot1:1')
    st = merge_stats(st,snap(5,10,0),'boot2:1')
    assert st['peers'][key1]['rx']==135 and st['peers'][key1]['tx']==260 and st['peers'][key1]['handshake']==60
    st = merge_stats(st,{},'boot2:1')
    st = merge_stats(st,snap(9,12,70),'boot2:1')
    assert st['peers'][key1]['rx']==144 and st['peers'][key1]['tx']==272 and st['peers'][key1]['handshake']==70
    global STATS_FILE
    old = STATS_FILE
    try:
        with _tmp.TemporaryDirectory() as d:
            STATS_FILE = os.path.join(d,'stats.json')
            save_stats(st)
            assert load_stats() == st and os.stat(STATS_FILE).st_mode & 0o777 == 0o600
    finally: STATS_FILE = old
    print('Parser, ACL generation, disabled peer, reboot counters, atomic statistics: PASS')


def check_current():
    # Read-only checks on real configuration; iptables --test does not commit rules.
    get_creds()
    content = read_config()
    _, peers = split_peers(content)
    ranges, expiry = load_ranges(), load_expiry()
    live = subprocess.run(['wg','show','wg0','allowed-ips'],capture_output=True,text=True,check=True).stdout
    observed = {}
    for line in live.splitlines():
        fields = line.split()
        if len(fields) != 2: raise ValueError('Unexpected live AllowedIPs')
        observed[fields[0]] = fields[1]
    expected = {p['pubkey']:p['ip']+'/32' for p in peers if not p['disabled']}
    if any(not p['disabled'] and expiry_status(expiry.get(p['name']))[0] == 'expired' for p in peers):
        raise ValueError('Active expired peer found; review before migration')
    if not expected or observed != expected: raise ValueError('Live peers differ from configuration; no deployment')
    apply_iptables_rules(ranges, content, expiry, test_only=True)
    print(f'Validated {len(peers)} configured peers / {len(expected)} live peers')
    print('Firewall transaction syntax: PASS')
    # Exercise Flask/Jinja without writing stats or modifying production configuration.
    global get_wg_stats
    original = get_wg_stats
    try:
        get_wg_stats = lambda: {}
        client = app.test_client()
        with client.session_transaction() as sess: sess['logged_in'] = True
        response = client.get('/')
        if response.status_code != 200 or b'viewRangesModal' not in response.data: raise RuntimeError('UI rendering failed')
        if client.post('/set-ranges', data={}).status_code != 400: raise RuntimeError('CSRF check failed')
    finally: get_wg_stats = original
    print('Flask dashboard / modal / CSRF: PASS')









@app.route("/api/system-health")
@login_required
def system_health():
    import json, os
    path = "/run/wg-panel-health.json"
    if not os.path.exists(path):
        return {"updates_count": 0, "security_count": 0, "reboot_required": False, "checked_at": None}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


# --- WG_SERVER_NOTES_START ---
WG_NOTES_FILE = "/etc/wireguard/peer-notes.json"

def _wg_read_notes():
    import json, os
    if "neon" in globals() and hasattr(globals()["neon"], "get_notes"):
        try:
            data = globals()["neon"].get_notes()
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    if not os.path.exists(WG_NOTES_FILE):
        return {}
    try:
        with open(WG_NOTES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def _wg_write_notes(data):
    import json, os, tempfile
    if "neon" in globals() and hasattr(globals()["neon"], "save_notes"):
        try:
            globals()["neon"].save_notes(data)
            return
        except Exception:
            pass
    os.makedirs(os.path.dirname(WG_NOTES_FILE), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(WG_NOTES_FILE), prefix=".notes_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, WG_NOTES_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

@app.route("/api/peer-notes", methods=["GET", "POST"])
@login_required
def api_peer_notes():
    from flask import request, jsonify
    if request.method == "GET":
        return jsonify(_wg_read_notes())
    payload = request.get_json(silent=True) or {}
    peer = str(payload.get("peer", "")).strip()
    note = str(payload.get("note", "")).strip()
    if not peer:
        return jsonify({"ok": False, "error": "peer required"}), 400
    notes = _wg_read_notes()
    if note:
        notes[peer] = note
    else:
        notes.pop(peer, None)
    _wg_write_notes(notes)
    return jsonify({"ok": True, "peer": peer, "note": note})

@app.route("/api/system-health/refresh", methods=["POST"])
@login_required
def api_system_health_refresh():
    import json, os, subprocess
    from flask import jsonify
    script_path = "/usr/local/bin/wg-update-status.sh"
    if os.path.exists(script_path):
        subprocess.run([script_path], check=False, timeout=25)
    health_path = "/run/wg-panel-health.json"
    if not os.path.exists(health_path):
        return jsonify({"updates_count": 0, "security_count": 0, "reboot_required": False, "checked_at": None})
    with open(health_path, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))
# --- WG_SERVER_NOTES_END ---

if __name__ == '__main__':
    args = sys.argv[1:]
    if args == ['--firewall']:
        apply_iptables_rules()
    elif args == ['--snapshot']:
        get_wg_stats()
    elif args == ['--seed-stats']:
        stats = get_wg_stats(strict=True)
        print('Persistent statistics initialized:', len(stats))
    elif args == ['--selftest']:
        selftest()
    elif args == ['--prepare-config']:
        sys.stdout.write(migrate_boot_config(read_config()))
    elif args == ['--expire']:
        print('Expired peers disabled:', expire_peers())
    elif args == ['--check']:
        check_current()
    elif args:
        sys.exit('Invalid argument')
    else:
        os.umask(0o077)
        app.secret_key = session_key()
        get_creds()
        os.makedirs(CLIENTS_DIR, exist_ok=True)
        apply_iptables_rules()
        get_wg_stats()
        signal.signal(signal.SIGTERM, stats_shutdown)
        signal.signal(signal.SIGINT, stats_shutdown)
        threading.Thread(target=stats_worker, daemon=True, name='wg-stats').start()
        app.run(host=os.environ.get('WG_PANEL_HOST', '0.0.0.0'), port=int(os.environ.get('WG_PANEL_PORT', '8080')), debug=False)


