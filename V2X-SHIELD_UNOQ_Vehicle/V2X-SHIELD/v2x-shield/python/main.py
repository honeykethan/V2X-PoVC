"""Bench-only CAN/V2X integration test. Wireless commands require trusted Ed25519 signatures."""
import os
import socket
import time
from arduino.app_utils import App, Bridge
from CANsec import CANSecurityEngine
from config import load_config
from signature import load_signing_key
from message_protocol import encode_signed, SignedReceiver, load_registry
from message_protocol import create_message, serialize_message, deserialize_message, protect_private, PRIVATE_TYPES
from encryption import load_encryption_key
import LEDmatrix
from wifi_broadcast import BroadcastReceiver, BroadcastSender

cfg = load_config()
can_sec = CANSecurityEngine()
signing_key = load_signing_key(cfg.signing_key_file)
encryption_key = load_encryption_key(cfg.encryption_key_file)
secure_rx = SignedReceiver(load_registry(cfg.trusted_keys_file), cfg.max_message_age_seconds)
# Explicit opt-in for isolated LED bench testing only.
bench = True
# Local synthetic commands, independent of Wi-Fi: cycle 600/700 every 5 s.
local_test = False
tx = BroadcastSender(address=cfg.bridge_host, port=cfg.bridge_tx_port, max_packet_size=cfg.max_packet_size)
rx = BroadcastReceiver(port=cfg.bridge_rx_port, timeout_seconds=0.001, max_packet_size=cfg.max_packet_size)
seq = 0
initialized = False
start = time.monotonic()
last_bsm = last_hazard = last_command = -1e9
last_local = None
peers = {}
traffic = None
last_states = {}
last_logs = {}
TTL = 1.5
shield_enabled = True
shield_display = None
switch_candidate = True
switch_since = time.monotonic()
last_switch_poll = -1e9
CAN_IDS = (100, 200, 300, 400, 500)
can_tx_allowed = False
can_fault = False

def poll_shield():
    global shield_enabled, shield_display, switch_candidate, switch_since, last_switch_poll, traffic, last_hazard, last_bsm
    now = time.monotonic()
    if now - last_switch_poll < 0.02:
        return
    last_switch_poll = now
    try:
        value = Bridge.call('get_shield_enabled')
        if type(value) is not bool:
            raise ValueError('Invalid switch RPC')
    except Exception:
        value = True  # fail secure
        switch_candidate = True
        switch_since = now - 0.05
    if value != switch_candidate:
        switch_candidate, switch_since = value, now
    if now - switch_since >= 0.05 and shield_enabled != switch_candidate:
        shield_enabled = switch_candidate
        peers.clear()
        traffic = None
        last_hazard = last_bsm = -1e9
    # Display is updated after CAN coherence evaluation.


def update_display(valid):
    global shield_display
    healthy = shield_enabled and valid and can_tx_allowed
    if shield_display != healthy:
        if healthy:
            LEDmatrix.on(animate=True)
        else:
            LEDmatrix.off()
        shield_display = healthy
        print('[SHIELD HEALTH]', healthy, flush=True)


def publish(kind, payload):
    global seq
    if not can_tx_allowed:
        return False
    try:
        message = create_message(cfg.device_id, kind, seq, time.time(), payload)
        if shield_enabled:
            if kind in PRIVATE_TYPES and kind != 'SECURITY_STATUS':
                message = protect_private(message, encryption_key)
            packet = encode_signed(message, signing_key)
        else:
            packet = serialize_message(message)
        tx.send(packet)
        seq += 1
        return True
    except (ValueError, OSError) as exc:
        print('[V2X TX ERROR]', exc, flush=True)
        return False


def poll_can():
    global can_fault
    for _ in range(32):
        raw = Bridge.call('get_can_frame')
        if not raw or raw == 'NONE':
            break
        rec = can_sec.process_rpc_frame(raw)
        if rec is None:
            continue
        cid = rec['can_id']
        if cid in CAN_IDS and not rec['signature_verified']:
            can_fault = True
        now = time.monotonic()
        state = (rec['status'], rec['values'].get('hazard'))
        if last_states.get(cid) != state or now - last_logs.get(cid, -1e9) >= 1:
            print(f'[CAN RX {cid}] {rec}', flush=True)
            last_states[cid], last_logs[cid] = state, now


def update_can_gate():
    global can_tx_allowed, can_fault, last_bsm, last_hazard, last_local
    previous = can_tx_allowed
    records = can_sec.get_all_states()
    bad = any(records.get(cid, {}).get('status', '').startswith(
        ('UNSIGNED_FRAME', 'MAC_MISMATCH', 'REPLAY_DETECTED', 'INVALID_DLC', 'INVALID_HAZARD_PAYLOAD'))
        for cid in CAN_IDS)
    if bad:
        can_fault = True
    if can_fault:
        can_tx_allowed = False
    if not bad and all(can_sec.is_fresh(cid) for cid in CAN_IDS):
        can_fault = False
        can_tx_allowed = True
    # Missing ECUs alone do not disable an established authenticated link.
    if previous != can_tx_allowed:
        last_bsm = last_hazard = -1e9
        last_local = None
        print('[CAN SECURITY] WIFI TX', 'ENABLED' if can_tx_allowed else 'BLOCKED', flush=True)


def poll_wifi():
    global traffic
    for _ in range(16):
        try:
            raw, _ = rx.receive()
        except socket.timeout:
            break
        except (ValueError, OSError) as exc:
            print('[UDP RX ERROR]', exc, flush=True)
            break
        try:
            # Always authenticate incoming signed traffic. The local demo switch
            # affects outgoing security only; never promote raw data to CAN commands.
            msg = secure_rx.decode(raw)
            sender, kind, payload = msg['sender_id'], msg['message_type'], msg['payload']
            if sender == cfg.device_id or abs(time.time() - msg['timestamp']) > cfg.max_message_age_seconds:
                continue
            if sender in {'UNO-Q-01', 'UNO-Q-02'}:
                if kind in {'SECURITY_STATUS', 'HAZARD', 'BSM'}:
                    if payload.get('povc_valid') is not True:
                        peers.pop(sender, None)
                        continue
                else:
                    continue  # Private telemetry is not used for CAN commands.
            elif sender == 'RSU-01':
                if payload.get('povc_valid') != 'NA':
                    traffic = None
                    continue
            else:
                continue
            if kind == 'HAZARD' and sender in {'UNO-Q-01', 'UNO-Q-02'} and type(payload.get('active')) is bool:
                peers[sender] = (payload['active'], time.monotonic())
                print('[SIGNED HAZARD]', sender, payload['active'], flush=True)
            elif kind == 'SPAT' and sender == 'RSU-01' and payload.get('signal') in ('RED', 'GREEN', 'YELLOW'):
                traffic = (payload['signal'] == 'RED', time.monotonic())
                print('[SIGNED SPAT]', payload['signal'], flush=True)
            elif kind == 'BSM':
                print('[WIFI BSM]', sender, payload, flush=True)
        except (ValueError, TypeError, KeyError) as exc:
            print('[UDP ignored]', exc, flush=True)


def send_command(cid, state):
    frame = can_sec.create_secure_command(cid, state)
    ok = Bridge.call('send_can_frame', frame)
    print(f'[CAN TX {cid}] state={int(state)} RPC={ok} frame={frame}', flush=True)


def loop():
    global initialized, last_bsm, last_hazard, last_command, last_local, can_tx_allowed, can_fault
    if not initialized:
        print('[CAN INIT]', Bridge.call('set_can_bitrate', '500000'), flush=True)
        print(f'[BENCH] node={cfg.device_id} wireless_commands={bench} local_test={local_test}', flush=True)
        initialized = True
    try:
        poll_shield()
        poll_can()
        update_can_gate()
        now = time.monotonic()
        valid, status = can_sec.check_povc()
        update_display(valid)
        local = can_sec.get_ecu_state(500)['values'].get('hazard') if can_sec.is_fresh(500, 0.5) else None
        if local is not None and (local != last_local or now - last_hazard >= 0.1):
            if publish('HAZARD', {'active': local, 'povc_valid': valid}):
                last_hazard, last_local = now, local
        elif local is None:
            last_local = None  # Stop publishing; remote bench gateway expires the state.
        if now - last_bsm >= cfg.tx_interval_seconds:
            last_bsm = now
            if valid:
                public = {k:v for k,v in can_sec.get_ecu_state(300)['values'].items() if k != 'fv'}
                publish('BSM', dict(public, povc_valid=valid))
                private = {}
                for cid in (100, 200, 300):
                    private.update({k:v for k,v in can_sec.get_ecu_state(cid)['values'].items() if k != 'fv'})
                publish('TELEMETRY', private)
            diagnostics = {str(cid): {'status': rec['status'], 'verified': rec['signature_verified'],
                                      'fresh': can_sec.is_fresh(cid)}
                           for cid, rec in can_sec.get_all_states().items()}
            faults = can_sec.get_ecu_state(400)['values'] if can_sec.is_fresh(400) else {}
            publish('DIAGNOSTICS', {'ecus': diagnostics, 'faults': {k:v for k,v in faults.items() if k != 'fv'},
                                    'povc_valid': valid, 'status': status})
            publish('SECURITY_STATUS', {'povc_valid': valid, 'status': status})
        poll_wifi()
        now = time.monotonic()
        if (bench or local_test) and now - last_command >= 0.5:
            last_command = now
            if local_test:
                phase = int((now - start) / 5) % 4
                hazard, red = phase == 1, phase == 3
            else:
                hazard = any(active and now - seen <= TTL for active, seen in peers.values())
                red = bool(traffic and traffic[0] and now - traffic[1] <= TTL)
            send_command(600, hazard)
            send_command(700, red)
    except Exception as exc:
        can_tx_allowed = False
        can_fault = True
        update_display(False)
        print('[LOOP ERROR]', exc, flush=True)
    time.sleep(0.01)


App.run(user_loop=loop)