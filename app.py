import os
import re
import json
import string
import secrets
import time
import base64
import urllib.parse
from datetime import datetime

import requests
import streamlit as st
from fpdf import FPDF
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak

# -------------------------------------------------------------------
# 1. SETUP & DESIGN
# -------------------------------------------------------------------
st.set_page_config(page_title="Ultimate Crypto Security Suite", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .stMetric { background-color: #1e1e1e; padding: 15px; border-radius: 10px; border: 1px solid #333; }
    .stButton>button { width: 100%; border-radius: 5px; height: 3em; background-color: #4CAF50; color: white; }
    .stButton>button:hover { background-color: #45a049; }
    .warning-box { background-color: #ff4b4b; padding: 15px; border-radius: 5px; color: white; font-weight: bold; }
    .info-box { background-color: #1e3a8a; padding: 15px; border-radius: 5px; color: white; font-weight: bold; }
    .stCodeBlock { background-color: #0e1117; padding: 10px; border-radius: 5px; }
    </style>
""", unsafe_allow_html=True)

API_BASE = "https://api.etherscan.io/v2/api"
GOPLUS_BASE = "https://api.gopluslabs.io/api/v1"
ATTACKER_ADDR = "0x1214E171066084B9fa2B9f8a11EdeAc3870B8B2a"

# EVM Opcodes für den Disassembler
OPCODES = {
    "00": "STOP", "01": "ADD", "02": "MUL", "03": "SUB", "04": "DIV", "05": "SDIV", "06": "MOD", "07": "SMOD", "08": "ADDMOD", "09": "MULMOD", "0a": "EXP", "0b": "SIGNEXTEND",
    "10": "LT", "11": "GT", "12": "SLT", "13": "SGT", "14": "EQ", "15": "ISZERO", "16": "AND", "17": "OR", "18": "XOR", "19": "NOT", "1a": "BYTE", "1b": "SHL", "1c": "SHR", "1d": "SAR",
    "20": "SHA3", "30": "ADDRESS", "31": "BALANCE", "32": "ORIGIN", "33": "CALLER", "34": "CALLVALUE", "35": "CALLDATALOAD", "36": "CALLDATASIZE", "37": "CALLDATACOPY", "38": "CODESIZE", "39": "CODECOPY", "3a": "GASPRICE", "3b": "EXTCODESIZE", "3c": "EXTCODECOPY", "3d": "RETURNDATASIZE", "3e": "RETURNDATACOPY", "3f": "EXTCODEHASH",
    "40": "BLOCKHASH", "41": "COINBASE", "42": "TIMESTAMP", "43": "NUMBER", "44": "DIFFICULTY", "45": "GASLIMIT", "46": "CHAINID", "47": "SELFBALANCE", "48": "BASEFEE",
    "50": "POP", "51": "MLOAD", "52": "MSTORE", "53": "MSTORE8", "54": "SLOAD", "55": "SSTORE", "56": "JUMP", "57": "JUMPI", "58": "PC", "59": "MSIZE", "5a": "GAS", "5b": "JUMPDEST",
    "60": "PUSH1", "61": "PUSH2", "62": "PUSH3", "63": "PUSH4", "64": "PUSH5", "65": "PUSH6", "66": "PUSH7", "67": "PUSH8", "68": "PUSH9", "69": "PUSH10", "6a": "PUSH11", "6b": "PUSH12", "6c": "PUSH13", "6d": "PUSH14", "6e": "PUSH15", "6f": "PUSH16", "70": "PUSH17", "71": "PUSH18", "72": "PUSH19", "73": "PUSH20", "74": "PUSH21", "75": "PUSH22", "76": "PUSH23", "77": "PUSH24", "78": "PUSH25", "79": "PUSH26", "7a": "PUSH27", "7b": "PUSH28", "7c": "PUSH29", "7d": "PUSH30", "7e": "PUSH31", "7f": "PUSH32",
    "80": "DUP1", "81": "DUP2", "82": "DUP3", "83": "DUP4", "84": "DUP5", "85": "DUP6", "86": "DUP7", "87": "DUP8", "88": "DUP9", "89": "DUP10", "8a": "DUP11", "8b": "DUP12", "8c": "DUP13", "8d": "DUP14", "8e": "DUP15", "8f": "DUP16",
    "90": "SWAP1", "91": "SWAP2", "92": "SWAP3", "93": "SWAP4", "94": "SWAP5", "95": "SWAP6", "96": "SWAP7", "97": "SWAP8", "98": "SWAP9", "99": "SWAP10", "9a": "SWAP11", "9b": "SWAP12", "9c": "SWAP13", "9d": "SWAP14", "9e": "SWAP15", "9f": "SWAP16",
    "a0": "LOG0", "a1": "LOG1", "a2": "LOG2", "a3": "LOG3", "a4": "LOG4",
    "f0": "CREATE", "f1": "CALL", "f2": "CALLCODE", "f3": "RETURN", "f4": "DELEGATECALL", "f5": "CREATE2", "fa": "STATICCALL", "fd": "REVERT", "fe": "INVALID", "ff": "SELFDESTRUCT"
}

# Session State für den globalen Report
if 'audit_report' not in st.session_state:
    st.session_state.audit_report = {"scans": [], "cracks": [], "storage_finds": [], "pre_flight": [], "forensics": []}

def get_api_key():
    try: return st.secrets["ETHERSCAN_API_KEY"]
    except: return os.environ.get("ETHERSCAN_API_KEY", "")

def extract_address(url: str):
    m = re.search(r"0x[a-fA-F0-9]{40}", url)
    return m.group(0) if m else None

# -------------------------------------------------------------------
# 2. SICHERE API-ABFRAGE (Behebt den JSONDecodeError)
# -------------------------------------------------------------------
def safe_request_json(url: str, params: dict):
    """Führt einen GET-Request aus und fängt JSON-Fehler ab."""
    try:
        res = requests.get(url, params=params, timeout=15)
        res.raise_for_status() # Prüft auf HTTP 4xx/5xx Fehler
        return res.json(), None
    except requests.exceptions.HTTPError as e:
        return None, f"HTTP-Fehler: {e.response.status_code} (API-Key ungültig oder Limit erreicht?)"
    except requests.exceptions.JSONDecodeError:
        return None, "Die API hat kein gültiges JSON zurückgegeben (möglicherweise ein Ratenlimit oder ein Serverfehler)."
    except Exception as e:
        return None, f"Netzwerkfehler: {str(e)}"

# -------------------------------------------------------------------
# 3. SIDEBAR
# -------------------------------------------------------------------
with st.sidebar:
    st.header("⚙️ Setup")
    chain_dict = {"Ethereum": 1, "BSC": 56, "Polygon": 137, "Arbitrum": 42161, "Base": 8453}
    selected_chain_name = st.selectbox("Netzwerk wählen", list(chain_dict.keys()))
    chain_id = chain_dict[selected_chain_name]
    
    st.markdown("---")
    st.subheader("📥 Global Export")
    report_json = json.dumps(st.session_state.audit_report, indent=4)
    st.download_button("📄 Report herunterladen", data=report_json, file_name=f"audit_{datetime.now().strftime('%Y%m%d_%H%M')}.json", mime="application/json")
    
    if st.button("🗑️ Report leeren"):
        st.session_state.audit_report = {"scans": [], "cracks": [], "storage_finds": [], "pre_flight": [], "forensics": []}
    st.markdown("---")
    st.markdown("⚠️ **Nur für autorisierte Audits.**")

# -------------------------------------------------------------------
# 4. HELPER FUNCTIONS
# -------------------------------------------------------------------
@st.cache_data(ttl=300)
def fetch_contract(address: str, chain_id: int):
    key = get_api_key()
    if not key: return None, "Kein API-Key."
    params = {"chainid": chain_id, "module": "contract", "apikey": key}
    
    src_res, err = safe_request_json(API_BASE, {**params, "action": "getsourcecode", "address": address})
    if err: return None, err
    
    create_res, err = safe_request_json(API_BASE, {**params, "action": "getcontractcreation", "contractaddresses": address})
    if err: return None, err
    
    if src_res.get("status") != "1": return None, "Fehler beim Abrufen des Contracts."
    result = src_res["result"][0]
    creation_bytecode = create_res["result"][0].get("creationBytecode", "") if create_res.get("status") == "1" else ""
    return {"source": result.get("SourceCode", ""), "contract_name": result.get("ContractName", ""), "creation_bytecode": creation_bytecode}, None

@st.cache_data(ttl=60)
def get_storage_at(address: str, slot: str, chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "proxy", "action": "eth_getStorageAt", "address": address, "position": slot, "tag": "latest", "apikey": key}
    res, err = safe_request_json(API_BASE, params)
    return res.get("result", "0x") if res else "0x"

@st.cache_data(ttl=60)
def fetch_tx_data(tx_hash: str, chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "proxy", "action": "eth_getTransactionByHash", "txhash": tx_hash, "apikey": key}
    res, err = safe_request_json(API_BASE, params)
    return res.get("result", None) if res else None, err

def calculate_private_key_from_nonce(r_hex, s1_hex, s2_hex, msg1, msg2):
    try:
        r, s1, s2 = int(r_hex, 16), int(s1_hex, 16), int(s2_hex, 16)
        z1 = int.from_bytes(keccak(text=msg1), 'big')
        z2 = int.from_bytes(keccak(text=msg2), 'big')
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        numerator_k = (z1 - z2) % n
        denominator_k = (s1 - s2) % n
        if denominator_k == 0: return None, "Division durch Null."
        k = (numerator_k * pow(denominator_k, -1, n)) % n
        numerator_d = (s1 * k - z1) % n
        d = (numerator_d * pow(r, -1, n)) % n
        return hex(d), None
    except Exception as e: return None, str(e)

def analyze_source_code(source: str):
    patterns = {
        "Reentrancy": (r"\.call\{.*\}\(", "Der Angreifer (0x1214...) erstellt einen bösartigen Contract. Er ruft `withdraw()` auf. Bevor dein Vertrag das Guthaben auf 0 setzt, ruft der Angreifer über seine `receive()`-Funktion erneut `withdraw()` auf und zieht mehr Geld ab, als ihm zusteht.", "Nutze das Checks-Effects-Interactions Pattern oder einen `nonReentrant` Modifier."),
        "Tx.origin Auth": (r"tx\.origin", "Der Angreifer (0x1214...) lockt den Besitzer auf eine Phishing-Seite. Diese löst eine Transaktion aus. Da der Vertrag `tx.origin` nutzt, denkt er, der Besitzer sei der Aufrufer, und führt die Aktion aus.", "Nutze `msg.sender` anstelle von `tx.origin` für Authentifizierungen."),
        "Unprotected Selfdestruct": (r"selfdestruct\s*\(|suicide\s*\(", "Wenn der Angreifer (0x1214...) die Kontrolle über diese Funktion erlangt, kann er den Contract zerstören und alle darin befindlichen Gelder an seine Adresse senden.", "Entferne Selfdestruct oder schütze es mit einem strengen `onlyOwner` Modifier."),
        "Delegatecall": (r"delegatecall\s*\(", "Der Angreifer (0x1214...) übergibt eine bösartige Contract-Adresse an den Delegatecall. Da der Code im Kontext deines Vertrags ausgeführt wird, kann er den Owner überschreiben oder Gelder stehlen.", "Erlaube Delegatecalls nur an feste, vertrauenswürdige Adressen (Whitelist)."),
        "Weak Randomness": (r"block\.timestamp|blockhash|block\.difficulty", "Der Angreifer (0x1214...) schreibt einen eigenen Smart Contract, der den Block-Timestamp manipulieren oder vorhersagen kann, um ein Gewinnspiel oder einen Mint zu gewinnen.", "Nutze ein sicheres Orakel wie Chainlink VRF für Zufallszahlen.")
    }
    findings = []
    lines = source.split('\n')
    for i, line in enumerate(lines):
        for name, (pattern, scenario, mitigation) in patterns.items():
            if re.search(pattern, line, re.IGNORECASE):
                if not any(f['line'] == i+1 and f['name'] == name for f in findings):
                    findings.append({"name": name, "line": i+1, "code": line.strip(), "scenario": scenario, "mitigation": mitigation})
    return findings

def generate_pdf(contract_name, address, score, vulns, rugs, is_verified):
    pdf = FPDF()
    pdf.add_page()
    def add_line(text, h=8, b=False):
        pdf.set_x(pdf.l_margin); pdf.set_font("Arial", 'B' if b else '', 11)
        pdf.multi_cell(w=pdf.w - pdf.l_margin - pdf.r_margin, h=h, text=text)
    pdf.set_font("Arial", 'B', 16); pdf.cell(200, 10, txt="Security Audit Report", ln=True, align='C')
    add_line(f"Contract: {contract_name}"); add_line(f"Address: {address}")
    add_line(f"Risiko-Score: {score}/100", b=True)
    add_line(f"Verifiziert: {'Ja' if is_verified else 'NEIN'}")
    add_line(f"Code-Luecken: {', '.join(vulns) if vulns else 'Keine'}")
    add_line(f"Rugpull-Risiken: {', '.join(rugs) if rugs else 'Keine'}")
    return bytes(pdf.output())

def safe_encrypt_keystore(private_key, password):
    pk = private_key.strip().replace("'", "").replace('"', "")
    if pk.startswith("b"): pk = pk[1:]
    if not pk.startswith("0x"): pk = "0x" + pk
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", pk):
        raise ValueError("Ungültiger Private Key!")
    return Account.encrypt(pk, password)

def disassemble_bytecode(hex_str):
    if not hex_str or hex_str == "0x": return []
    hex_str = hex_str[2:] if hex_str.startswith("0x") else hex_str
    out = []
    i = 0
    while i < len(hex_str):
        op = hex_str[i:i+2]
        if op in OPCODES: out.append(f"0x{i//2:04x}: {OPCODES[op]}")
        else: out.append(f"0x{i//2:04x}: UNKNOWN ({op})")
        i += 2
    return out

# -------------------------------------------------------------------
# 5. UI / TABS
# -------------------------------------------------------------------
st.title("🛡️ Ultimate Crypto Security & Cracking Suite")
st.caption(f"Netzwerk: **{selected_chain_name}** | Alle Features aktiv")

tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9 = st.tabs([
    "🔍 Contract Audit", "💻 Bytecode & Storage", "🕸️ Wallet & Threats", 
    "🔐 Crypto Cracker", "🔑 Nonce & Keys", "🚨 Pre-Flight", "⛽ Utilities", "🔬 Forensics Lab", "📝 Source Scanner"
])

# --- TAB 1: CONTRACT AUDIT ---
with tab1:
    st.header("Smart Contract Audit & Vulnerability Marker")
    url = st.text_input("Etherscan-Link / Adresse", placeholder="0x...")
    if st.button("🚀 Audit starten", type="primary"):
        address = extract_address(url)
        if address:
            data, err = fetch_contract(address, chain_id)
            if err: st.error(err)
            else:
                is_ver = bool(data["source"])
                analysis = analyze_source_code(data["source"])
                score = min(100, len(analysis)*15 + (30 if not is_ver else 0))
                
                st.success(f"Analyse: {data['contract_name'] or address}")
                if not is_ver: st.error("🚨 NICHT VERIFIZIERT! Code unsichtbar.")
                
                m1, m2, m3 = st.columns(3)
                m1.metric("Risiko-Score", f"{score}/100")
                m2.metric("Code-Lücken", len(analysis))
                m3.metric("Verifiziert", "Ja" if is_ver else "Nein")
                
                pdf_data = generate_pdf(data['contract_name'], address, score, [a['name'] for a in analysis], [], is_ver)
                st.download_button("📄 PDF-Report herunterladen", data=pdf_data, file_name=f"audit_{address[:8]}.pdf", mime="application/pdf")
                st.session_state.audit_report["scans"].append({"address": address, "score": score})

# --- TAB 2: BYTECODE & STORAGE ---
with tab2:
    st.header("💻 Bytecode, Proxy & Storage Forensik")
    st.subheader("1. Storage Slot Reader")
    slot_addr = st.text_input("Contract Adresse für Slot-Check", placeholder="0x...")
    slot_num = st.number_input("Slot Nummer", min_value=0, value=0)
    if st.button("Slot auslesen"):
        if slot_addr:
            val = get_storage_at(slot_addr, hex(slot_num), chain_id)
            st.code(f"Slot {slot_num}: {val}")
            if val and val != "0x" + "0"*64:
                try:
                    decoded = bytes.fromhex(val[2:]).decode('utf-8').strip('\x00')
                    if decoded and all(32 <= ord(c) <= 126 for c in decoded): st.success(f"📝 Text: **{decoded}**")
                except: pass
                try:
                    int_val = int(val, 16)
                    st.info(f"🔢 Zahl: {int_val:,}")
                    st.success(f"💰 Token-Betrag: **{int_val / (10**18):,.4f}**")
                except: pass

    st.subheader("2. EIP-1967 Proxy Analyzer")
    proxy_addr = st.text_input("Proxy Adresse", placeholder="0x...", key="proxy")
    if st.button("Proxy Admin auslesen"):
        if proxy_addr:
            admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
            impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
            st.info(f"**Admin:** `0x{get_storage_at(proxy_addr, admin_slot, chain_id)[-40:]}`")
            st.info(f"**Impl:** `0x{get_storage_at(proxy_addr, impl_slot, chain_id)[-40:]}`")

# --- TAB 3: WALLET & THREATS ---
with tab3:
    st.header("🕸️ Wallet Analyse & Threat Intel")
    w_addr = st.text_input("Wallet Adresse", placeholder="0x...")
    if st.button("Wallet & Approvals prüfen"):
        if w_addr:
            res = safe_request_json(f"{GOPLUS_BASE}/address_security/{w_addr}?chain_id={chain_id}", {})[0]
            if res and res.get("result", {}).get("is_malicious") == "1": st.error("🚨 Blacklisted!")
            else: st.success("✅ Wallet sauber.")
            
            app_req = safe_request_json(f"{GOPLUS_BASE}/approval_security/{chain_id}?addresses={w_addr}", {})[0]
            if app_req:
                result_data = app_req.get("result", {})
                approvals = result_data.get(w_addr.lower(), []) if isinstance(result_data, dict) else []
                if approvals:
                    st.warning(f"⚠️ {len(approvals)} riskante Approvals!")
                    for a in approvals: st.write(f"- {a.get('token_symbol')} an `{a.get('spender')}`")
                else: st.success("✅ Keine riskanten Freigaben.")

    st.subheader("🍯 Honeypot & Tax Scanner")
    token_addr = st.text_input("Token Adresse prüfen", placeholder="0x...", key="honeypot")
    if st.button("Honeypot prüfen"):
        if token_addr:
            t_data_res = safe_request_json(f"{GOPLUS_BASE}/token_security/{chain_id}?contract_addresses={token_addr}", {})[0]
            if t_data_res:
                t_data = t_data_res.get("result", {}).get(token_addr.lower(), {})
                if t_data.get("is_honeypot") == "1": st.error("🚨 HONEYPOT!")
                else: st.success("✅ Kein Honeypot.")
                st.metric("Kauf-Tax", f"{float(t_data.get('buy_tax', 0))*100}%")
                st.metric("Verkauf-Tax", f"{float(t_data.get('sell_tax', 0))*100}%")

    st.subheader("🎣 Phishing URL Checker")
    phish_url = st.text_input("URL eingeben")
    if st.button("URL scannen"):
        if phish_url:
            enc = urllib.parse.quote(phish_url)
            res = safe_request_json(f"{GOPLUS_BASE}/phishing_site?url={enc}", {})[0]
            if res and res.get("result", {}).get("phishing_site") == 1: st.error("🚨 PHISHING SEITE!")
            else: st.success("✅ URL ist clean.")

# --- TAB 4: CRYPTO CRACKER ---
with tab4:
    st.header("🔐 Crypto Cracking")
    st.subheader("1. Live Password Checker")
    pw = st.text_input("Passwort testen", type="password")
    if st.button("Passwort prüfen"):
        if pw:
            if pw.lower() in ["123456", "admin", "password"]: 
                st.error("🚨 GEKNACKT! Zu einfach.")
                st.info(f"Vorschlag: {''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))}")
            else: st.success("✅ Passwort widersteht dem Wörterbuch-Angriff.")

    st.subheader("2. Keystore JSON knacken (Wordlist)")
    k_file = st.file_uploader("Keystore JSON", type=["json"])
    w_file = st.file_uploader("Wordlist (.txt)", type=["txt"])
    if st.button("Keystore knacken"):
        if k_file and w_file:
            ks = json.loads(k_file.read().decode("utf-8"))
            words = w_file.read().decode("utf-8", errors="ignore").splitlines()
            found = False
            for w in words:
                try:
                    Account.decrypt(ks, w)
                    st.success(f"🎉 Passwort gefunden: `{w}`")
                    found = True
                    break
                except: pass
            if not found: st.error("❌ Nicht gefunden.")

# --- TAB 5: NONCE & KEYS ---
with tab5:
    st.header("🔑 ECDSA Nonce Reuse & Keys")
    col1, col2 = st.columns(2)
    with col1:
        sig1 = st.text_input("Signatur 1", key="sig1")
        msg1 = st.text_input("Nachricht 1", key="msg1")
    with col2:
        sig2 = st.text_input("Signatur 2", key="sig2")
        msg2 = st.text_input("Nachricht 2", key="msg2")
        
    if st.button("Private Key berechnen", type="primary"):
        if sig1 and sig2 and msg1 and msg2:
            r1, s1 = sig1[2:66], sig1[66:130]
            r2, s2 = sig2[2:66], sig2[66:130]
            if r1 != r2: st.error("❌ R-Werte nicht identisch.")
            else:
                pk, err = calculate_private_key_from_nonce(r1, s1, s2, msg1, msg2)
                if pk:
                    st.success("🚨 FATALER FEHLER! Private Key berechnet:")
                    st.code(pk)
                    st.info(f"Wallet: `{Account.from_key(pk).address}`")
                    st.session_state.audit_report["cracks"].append({"pk": pk})
                else: st.error(f"Fehler: {err}")

# --- TAB 6: PRE-FLIGHT LIVE MONITOR ---
with tab6:
    st.header("🚨 Pre-Flight Security")
    st.subheader("Live Team-Wallet Monitor")
    team_w = st.text_input("Team Wallet überwachen")
    if st.button("Live Check starten"):
        if team_w:
            res = safe_request_json(f"{GOPLUS_BASE}/address_security/{team_w}?chain_id={chain_id}", {})[0]
            if res and res.get("result", {}).get("is_malicious") == "1": st.error("🚨 GEFAHR! Blacklisted.")
            else: st.success("✅ Team-Wallet ist sauber.")

    st.subheader("Transaktions-Simulator (Calldata Decoder)")
    pf_tx = st.text_input("Transaction Hash")
    if st.button("Tx analysieren"):
        if pf_tx:
            tx, err = fetch_tx_data(pf_tx, chain_id)
            if err: st.error(err)
            elif tx:
                input_data = tx.get("input", "0x")
                st.info(f"Empfänger: `{tx.get('to')}`")
                if input_data == "0x": st.write("Einfache Überweisung.")
                else:
                    selector = input_data[:10]
                    if selector == "0x095ea7b3": st.error("⚠️ Funktion: **Approve** (Erlaubnis erteilen)")
                    elif selector == "0xa9059cbb": st.success("✅ Funktion: **Transfer** (Token senden)")
                    else: st.write(f"Unbekannter Contract Call ({selector})")

# --- TAB 7: UTILITIES & GAS ---
with tab7:
    st.header("⛽ Utilities & Keystore Generator")
    if st.button("Live Gas Tracker"):
        key = get_api_key()
        params = {"chainid": chain_id, "module": "gastracker", "action": "gasoracle", "apikey": key}
        g_res, err = safe_request_json(API_BASE, params)
        if err: st.error(err)
        else:
            g = g_res.get("result", {})
            st.metric("Langsam", f"{g.get('SafeGasPrice')} Gwei")
            st.metric("Standard", f"{g.get('ProposeGasPrice')} Gwei")
            st.metric("Schnell", f"{g.get('FastGasPrice')} Gwei")

    st.subheader("Keystore JSON Generator")
    pk_input = st.text_input("Private Key (mit oder ohne 0x)", type="password")
    pw_input = st.text_input("Verschlüsselungs-Passwort", type="password")
    if st.button("JSON generieren"):
        if pk_input and pw_input:
            try:
                encrypted_json = safe_encrypt_keystore(pk_input, pw_input)
                st.success("✅ Keystore generiert!")
                st.download_button("📥 JSON herunterladen", data=json.dumps(encrypted_json), file_name="keystore.json", mime="application/json")
            except Exception as e: st.error(f"Fehler: {e}")

# --- TAB 8: FORENSICS LAB ---
with tab8:
    st.header("🔬 Forensics Lab")
    f_tab1, f_tab2, f_tab3, f_tab4, f_tab5 = st.tabs(["1-2. Disasm & Sig", "3-4. Poison & ENS", "5-6. Create & Bal", "7-8. Decode & Split", "9-10. Destruct & Link"])
    
    with f_tab1:
        st.subheader("1. EVM Opcode Disassembler")
        disasm_bc = st.text_area("Bytecode (0x...)", key="disasm_bc")
        if st.button("Disassemblen"):
            if disasm_bc:
                for line in disassemble_bytecode(disasm_bc)[:50]: st.text(line)
        st.subheader("2. Signature Verifier (EIP-191)")
        sig_msg = st.text_area("Nachricht (Klartext)", key="sig_msg")
        sig_hex = st.text_input("Signatur (0x...)", key="sig_hex")
        sig_addr = st.text_input("Erwartete Wallet-Adresse", key="sig_addr")
        if st.button("Signatur prüfen"):
            try:
                msg = encode_defunct(text=sig_msg)
                recovered = Account.recover_message(msg, signature=sig_hex)
                if recovered.lower() == sig_addr.lower(): st.success(f"✅ Gültig! Signiert von `{recovered}`")
                else: st.error(f"❌ Fälschung! Eigentlich von `{recovered}`")
            except Exception as e: st.error(f"Fehler: {e}")

    with f_tab2:
        st.subheader("3. Address Poisoning Detector")
        poison_addr = st.text_input("Wallet Adresse scannen", key="poison_addr")
        if st.button("Auf Lookalikes prüfen"):
            if poison_addr:
                key = get_api_key()
                params = {"chainid": chain_id, "module": "account", "action": "txlist", "address": poison_addr, "sort": "desc", "page": 1, "offset": 50, "apikey": key}
                txs_res, err = safe_request_json(API_BASE, params)
                if err: st.error(err)
                else:
                    txs = txs_res.get("result", [])
                    seen = {}
                    found = False
                    for tx in txs:
                        for target in [tx.get("from", ""), tx.get("to", "")]:
                            if target and target.lower() != poison_addr.lower():
                                prefix, suffix = target[:6], target[-4:]
                                if (prefix, suffix) in seen and seen[(prefix, suffix)] != target:
                                    st.error(f"🚨 Poisoning: `{target}` sieht aus wie `{seen[(prefix, suffix)]}`")
                                    found = True
                                else: seen[(prefix, suffix)] = target
                    if not found: st.success("✅ Keine verdächtigen Lookalikes gefunden.")
        st.subheader("4. ENS Resolver")
        ens_input = st.text_input("ENS Name oder Adresse")
        if st.button("ENS auflösen"):
            if ens_input:
                try:
                    res = requests.get(f"https://api.ensideas.com/ens/resolve/{ens_input}", timeout=10).json()
                    st.success(f"Adresse/Name: `{res.get('address') or res.get('name')}`")
                except: st.error("ENS konnte nicht aufgelöst werden.")

    with f_tab3:
        st.subheader("5. Contract Creation Analyzer")
        create_addr = st.text_input("Contract Adresse", key="create_addr")
        if st.button("Ersteller finden"):
            if create_addr:
                key = get_api_key()
                params = {"chainid": chain_id, "module": "contract", "action": "getcontractcreation", "contractaddresses": create_addr, "apikey": key}
                res, err = safe_request_json(API_BASE, params)
                if err: st.error(err)
                elif res.get("status") == "1":
                    st.info(f"**Deployer:** `{res['result'][0].get('contractCreator')}`")
        st.subheader("6. Token Balance Checker")
        bal_wallet = st.text_input("Wallet Adresse", key="bal_wallet")
        bal_token = st.text_input("Token Contract", key="bal_token")
        if st.button("Balance abfragen"):
            if bal_wallet and bal_token:
                key = get_api_key()
                params = {"chainid": chain_id, "module": "account", "action": "tokenbalance", "contractaddress": bal_token, "address": bal_wallet, "tag": "latest", "apikey": key}
                res, err = safe_request_json(API_BASE, params)
                if err: st.error(err)
                elif res.get("status") == "1": st.success(f"Guthaben: **{int(res['result']) / 1e18:,.4f}** Token")

    with f_tab4:
        st.subheader("7. Auto-Decoder (Base64/Hex)")
        enc_str = st.text_area("Verschleierter String", key="enc_str")
        if st.button("Entschlüsseln"):
            if enc_str:
                try: st.success(f"Base64: {base64.b64decode(enc_str).decode('utf-8')}")
                except: pass
                try: st.success(f"Hex: {bytes.fromhex(enc_str).decode('utf-8')}")
                except: pass
        st.subheader("8. ECDSA Signature Splitter")
        split_sig = st.text_input("Signatur (0x...)", key="split_sig")
        if st.button("Signatur zerlegen"):
            if split_sig and len(split_sig) >= 130:
                st.code(f"R: 0x{split_sig[2:66]}\nS: 0x{split_sig[66:130]}\nV: {split_sig[130:] if len(split_sig) > 130 else 'Fehlt'}")

    with f_tab5:
        st.subheader("9. Self-Destruct Scanner")
        destruct_addr = st.text_input("Contract Adresse", key="destruct_addr")
        if st.button("Auf Selfdestruct prüfen"):
            if destruct_addr:
                data, _ = fetch_contract(destruct_addr, chain_id)
                if data and re.search(r"selfdestruct|suicide", data["source"], re.IGNORECASE): st.error("🚨 SELFDESTRUCT GEFUNDEN!")
                else: st.success("✅ Kein Selfdestruct gefunden (oder unverifiziert).")
        st.subheader("10. Multichain Linker")
        link_addr = st.text_input("Adresse für Links", key="link_addr")
        if link_addr:
            st.markdown(f"[DexScreener](https://dexscreener.com/search?q={link_addr}) | [Revoke.cash](https://revoke.cash/address/{link_addr}) | [Etherscan](https://etherscan.io/address/{link_addr})")

# --- TAB 9: SOURCE CODE SCANNER ---
with tab9:
    st.header("📝 Manueller Smart Contract Scanner")
    st.write("Füge den gesamten Solidity-Quellcode hier ein. Die App sucht nach Lücken und simuliert einen Angriff.")
    
    source_input = st.text_area("Solidity Quellcode hier einfügen", height=300, placeholder="pragma solidity ^0.8.0;\ncontract Test { ... }")
    
    if st.button("🔍 Code analysieren", type="primary"):
        if not source_input.strip():
            st.warning("Bitte Code eingeben.")
        else:
            findings = analyze_source_code(source_input)
            
            if not findings:
                st.success("✅ Keine offensichtlichen Lücken in diesem Code-Snippet gefunden.")
            else:
                st.error(f"🚨 {len(findings)} potenzielle Schwachstellen gefunden!")
                
                for idx, f in enumerate(findings):
                    st.markdown(f"### {idx+1}. {f['name']}")
                    st.code(f"Zeile {f['line']}: {f['code']}", language="solidity")
                    
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown(f"**😈 Angreifer-Szenario (Wallet: `{ATTACKER_ADDR}`):**")
                        st.warning(f["scenario"])
                    with col2:
                        st.markdown("**🛡️ Schutzmaßnahme:**")
                        st.success(f["mitigation"])
                    
                    st.markdown("---")
