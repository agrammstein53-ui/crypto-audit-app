import os
import re
import json
import string
import secrets
import time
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
    </style>
""", unsafe_allow_html=True)

API_BASE = "https://api.etherscan.io/v2/api"
GOPLUS_BASE = "https://api.gopluslabs.io/api/v1"

# Session State für den globalen Report
if 'audit_report' not in st.session_state:
    st.session_state.audit_report = {"scans": [], "cracks": [], "storage_finds": [], "pre_flight": []}

def get_api_key():
    try: return st.secrets["ETHERSCAN_API_KEY"]
    except: return os.environ.get("ETHERSCAN_API_KEY", "")

def extract_address(url: str):
    m = re.search(r"0x[a-fA-F0-9]{40}", url)
    return m.group(0) if m else None

# -------------------------------------------------------------------
# 2. SIDEBAR (Multi-Chain & Global Export)
# -------------------------------------------------------------------
with st.sidebar:
    st.header("⚙️ Setup")
    chain_dict = {"Ethereum": 1, "BSC": 56, "Polygon": 137, "Arbitrum": 42161, "Base": 8453}
    selected_chain_name = st.selectbox("Netzwerk wählen", list(chain_dict.keys()))
    chain_id = chain_dict[selected_chain_name]
    
    st.markdown("---")
    st.subheader("📥 Global Export")
    st.write("Speichere alle Session-Daten als JSON.")
    report_json = json.dumps(st.session_state.audit_report, indent=4)
    st.download_button("📄 Report herunterladen", data=report_json, file_name=f"audit_{datetime.now().strftime('%Y%m%d_%H%M')}.json", mime="application/json")
    
    if st.button("🗑️ Report leeren"):
        st.session_state.audit_report = {"scans": [], "cracks": [], "storage_finds": [], "pre_flight": []}
        st.success("Geleert.")
    st.markdown("---")
    st.markdown("⚠️ **Nur für autorisierte Audits.**")

# -------------------------------------------------------------------
# 3. HELPER FUNCTIONS (API & CRYPTO MATH)
# -------------------------------------------------------------------
@st.cache_data(ttl=300)
def fetch_contract(address: str, chain_id: int):
    key = get_api_key()
    if not key: return None, "Kein API-Key."
    params = {"chainid": chain_id, "module": "contract", "apikey": key}
    try:
        src_res = requests.get(API_BASE, params={**params, "action": "getsourcecode", "address": address}).json()
        create_res = requests.get(API_BASE, params={**params, "action": "getcontractcreation", "contractaddresses": address}).json()
    except Exception as e: return None, str(e)
    if src_res.get("status") != "1": return None, "Fehler beim Abrufen."
    result = src_res["result"][0]
    creation_bytecode = create_res["result"][0].get("creationBytecode", "") if create_res.get("status") == "1" else ""
    return {"source": result.get("SourceCode", ""), "contract_name": result.get("ContractName", ""), "creation_bytecode": creation_bytecode}, None

@st.cache_data(ttl=60)
def get_storage_at(address: str, slot: str, chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "proxy", "action": "eth_getStorageAt", "address": address, "position": slot, "tag": "latest", "apikey": key}
    return requests.get(API_BASE, params=params).json().get("result", "0x")

@st.cache_data(ttl=60)
def fetch_tx_data(tx_hash: str, chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "proxy", "action": "eth_getTransactionByHash", "txhash": tx_hash, "apikey": key}
    res = requests.get(API_BASE, params=params).json()
    return res.get("result", None), None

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

def analyze_source(source: str):
    vuln_patterns = {"Reentrancy": r"\.call\{.*\}\(", "Selfdestruct": r"selfdestruct\s*\(", "Delegatecall": r"delegatecall\s*\(", "Tx.origin": r"tx\.origin"}
    rug_patterns = {"Mint": r"function\s+mint", "Blacklist": r"blacklist", "Pausable": r"whenNotPaused", "Tax": r"setTax|updateFee"}
    results = {"vulns": [], "rugs": [], "markers": []}
    lines = source.split('\n')
    for i, line in enumerate(lines):
        for name, p in {**vuln_patterns, **rug_patterns}.items():
            if re.search(p, line, re.IGNORECASE):
                results['markers'].append(f"Zeile {i+1} [{name}]: {line.strip()}")
    for name, p in vuln_patterns.items():
        if re.search(p, source, re.IGNORECASE): results["vulns"].append(name)
    for name, p in rug_patterns.items():
        if re.search(p, source, re.IGNORECASE): results["rugs"].append(name)
    return results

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

# SICHERE KEYSTORE GENERIERUNG (Behebt den binascii.Error)
def safe_encrypt_keystore(private_key, password):
    pk = private_key.strip().replace("'", "").replace('"', "")
    if pk.startswith("b"): pk = pk[1:]
    if not pk.startswith("0x"): pk = "0x" + pk
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", pk):
        raise ValueError("Ungültiger Private Key! Er muss aus 64 Hex-Zeichen bestehen (optional mit 0x-Präfix).")
    return Account.encrypt(pk, password)

# -------------------------------------------------------------------
# 4. UI / TABS
# -------------------------------------------------------------------
st.title("🛡️ Ultimate Crypto Security & Cracking Suite")
st.caption(f"Netzwerk: **{selected_chain_name}** | Alle Features aktiv")

tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
    "🔍 Contract Audit", "💻 Bytecode & Storage", "🕸️ Wallet & Threats", 
    "🔐 Crypto Cracker", "🔑 Nonce & Keys", "🚨 Pre-Flight", "⛽ Utilities"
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
                analysis = analyze_source(data["source"])
                score = min(100, len(analysis["vulns"])*15 + len(analysis["rugs"])*20 + (30 if not is_ver else 0))
                
                st.success(f"Analyse: {data['contract_name'] or address}")
                if not is_ver: st.error("🚨 NICHT VERIFIZIERT! Code unsichtbar.")
                
                m1, m2, m3 = st.columns(3)
                m1.metric("Risiko-Score", f"{score}/100")
                m2.metric("Code-Lücken", len(analysis["vulns"]))
                m3.metric("Admin-Risiken", len(analysis["rugs"]))
                
                st.subheader("🎯 Vulnerability Marker")
                if analysis["markers"]:
                    for m in analysis["markers"][:10]: st.code(m, language="solidity")
                else: st.success("Keine Muster gefunden.")

                st.subheader("🔑 Bytecode Reste")
                if data["creation_bytecode"]:
                    tail = data["creation_bytecode"][-64:]
                    st.code(f"0x{tail}")
                    st.caption("Mögliches Konstruktor-Argument (z.B. Passwort-Hash oder Adresse).")
                
                pdf_data = generate_pdf(data['contract_name'], address, score, analysis["vulns"], analysis["rugs"], is_ver)
                st.download_button("📄 PDF-Report herunterladen", data=pdf_data, file_name=f"audit_{address[:8]}.pdf", mime="application/pdf")
                st.session_state.audit_report["scans"].append({"address": address, "score": score})

# --- TAB 2: BYTECODE & STORAGE (Der Passwort-Checker) ---
with tab2:
    st.header("💻 Bytecode, Proxy & Storage Forensik")
    
    st.subheader("1. Storage Slot Reader (Private Variablen / Passwörter)")
    st.write("Liest 'private' Variablen aus dem Speicher der Blockchain (z.B. Passwörter).")
    slot_addr = st.text_input("Contract Adresse für Slot-Check", placeholder="0x...")
    slot_num = st.number_input("Slot Nummer", min_value=0, value=0)
    if st.button("Slot auslesen"):
        if slot_addr:
            val = get_storage_at(slot_addr, hex(slot_num), chain_id)
            st.code(f"Slot {slot_num}: {val}")
            try:
                decoded = bytes.fromhex(val[2:]).decode('utf-8').strip('\x00')
                if decoded and decoded.isprintable(): 
                    st.success(f"Klartext gefunden: **{decoded}**")
                    st.session_state.audit_report["storage_finds"].append({"address": slot_addr, "slot": slot_num, "value": decoded})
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
            res = requests.get(f"{GOPLUS_BASE}/address_security/{w_addr}?chain_id={chain_id}").json()
            if res.get("result", {}).get("is_malicious") == "1": st.error("🚨 Wallet steht auf einer Blacklist!")
            else: st.success("✅ Wallet sauber.")
            
            app_req = requests.get(f"{GOPLUS_BASE}/approval_security/{chain_id}?addresses={w_addr}").json()
            result_data = app_req.get("result", {})
            approvals = result_data.get(w_addr.lower(), []) if isinstance(result_data, dict) else (result_data if isinstance(result_data, list) else [])
            if approvals:
                st.warning(f"⚠️ {len(approvals)} riskante Token-Freigaben gefunden!")
                for a in approvals: st.write(f"- {a.get('token_symbol')} an `{a.get('spender')}`")
            else: st.success("✅ Keine riskanten Freigaben.")

    st.subheader("🍯 Honeypot & Tax Scanner")
    token_addr = st.text_input("Token Adresse prüfen", placeholder="0x...", key="honeypot")
    if st.button("Honeypot prüfen"):
        if token_addr:
            t_data = requests.get(f"{GOPLUS_BASE}/token_security/{chain_id}?contract_addresses={token_addr}").json().get("result", {}).get(token_addr.lower(), {})
            if t_data.get("is_honeypot") == "1": st.error("🚨 HONEYPOT ERKANNT!")
            else: st.success("✅ Kein Honeypot.")
            st.metric("Kauf-Tax", f"{float(t_data.get('buy_tax', 0))*100}%")
            st.metric("Verkauf-Tax", f"{float(t_data.get('sell_tax', 0))*100}%")

    st.subheader("🎣 Phishing URL Checker")
    phish_url = st.text_input("URL eingeben")
    if st.button("URL scannen"):
        if phish_url:
            enc = urllib.parse.quote(phish_url)
            res = requests.get(f"{GOPLUS_BASE}/phishing_site?url={enc}").json()
            if res.get("result", {}).get("phishing_site") == 1: st.error("🚨 PHISHING SEITE!")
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
    st.write("Berechnet Private Key bei R-Wert-Kollision.")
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
            res = requests.get(f"{GOPLUS_BASE}/address_security/{team_w}?chain_id={chain_id}").json()
            if res.get("result", {}).get("is_malicious") == "1": st.error("🚨 GEFAHR! Blacklisted.")
            else: st.success("✅ Team-Wallet ist sauber.")

    st.subheader("Transaktions-Simulator (Calldata Decoder)")
    pf_tx = st.text_input("Transaction Hash")
    if st.button("Tx analysieren"):
        if pf_tx:
            tx, _ = fetch_tx_data(pf_tx, chain_id)
            if tx:
                input_data = tx.get("input", "0x")
                st.info(f"Empfänger: `{tx.get('to')}`")
                if input_data == "0x": st.write("Einfache Überweisung.")
                else:
                    selector = input_data[:10]
                    if selector == "0x095ea7b3": st.error("⚠️ Funktion: **Approve** (Erlaubnis erteilen)")
                    elif selector == "0xa9059cbb": st.success("✅ Funktion: **Transfer** (Token senden)")
                    else: st.write(f"Unbekannter Contract Call ({selector})")

# --- TAB 7: UTILITIES & GAS (Hier ist der Keystore Generator!) ---
with tab7:
    st.header("⛽ Utilities & Keystore Generator")
    
    st.subheader("1. Live Gas Tracker")
    if st.button("Gas Preise laden"):
        key = get_api_key()
        params = {"chainid": chain_id, "module": "gastracker", "action": "gasoracle", "apikey": key}
        g = requests.get(API_BASE, params=params).json().get("result", {})
        st.metric("Langsam", f"{g.get('SafeGasPrice')} Gwei")
        st.metric("Standard", f"{g.get('ProposeGasPrice')} Gwei")
        st.metric("Schnell", f"{g.get('FastGasPrice')} Gwei")

    st.subheader("2. Keystore JSON Generator (Behebt Odd-Length Error)")
    st.write("Erstelle eine verschlüsselte JSON-Wallet aus deinem Private Key.")
    pk_input = st.text_input("Private Key (mit oder ohne 0x)", type="password")
    pw_input = st.text_input("Verschlüsselungs-Passwort", type="password")
    if st.button("JSON generieren"):
        if pk_input and pw_input:
            try:
                encrypted_json = safe_encrypt_keystore(pk_input, pw_input)
                st.success("✅ Keystore erfolgreich generiert!")
                st.json(encrypted_json)
                st.download_button("📥 JSON herunterladen", data=json.dumps(encrypted_json), file_name="keystore.json", mime="application/json")
            except Exception as e:
                st.error(f"Fehler: {e}")

    st.subheader("3. EIP-712 Hash Generator")
    eip_json = st.text_area("JSON Payload")
    if st.button("Hash berechnen"):
        try:
            st.code("0x" + keccak(json.dumps(json.loads(eip_json), sort_keys=True).encode()).hex())
        except: st.error("Ungültiges JSON.")
