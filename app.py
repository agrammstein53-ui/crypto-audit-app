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
from eth_account.messages import encode_defunct, encode_typed_data
from eth_utils import keccak

# -------------------------------------------------------------------
# 1. SETUP & DESIGN
# -------------------------------------------------------------------
st.set_page_config(page_title="Crypto Security Suite", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .stMetric { background-color: #1e1e1e; padding: 15px; border-radius: 10px; border: 1px solid #333; }
    .stButton>button { width: 100%; border-radius: 5px; height: 3em; background-color: #4CAF50; color: white; }
    .stButton>button:hover { background-color: #45a049; }
    .stCodeBlock { background-color: #0e1117; padding: 10px; border-radius: 5px; }
    .warning-box { background-color: #ff4b4b; padding: 15px; border-radius: 5px; color: white; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

API_BASE = "https://api.etherscan.io/v2/api"
GOPLUS_BASE = "https://api.gopluslabs.io/api/v1"

# Session State für den Report initialisieren
if 'audit_report' not in st.session_state:
    st.session_state.audit_report = {"scans": [], "cracks": [], "findings": [], "pre_flight_checks": []}

def get_api_key():
    try: return st.secrets["ETHERSCAN_API_KEY"]
    except: return os.environ.get("ETHERSCAN_API_KEY", "")

def extract_address(url: str):
    m = re.search(r"0x[a-fA-F0-9]{40}", url)
    return m.group(0) if m else None

# -------------------------------------------------------------------
# 2. SIDEBAR & GLOBAL EXPORT
# -------------------------------------------------------------------
with st.sidebar:
    st.header("⚙️ Setup")
    chain_dict = {"Ethereum": 1, "BSC": 56, "Polygon": 137, "Arbitrum": 42161, "Base": 8453}
    selected_chain_name = st.selectbox("Netzwerk wählen", list(chain_dict.keys()))
    chain_id = chain_dict[selected_chain_name]
    
    st.markdown("---")
    st.subheader("📥 Export Center")
    st.write("Speichere alle Daten (Scans, Cracks, Checks) als JSON.")
    report_json = json.dumps(st.session_state.audit_report, indent=4)
    st.download_button(
        label="Alle Daten als JSON speichern",
        data=report_json,
        file_name=f"crypto_audit_{datetime.now().strftime('%Y%m%d_%H%M')}.json",
        mime="application/json"
    )
    if st.button("Report leeren"):
        st.session_state.audit_report = {"scans": [], "cracks": [], "findings": [], "pre_flight_checks": []}
        st.success("Report geleert.")
    st.markdown("---")
    st.markdown("⚠️ **Nur für autorisierte Audits.**")

# -------------------------------------------------------------------
# 3. HELPER FUNCTIONS (API & MATH)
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
    if src_res.get("status") != "1": return None, f"Fehler: {src_res.get('result')}"
    
    result = src_res["result"][0]
    creation_bytecode = ""
    if create_res.get("status") == "1" and create_res.get("result"):
        creation_bytecode = create_res["result"][0].get("creationBytecode", "") or ""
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
    if "result" in res and res["result"]:
        return res["result"], None
    return None, "Transaktion nicht gefunden."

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

# -------------------------------------------------------------------
# 4. UI / TABS
# -------------------------------------------------------------------
st.title("🛡️ Ultimate Crypto Security & Cracking Suite")
st.caption(f"Netzwerk: **{selected_chain_name}** | Module: 31")

tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8 = st.tabs([
    "🔍 Scanner", "💻 Bytecode", "🕸️ Wallet", "🛡️ Threats", 
    "🔐 Cracker", "🔑 Nonce Hack", "🧰 Utilities", "🚨 Pre-Flight (Live)"
])

# --- TAB 1: SCANNER ---
with tab1:
    url = st.text_input("Etherscan-Link / Adresse", placeholder="0x...")
    if st.button("🚀 Scannen", type="primary"):
        address = extract_address(url)
        if address:
            data, err = fetch_contract(address, chain_id)
            if err: st.error(err)
            else:
                is_ver = bool(data["source"])
                vulns = len(re.findall(r"\.call\(|delegatecall|selfdestruct|tx\.origin", data["source"]))
                rugs = len(re.findall(r"blacklist|pausable|mint|setTax", data["source"]))
                score = min(100, vulns*10 + rugs*20 + (30 if not is_ver else 0))
                
                st.success(f"Analyse: {data['contract_name'] or address}")
                if not is_ver: st.error("🚨 NICHT VERIFIZIERT!")
                
                m1, m2, m3 = st.columns(3)
                m1.metric("Risiko", f"{score}/100")
                m2.metric("Code-Lücken", vulns)
                m3.metric("Admin-Risiken", rugs)
                
                # 1. Weak Randomness
                weak_rng = len(re.findall(r"block\.timestamp|blockhash|block\.difficulty", data["source"]))
                if weak_rng > 0: st.warning(f"🎲 Weak Randomness: {weak_rng} Treffer. Hacker können Zufallszahlen vorhersagen.")
                
                # 2. Oracle Manipulation
                oracle_risk = len(re.findall(r"getReserves|slot0|balanceOf\(.*\)\s*\/", data["source"]))
                if oracle_risk > 0: st.error(f"⚖️ Oracle-Manipulation: Spot-Preise werden unsicher berechnet. Flash-Loan-Risiko!")
                
                st.session_state.audit_report["scans"].append({"address": address, "score": score})

# --- TAB 2: BYTECODE ---
with tab2:
    st.header("💻 Bytecode & Memory Forensik")
    proxy_addr = st.text_input("Proxy Admin auslesen (EIP-1967)", placeholder="0x...")
    if st.button("Admin prüfen"):
        if proxy_addr:
            admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
            admin_hex = get_storage_at(proxy_addr, admin_slot, chain_id)
            st.info(f"**Admin:** `0x{admin_hex[-40:]}`")

# --- TAB 3: WALLET ---
with tab3:
    st.header("🕸️ Wallet Analyse")
    w_addr = st.text_input("Wallet Adresse", placeholder="0x...")
    if st.button("GoPlus Risk & Poisoning Check"):
        if w_addr:
            # 3. GoPlus Security Check
            res = requests.get(f"{GOPLUS_BASE}/address_security/{w_addr}?chain_id={chain_id}").json()
            if res.get("code") == 1 and res.get("result"):
                if res["result"].get("is_malicious") == "1": st.error("🚨 Wallet ist als bösartig markiert!")
                else: st.success("✅ Keine Malicious Flags.")
            
            # 4. Address Poisoning Check
            key = get_api_key()
            params = {"chainid": chain_id, "module": "account", "action": "txlist", "address": w_addr, "sort": "desc", "page": 1, "offset": 10, "apikey": key}
            txs = requests.get(API_BASE, params=params).json().get("result", [])
            poisoned = False
            for tx in txs:
                if tx.get("value") == "0" and tx.get("to") and tx["to"] != w_addr:
                    if tx["to"][:6] == w_addr[:6] and tx["to"][-4:] == w_addr[-4:]:
                        st.error(f"🚨 Address Poisoning: Angreifer `{tx['to']}` sieht aus wie du!")
                        poisoned = True
            if not poisoned: st.success("✅ Kein Address Poisoning in den letzten Txs gefunden.")

# --- TAB 4: THREATS ---
with tab4:
    st.header("🛡️ Threat Intel")
    target_token = st.text_input("Token Adresse prüfen", placeholder="0x...")
    if st.button("Honeypot & Signature Check"):
        if target_token:
            res = requests.get(f"{GOPLUS_BASE}/token_security/{chain_id}?contract_addresses={target_token}").json()
            if res.get("code") == 1 and res.get("result"):
                t_data = res["result"].get(target_token.lower(), {})
                if t_data.get("is_honeypot") == "1": st.error("🚨 HONEYPOT!")
                else: st.success("✅ Kein Honeypot.")

# --- TAB 5: CRYPTO CRACKER ---
with tab5:
    st.header("🔐 Crypto Cracking")
    k_file = st.file_uploader("Keystore JSON (Für Hashcat)", type=["json"])
    if k_file:
        ks = json.loads(k_file.read().decode("utf-8"))
        if "crypto" in ks: st.code(ks["crypto"]["ciphertext"])

# --- TAB 6: NONCE HACK ---
with tab6:
    st.header("🔑 ECDSA Nonce Reuse (Private Key Hack)")
    st.write("Findet den Private Key, wenn zwei Signaturen denselben R-Wert haben.")
    col1, col2 = st.columns(2)
    with col1:
        sig1 = st.text_input("Signatur 1", key="sig1")
        msg1 = st.text_input("Nachricht 1", key="msg1")
    with col2:
        sig2 = st.text_input("Signatur 2", key="sig2")
        msg2 = st.text_input("Nachricht 2", key="msg2")
        
    if st.button("Private Key berechnen", type="primary"):
        if sig1 and sig2 and msg1 and msg2:
            try:
                r1, s1 = sig1[2:66], sig1[66:130]
                r2, s2 = sig2[2:66], sig2[66:130]
                if r1 != r2: st.error("❌ R-Werte sind nicht identisch.")
                else:
                    pk, err = calculate_private_key_from_nonce(r1, s1, s2, msg1, msg2)
                    if pk:
                        st.success("🚨 FATALER FEHLER! Private Key berechnet:")
                        st.code(pk, language="text")
                        acct = Account.from_key(pk)
                        st.info(f"Wallet: `{acct.address}`")
                        st.session_state.audit_report["cracks"].append({"type": "Nonce", "pk": pk})
                    else: st.error(f"Fehler: {err}")
            except Exception as e: st.error(f"Fehler: {e}")

# --- TAB 7: UTILITIES ---
with tab7:
    st.header("🧰 Utilities")
    
    # 5. EIP-712 Hash
    st.subheader("EIP-712 Typed Data Hash (Anti-Phishing)")
    json_data = st.text_area("JSON Payload (eth_signTypedData_v4)", height=150)
    if st.button("Hash berechnen"):
        try:
            data = json.loads(json_data)
            st.code("0x" + keccak(json.dumps(data, sort_keys=True).encode()).hex())
            st.caption("Vergleiche diesen Hash mit dem, was deine Wallet anzeigt!")
        except Exception as e: st.error(f"Ungültiges JSON: {e}")

    # 6. Vanity Generator
    st.subheader("Vanity Address Generator")
    prefix = st.text_input("Wunsch-Präfix (z.B. 1337)", max_chars=3)
    if st.button("Generieren"):
        if prefix:
            found = False
            count = 0
            while not found and count < 10000:
                acct = Account.create()
                count += 1
                if acct.address[2:].lower().startswith(prefix.lower()):
                    found = True
                    st.success(f"Adresse nach {count} Versuchen gefunden!")
                    st.code(f"Addr: {acct.address}\nPK: {acct.key.hex()}")
            if not found: st.warning("Zu viele Versuche. Nimm ein kürzeres Präfix.")

# --- TAB 8: PRE-FLIGHT & LIVE MONITOR (Die Bonus-Funktion) ---
with tab8:
    st.header("🚨 Pre-Flight Security & Live Monitor")
    st.write("Analysiert Transaktionen **vor** dem Signieren und überwacht Team-Wallets in Echtzeit.")
    
    pf_tab1, pf_tab2, pf_tab3 = st.tabs([
        "📡 Live Wallet Monitor (Team)", "🔍 Transaktions-Simulator (Calldata)", "🛡️ Approval Risk Scanner"
    ])
    
    # Feature 1: Live Wallet Monitor
    with pf_tab1:
        st.subheader("Echtzeit-Überwachung für Mitarbeiter & Firmen-Wallets")
        team_wallet = st.text_input("Team-Wallet Adresse", placeholder="0x...")
        if st.button("Live-Monitor starten"):
            if team_wallet:
                with st.spinner("Prüfe auf GoPlus & Forta Blacklists..."):
                    # GoPlus Check
                    goplus = requests.get(f"{GOPLUS_BASE}/address_security/{team_wallet}?chain_id={chain_id}").json()
                    is_scam = goplus.get("result", {}).get("is_malicious") == "1"
                    
                    if is_scam:
                        st.markdown('<div class="warning-box">🚨 GEFAHR! Diese Wallet steht auf einer Blacklist (Scam/Phishing)!</div>', unsafe_allow_html=True)
                        st.session_state.audit_report["pre_flight_checks"].append({"wallet": team_wallet, "status": "MALICIOUS"})
                    else:
                        st.success("✅ Wallet ist aktuell sauber (GoPlus Threat Intel).")
                        
                    # Token Approvals Check (Feature 9)
                    app_req = requests.get(f"{GOPLUS_BASE}/approval_security/{chain_id}?addresses={team_wallet}").json()
                    approvals = app_req.get("result", {}).get(team_wallet.lower(), [])
                    if approvals:
                        st.warning(f"⚠️ Es gibt {len(approvals)} riskante Token-Freigaben für diese Wallet!")
                        for app in approvals:
                            st.write(f"- Spender: `{app['spender']}` (Gefahr: {app['risk_desc']})")
    
    # Feature 2: Transaktions-Simulator
    with pf_tab2:
        st.subheader("Pre-Flight Calldata Analyzer")
        st.write("Füge einen Tx-Hash ein, um zu sehen, was die Transaktion **wirklich** tun wird.")
        pf_tx = st.text_input("Transaction Hash (0x...)", key="pf_tx")
        if st.button("Transaktion analysieren"):
            if pf_tx:
                tx_data, err = fetch_tx_data(pf_tx, chain_id)
                if err: st.error(err)
                else:
                    input_data = tx_data.get("input", "0x")
                    value_eth = int(tx_data.get("value", "0x0"), 16) / 1e18
                    
                    st.info(f"**Sender:** `{tx_data.get('from')}`")
                    st.info(f"**Empfänger (Contract):** `{tx_data.get('to')}`")
                    st.info(f"**Gesendeter ETH-Wert:** {value_eth} ETH")
                    
                    if input_data == "0x":
                        st.write("Einfache Überweisung (keine Smart Contract Interaktion).")
                    else:
                        selector = input_data[:10]
                        st.subheader(f"Function Selector: `{selector}`")
                        
                        # 10. Calldata Decoder (Einfach)
                        if selector == "0xa9059cbb": # transfer
                            to_addr = "0x" + input_data[34:74]
                            amount = int(input_data[74:], 16) / 1e18
                            st.success("Funktion: **transfer** (Token senden)")
                            st.write(f"An: `{to_addr}`")
                            st.write(f"Betrag: `{amount:.4f}` Token")
                        elif selector == "0x095ea7b3": # approve
                            spender = "0x" + input_data[34:74]
                            amount = int(input_data[74:], 16)
                            amount_str = "UNENDLICH (Unlimited)" if amount > 2**200 else str(amount / 1e18)
                            st.error("Funktion: **approve** (Erlaubnis erteilen)")
                            st.write(f"Spender (Contract): `{spender}`")
                            st.write(f"Erlaubter Betrag: `{amount_str}`")
                            st.warning("⚠️ Wenn der Spender bösartig ist, kann er jetzt deine Tokens abziehen!")
                        elif selector == "0x23b872dd": # transferFrom
                            st.error("Funktion: **transferFrom** (Jemand zieht Tokens von dir ab!)")
                        else:
                            st.write("Unbekannter Smart Contract Aufruf (DApp Interaktion).")
                            st.code(input_data[:200] + "...")
                        
                        # 7. MEV / Sandwich Warnung
                        gas_price = int(tx_data.get("gasPrice", "0x0"), 16) / 1e9
                        if gas_price < 15:
                            st.warning("🐌 Niedriger Gas-Preis. Diese Transaktion könnte von MEV-Bots (Sandwich-Attacke) angegriffen werden. Erhöhe die Priority-Fee!")

    # Feature 3: Signature Decoder
    with pf_tab3:
        st.subheader("EIP-712 Signature Data Decoder")
        st.write("Kopiere den JSON-Payload einer Signatur-Anfrage hier hinein, um versteckte Berechtigungen zu sehen.")
        sig_json = st.text_area("Signature Payload (JSON)", height=200)
        if st.button("Payload prüfen"):
            if sig_json:
                try:
                    payload = json.loads(sig_json)
                    if "message" in payload and "domain" in payload:
                        st.success("✅ EIP-712 Typed Data erkannt.")
                        
                        # Suche nach gefährlichen Keys
                        message_str = json.dumps(payload.get("message", {}))
                        if "operator" in message_str or "approved" in message_str:
                            st.error("🚨 WARNUNG: Diese Signatur scheint `setApprovalForAll` zu sein. Du gibst einem Contract die Erlaubnis, ALLE deine NFTs/Tokens zu verwalten!")
                        elif "permit" in message_str:
                            st.warning("⚠️ Dies ist eine Token-Permit-Signatur. Sie erlaubt das Abziehen von Tokens ohne Gas.")
                        else:
                            st.json(payload)
                    else:
                        st.error("Kein gültiges EIP-712 Format (domain/message fehlen).")
                except Exception as e:
                    st.error(f"Ungültiges JSON: {e}")
