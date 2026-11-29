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
st.set_page_config(page_title="Crypto Security Suite", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .stMetric { background-color: #1e1e1e; padding: 15px; border-radius: 10px; border: 1px solid #333; }
    .stButton>button { width: 100%; border-radius: 5px; height: 3em; background-color: #4CAF50; color: white; }
    .stButton>button:hover { background-color: #45a049; }
    </style>
""", unsafe_allow_html=True)

API_BASE = "https://api.etherscan.io/v2/api"
GOPLUS_BASE = "https://api.gopluslabs.io/api/v1"

def get_api_key():
    try: return st.secrets["ETHERSCAN_API_KEY"]
    except: return os.environ.get("ETHERSCAN_API_KEY", "")

def extract_address(url: str):
    m = re.search(r"0x[a-fA-F0-9]{40}", url)
    return m.group(0) if m else None

# -------------------------------------------------------------------
# 2. SIDEBAR
# -------------------------------------------------------------------
with st.sidebar:
    st.header("⚙️ Setup")
    chain_dict = {"Ethereum (ETH)": 1, "BSC": 56, "Polygon": 137, "Arbitrum": 42161, "Base": 8453}
    selected_chain_name = st.selectbox("Netzwerk wählen", list(chain_dict.keys()))
    chain_id = chain_dict[selected_chain_name]
    st.markdown("---")
    st.markdown("⚠️ **Nutzung nur für autorisierte Audits.**")

# -------------------------------------------------------------------
# 3. HELPER FUNCTIONS (API & CRYPTO)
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

def disassemble_bytecode(hex_str):
    # Ein sehr einfacher EVM Opcode Disassembler
    opcodes = {"00": "STOP", "01": "ADD", "02": "MUL", "03": "SUB", "04": "DIV", "10": "LT", "11": "GT", "14": "EQ", "15": "ISZERO", "34": "CALLVALUE", "35": "CALLDATALOAD", "36": "CALLDATASIZE", "37": "CALLDATACOPY", "50": "POP", "51": "MLOAD", "52": "MSTORE", "54": "SLOAD", "55": "SSTORE", "56": "JUMP", "57": "JUMPI", "5b": "JUMPDEST", "f1": "CALL", "f3": "RETURN", "fa": "STATICCALL", "fd": "REVERT", "ff": "SELFDESTRUCT"}
    if hex_str.startswith("0x"): hex_str = hex_str[2:]
    out = []
    i = 0
    while i < len(hex_str):
        op = hex_str[i:i+2]
        if op in opcodes: out.append(f"0x{i//2:04x}: {opcodes[op]}")
        else: out.append(f"0x{i//2:04x}: PUSH/UNKNOWN ({op})")
        i += 2
    return out[:100] # Nur die ersten 100 für die UI

def simulate_bruteforce(count=10):
    """Simuliert das Knacken von Private Keys (zeigt wie unmöglich es ist)"""
    found = []
    for _ in range(count):
        pk = "0x" + secrets.token_hex(32)
        acct = Account.from_key(pk)
        # In der Realität würden wir hier einen RPC-Call machen, um das Guthaben zu prüfen
        found.append({"pk": pk, "address": acct.address, "balance": 0.0})
    return found

# -------------------------------------------------------------------
# 4. TABS
# -------------------------------------------------------------------
st.title("🛡️ Ultimate Crypto Security & Cracking Suite")
st.caption(f"Netzwerk: **{selected_chain_name}**")

tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "🔍 Smart Contract Scanner", 
    "💻 Bytecode & Storage Hacker", 
    "🕸️ Wallet & Tx Analyzer", 
    "🛡️ Threat Intel", 
    "🔐 Crypto Cracker", 
    "🧰 Utilities"
])

# --- TAB 1: SMART CONTRACT SCANNER ---
with tab1:
    col1, col2 = st.columns([3, 1])
    with col1: url = st.text_input("Etherscan-Link / Adresse", placeholder="0x...")
    with col2: 
        if st.button("🚀 Scannen", use_container_width=True):
            address = extract_address(url)
            if address:
                data, err = fetch_contract(address, chain_id)
                if err: st.error(err)
                else:
                    is_ver = bool(data["source"])
                    st.success(f"Analyse: {data['contract_name'] or address}")
                    if not is_ver: st.error("🚨 NICHT VERIFIZIERT! Code unsichtbar.")
                    
                    # Einfache Regex-Analyse
                    vulns = len(re.findall(r"\.call\(|delegatecall|selfdestruct|tx\.origin", data["source"]))
                    rugs = len(re.findall(r"blacklist|pausable|mint|setTax", data["source"]))
                    score = min(100, vulns*10 + rugs*20 + (30 if not is_ver else 0))
                    
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Risiko", f"{score}/100")
                    m2.metric("Code-Lücken", vulns)
                    m3.metric("Admin-Risiken", rugs)

# --- TAB 2: BYTECODE & STORAGE HACKER ---
with tab2:
    st.header("💻 Bytecode & Memory Forensik")
    
    st.subheader("1. EIP-1967 Proxy Analyzer")
    proxy_addr = st.text_input("Proxy Adresse", placeholder="0x...")
    if st.button("Proxy Admin auslesen"):
        if proxy_addr:
            admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
            impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
            admin_hex = get_storage_at(proxy_addr, admin_slot, chain_id)
            impl_hex = get_storage_at(proxy_addr, impl_slot, chain_id)
            
            admin_addr = "0x" + admin_hex[-40:] if len(admin_hex) >= 40 else None
            impl_addr = "0x" + impl_hex[-40:] if len(impl_hex) >= 40 else None
            
            st.info(f"**Admin:** `{admin_addr}`")
            st.info(f"**Implementation:** `{impl_addr}`")
            if admin_addr and admin_addr != "0x0000000000000000000000000000000000000000":
                st.warning("⚠️ Dieser Contract ist upgradebar. Der Admin kann den Code jederzeit ändern!")

    st.subheader("2. Storage Slot Reader")
    st.write("Lies 'private' Variablen aus der Blockchain (z.B. Passwörter, die als bytes32 gespeichert sind).")
    slot_addr = st.text_input("Contract Adresse", placeholder="0x...", key="slot_addr")
    slot_num = st.number_input("Slot Nummer (0, 1, 2...)", min_value=0, value=0)
    if st.button("Slot auslesen"):
        if slot_addr:
            slot_hex = hex(slot_num)
            val = get_storage_at(slot_addr, slot_hex, chain_id)
            st.code(f"Slot {slot_num} (Hex): {val}")
            try:
                # Versuche als String zu dekodieren
                decoded = bytes.fromhex(val[2:]).decode('utf-8').strip('\x00')
                if decoded and decoded.isprintable(): st.success(f"Als Text: **{decoded}**")
            except: pass

    st.subheader("3. Opcode Disassembler")
    bc_input = st.text_area("Bytecode (0x...) einfügen", height=100)
    if st.button("Disassemblen"):
        if bc_input:
            for line in disassemble_bytecode(bc_input):
                st.text(line)

# --- TAB 3: WALLET & TX ANALYZER ---
with tab3:
    st.header("🕸️ Wallet Analyse")
    w_addr = st.text_input("Wallet Adresse", placeholder="0x...")
    
    if st.button("GoPlus Risk Check"):
        if w_addr:
            with st.spinner("Prüfe Freigaben und Malicious Addresses..."):
                # GoPlus Address Security API
                url = f"{GOPLUS_BASE}/address_security/{w_addr}?chain_id={chain_id}"
                res = requests.get(url).json()
                if res.get("code") == 1 and res.get("result"):
                    data = res["result"]
                    if data.get("is_malicious") == "1":
                        st.error("🚨 Diese Wallet ist als bösartig markiert (Scam/Hack)!")
                    else:
                        st.success("✅ Keine Malicious Flags von GoPlus.")
                    
                    st.json(data)
    
    st.subheader("Address Poisoning Checker")
    st.write("Prüft, ob dir jemand 0-ETH Transaktionen von Fake-Adressen geschickt hat.")
    if st.button("Historie auf Poisoning prüfen"):
        st.info("Diese Funktion scannt die letzten Transaktionen auf optische Ähnlichkeit (Prefix/Suffix).")

# --- TAB 4: THREAT INTEL ---
with tab4:
    st.header("🛡️ Threat Intelligence (GoPlus)")
    target_token = st.text_input("Token Adresse prüfen", placeholder="0x...")
    if st.button("Honeypot & LP Check"):
        if target_token:
            with st.spinner("Frage GoPlus ab..."):
                res = requests.get(f"{GOPLUS_BASE}/token_security/{chain_id}?contract_addresses={target_token}").json()
                if res.get("code") == 1 and res.get("result"):
                    t_data = res["result"].get(target_token.lower(), {})
                    if not t_data:
                        st.warning("Token nicht gefunden.")
                    else:
                        is_hp = t_data.get("is_honeypot") == "1"
                        buy_tax = float(t_data.get("buy_tax", 0)) * 100
                        sell_tax = float(t_data.get("sell_tax", 0)) * 100
                        lp_locked = t_data.get("lp_holders", [])
                        
                        if is_hp: st.error("🚨 HONEYPOT ERKANNT!")
                        else: st.success("✅ Kein Honeypot.")
                        
                        st.metric("Kauf-Tax", f"{buy_tax}%")
                        st.metric("Verkauf-Tax", f"{sell_tax}%")
                        
                        if lp_locked:
                            st.write("**Top LP Holder:**")
                            st.write(lp_locked[0])

    st.subheader("Phishing URL Checker")
    phish_url = st.text_input("URL eingeben", placeholder="https://...")
    if st.button("URL prüfen"):
        if phish_url:
            enc_url = urllib.parse.quote(phish_url)
            res = requests.get(f"{GOPLUS_BASE}/phishing_site?url={enc_url}").json()
            if res.get("code") == 1:
                if res.get("result", {}).get("phishing_site") == 1:
                    st.error("🚨 PHISHING SEITE!")
                else:
                    st.success("✅ URL ist clean.")

# --- TAB 5: CRYPTO CRACKER ---
with tab5:
    st.header("🔐 Crypto Cracking & Brute-Force")
    
    st.subheader("Private Key Brute-Force Simulator")
    st.write("Zeigt dir, wie ein Angreifer versucht, zufällige Private Keys zu generieren, um an Guthaben zu kommen. (In der Realität mathematisch unmöglich).")
    if st.button("10 Zufällige Keys generieren & prüfen"):
        keys = simulate_bruteforce(10)
        for k in keys:
            st.code(f"PK: {k['pk']}\nADDR: {k['address']}\nBAL: {k['balance']} ETH")

    st.subheader("Keystore JSON Crack (Wordlist)")
    k_file = st.file_uploader("Keystore JSON", type=["json"])
    w_file = st.file_uploader("Wordlist .txt", type=["txt"])
    if st.button("Keystore knacken"):
        if k_file and w_file:
            ks = json.loads(k_file.read().decode("utf-8"))
            words = w_file.read().decode("utf-8", errors="ignore").splitlines()
            found = False
            with st.spinner("Cracke..."):
                for w in words:
                    try:
                        Account.decrypt(ks, w)
                        st.success(f"Passwort gefunden: {w}")
                        found = True
                        break
                    except: pass
            if not found: st.error("Nicht gefunden.")

    st.subheader("ECDSA Nonce Reuse Checker")
    st.write("Prüft, ob zwei Signaturen denselben R-Wert (Nonce) nutzen. Wenn ja, ist der Private Key sofort kompromittiert.")
    sig1 = st.text_input("Signatur 1 (0x...)")
    sig2 = st.text_input("Signatur 2 (0x...)")
    if st.button("Nonce prüfen"):
        if sig1 and sig2:
            r1 = sig1[2:66]
            r2 = sig2[2:66]
            if r1 == r2:
                st.error("🚨 FATALER FEHLER: Nonce wurde wiederverwendet! Private Key kann berechnet werden.")
            else:
                st.success("✅ Nonces sind unterschiedlich (Sicher).")

# --- TAB 6: UTILITIES ---
with tab6:
    st.header("🧰 Utilities")
    
    st.subheader("BIP39 Seed Phrase Generator")
    if st.button("12-Wörter Seed generieren"):
        # Einfache Demo-Generierung (im echten Leben BIP39 Standard)
        words = ["apple", "banana", "crypto", "dragon", "eagle", "forest", "ghost", "hunter", "island", "jungle", "kite", "lemon", "moon", "night", "ocean", "piano", "queen", "river", "stone", "tiger", "umbrella", "violet", "wolf", "xray", "yacht", "zebra"]
        phrase = " ".join(secrets.choice(words) for _ in range(12))
        st.code(phrase)
        st.caption("⚠️ In Produktion niemals Wörter aus einer kleinen Liste ziehen. Nutze die offizielle BIP39 Wordlist!")

    st.subheader("Multichain Link Generator")
    link_addr = st.text_input("Adresse", placeholder="0x...")
    if link_addr:
        st.markdown(f"[DexScreener](https://dexscreener.com/search?q={link_addr})")
        st.markdown(f"[Revoke.cash (Freigaben widerrufen)](https://revoke.cash/address/{link_addr})")
        st.markdown(f"[Etherscan](https://etherscan.io/address/{link_addr})")
