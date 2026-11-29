import os
import re
import json
import subprocess
import tempfile

import requests
import streamlit as st

st.set_page_config(
    page_title="Crypto Security Audit",
    page_icon="🔐",
    layout="wide",
)

# -------------------------------------------------------------------
# Etherscan API V2 – ein Key für viele Chains
# -------------------------------------------------------------------
API_BASE = "https://api.etherscan.io/v2/api"


def get_api_key():
    # Streamlit Cloud: über st.secrets; lokal: über Umgebungsvariable
    try:
        return st.secrets["ETHERSCAN_API_KEY"]
    except Exception:
        return os.environ.get("ETHERSCAN_API_KEY", "")


def extract_address(url: str):
    m = re.search(r"0x[a-fA-F0-9]{40}", url)
    return m.group(0) if m else None


def fetch_contract(address: str, chain_id: int = 1):
    key = get_api_key()
    if not key:
        return None, "Kein Etherscan-API-Key konfiguriert."

    params = {"chainid": chain_id, "module": "contract", "apikey": key}

    try:
        src_res = requests.get(
            API_BASE, params={**params, "action": "getsourcecode", "address": address}, timeout=20
        ).json()
        abi_res = requests.get(
            API_BASE, params={**params, "action": "getabi", "address": address}, timeout=20
        ).json()
        create_res = requests.get(
            API_BASE,
            params={**params, "action": "getcontractcreation", "contractaddresses": address},
            timeout=20,
        ).json()
    except Exception as e:
        return None, f"Netzwerkfehler: {e}"

    if src_res.get("status") != "1":
        return None, f"Etherscan-Fehler: {src_res.get('result', 'Unbekannt')}"

    result = src_res["result"][0]
    creation_bytecode = ""
    if create_res.get("status") == "1" and create_res.get("result"):
        creation_bytecode = create_res["result"][0].get("creationBytecode", "") or ""

    return {
        "source": result.get("SourceCode", ""),
        "contract_name": result.get("ContractName", ""),
        "compiler": result.get("CompilerVersion", ""),
        "abi": abi_res.get("result", ""),
        "creation_bytecode": creation_bytecode,
    }, None


# -------------------------------------------------------------------
# Leichte lokale Analyse (Termux-freundlich, ohne pandas)
# -------------------------------------------------------------------
SUSPICIOUS_PATTERNS = {
    "Reentrancy-Risiko (Call vor State-Update)": [
        r"\.call\{.*\}\(",
        r"\.call\(",
    ],
    "Unprotected Selfdestruct": [r"selfdestruct\s*\(", r"suicide\s*\("],
    "Delegatecall zu externer Adresse": [r"delegatecall\s*\("],
    "Tx.origin-Authentifizierung": [r"tx\.origin"],
    "Uninitialisierter Storage-Pointer": [r"storage\s+\w+\s*;"],
    "Niedrige Compiler-Version (Overflow-Risiko)": [],
}


def local_static_scan(source: str):
    findings = []
    for name, patterns in SUSPICIOUS_PATTERNS.items():
        if name.startswith("Niedrige Compiler"):
            continue
        hits = []
        for pat in patterns:
            hits.extend(re.findall(pat, source, re.IGNORECASE))
        if hits:
            findings.append({"finding": name, "hits": len(hits)})
    return findings


def slither_scan(source_code: str):
    """Versucht Slither; gibt None zurück, wenn Slither nicht verfügbar ist."""
    try:
        from slither import Slither  # type: ignore
    except Exception:
        return None, "Slither nicht installiert (mobil normal)."

    try:
        with tempfile.NamedTemporaryFile("w", suffix=".sol", delete=False) as f:
            f.write(source_code)
            path = f.name
        sl = Slither(path)
        results = {}
        for contract in sl.contracts:
            for detector in sl.detectors:
                try:
                    detections = detector.detect()
                except Exception:
                    continue
                if detections:
                    results.setdefault(contract.name, []).extend(
                        [d.__class__.__name__ for d in detections]
                    )
        return results, None
    except Exception as e:
        return None, f"Slither-Fehler: {e}"


def analyse_creation_bytecode(bytecode: str):
    """Einfache Heuristik für mögliche Konstruktor-Argumente am Ende."""
    if not bytecode or len(bytecode) < 130:
        return None
    tail = bytecode[-64:]
    if tail == "0" * 64:
        return None
    return {
        "possible_constructor_tail": "0x" + tail,
        "hint": "Letzte 32 Bytes des Creation-Bytecode. Könnte ein bytes32/uint256-Konstruktorargument sein (z. B. ein Passwort-Hash).",
    }


def build_report(contract, static_findings, slither_findings, bytecode_info):
    risk = min(
        100,
        len(static_findings) * 10
        + (len(slither_findings or {}) * 15)
        + (20 if bytecode_info else 0),
    )
    return {
        "contract": contract,
        "risk_score": risk,
        "static_findings": static_findings,
        "slither_findings": slither_findings,
        "bytecode_info": bytecode_info,
    }


# -------------------------------------------------------------------
# UI
# -------------------------------------------------------------------
st.title("🔐 Crypto Security Audit Dashboard")
st.caption("Etherscan-Link eingeben → Schwachstellen finden → Angreifer-Perspektive → Schutz.")

with st.sidebar:
    st.header("⚙️ Einstellungen")
    chain_id = st.number_input("Chain ID (1 = Ethereum)", min_value=1, value=1)
    st.markdown("**Tipp:** Auf dem Handy am besten über Streamlit Cloud nutzen.")
    st.markdown("---")
    st.markdown("⚠️ **Nutzung nur für eigene oder autorisierte Contracts.**")

url = st.text_input(
    "Etherscan-Link oder Contract-Adresse",
    placeholder="https://etherscan.io/address/0x... oder 0x...",
)

if st.button("🔍 Analysieren", type="primary"):
    address = extract_address(url or "")
    if not address:
        st.error("Keine gültige Ethereum-Adresse (0x + 40 Hex-Zeichen) gefunden.")
    else:
        with st.spinner("Lade Contract-Daten von Etherscan …"):
            data, err = fetch_contract(address, chain_id)

        if err:
            st.error(err)
        else:
            st.success(f"Contract geladen: **{data['contract_name'] or address}**")

            source = data["source"]
            if not source:
                st.warning("Kein verifizierter Source Code verfügbar – Analyse nur über Bytecode.")
                source = ""

            # 1) Leichte statische Analyse (läuft immer)
            static_findings = local_static_scan(source)

            # 2) Slither (nur wenn verfügbar)
            slither_findings, slither_err = slither_scan(source) if source else (None, "Kein Source Code")

            # 3) Bytecode-Heuristik
            bytecode_info = analyse_creation_bytecode(data.get("creation_bytecode", ""))

            report = build_report(data, static_findings, slither_findings, bytecode_info)

            # ---------------- Anzeige ----------------
            col1, col2, col3 = st.columns(3)
            col1.metric("Risiko-Score", f"{report['risk_score']} / 100")
            col2.metric("Statische Findings", len(report["static_findings"]))
            col3.metric("Slither", "✅" if slither_findings is not None else "❌")

            if slither_err:
                st.info(f"Slither-Hinweis: {slither_err}")

            st.subheader("📋 Statische Befunde")
            if static_findings:
                for f in static_findings:
                    st.warning(f"**{f['finding']}** – {f['hits']} Treffer")
            else:
                st.success("Keine offensichtlichen Muster aus der leichten Analyse gefunden.")

            st.subheader("🧠 Slither-Befunde")
            if slither_findings:
                st.json(slither_findings)
            elif slither_findings is None:
                st.caption("Slither nicht verfügbar – auf dem Handy über Termux normal. Für tiefe Analyse Streamlit Cloud oder PC nutzen.")
            else:
                st.success("Slither hat keine Findings gemeldet.")

            st.subheader("🔑 Bytecode / mögliche Konstruktor-Argumente")
            if bytecode_info:
                st.code(bytecode_info["possible_constructor_tail"])
                st.caption(bytecode_info["hint"])
                st.info(
                    "**Angreifer-Perspektive:** Konstruktorargumente sind im Creation-Bytecode öffentlich. "
                    "Falls dort ein Passwort oder Secret übergeben wurde, kann es jeder auslesen. "
                    "**Schutz:** Niemals Secrets on-chain speichern – stattdessen Commit-Reveal oder Off-Chain-Signaturen verwenden."
                )
            else:
                st.caption("Keine auffälligen Konstruktor-Reste im Bytecode erkannt.")

            st.subheader("🛡️ Schutzempfehlungen")
            st.markdown(
                """
- **Reentrancy:** Checks-Effects-Interactions + `nonReentrant`-Modifier.
- **Selfdestruct:** `onlyOwner` + Multisig/Timelock, besser ganz entfernen.
- **Delegatecall:** Nur whitelisted Targets erlauben.
- **Secrets:** Niemals in Storage oder Bytecode; `private` ist **nicht** privat.
- **Monitoring:** Nach Deployment Ownership- und Proxy-Upgrades überwachen.
                """
            )

            st.caption(
                "⚠️ Diese App ersetzt kein formales Audit. Nutze sie nur für eigene oder autorisierte Contracts."
            )
