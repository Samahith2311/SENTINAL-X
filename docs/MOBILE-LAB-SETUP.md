# SENTINEL-X Mobile & Multi-Device Lab Setup Guide

This guide explains how to connect a physical smartphone, tablet, or secondary test machine to the local SENTINEL-X Defense Center and REDLAB simulation environments over your local area network (LAN).

---

## 1. Network Requirements & Caveats

To ensure successful multi-device testing:
1. **Same Wi-Fi Network**: Both the host machine running SENTINEL-X and your mobile device must be connected to the exact same Wi-Fi network subnet (e.g. `192.168.1.0/24`).
2. **Private Network Profile**: Your Windows Wi-Fi connection must be set to **Private Network** (not Public). Public profiles strictly block inbound connections.
3. **AP Isolation & Guest Networks (CRITICAL)**:
   - Many hotel Wi-Fi networks, enterprise guest networks, and default ISP routers enable **Client Isolation / AP Isolation**.
   - With AP isolation enabled, devices on the same Wi-Fi cannot see or ping each other.
   - *Workaround*: If on a restricted network, enable a personal Wi-Fi hotspot on your mobile phone and connect your laptop to the phone's hotspot.
4. **VPN & Mobile Data**:
   - Turn off VPNs on both the laptop and the phone during testing (VPNs route local traffic into virtual tunnels).
   - Ensure the phone is using Wi-Fi, not cellular data.

---

## 2. Windows Host Setup

### Step 1: Find Host LAN IP
Open PowerShell on your host machine:
```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -match "Wi-Fi|Ethernet" -and $_.IPAddress -notmatch "^127\." } | Select-Object -ExpandProperty IPAddress
```
*Example output*: `192.168.1.150`

### Step 2: Open Inbound Ports 8000 & 9000 (Scoped Firewall Rule)
Run PowerShell as Administrator to create a rule restricted strictly to your local private subnet:
```powershell
New-NetFirewallRule -DisplayName "Sentinel-X Lab 8000/9000" -Direction Inbound -Protocol TCP -LocalPort 8000,9000 -Action Allow -Profile Private -RemoteAddress LocalSubnet
```

### Step 3: Removing Firewall Rule (When Finished)
To restore your firewall configuration after testing:
```powershell
Remove-NetFirewallRule -DisplayName "Sentinel-X Lab 8000/9000"
```

---

## 3. macOS / Linux Host Notes

### macOS (pf / Application Firewall)
If the macOS application firewall is enabled:
1. Navigate to **System Settings > Network > Firewall**.
2. Either temporarily allow incoming connections for Python and Node, or test without firewall on private home Wi-Fi.

### Linux (UFW / iptables)
To temporarily allow local subnet access:
```bash
sudo ufw allow from 192.168.1.0/24 to any port 8000 proto tcp
sudo ufw allow from 192.168.1.0/24 to any port 9000 proto tcp
```
To remove rules afterwards:
```bash
sudo ufw delete allow from 192.168.1.0/24 to any port 8000 proto tcp
sudo ufw delete allow from 192.168.1.0/24 to any port 9000 proto tcp
```

---

## 4. Starting the Servers for LAN Access

The backend and frontend servers must bind to `0.0.0.0` or allow LAN origins.

### Backend (Defense Center API & Decoys)
```bash
cd backend
venv\Scripts\uvicorn.exe app.main:app --host 0.0.0.0 --port 8000
```

### REDLAB Simulator
```bash
python redlab_server.py
```
*(Bound to `0.0.0.0:9000` by default).*

---

## 5. Mobile Device Verification Workflow

1. **Verify Connectivity**:
   - Open Chrome or Safari on your phone.
   - Navigate to: `http://<YOUR_LAN_IP>:8000/lab/whoami` (e.g. `http://192.168.1.150:8000/lab/whoami`).
   - You should receive a JSON response showing your phone's real LAN IP:
     ```json
     {
       "ip": "192.168.1.185",
       "peer": "192.168.1.185",
       "contained": false
     }
     ```
2. **Access REDLAB on Phone**:
   - Navigate to: `http://<YOUR_LAN_IP>:9000`.
   - The REDLAB UI will load. Select any scenario (e.g. `SCN-AUTH-01 Credential Spray`) and tap **Execute Scenario**.
3. **Observe Defense Center in Real-Time**:
   - On your laptop, open `http://localhost:5173` (or `http://localhost:8000`).
   - The incoming attacks from your mobile phone IP will immediately populate the Live Event Stream and Incident feed.
4. **Active Containment Verification**:
   - In Defense Center, navigate to the incident created for your phone's IP and click **Apply Containment** (Block Source).
   - On your phone, tap **Execute Scenario** again. All requests will be instantly rejected with `403 Forbidden` (`{"error":"source_blocked"}`).
   - Navigate to `http://<YOUR_LAN_IP>:8000/lab/whoami` on the phone. Notice that `/lab/whoami` continues to load and now indicates:
     ```json
     {
       "ip": "192.168.1.185",
       "peer": "192.168.1.185",
       "contained": true
     }
     ```
