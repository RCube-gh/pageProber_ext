# Angel Eye - Private Web Scanner (Chronos)

A research-grade web analysis drone that visualizes tracking attempts, suspicious domains, and malicious scripts in real-time.

## Features

- **Real-time HUD**: Overlay on any website to scan it instantly.
- **Tracker Detection**: Identifies 100+ ad/tracker networks.
- **Deep Analysis**:
  - Entropy-based malicious domain detection.
  - WebAssembly (WASM) and obfuscated script detection.
  - DNS pinhole protection (blocks private IP resolutions).
- **Log Visualization**: See what's happening behind the scenes (HTTP headers, redirects).

## Installation

### 1. Backend (The Brain)

You can run the backend using Python directly or Docker.

**Using Python:**
```bash
cd backend
python -m venv venv
# Windows
.\venv\Scripts\activate
# Linux/Mac
source venv/bin/activate

pip install -r requirements.txt
python main.py
```

**Using Docker:**
```bash
# Build
docker build -t angel-eye-scout:v1 ./backend

# Run (Windows)
./start_angel_eye.ps1

# Run (Linux/Mac)
chmod +x start_angel_eye.sh
./start_angel_eye.sh
```

### 2. Frontend (The Eyes)

1. Install the [Tampermonkey](https://www.tampermonkey.net/) extension for your browser.
2. Create a new script in Tampermonkey.
3. Copy and paste the contents of `angel_eye_hud.js` into the script editor.
4. Save the script.

## Usage

1. Ensure the backend is running on port `5959`.
2. Navigate to any website you want to scan.
3. Hover over a link.
4. Click the **"🛰️ SCAN TARGET"** button that appears.
5. Watch the analysis running in the overlay!

## Configuration
    
### Backend
By default, the system uses the token `angel-eye-secret-key-v1`.
To secure your instance, set the `ANGEL_EYE_TOKEN` environment variable on the server.

### Frontend
If you changed the token on the backend, open the Tampermonkey script and update the `CONFIG` object at the top of the file:
```javascript
const CONFIG = {
    token: "YOUR_NEW_TOKEN_HERE", // Match this with backend
    wsUrl: "ws://127.0.0.1:5959/ws/scan"
};
```
