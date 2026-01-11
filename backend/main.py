import asyncio
import base64
import os
import uuid
import json
import ipaddress
import socket
import time
import math
from urllib.parse import urlparse, urljoin
from collections import Counter
from typing import List, Dict, Set, Optional, Tuple

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
import nodriver as uc
from nodriver import cdp
import uvicorn
import re

# --- Configuration ---
ALLOWED_ORIGINS = ["*"]
WS_TOKEN = os.getenv("ANGEL_EYE_TOKEN", "angel-eye-secret-key-v1")
MAX_REQUESTS_PER_SCAN = 300
SCAN_TIMEOUT_SEC = 60
BLOCKLIST_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
BLOCKLIST_CACHE_FILE = "tracker_hosts.txt"

# Score Caps
CAP_TRACKER_SCORE = 40
CAP_SUSPICIOUS_DOMAIN_SCORE = 30
CAP_POST_LOAD_SCORE = 25
CAP_HEADER_SCORE = 30
CAP_SCRIPT_SCORE = 30

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class SecurityException(Exception):
    pass

class TrackerBlocklist:
    _domains: Set[str] = set()
    _loaded = False

    @classmethod
    async def initialize(cls):
        """Downloads and parses the blocklist if cache is old or missing."""
        print("🛡️  Initializing Tracker Blocklist System...")
        
        needs_update = True
        if os.path.exists(BLOCKLIST_CACHE_FILE):
            age = time.time() - os.path.getmtime(BLOCKLIST_CACHE_FILE)
            if age < 86400: # 24 hours
                needs_update = False
                print("✅ Cache is fresh. Using local blocklist.")

        if needs_update:
            print(f"🌍 Downloading fresh blocklist from: {BLOCKLIST_URL}")
            try:
                loop = asyncio.get_event_loop()
                content = await loop.run_in_executor(None, cls._download)
                with open(BLOCKLIST_CACHE_FILE, "wb") as f:
                    f.write(content)
                print("✅ Download complete and cached.")
            except Exception as e:
                print(f"⚠️ Blocklist download failed: {e}. Trying to use cache if available.")

        cls._load_from_cache()

    @staticmethod
    def _download():
        import urllib.request
        # User-Agent is often required to avoid 403
        req = urllib.request.Request(BLOCKLIST_URL, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.read()

    @classmethod
    def _load_from_cache(cls):
        if not os.path.exists(BLOCKLIST_CACHE_FILE):
            print("⚠️ No blocklist cache found. Detection will rely on heuristics only.")
            return

        count = 0
        try:
            with open(BLOCKLIST_CACHE_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"): continue
                    
                    parts = line.split()
                    if len(parts) >= 2:
                        domain = parts[1]
                        cls._domains.add(domain)
                        count += 1
            cls._loaded = True
            print(f"📖 Loaded {count:,} malicious domains into memory.")
        except Exception as e:
            print(f"❌ Failed to parse blocklist: {e}")

    @classmethod
    def is_blocked(cls, domain: str) -> bool:
        return domain in cls._domains

@app.on_event("startup")
async def startup_event():
    await TrackerBlocklist.initialize()

class DetectionUtils:
    @staticmethod
    def calculate_entropy(text: str) -> float:
        if not text: return 0.0
        counts = Counter(text)
        length = len(text)
        entropy = 0.0
        for count in counts.values():
            p = count / length
            entropy -= p * math.log(p, 2)
        return entropy

    @staticmethod
    def is_high_entropy_domain(domain: str) -> bool:
        if not domain: return False
        # Split into labels (subdomains)
        parts = domain.split('.')
        # Skip TLD (approx last part) logic, just check all parts
        for part in parts:
             # Heuristic: >7 chars and > 3.8 entropy for ANY label
             if len(part) > 7:
                 ent = DetectionUtils.calculate_entropy(part)
                 if ent > 3.8: return True
        return False

class DNSCache:
    _cache: Dict[str, Tuple[bool, float]] = {} 
    TTL = 600 

    @classmethod
    def check(cls, hostname: str) -> Tuple[bool, bool]:
        """Returns (is_safe, error_occurred)"""
        if not hostname: return True, False
        now = time.time()
        
        # Cache Hit
        if hostname in cls._cache:
            is_safe, ts = cls._cache[hostname]
            if now - ts < cls.TTL:
                return is_safe, False # Assume no error on hit (simplification)
            del cls._cache[hostname]

        try:
            addr_info = socket.getaddrinfo(hostname, None)
            is_unsafe = False
            for family, _, _, _, sockaddr in addr_info:
                ip_str = sockaddr[0]
                if SecurityValidator.is_unsafe_ip(ip_str):
                     is_unsafe = True; break
            
            result = not is_unsafe
            cls._cache[hostname] = (result, now)
            return result, False
            
        except socket.gaierror:
            # Resolution Failed -> Fail Open (Safe), but signal Error
            cls._cache[hostname] = (True, now) 
            return True, True
        except Exception: 
            return False, True # Treat other errors as unsafe/error

class SecurityValidator:
    PRIVATE_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    ]
    @staticmethod
    def is_unsafe_ip(ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for net in SecurityValidator.PRIVATE_NETWORKS:
                if ip_obj in net: return True
            return False
        except ValueError: return True
    
    @staticmethod
    def validate_hostname(hostname: str) -> bool:
        """Returns True if resolution error occurred (WARN), raises SecurityException if blocked."""
        is_safe, error = DNSCache.check(hostname)
        if not is_safe:
             raise SecurityException(f"BLOCKED: {hostname} resolves to private/unsafe IP")
        return error

class DomainTree:
    def __init__(self):
        # parent -> list of (child, type)
        self.nodes: Dict[str, List[Tuple[str, str]]] = {} 
    
    def add_edge(self, parent_url: Optional[str], child_url: str, edge_type: str = "link"):
        if not parent_url or not child_url: return
        try:
            p_domain = urlparse(parent_url).hostname
            c_domain = urlparse(child_url).hostname
            if p_domain and c_domain and p_domain != c_domain:
                if p_domain not in self.nodes: self.nodes[p_domain] = []
                # Simple dedup based on domain
                existing = [c for c, t in self.nodes[p_domain]]
                if c_domain not in existing:
                    self.nodes[p_domain].append((c_domain, edge_type))
        except: pass

    def get_chains(self) -> List[str]:
        chains = []
        for p, children in self.nodes.items():
            if len(children) > 0:
                # Format: child (type)
                kids_str = ", ".join([f"{c} [{t}]" for c, t in children[:3]])
                chains.append(f"{p} ({len(children)} ch) -> {kids_str}...")
        return chains

class AngelDrone:
    def __init__(self, websocket: WebSocket):
        self.websocket = websocket
        self.browser = None
        self.page = None
        
        self.request_count = 0
        self.start_time = time.time()
        self.is_post_load = False
        self.post_load_requests = 0
        self.is_running = True
        
        self.danger_score = 0
        self.verdict_reasons: List[str] = []
        
        self.trackers_found: Set[str] = set()
        self.suspicious_domains: Dict[str, str] = {} 
        self.domain_tree = DomainTree()
        
        self.header_issues = 0
        self.script_issues = 0
        self.dns_failures = 0

        self.tracker_keywords = [
            "google-analytics", "doubleclick", "facebook", "adsystem", "pixel", "tracker", "criteo", "hotjar",
            "exoclick", "juicyads", "popcash", "propellerads", "trafficjunky", "ero-advertising", 
            "adsterra", "clickadu", "hilltopads", "galaksion", "zeroredirect",
            "popunder", "popup", "direct-link", "xml-feed", "rtb.", "bid.", "native-ads", "push-notification"
        ]

    async def log(self, message: str, level: str = "INFO"):
        if not self.is_running: return
        try:
            elapsed = time.time() - self.start_time
            time_tag = f"[+{elapsed:.2f}s]"
            entry = f"{time_tag} [{level}] {message}"
            await self.websocket.send_json({"type": "log", "data": entry})
        except: pass
    
    def add_verdict(self, reason: str, score: int, level: str="WARN"):
        self.danger_score += score
        prefix = f"[{level}]" if level != "WARN" else "" 
        self.verdict_reasons.append(f"{prefix} {reason}".strip())

    def calculate_final_score(self):
        s_trackers = min(len(self.trackers_found) * 2, CAP_TRACKER_SCORE)
        s_suspicious = min(len(self.suspicious_domains) * 5, CAP_SUSPICIOUS_DOMAIN_SCORE)
        s_post_load = 0
        if self.post_load_requests > 10:
             s_post_load = min(20 + (self.post_load_requests - 10), CAP_POST_LOAD_SCORE)
        
        s_headers = min(int(self.header_issues * 5), CAP_HEADER_SCORE)
        s_scripts = min(int(self.script_issues * 10), CAP_SCRIPT_SCORE)
        s_dns = self.dns_failures * 5 # No cap for DNS failure warnings yet

        if s_trackers > 0: self.add_verdict(f"Connected to {len(self.trackers_found)} Ad/Tracker Domains", 0, "INFO")
        
        roles = Counter(self.suspicious_domains.values())
        for role, count in roles.items():
            self.add_verdict(f"Detected {count} {role} Domains", 0, "WARN")

        if s_headers > 0: self.add_verdict(f"Headers Analysis: {self.header_issues:.1f} suspicious points", 0, "WARN")
        if s_scripts > 0: self.add_verdict(f"Script Analysis: {self.script_issues:.1f} suspicious/obfuscated scripts", 0, "WARN")
        if self.dns_failures > 0: self.add_verdict(f"DNS Resolution Failed for {self.dns_failures} domains (Possible DGA/Flux)", 0, "WARN")

        total = self.danger_score + s_trackers + s_suspicious + s_post_load + s_headers + s_scripts + s_dns
        
        breakdown = {
            "Trackers": s_trackers,
            "Suspicious Domains": s_suspicious,
            "Post-Load Traffic": s_post_load,
            "Headers/Redirects": s_headers,
            "Scripts/WASM": s_scripts + self.danger_score, # Grouping base score here
            "DNS/Network": s_dns
        }
        return int(total), breakdown

    async def on_request(self, event: cdp.network.RequestWillBeSent):
        if not self.is_running: return
        self.request_count += 1
        if self.is_post_load: self.post_load_requests += 1

        if self.request_count > MAX_REQUESTS_PER_SCAN:
            await self.log("⚠️ MAX REQUEST LIMIT. Aborting.", "DANGER")
            self.is_running = False; self.browser.stop(); return

        url = event.request.url
        method = event.request.method
        res_type = event.type_
        
        # --- Domain Tree (Edge Typed) ---
        initiator_url = None
        edge_type = "fetch"
        if event.initiator:
             if event.initiator.type_ == "script":
                 edge_type = "script"
                 if event.initiator.stack and event.initiator.stack.call_frames:
                     initiator_url = event.initiator.stack.call_frames[0].url
             elif event.initiator.type_ == "parser":
                 edge_type = "html/parse"
                 initiator_url = event.initiator.url
        if initiator_url: self.domain_tree.add_edge(initiator_url, url, edge_type)
        
        if event.redirect_response:
             prev_url = event.redirect_response.url
             self.domain_tree.add_edge(prev_url, url, "redirect")

        # --- DNS Check (Warn DGA) ---
        domain = urlparse(url).hostname
        if domain:
            try: 
                dns_error = SecurityValidator.validate_hostname(domain)
                if dns_error:
                    self.dns_failures += 1
            except SecurityException as e:
                await self.log(f"🔥 SECURITY KILL: {str(e)}", "CRITICAL")
                self.is_running = False; self.browser.stop()
                await self.websocket.send_json({"type": "error", "message": str(e)}); await self.websocket.close(code=1008); return
        
        # --- Deep Detection ---
        log_level = "INFO"
        msg = f"{method} [{res_type}] {url[:50]}..."
        
        # 1. Blocklist Check (New!)
        is_known_tracker = False
        if domain and TrackerBlocklist.is_blocked(domain):
            is_known_tracker = True
            log_level = "WARN"
            msg = f"🛑 BLOCKED HOST: {domain}"
            self.trackers_found.add(domain)

        # 2. Heuristic Check (Existing)
        if not is_known_tracker:
            if any(k in url for k in self.tracker_keywords):
                log_level = "WARN"; msg = f"🚫 TRACK: {domain}"; self.trackers_found.add(domain)
        
        if res_type == "Script":
            if url.startswith("blob:") or url.startswith("data:"):
                log_level = "DANGER"; msg = f"🕵️ DYNAMIC SCRIPT: {url[:30]}..."
                self.script_issues += 1
            elif len(url) > 150: 
                 # Heuristic: potentially malicious or packed script
                 self.script_issues += 0.5
        
        if domain:
            role = None
            if domain.endswith(".xyz"): role = "Suspicious TLD (.xyz)"
            elif DetectionUtils.is_high_entropy_domain(domain): role = "High Entropy (Random)"
            elif "rtb" in domain: role = "RTB Bidder"
            elif "ads" in domain: role = "Ad Network"
            if role:
                self.suspicious_domains[domain] = role
                if log_level == "INFO": log_level = "WARN"
                msg = f"🎲 {role}: {domain}"

        if url.endswith(".wasm") or res_type == "Wasm":
            log_level = "DANGER"; msg = f"🤖 WASM LOADED: {url.split('/')[-1]}"; self.add_verdict("WebAssembly (WASM) Loaded", 15, "CRITICAL")

        await self.log(msg, log_level)
    
    async def on_response(self, event: cdp.network.ResponseReceived):
        mime = event.response.mime_type.lower()
        headers = {k.lower(): v for k, v in event.response.headers.items()}
        current_url = event.response.url

        if "set-cookie" in headers:
            self.header_issues += 0.2
        
        if "location" in headers:
            target_url = headers["location"]
            target_url = urljoin(current_url, target_url)
            await self.log(f"↪️ Redirect: {target_url[:30]}...", "WARN")
            self.domain_tree.add_edge(current_url, target_url, "redirect")
            self.header_issues += 1
            
        if "content-disposition" in headers and "attachment" in headers["content-disposition"]:
            await self.log("💾 Forced Download Detected!", "DANGER")
            self.add_verdict("Forced Download Attempt", 20, "CRITICAL")

        if "wasm" in mime:
             await self.log(f"🤖 WASM MIME: {mime}", "DANGER"); self.add_verdict("WebAssembly MIME Detected", 10, "CRITICAL")

    async def run(self, url: str):
        try:
            self.start_time = time.time()
            parsed = urlparse(url)
            if parsed.scheme not in ["http", "https"]: raise SecurityException("Invalid Scheme")
            
            SecurityValidator.validate_hostname(parsed.hostname)
            await self.log(f"Target Validated: {url}", "SYSTEM")
            
            browser_path = os.getenv("NODRIVER_BROWSER_PATH")
            start_args = ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--incognito"]
            start_args.append("--window-size=1280,1024")
            
            if browser_path:
                 self.browser = await uc.start(headless=True, browser_executable_path=browser_path, browser_args=start_args)
            else:
                 self.browser = await uc.start(headless=True, browser_args=start_args)
            
            self.page = await self.browser.get("about:blank")
            await self.page.send(cdp.network.enable()); await self.page.send(cdp.service_worker.enable())
            self.page.add_handler(cdp.network.RequestWillBeSent, self.on_request)
            self.page.add_handler(cdp.network.ResponseReceived, self.on_response)
            
            async def on_sw_updated(e: cdp.service_worker.WorkerRegistrationUpdated):
                await self.log(f"⚙️ ServiceWorker Updated!", "DANGER"); self.add_verdict("ServiceWorker Activity Detected", 15, "CRITICAL")
            self.page.add_handler(cdp.service_worker.WorkerRegistrationUpdated, on_sw_updated)
            
            await self.log("Sensors Active. Engaging...", "SYSTEM")
            try: await asyncio.wait_for(self.page.get(url), timeout=25)
            except asyncio.TimeoutError: await self.log("Load Timeout - Capturing partial state", "WARN")

            # --- JS Scan ---
            page_content = await self.page.get_content()
            suspicious_funcs = []
            for func in ["eval(", "atob(", "new Function("]:
                if func in page_content: suspicious_funcs.append(func)
            if suspicious_funcs: self.add_verdict(f"Suspicious JS in HTML: {', '.join(suspicious_funcs)}", 5, "WARN")

            # --- POST LOAD ---
            await self.log("Initial Load Complete. Monitoring Post-Load Traffic...", "SYSTEM")
            self.is_post_load = True
            await self.page.scroll_down(800); await asyncio.sleep(4) 
            
            # --- FINAL SCORE ---
            final_score, breakdown = self.calculate_final_score()
            
            # Domain Tree Reasons
            chains = self.domain_tree.get_chains()
            chains.sort(key=lambda x: int(re.search(r'\((\d+)', x).group(1)), reverse=True)
            if chains:
                self.verdict_reasons.append("--- Domain Chains (Detailed) ---")
                self.verdict_reasons.extend(chains[:3])

            await self.log("Securing Evidence...", "SYSTEM")
            tmp_filename = f"/tmp/scan_{uuid.uuid4()}.jpg"
            await self.page.save_screenshot(tmp_filename)
            with open(tmp_filename, "rb") as f: b64_img = base64.b64encode(f.read()).decode('utf-8')
            if os.path.exists(tmp_filename): os.remove(tmp_filename)
            
            title = await self.page.evaluate("document.title")
            report = {
                "title": title, "domain": parsed.netloc, "danger_score": final_score,
                "reasons": self.verdict_reasons, "screenshot": f"data:image/jpeg;base64,{b64_img}",
                "stats": {"links": self.request_count, "images": len(self.trackers_found)},
                "score_breakdown": breakdown
            }
            await self.websocket.send_json({"type": "b-final-report", "data": report})

        except SecurityException as se: await self.log(f"🔒 SECURITY BLOCK: {str(se)}", "DANGER")
        except Exception as e:
            import traceback; traceback.print_exc()
            await self.log(f"ERROR: {str(e)}", "ERROR")
        finally:
            self.is_running = False; 
            if self.browser: 
                 try: self.browser.stop() 
                 except: pass

@app.websocket("/ws/scan")
async def websocket_endpoint(websocket: WebSocket, token: str = Query(None)):
    if token != WS_TOKEN: await websocket.close(code=1008); return
    await websocket.accept()
    try:
        data = await websocket.receive_text()
        req = json.loads(data)
        url = req.get("url")
        if url:
             drone = AngelDrone(websocket)
             await asyncio.wait_for(drone.run(url), timeout=SCAN_TIMEOUT_SEC)
    except Exception as e:
        import traceback; traceback.print_exc()
        print(f"WS Fail: {e}")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5959)
