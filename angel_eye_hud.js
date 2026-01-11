// ==UserScript==
// @name         Angel Eye - Private Web Scanner (Chronos)
// @namespace    http://tampermonkey.net/
// @version      3.1
// @description  Research-grade Web Analysis Drone with Time-Axis Logging.
// @author       Moca & Onii-chan
// @match        *://*/*
// @grant        GM_addStyle
// @connect      127.0.0.1
// ==/UserScript==

(function () {
    'use strict';

    // --- Configuration ---
    const CONFIG = {
        // Update this token to match your backend's ANGEL_EYE_TOKEN environment variable
        token: "angel-eye-secret-key-v1",
        wsUrl: "ws://127.0.0.1:5959/ws/scan"
    };

    // --- CSS: Hacker Style v3.1 ---
    GM_addStyle(`
        #angel-eye-overlay {
            position: fixed;
            top: 15px;
            right: 15px;
            bottom: 15px;
            width: 45%; 
            min-width: 500px;
            background: rgba(5, 8, 12, 0.98);
            border: 1px solid #00ffcc;
            box-shadow: -5px 0 30px rgba(0, 255, 204, 0.15);
            color: #00ffcc;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 13px;
            z-index: 999999;
            display: none;
            flex-direction: column;
            border-radius: 8px;
            backdrop-filter: blur(5px);
        }
        #angel-header {
            padding: 15px;
            border-bottom: 1px solid #00ffcc;
            background: rgba(0, 255, 204, 0.1);
            flex-shrink: 0;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        #angel-header h3 { margin: 0; font-size: 16px; letter-spacing: 2px; text-shadow: 0 0 5px #00ffcc; }
        .angel-close { cursor: pointer; color: #ff3333; font-weight: bold; font-size: 14px; }
        
        #angel-body {
            flex-grow: 1;
            display: flex;
            flex-direction: column;
            padding: 15px;
            overflow: hidden;
        }

        /* Result Area */
        #angel-result {
            flex-shrink: 0;
            margin-bottom: 15px;
            padding-bottom: 15px;
            border-bottom: 1px dashed #333;
            display: none;
            animation: fadeIn 0.5s ease;
        }
        #res-title {
            font-size: 18px;
            font-weight: bold;
            color: #fff;
            margin-bottom: 10px;
            line-height: 1.4;
        }
        #angel-screenshot {
            width: 100%;
            height: auto;
            max-height: 400px;
            object-fit: contain;
            border: 1px solid #444;
            background: #000;
            border-radius: 4px;
            margin: 10px 0;
            box-shadow: 0 0 15px rgba(0,0,0,0.5);
        }

        /* Reasons List */
        .angel-reasons {
            margin: 10px 0;
            padding-left: 0;
            list-style: none;
            font-size: 11px;
            color: #ffaa00;
            background: rgba(255, 170, 0, 0.05);
            border: 1px solid #553300;
            padding: 5px;
            border-radius: 4px;
        }
        .angel-reasons li {
            margin-bottom: 2px;
            padding-left: 5px;
        }

        /* Console Area */
        .console-label { color: #888; font-size: 11px; margin-bottom: 5px; text-transform: uppercase; }
        #angel-console {
            flex-grow: 1;
            overflow-y: auto;
            background: #000;
            border: 1px solid #333;
            padding: 12px;
            border-radius: 4px;
            font-family: 'Consolas', monospace;
            display: flex;
            flex-direction: column-reverse; 
            scrollbar-width: thin;
            scrollbar-color: #00ffcc #000;
        }
        
        /* Logs */
        .log-time { color: #666; font-size: 10px; margin-right: 8px; font-family: 'Consolas', monospace; display: inline-block; min-width: 50px; }
        .log-info { color: #00ffcc; margin-bottom: 2px; }
        .log-warn { color: #ffcc00; margin-bottom: 2px; }
        .log-danger { color: #ff3333; font-weight: bold; margin-bottom: 2px; background: rgba(255, 51, 51, 0.1); }
        .log-critical { color: #ffffff; background: #ff0000; font-weight: bold; margin-bottom: 2px; padding: 2px 5px; }
        .log-system { color: #888; font-style: italic; margin-bottom: 4px; border-top: 1px solid #222; padding-top: 2px; }
        .log-success { color: #00ff00; font-weight: bold; border: 1px solid #00ff00; padding: 2px; display:inline-block; margin: 5px 0; }

        /* Stats Tags */
        .angel-tag {
            display: inline-block;
            padding: 3px 8px;
            background: rgba(255,255,255,0.05);
            border: 1px solid #555;
            border-radius: 4px;
            margin-right: 8px;
            font-size: 11px;
            color: #ccc;
        }
        .tag-danger { border-color: #ff3333; color: #ff3333; background: rgba(255,0,0,0.1); }

        /* Tooltip Trigger */
        .angel-trigger-btn {
            position: absolute;
            background: #000;
            color: #00ffcc;
            border: 1px solid #00ffcc;
            padding: 4px 10px;
            font-size: 11px;
            border-radius: 4px;
            cursor: pointer;
            z-index: 999990;
            box-shadow: 0 0 10px rgba(0, 255, 204, 0.8);
            display: none;
            font-weight: bold;
            letter-spacing: 1px;
            transition: transform 0.1s;
        }
        .angel-trigger-btn:hover {
            background: #00ffcc;
            color: #000;
            transform: scale(1.05);
        }

        /* Small Action Button */
        .angel-btn-small {
            background: rgba(0, 255, 204, 0.1);
            border: 1px solid #00ffcc;
            color: #00ffcc;
            font-size: 11px;
            padding: 4px 8px;
            cursor: pointer;
            margin-top: 5px;
            font-family: inherit;
            text-transform: uppercase;
        }
        .angel-btn-small:hover { background: #00ffcc; color: #000; }
        
        @keyframes fadeIn { from { opacity: 0; transform: translateY(-10px); } to { opacity: 1; transform: translateY(0); } }
    `);

    // --- UI Construction ---
    const overlay = document.createElement('div');
    overlay.id = 'angel-eye-overlay';
    overlay.innerHTML = `
        <div id="angel-header">
            <h3>👁️ ANGEL EYE v3.1 // CHRONOS</h3>
            <span class="angel-close" id="angel-close-btn">❌ CLOSE</span>
        </div>
        <div id="angel-body">
            <div id="angel-result">
                <div id="res-title">Target Acquiring...</div>
                <div id="res-stats"></div>
                <button id="view-evidence-btn" class="angel-btn-small" style="display:none">📸 VIEW EVIDENCE</button>
                <img id="angel-screenshot" src="" style="display:none" />
            </div>
            <div class="console-label">> REALTIME INTERCEPT LOG</div>
            <div id="angel-console">
                <div class="log-system">System Ready. Awaiting coordinates...</div>
            </div>
        </div>
    `;
    document.body.appendChild(overlay);

    const triggerBtn = document.createElement('div');
    triggerBtn.className = 'angel-trigger-btn';
    triggerBtn.innerText = '🛰️ SCAN TARGET';
    document.body.appendChild(triggerBtn);

    const consoleDiv = document.getElementById('angel-console');
    const resultDiv = document.getElementById('angel-result');
    const evidenceBtn = document.getElementById('view-evidence-btn');
    const screenshotImg = document.getElementById('angel-screenshot');

    // --- State ---
    let currentTargetUrl = '';
    let socket = null;

    // --- Event Listeners ---
    document.addEventListener('mouseover', (e) => {
        const link = e.target.closest('a');
        if (link && link.href) {
            const rect = link.getBoundingClientRect();
            // Prevent button from flying off screen
            if (rect.top > 0) {
                triggerBtn.style.top = (window.scrollY + rect.top - 25) + 'px';
                triggerBtn.style.left = (window.scrollX + rect.left) + 'px';
                triggerBtn.style.display = 'block';
                currentTargetUrl = link.href;
            }
        } else if (e.target !== triggerBtn) {
            triggerBtn.style.display = 'none';
        }
    });

    triggerBtn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        startScan(currentTargetUrl);
    });

    document.getElementById('angel-close-btn').addEventListener('click', () => {
        overlay.style.display = 'none';
        if (socket) socket.close();
    });

    evidenceBtn.addEventListener('click', () => {
        if (screenshotImg.style.display === 'none') {
            screenshotImg.style.display = 'block';
            evidenceBtn.innerText = '🔼 HIDE EVIDENCE';
        } else {
            screenshotImg.style.display = 'none';
            evidenceBtn.innerText = '📸 VIEW EVIDENCE';
        }
    });

    // --- Logic ---

    function appendLog(msg, type = 'info', time = '') {
        const line = document.createElement('div');
        line.className = `log-${type.toLowerCase()}`;
        line.innerHTML = `<span class="log-time">${time}</span> ${msg}`;
        consoleDiv.insertBefore(line, consoleDiv.firstChild);
    }

    function startScan(url) {
        overlay.style.display = 'flex';
        consoleDiv.innerHTML = '';
        resultDiv.style.display = 'none';
        evidenceBtn.style.display = 'none';
        screenshotImg.style.display = 'none';

        appendLog(`Initiating Scan Protocol for: ${url}`, 'SYSTEM', '[+0.00s]');

        // Token Auth Included
        socket = new WebSocket(`${CONFIG.wsUrl}?token=${CONFIG.token}`);

        socket.onopen = function (e) {
            appendLog("Uplink Established. Sending Target Coordinates...", "SYSTEM", '[+0.10s]');
            socket.send(JSON.stringify({ url: url }));
        };

        socket.onmessage = function (event) {
            const msg = JSON.parse(event.data);

            if (msg.type === 'log') {
                const raw = msg.data;
                // Regex: [+1.23s] [INFO] Message
                const match = raw.match(/^(\[\+.*?s\]) \[(.*?)\] (.*)/);
                if (match) {
                    appendLog(match[3], match[2], match[1]);
                } else {
                    appendLog(raw, 'INFO', '');
                }
            }
            else if (msg.type === 'b-final-report') {
                showResult(msg.data);
                socket.close();
            }
            else if (msg.type === 'error') {
                appendLog(`ERROR: ${msg.message}`, 'DANGER', '[!!]');
            }
        };

        socket.onerror = function (error) {
            appendLog("WebSocket Error. Is the backend running?", "DANGER", '[!!]');
            console.error(error);
        };

        socket.onclose = function (event) {
            if (event.wasClean) {
                appendLog(`Scan Finished.`, "SYSTEM", '[ END ]');
            } else {
                appendLog(`Connection died.`, "DANGER", '[DEAD]');
            }
        };
    }

    function showResult(data) {
        resultDiv.style.display = 'block';

        document.getElementById('res-title').innerText = data.title;
        screenshotImg.src = data.screenshot;
        evidenceBtn.style.display = 'inline-block';
        evidenceBtn.innerText = '📸 VIEW EVIDENCE';

        let breakdownHtml = '';
        if (data.score_breakdown) {
            breakdownHtml = '<div style="margin: 10px 0; display: flex; flex-wrap: wrap; gap: 5px;">';
            for (const [key, val] of Object.entries(data.score_breakdown)) {
                if (val > 0) {
                    breakdownHtml += `<span class="angel-tag tag-danger" style="font-size:10px;">${key}: +${val}</span>`;
                }
            }
            breakdownHtml += '</div>';
        }

        let reasonsHtml = '';
        if (data.reasons && data.reasons.length > 0) {
            reasonsHtml = '<ul class="angel-reasons">';
            data.reasons.forEach(r => {
                reasonsHtml += `<li>⚠️ ${r}</li>`;
            });
            reasonsHtml += '</ul>';
        }

        document.getElementById('res-stats').innerHTML = `
            <div style="margin-bottom:5px;">
                <span class="angel-tag">Reqs: ${data.stats.links}</span>
                <span class="angel-tag">Trackers: ${data.stats.images}</span>
                <span class="angel-tag ${data.danger_score > 0 ? 'tag-danger' : ''}">Danger: ${data.danger_score}</span>
            </div>
            ${breakdownHtml}
            ${reasonsHtml}
        `;

        appendLog("REPORT GENERATED. VERDICT RENDERED.", "SUCCESS", '[DONE]');
    }

})();
