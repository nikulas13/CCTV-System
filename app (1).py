from flask import Flask, Response, request, jsonify, abort, render_template
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
import cv2
import time
import secrets
import sqlite3
from datetime import datetime

app = Flask(__name__)
CORS(app)

# Use the exact camera settings that worked for you!
camera = cv2.VideoCapture(0, cv2.CAP_DSHOW) 

# --- SECURITY CONFIG ---
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = generate_password_hash("network2026")

failed_attempts = {}
MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 30
active_tokens = set()

# --- CAMERA LOGIC ---
def generate_frames():
    while True:
        success, frame = camera.read()
        if not success:
            break
        else:
            ret, buffer = cv2.imencode('.jpg', frame)
            frame = buffer.tobytes()
            yield (b'--frame\r\n'
                   b'Content-Type: image/jpeg\r\n\r\n' + frame + b'\r\n')

@app.route('/video_feed')
def video_feed():
    token = request.args.get('token')
    if token not in active_tokens:
        abort(403)
    return Response(generate_frames(), mimetype='multipart/x-mixed-replace; boundary=frame')

# --- SECURITY & AUTHENTICATION ---
def detect_sqli(payload):
    suspicious_chars = ["'", '"', ";", "--"]
    suspicious_words = ["OR 1=1", "DROP TABLE", "UNION SELECT"]
    payload_upper = str(payload).upper()
    if any(char in payload for char in suspicious_chars): return True
    if any(word in payload_upper for word in suspicious_words): return True
    return False

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    username_attempt = data.get('username', '')
    password_attempt = data.get('password', '')
    ip_address = request.remote_addr

    # --- BRUTE FORCE CHECK ---
    current_time = time.time()
    if ip_address in failed_attempts:
        if failed_attempts[ip_address]['count'] >= MAX_ATTEMPTS:
            time_passed = current_time - failed_attempts[ip_address]['lockout_start']
            if time_passed < LOCKOUT_SECONDS:
                remaining = int(LOCKOUT_SECONDS - time_passed)
                return jsonify({"success": False, "message": f"IP LOCKED. Try again in {remaining}s"})
            else:
                failed_attempts[ip_address] = {'count': 0, 'lockout_start': 0}

    # --- THREAT DETECTION ---
    is_sqli = detect_sqli(username_attempt) or detect_sqli(password_attempt)
    is_valid_user = (username_attempt == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password_attempt))
    
    token = None
    success = False
    
    if is_sqli:
        status = "SQL INJECTION DETECTED"
    elif is_valid_user:
        status = "Authorized Access"
        success = True
        token = secrets.token_hex(16)
        active_tokens.add(token)
        if ip_address in failed_attempts:
            failed_attempts[ip_address] = {'count': 0, 'lockout_start': 0}
    else:
        status = "Invalid Credentials"
        if ip_address not in failed_attempts:
            failed_attempts[ip_address] = {'count': 1, 'lockout_start': current_time}
        else:
            failed_attempts[ip_address]['count'] += 1
            if failed_attempts[ip_address]['count'] >= MAX_ATTEMPTS:
                failed_attempts[ip_address]['lockout_start'] = current_time
                status = "BRUTE FORCE: IP LOCKED"

    # --- LOGGING TO SQLITE ---
    conn = sqlite3.connect('security_logs.db')
    cursor = conn.cursor()
    cursor.execute("INSERT INTO logs (timestamp, ip_address, username, status, is_threat) VALUES (?, ?, ?, ?, ?)", 
                   (datetime.now().strftime("%I:%M:%S %p"), ip_address, username_attempt, status, int(is_sqli or "BRUTE FORCE" in status)))
    conn.commit()
    conn.close()

    return jsonify({"success": success, "message": status, "token": token})

@app.route('/api/security_logs', methods=['GET'])
def get_logs():
    conn = sqlite3.connect('security_logs.db')
    cursor = conn.cursor()
    # Fetch latest 8 logs
    cursor.execute("SELECT timestamp, ip_address, username, status, is_threat FROM logs ORDER BY id DESC LIMIT 8")
    rows = cursor.fetchall()
    conn.close()
    
    logs = [{"time": r[0], "ip": r[1], "username": r[2], "status": r[3], "is_threat": bool(r[4])} for r in rows]
    return jsonify(logs)

@app.route('/')
def index():
    return render_template('index.html')

def init_db():
    conn = sqlite3.connect('security_logs.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip_address TEXT,
            username TEXT,
            status TEXT,
            is_threat INTEGER
        )
    ''')
    conn.commit()
    conn.close()

init_db()

if __name__ == '__main__':
    @app.after_request
    def add_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        return response

    app.run(host='0.0.0.0', port=5001, debug=True, use_reloader=False)