import cv2
import base64
import time
import socketio

# --- CONFIG ---
# Replace this with your exact Render URL (No /api/upload at the end)
RENDER_URL = "https://netad-final-exam-zawv.onrender.com/" 

sio = socketio.Client()

@sio.event
def connect():
    print("✅ Connected to Cloud Relay via WebSockets!")

@sio.event
def disconnect():
    print("❌ Disconnected from Server")

@sio.event
def connect_error(data):
    print(f"⚠️ Connection Failed: The server might still be booting up.")

print("Attempting to connect to Render server...")
sio.connect(RENDER_URL)

# 1. Request a lower, standard resolution to save local CPU power
cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)
cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)

print("Starting HIGH FPS video transmission. Press CTRL+C to stop.")

try:
    while True:
        ret, frame = cap.read()
        if not ret: 
            continue

        # 2. Shrink the frame to a lightweight size (480x360)
        frame = cv2.resize(frame, (480, 360))
        
        # 3. Heavy compression: Quality 40 (Introduces pixelation but drastically reduces file size)
        _, buffer = cv2.imencode('.jpg', frame, [cv2.IMWRITE_JPEG_QUALITY, 40])
        
        b64_string = base64.b64encode(buffer).decode('utf-8')
        sio.emit('video_frame', {'image': f"data:image/jpeg;base64,{b64_string}"})
        
        # 4. Minimal sleep for maximum FPS (~30 Frames Per Second)
        time.sleep(0.03) 

except KeyboardInterrupt:
    print("\nShutting down transmitter...")
    cap.release()
    sio.disconnect()