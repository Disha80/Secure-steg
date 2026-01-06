import streamlit as st
from PIL import Image
import base64
from io import BytesIO
import sqlite3
import hashlib
import datetime
import pandas as pd
import numpy as np
import os

# Optional imports with fallbacks
try:
    import plotly.express as px
    import plotly.graph_objects as go
    PLOTLY_AVAILABLE = True
except ImportError:
    PLOTLY_AVAILABLE = False

try:
    from cryptography.fernet import Fernet
    ENCRYPTION_AVAILABLE = True
except ImportError:
    ENCRYPTION_AVAILABLE = False

try:
    import qrcode
    QR_AVAILABLE = True
except ImportError:
    QR_AVAILABLE = False

try:
    import cv2
    CV2_AVAILABLE = True
except ImportError:
    CV2_AVAILABLE = False

try:
    from streamlit_option_menu import option_menu
    OPTION_MENU_AVAILABLE = True
except ImportError:
    OPTION_MENU_AVAILABLE = False

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False

st.set_page_config(
    page_title="SecureSteg Pro | Advanced Image Steganography Suite", 
    page_icon="🛡️", 
    layout="wide",
    initial_sidebar_state="auto"  # Auto-hide on mobile
)

# --- Database Initialization ---
def init_database():
    """Initialize SQLite database for storing operation history"""
    conn = sqlite3.connect('steganography_history.db')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create operations table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS operations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            operation_type TEXT NOT NULL,
            image_name TEXT,
            message_length INTEGER,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN,
            encryption_used BOOLEAN DEFAULT FALSE,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    # Create image_analysis table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS image_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id INTEGER,
            original_size INTEGER,
            encoded_size INTEGER,
            capacity_used REAL,
            psnr_value REAL,
            FOREIGN KEY (operation_id) REFERENCES operations (id)
        )
    ''')
    
    conn.commit()
    conn.close()

# --- Authentication Functions ---
def hash_password(password):
    """Hash password using bcrypt"""
    if not BCRYPT_AVAILABLE:
        # Fallback to hashlib if bcrypt not available
        return hashlib.sha256(password.encode()).hexdigest()
    try:
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    except:
        # Fallback to hashlib if bcrypt not available
        return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password, hashed):
    """Verify password against hash"""
    if not BCRYPT_AVAILABLE:
        # Fallback verification
        return hashlib.sha256(password.encode()).hexdigest() == hashed
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except:
        # Fallback verification
        return hashlib.sha256(password.encode()).hexdigest() == hashed

def create_user(username, password):
    """Create new user account"""
    conn = sqlite3.connect('steganography_history.db')
    cursor = conn.cursor()
    
    try:
        password_hash = hash_password(password)
        cursor.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', 
                      (username, password_hash))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def authenticate_user(username, password):
    """Authenticate user login"""
    conn = sqlite3.connect('steganography_history.db')
    cursor = conn.cursor()
    
    cursor.execute('SELECT id, password_hash FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    conn.close()
    
    if user and verify_password(password, user[1]):
        return user[0]  # Return user ID
    return None

# --- Enhanced Steganography Functions ---
def calculate_image_capacity(image):
    """Calculate maximum message capacity for an image"""
    pixels = image.width * image.height
    max_chars = pixels // 8  # 8 bits per character
    return max_chars

def calculate_psnr(original, encoded):
    """Calculate Peak Signal-to-Noise Ratio"""
    try:
        original_array = np.array(original)
        encoded_array = np.array(encoded)
        mse = np.mean((original_array - encoded_array) ** 2)
        if mse == 0:
            return float('inf')
        max_pixel = 255.0
        psnr = 20 * np.log10(max_pixel / np.sqrt(mse))
        return psnr
    except:
        return 0.0

def encrypt_message(message, password):
    """Encrypt message using password-based encryption"""
    if not ENCRYPTION_AVAILABLE:
        # Fallback: simple XOR encryption when cryptography is not available
        key_bytes = password.encode()
        encrypted = []
        for i, char in enumerate(message):
            encrypted.append(chr(ord(char) ^ ord(key_bytes[i % len(key_bytes)])))
        return base64.b64encode(''.join(encrypted).encode()).decode()
    
    try:
        # Generate key from password using Fernet
        key = base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())
        fernet = Fernet(key)
        encrypted = fernet.encrypt(message.encode())
        return base64.b64encode(encrypted).decode()
    except:
        # Fallback: simple XOR encryption
        key_bytes = password.encode()
        encrypted = []
        for i, char in enumerate(message):
            encrypted.append(chr(ord(char) ^ ord(key_bytes[i % len(key_bytes)])))
        return base64.b64encode(''.join(encrypted).encode()).decode()

def decrypt_message(encrypted_message, password):
    """Decrypt message using password"""
    if not ENCRYPTION_AVAILABLE:
        # Fallback: XOR decryption when cryptography is not available
        try:
            encrypted_data = base64.b64decode(encrypted_message.encode()).decode()
            key_bytes = password.encode()
            decrypted = []
            for i, char in enumerate(encrypted_data):
                decrypted.append(chr(ord(char) ^ ord(key_bytes[i % len(key_bytes)])))
            return ''.join(decrypted)
        except:
            return None
    
    try:
        # Try Fernet decryption
        key = base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())
        fernet = Fernet(key)
        encrypted_bytes = base64.b64decode(encrypted_message.encode())
        decrypted = fernet.decrypt(encrypted_bytes)
        return decrypted.decode()
    except:
        try:
            # Fallback: XOR decryption
            encrypted_data = base64.b64decode(encrypted_message.encode()).decode()
            key_bytes = password.encode()
            decrypted = []
            for i, char in enumerate(encrypted_data):
                decrypted.append(chr(ord(char) ^ ord(key_bytes[i % len(key_bytes)])))
            return ''.join(decrypted)
        except:
            return None

# --- Helper Functions (encoding/decoding logic) ---
def encode_data(image, data, encryption_password=None):
    """Enhanced encoding with optional encryption"""
    # Encrypt message if password provided
    if encryption_password:
        data = encrypt_message(data, encryption_password)
        data = f"ENC:{data}"  # Mark as encrypted
    
    data = data + "$"  # Delimiter
    data_bin = ''.join(format(ord(char), '08b') for char in data)
    pixels = list(image.getdata())
    
    # Check capacity
    if len(data_bin) > len(pixels):
        raise ValueError("Message too long for this image")
    
    encoded_pixels = []
    index = 0
    for pixel in pixels:
        if index < len(data_bin):
            red_pixel = pixel[0]
            new_pixel = (red_pixel & 254) | int(data_bin[index])
            encoded_pixels.append((new_pixel, pixel[1], pixel[2]))
            index += 1
        else:
            encoded_pixels.append(pixel)
    return encoded_pixels

def decode_data(image, decryption_password=None):
    """Enhanced decoding with optional decryption"""
    pixels = list(image.getdata())
    data_bin = ""
    for pixel in pixels:
        data_bin += bin(pixel[0])[-1]
    
    data = ""
    for i in range(0, len(data_bin), 8):
        byte = data_bin[i:i + 8]
        if len(byte) == 8:
            char = chr(int(byte, 2))
            data += char
            if data.endswith("$"):
                break
    
    if data.endswith("$"):
        data = data[:-1]  # Remove delimiter
    
    # Check if message is encrypted
    if data.startswith("ENC:") and decryption_password:
        encrypted_data = data[4:]  # Remove "ENC:" prefix
        decrypted = decrypt_message(encrypted_data, decryption_password)
        if decrypted:
            return decrypted
        else:
            return "❌ Decryption failed - incorrect password"
    elif data.startswith("ENC:") and not decryption_password:
        return "🔒 This message is encrypted. Please provide the decryption password."
    
    return data

def log_operation(user_id, operation_type, image_name, message_length, success, encryption_used=False, analysis_data=None):
    """Log operation to database"""
    conn = sqlite3.connect('steganography_history.db')
    cursor = conn.cursor()
    
    # Insert operation
    cursor.execute('''
        INSERT INTO operations (user_id, operation_type, image_name, message_length, success, encryption_used)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (user_id, operation_type, image_name, message_length, success, encryption_used))
    
    operation_id = cursor.lastrowid
    
    # Insert analysis data if provided
    if analysis_data:
        cursor.execute('''
            INSERT INTO image_analysis (operation_id, original_size, encoded_size, capacity_used, psnr_value)
            VALUES (?, ?, ?, ?, ?)
        ''', (operation_id, analysis_data['original_size'], analysis_data['encoded_size'], 
              analysis_data['capacity_used'], analysis_data['psnr_value']))
    
    conn.commit()
    conn.close()

def get_user_history(user_id):
    """Get user's operation history"""
    conn = sqlite3.connect('steganography_history.db')
    query = '''
        SELECT o.*, ia.original_size, ia.encoded_size, ia.capacity_used, ia.psnr_value
        FROM operations o
        LEFT JOIN image_analysis ia ON o.id = ia.operation_id
        WHERE o.user_id = ?
        ORDER BY o.timestamp DESC
        LIMIT 100
    '''
    df = pd.read_sql_query(query, conn, params=(user_id,))
    conn.close()
    return df

def generate_qr_code(text):
    """Generate QR code for sharing"""
    if not QR_AVAILABLE:
        return None
    try:
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(text)
        qr.make(fit=True)
        qr_img = qr.make_image(fill_color="black", back_color="white")
        return qr_img
    except:
        return None

# --- Initialize Database ---
init_database()

# --- PWA and Mobile Support ---
def add_mobile_optimizations():
    """Add Progressive Web App and mobile optimizations"""
    st.markdown("""
    <script>
    // Mobile viewport optimization
    function optimizeForMobile() {
        // Add mobile-specific classes
        if (window.innerWidth <= 768) {
            document.body.classList.add('mobile-device');
        }
        
        // Prevent zoom on double-tap for iOS
        let lastTouchEnd = 0;
        document.addEventListener('touchend', function (event) {
            let now = (new Date()).getTime();
            if (now - lastTouchEnd <= 300) {
                event.preventDefault();
            }
            lastTouchEnd = now;
        }, false);
        
        // Add touch feedback
        document.addEventListener('touchstart', function() {}, {passive: true});
        
        // Optimize scrolling
        document.body.style.webkitOverflowScrolling = 'touch';
    }
    
    // Service Worker for PWA
    if ('serviceWorker' in navigator) {
        window.addEventListener('load', function() {
            // Create a simple service worker inline
            const swCode = `
                self.addEventListener('fetch', function(event) {
                    // Simple cache strategy for offline support
                    if (event.request.destination === 'image') {
                        event.respondWith(
                            caches.open('images').then(function(cache) {
                                return cache.match(event.request).then(function(response) {
                                    return response || fetch(event.request).then(function(response) {
                                        cache.put(event.request, response.clone());
                                        return response;
                                    });
                                });
                            })
                        );
                    }
                });
            `;
            
            const blob = new Blob([swCode], {type: 'application/javascript'});
            const swUrl = URL.createObjectURL(blob);
            
            navigator.serviceWorker.register(swUrl)
                .then(function(registration) {
                    console.log('SW registered');
                })
                .catch(function(error) {
                    console.log('SW registration failed');
                });
        });
    }
    
    // Add to home screen prompt
    let deferredPrompt;
    window.addEventListener('beforeinstallprompt', (e) => {
        e.preventDefault();
        deferredPrompt = e;
        
        // Create install button
        const installButton = document.createElement('button');
        installButton.innerHTML = '📱 Install App';
        installButton.style.cssText = `
            position: fixed;
            bottom: 20px;
            right: 20px;
            z-index: 1000;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            padding: 12px 16px;
            border-radius: 25px;
            cursor: pointer;
            box-shadow: 0 4px 15px rgba(0,0,0,0.3);
            font-weight: 600;
            font-size: 0.9rem;
            font-family: 'Inter', sans-serif;
            animation: pulse 2s infinite;
        `;
        
        // Add pulse animation
        const style = document.createElement('style');
        style.textContent = `
            @keyframes pulse {
                0% { transform: scale(1); }
                50% { transform: scale(1.05); }
                100% { transform: scale(1); }
            }
        `;
        document.head.appendChild(style);
        
        installButton.addEventListener('click', () => {
            deferredPrompt.prompt();
            deferredPrompt.userChoice.then((choiceResult) => {
                if (choiceResult.outcome === 'accepted') {
                    console.log('User installed the app');
                }
                deferredPrompt = null;
                installButton.remove();
            });
        });
        
        document.body.appendChild(installButton);
        
        // Auto-hide after 10 seconds
        setTimeout(() => {
            if (installButton.parentNode) {
                installButton.remove();
            }
        }, 10000);
    });
    
    // Initialize mobile optimizations
    optimizeForMobile();
    
    // Re-optimize on window resize
    window.addEventListener('resize', optimizeForMobile);
    </script>
    
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <meta name="apple-mobile-web-app-title" content="SecureSteg Pro">
    <meta name="theme-color" content="#667eea">
    
    <link rel="manifest" href="data:application/json;base64,ewogICJuYW1lIjogIlNlY3VyZVN0ZWcgUHJvIC0gQWR2YW5jZWQgSW1hZ2UgU3RlZ2Fub2dyYXBoeSIsCiAgInNob3J0X25hbWUiOiAiU2VjdXJlU3RlZyBQcm8iLAogICJkZXNjcmlwdGlvbiI6ICJBZHZhbmNlZCBpbWFnZSBzdGVnYW5vZ3JhcGh5IHN1aXRlIHdpdGggZW5jcnlwdGlvbiBhbmQgYW5hbHl0aWNzIiwKICAic3RhcnRfdXJsIjogIi8iLAogICJkaXNwbGF5IjogInN0YW5kYWxvbmUiLAogICJiYWNrZ3JvdW5kX2NvbG9yIjogIiM2NjdlZWEiLAogICJ0aGVtZV9jb2xvciI6ICIjNzY0YmEyIiwKICAib3JpZW50YXRpb24iOiAicG9ydHJhaXQtcHJpbWFyeSIsCiAgImljb25zIjogWwogICAgewogICAgICAic3JjIjogImRhdGE6aW1hZ2Uvc3ZnK3htbDtiYXNlNjQsUEhOMlp5QjNhV1IwYUQwaU1Ua3lJaUJvWldsbmFIUTlJakU1TWlJZ2RtbGxkMEp2ZUQwaU1DQXdJREkwSURJMElpQm1hV3hzUFNKdWIyNWxJaUI0Yld4dWN6MGlhSFIwY0RvdkwzZDNkeTUzTXk1dmNtY3ZNakF3TUM5emRtY2lQZ29nUEhCaGRHZ2daRDBpVFRFeUlESWpOaTQwT0NBeUlESWdOaTA0T0NBeUlERXlVelkwT0NBeUlERXlJREl5VXpFM0xqVXlJREl5SURFeUlESXlVekl5SURFM0xqVXlJREl5SURFeUlERXlTR2t5TURkSU1UUldPVWd4TUZZM1dVMHhNQ0F4TVVneFExWXhNMGd4TUZZeE1Wb2lJR1pwYkd3OUlpTTJOamRsWldFaUx6NEtQQzl6ZG1jKyIsICAgICAgCiAgICAgICJzaXplcyI6ICIxOTJ4MTkyIiwKICAgICAgInR5cGUiOiAiaW1hZ2Uvc3ZnK3htbCIKICAgIH0sCiAgICB7CiAgICAgICJzcmMiOiAiZGF0YTppbWFnZS9zdmcreG1sO2Jhc2U2NCxQSE4yWnlCM2FXUjBhRDBpTlRFeUlpQm9aV2xuYUhROUlqVXhNaUlnZG1sbGQwSnZlRDBpTUNBd0lESTBJREkwSWlCbWFXeHNQU0p1YjI1bElpQjRiV3h1Y3owaWFIUjBjRG92TDNkM2R5NTNNeTV2Y21jdk1qQXdNQzl6ZG1jaVBnb2dQSEJoZEdnZ1pEMGlUVEV5SURKS04yUTBPQ0F5SURJZ05tNDBPQ0F5SURFMFV6WTBPQ0F5SURFeUlESXlVekU0TERFM0xqVXlJREl5SURFMFV6SXlJREUzTGpVeUlESXlJREV5SWpOb0xqUXpQRDBpVFRFd0lEZElNVFJXT1VneFVFeWNQRDBpVFRFd0lERXhTREUwVmpFelNIRTNWREZhSWlCbWFXeHNQU0lqTmpZM1pXVmhJaTgrQ2p3dmMzWm5QZz09IiwKICAgICAgInNpemVzIjogIjUxMng1MTIiLAogICAgICAidHlwZSI6ICJpbWFnZS9zdmcreG1sIgogICAgfQogIF0sCiAgImNhdGVnb3JpZXMiOiBbInV0aWxpdGllcyIsICJzZWN1cml0eSIsICJwcm9kdWN0aXZpdHkiXQp9">
    
    """, unsafe_allow_html=True)

# Add mobile optimizations
add_mobile_optimizations()

# --- Session State Management ---
if 'authenticated' not in st.session_state:
    st.session_state.authenticated = False
if 'user_id' not in st.session_state:
    st.session_state.user_id = None
if 'username' not in st.session_state:
    st.session_state.username = None

# --- Enhanced CSS for Professional UI ---
st.markdown('''
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');

* { font-family: 'Inter', sans-serif; }
body, .stApp, .block-container { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%) !important; }
header { display: none; }

/* Glassmorphism Cards */
.glass-card { 
    background: rgba(255, 255, 255, 0.25);
    backdrop-filter: blur(10px);
    border-radius: 20px;
    border: 1px solid rgba(255, 255, 255, 0.18);
    padding: 2rem;
    margin: 1rem 0;
    box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.37);
}

/* Header Styles */
.main-header { 
    background: rgba(255, 255, 255, 0.95);
    backdrop-filter: blur(20px);
    border-radius: 20px;
    padding: 1.5rem 2rem;
    margin-bottom: 2rem;
    box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.2);
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.logo-section { display: flex; align-items: center; gap: 1rem; }
.logo-icon { font-size: 2.5rem; }
.logo-text h1 { margin: 0; color: #667eea; font-weight: 800; font-size: 2rem; }
.logo-text p { margin: 0; color: #666; font-size: 1rem; }

.user-section { 
    background: linear-gradient(135deg, #667eea, #764ba2);
    color: white;
    padding: 0.5rem 1.5rem;
    border-radius: 50px;
    font-weight: 600;
}

/* Navigation Menu */
.nav-container { 
    background: rgba(255, 255, 255, 0.9);
    backdrop-filter: blur(20px);
    border-radius: 20px;
    padding: 1rem;
    margin-bottom: 2rem;
    box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.2);
}

/* Stats Cards */
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 1.5rem; margin: 2rem 0; }
.stat-card { 
    background: rgba(255, 255, 255, 0.9);
    backdrop-filter: blur(20px);
    border-radius: 15px;
    padding: 1.5rem;
    text-align: center;
    box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.2);
    transition: transform 0.3s ease;
}
.stat-card:hover { transform: translateY(-5px); }
.stat-icon { font-size: 2.5rem; margin-bottom: 1rem; }
.stat-number { font-size: 2rem; font-weight: 800; color: #667eea; margin: 0; }
.stat-label { color: #666; font-weight: 500; margin: 0.5rem 0 0 0; }

/* Feature Cards */
.feature-card { 
    background: rgba(255, 255, 255, 0.9);
    backdrop-filter: blur(20px);
    border-radius: 20px;
    padding: 2rem;
    margin: 1rem 0;
    box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.2);
    border: 2px solid transparent;
    transition: all 0.3s ease;
}
.feature-card:hover { 
    border-color: #667eea;
    transform: translateY(-2px);
    box-shadow: 0 12px 40px 0 rgba(31, 38, 135, 0.3);
}

/* Form Styling */
.stTextInput input, .stTextArea textarea, .stSelectbox select {
    background: rgba(255, 255, 255, 0.9) !important;
    border: 2px solid rgba(102, 126, 234, 0.3) !important;
    border-radius: 15px !important;
    padding: 1rem !important;
    font-size: 1rem !important;
    color: #333 !important;
    transition: all 0.3s ease !important;
}
.stTextInput input::placeholder, .stTextArea textarea::placeholder {
    color: #666 !important;
    opacity: 0.8 !important;
}
.stTextInput input:focus, .stTextArea textarea:focus {
    border-color: #667eea !important;
    box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1) !important;
    color: #222 !important;
}
.stSelectbox > div > div {
    color: #333 !important;
}
.stSelectbox option {
    color: #333 !important;
    background: white !important;
}

/* Buttons */
.stButton > button {
    background: linear-gradient(135deg, #667eea, #764ba2) !important;
    color: white !important;
    border: none !important;
    border-radius: 15px !important;
    padding: 1rem 2rem !important;
    font-weight: 600 !important;
    font-size: 1rem !important;
    transition: all 0.3s ease !important;
    box-shadow: 0 4px 15px 0 rgba(102, 126, 234, 0.3) !important;
}
.stButton > button:hover {
    transform: translateY(-2px) !important;
    box-shadow: 0 8px 25px 0 rgba(102, 126, 234, 0.4) !important;
}

/* File Uploader */
.stFileUploader {
    background: rgba(255, 255, 255, 0.9) !important;
    border: 2px dashed #667eea !important;
    border-radius: 20px !important;
    padding: 2rem !important;
    text-align: center !important;
}

/* Success/Error Messages */
.stSuccess { 
    background: rgba(34, 197, 94, 0.1) !important;
    border: 1px solid rgba(34, 197, 94, 0.3) !important;
    border-radius: 15px !important;
}
.stError { 
    background: rgba(239, 68, 68, 0.1) !important;
    border: 1px solid rgba(239, 68, 68, 0.3) !important;
    border-radius: 15px !important;
}

/* Progress Indicators */
.progress-container {
    background: rgba(255, 255, 255, 0.9);
    backdrop-filter: blur(20px);
    border-radius: 15px;
    padding: 1.5rem;
    margin: 1rem 0;
    box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.2);
}

/* Sidebar */
.css-1d391kg { background: rgba(255, 255, 255, 0.1) !important; backdrop-filter: blur(20px) !important; }

/* Hide Streamlit branding */
.css-14xtw13 { display: none; }
.css-h5rgaw { display: none; }

/* Responsive Design */
@media (max-width: 768px) {
    .main-header { flex-direction: column; gap: 1rem; text-align: center; }
    .stats-grid { grid-template-columns: 1fr; }
    .glass-card, .feature-card { padding: 1.5rem; }
    
    /* Mobile-specific optimizations */
    .main .block-container {
        padding: 0.5rem 1rem !important;
        max-width: 100% !important;
    }
    
    /* Mobile header adjustments */
    .main-header {
        padding: 1rem !important;
        margin-bottom: 1rem !important;
    }
    
    .logo-text h1 {
        font-size: 1.5rem !important;
    }
    
    .logo-text p {
        font-size: 0.9rem !important;
    }
    
    .user-section {
        padding: 0.3rem 1rem !important;
        font-size: 0.9rem !important;
    }
    
    /* Mobile form elements */
    .stButton > button {
        width: 100% !important;
        font-size: 1.1rem !important;
        padding: 0.8rem 1rem !important;
        margin: 0.5rem 0 !important;
        min-height: 48px !important;
    }
    
    .stTextInput input, .stTextArea textarea {
        font-size: 16px !important; /* Prevents zoom on iOS */
        padding: 0.8rem !important;
        min-height: 44px !important;
    }
    
    .stSelectbox select {
        font-size: 16px !important;
        min-height: 44px !important;
    }
    
    /* Mobile file uploader */
    .stFileUploader {
        font-size: 1rem !important;
        padding: 1rem !important;
    }
    
    /* Mobile navigation */
    .nav-link {
        padding: 0.8rem 0.5rem !important;
        font-size: 0.9rem !important;
        min-height: 44px !important;
    }
    
    /* Mobile columns stack vertically */
    .row-widget.stHorizontal > div {
        flex-direction: column !important;
    }
    
    /* Mobile metrics */
    .stat-card {
        margin: 0.5rem 0 !important;
        padding: 1rem !important;
    }
    
    .stat-number {
        font-size: 1.5rem !important;
    }
    
    /* Mobile images */
    .stImage > img {
        max-width: 100% !important;
        height: auto !important;
    }
    
    /* Mobile messages */
    .stAlert, .stSuccess, .stError, .stWarning, .stInfo {
        font-size: 0.9rem !important;
        margin: 0.5rem 0 !important;
        padding: 0.8rem !important;
    }
    
    /* Mobile expandable sections */
    .streamlit-expanderHeader {
        font-size: 1rem !important;
        padding: 0.8rem !important;
    }
    
    /* Mobile dataframe */
    .stDataFrame {
        font-size: 0.8rem !important;
    }
}

/* Touch-friendly enhancements */
@media (hover: none) and (pointer: coarse) {
    /* Larger touch targets */
    .stButton > button {
        min-height: 48px !important;
        min-width: 48px !important;
        padding: 0.8rem 1.2rem !important;
    }
    
    /* Better checkbox/radio targets */
    .stCheckbox, .stRadio {
        min-height: 44px !important;
    }
    
    /* Improved selectbox touch target */
    .stSelectbox > div {
        min-height: 44px !important;
    }
    
    /* Better spacing for touch */
    .stSlider, .stNumber {
        margin: 1rem 0 !important;
    }
}

/* Landscape mobile optimization */
@media (max-width: 768px) and (orientation: landscape) {
    .main .block-container {
        padding: 0.3rem 0.5rem !important;
    }
    
    .main-header {
        padding: 0.8rem !important;
        margin-bottom: 0.5rem !important;
    }
    
    .logo-text h1 {
        font-size: 1.3rem !important;
    }
    
    .stat-card {
        padding: 0.8rem !important;
    }
}

/* Extra small mobile devices */
@media (max-width: 480px) {
    .main .block-container {
        padding: 0.25rem 0.5rem !important;
    }
    
    .feature-card, .glass-card {
        padding: 1rem !important;
        margin: 0.5rem 0 !important;
    }
    
    .main-header {
        padding: 0.8rem !important;
    }
    
    .logo-text h1 {
        font-size: 1.2rem !important;
    }
    
    .stat-number {
        font-size: 1.2rem !important;
    }
    
    .stat-icon {
        font-size: 1.8rem !important;
    }
}
</style>
''', unsafe_allow_html=True)

# --- Authentication UI ---
def show_auth_page():
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.markdown("""
        <div style="text-align: center; margin-bottom: 2rem;">
            <h1 style="color: white; font-size: 3rem; margin-bottom: 0.5rem;">🛡️ SecureSteg Pro</h1>
            <p style="color: rgba(255,255,255,0.8); font-size: 1.2rem;">Advanced Image Steganography Suite</p>
        </div>
        """, unsafe_allow_html=True)
        
        auth_tab = st.selectbox("", ["Login", "Sign Up"], label_visibility="collapsed")
        
        if auth_tab == "Login":
            with st.form("login_form"):
                username = st.text_input("Username", placeholder="Enter your username")
                password = st.text_input("Password", type="password", placeholder="Enter your password")
                login_btn = st.form_submit_button("� Login", use_container_width=True)
                
                if login_btn:
                    user_id = authenticate_user(username, password)
                    if user_id:
                        st.session_state.authenticated = True
                        st.session_state.user_id = user_id
                        st.session_state.username = username
                        st.success("Login successful!")
                        st.rerun()
                    else:
                        st.error("Invalid username or password")
        
        else:  # Sign Up
            with st.form("signup_form"):
                new_username = st.text_input("Choose Username", placeholder="Enter a unique username")
                new_password = st.text_input("Choose Password", type="password", placeholder="Enter a strong password")
                confirm_password = st.text_input("Confirm Password", type="password", placeholder="Re-enter your password")
                signup_btn = st.form_submit_button("📝 Create Account", use_container_width=True)
                
                if signup_btn:
                    if new_password != confirm_password:
                        st.error("Passwords don't match!")
                    elif len(new_password) < 6:
                        st.error("Password must be at least 6 characters long!")
                    elif create_user(new_username, new_password):
                        st.success("Account created successfully! Please login.")
                    else:
                        st.error("Username already exists!")
    
    st.markdown('</div>', unsafe_allow_html=True)

# --- Main Header ---
def show_header():
    st.markdown(f'''
    <div class="main-header">
        <div class="logo-section">
            <div class="logo-icon">🛡️</div>
            <div class="logo-text">
                <h1>SecureSteg Pro</h1>
                <p>Advanced Image Steganography Suite</p>
            </div>
        </div>
        <div class="user-section">
            👤 {st.session_state.username}
        </div>
    </div>
    ''', unsafe_allow_html=True)
    
    # Show dependency status if some are missing
    missing_deps = []
    if not ENCRYPTION_AVAILABLE:
        missing_deps.append("cryptography")
    if not QR_AVAILABLE:
        missing_deps.append("qrcode")
    if not PLOTLY_AVAILABLE:
        missing_deps.append("plotly")
    if not OPTION_MENU_AVAILABLE:
        missing_deps.append("streamlit-option-menu")
    if not BCRYPT_AVAILABLE:
        missing_deps.append("bcrypt")
    
    if missing_deps:
        st.warning(f"⚠️ **Optional dependencies not installed:** {', '.join(missing_deps)}. Some features may be limited. Run `pip install {' '.join(missing_deps)}` to enable all features.")

# --- Mobile Navigation Helper ---
def detect_mobile():
    """Detect if user is likely on a mobile device"""
    # Simple detection using Streamlit's session state
    return st.session_state.get('mobile_mode', False)

def create_mobile_navigation():
    """Create mobile-friendly navigation with icons"""
    # Mobile-friendly options with emojis
    mobile_options = {
        "🏠 Dashboard": "Dashboard",
        "🔒 Hide Message": "Hide Message", 
        "🔍 Reveal Message": "Reveal Message",
        "📊 History": "History",
        "📈 Analytics": "Analytics",
        "⚙️ Settings": "Settings"
    }
    
    # Check if user wants mobile mode
    col1, col2 = st.columns([3, 1])
    with col2:
        mobile_mode = st.checkbox("📱", value=st.session_state.get('mobile_mode', False), 
                                help="Enable mobile-friendly navigation")
        st.session_state.mobile_mode = mobile_mode
    
    with col1:
        if mobile_mode:
            # Use selectbox for mobile
            selected_option = st.selectbox(
                "Navigate",
                options=list(mobile_options.keys()),
                key="mobile_nav",
                label_visibility="collapsed"
            )
            return mobile_options[selected_option]
        else:
            return None

# --- Dashboard Statistics ---
def show_dashboard():
    st.markdown("## 📊 Dashboard Overview")
    
    # Get user statistics
    history_df = get_user_history(st.session_state.user_id)
    
    # Stats cards
    if st.session_state.get('mobile_mode', False):
        # Mobile: Stack cards vertically
        stats_data = [
            ("📈", len(history_df), "Total Operations"),
            ("✅", len(history_df[history_df['success'] == True]) if len(history_df) > 0 else 0, "Successful Operations"),
            ("🔒", len(history_df[history_df['encryption_used'] == True]) if len(history_df) > 0 else 0, "Encrypted Messages"),
            ("📊", f"{history_df['psnr_value'].mean():.1f}dB" if len(history_df) > 0 and 'psnr_value' in history_df.columns else "0.0dB", "Avg. PSNR")
        ]
        
        for icon, number, label in stats_data:
            st.markdown(f'''
            <div class="stat-card" style="margin: 0.5rem 0;">
                <div class="stat-icon">{icon}</div>
                <div class="stat-number">{number}</div>
                <div class="stat-label">{label}</div>
            </div>
            ''', unsafe_allow_html=True)
    else:
        # Desktop: 4 columns
        col1, col2, col3, col4 = st.columns(4)
        # Desktop: 4 columns
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            total_operations = len(history_df)
            st.markdown(f'''
            <div class="stat-card">
                <div class="stat-icon">📈</div>
                <div class="stat-number">{total_operations}</div>
                <div class="stat-label">Total Operations</div>
            </div>
            ''', unsafe_allow_html=True)
        
        with col2:
            successful_ops = len(history_df[history_df['success'] == True]) if len(history_df) > 0 else 0
            st.markdown(f'''
            <div class="stat-card">
                <div class="stat-icon">✅</div>
                <div class="stat-number">{successful_ops}</div>
                <div class="stat-label">Successful Operations</div>
            </div>
            ''', unsafe_allow_html=True)
        
        with col3:
            encrypted_ops = len(history_df[history_df['encryption_used'] == True]) if len(history_df) > 0 else 0
            st.markdown(f'''
            <div class="stat-card">
                <div class="stat-icon">🔒</div>
                <div class="stat-number">{encrypted_ops}</div>
                <div class="stat-label">Encrypted Messages</div>
            </div>
            ''', unsafe_allow_html=True)
        
        with col4:
            avg_psnr = history_df['psnr_value'].mean() if len(history_df) > 0 and 'psnr_value' in history_df.columns else 0
            st.markdown(f'''
            <div class="stat-card">
                <div class="stat-icon">📊</div>
                <div class="stat-number">{avg_psnr:.1f}dB</div>
                <div class="stat-label">Avg. PSNR</div>
            </div>
            ''', unsafe_allow_html=True)
    
    # Recent activity chart
    if len(history_df) > 0:
        st.markdown("### 📈 Recent Activity")
        try:
            # Activity over time
            history_df['date'] = pd.to_datetime(history_df['timestamp']).dt.date
            daily_activity = history_df.groupby(['date', 'operation_type']).size().reset_index(name='count')
            
            if len(daily_activity) > 0:
                if PLOTLY_AVAILABLE:
                    fig = px.line(daily_activity, x='date', y='count', color='operation_type',
                                title="Operations Over Time")
                    fig.update_layout(
                        plot_bgcolor='rgba(0,0,0,0)',
                        paper_bgcolor='rgba(0,0,0,0)',
                        font_color='white'
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    # Fallback to simple chart
                    chart_data = daily_activity.pivot(index='date', columns='operation_type', values='count').fillna(0)
                    st.line_chart(chart_data)
        except Exception as e:
            st.info("Chart will appear after you perform some operations.")

# --- Main Application Logic ---
if not st.session_state.authenticated:
    show_auth_page()
else:
    show_header()
    
    # Navigation Menu
    # Check for mobile navigation first
    mobile_selected = create_mobile_navigation()
    
    if mobile_selected:
        selected = mobile_selected
    elif OPTION_MENU_AVAILABLE:
        try:
            selected = option_menu(
                menu_title=None,
                options=["Dashboard", "Hide Message", "Reveal Message", "History", "Analytics", "Settings"],
                icons=["house", "lock", "search", "clock-history", "bar-chart", "gear"],
                menu_icon="cast",
                default_index=0,
                orientation="horizontal",
                styles={
                    "container": {"padding": "0!important", "background-color": "rgba(255,255,255,0.1)"},
                    "icon": {"color": "white", "font-size": "18px"},
                    "nav-link": {"font-size": "16px", "text-align": "center", "margin": "0px", "color": "white"},
                    "nav-link-selected": {"background-color": "rgba(102, 126, 234, 0.8)"},
                }
            )
        except:
            # Fallback if option_menu is not available
            selected = st.selectbox("🧭 Navigation", ["Dashboard", "Hide Message", "Reveal Message", "History", "Analytics", "Settings"])
    else:
        # Fallback if option_menu is not available
        selected = st.selectbox("🧭 Navigation", ["Dashboard", "Hide Message", "Reveal Message", "History", "Analytics", "Settings"])
    
    # Route to different pages based on selection
    if selected == "Dashboard":
        show_dashboard()
    
    elif selected == "Hide Message":
        st.markdown("## 🛡️ Hide Secret Message")
        
        with st.container():
            st.markdown('<div class="feature-card">', unsafe_allow_html=True)
            
            # Mobile-responsive layout
            if st.session_state.get('mobile_mode', False):
                # Mobile: Stack vertically
                st.markdown("### 📝 Message & Settings")
                message = st.text_area("Secret Message", 
                                     placeholder="Enter your secret message here...", 
                                     height=120,
                                     help="This message will be hidden in your image")
                
                # Advanced settings
                with st.expander("🔧 Advanced Settings"):
                    use_encryption = st.checkbox("🔒 Enable Encryption", 
                                               help="Encrypt your message before hiding")
                    if not ENCRYPTION_AVAILABLE:
                        st.warning("⚠️ Advanced encryption not available. Using basic encryption.")
                    
                    encryption_password = ""
                    if use_encryption:
                        encryption_password = st.text_input("Encryption Password", 
                                                          type="password",
                                                          help="Password to encrypt/decrypt the message")
                    
                    show_capacity = st.checkbox("📊 Show Image Capacity", value=True)
                    if QR_AVAILABLE:
                        generate_qr = st.checkbox("📱 Generate QR Code for Sharing")
                    else:
                        generate_qr = False
                        st.info("📱 QR Code generation not available. Install 'qrcode' package.")
                
                st.markdown("### 🖼️ Cover Image")
                image_file = st.file_uploader("Choose Cover Image", 
                                            type=["png", "jpg", "jpeg"],
                                            help="Select an image to hide your message in")
                
                if image_file:
                    image = Image.open(image_file).convert("RGB")
                    st.image(image, caption="Cover Image", width=300)
                    
                    if show_capacity:
                        capacity = calculate_image_capacity(image)
                        st.info(f"📊 **Image Capacity:** {capacity:,} characters")
                        if message:
                            usage_percent = (len(message) / capacity) * 100
                            st.progress(min(usage_percent / 100, 1.0))
                            st.caption(f"Using {usage_percent:.1f}% of capacity")
            else:
                # Desktop: Side by side
                col1, col2 = st.columns([1, 1])
            
            with col1:
                st.markdown("### 📝 Message & Settings")
                message = st.text_area("Secret Message", 
                                     placeholder="Enter your secret message here...", 
                                     height=150,
                                     help="This message will be hidden in your image")
                
                # Advanced settings
                with st.expander("🔧 Advanced Settings"):
                    use_encryption = st.checkbox("🔒 Enable Encryption", 
                                               help="Encrypt your message before hiding")
                    if not ENCRYPTION_AVAILABLE:
                        st.warning("⚠️ Advanced encryption not available. Using basic encryption.")
                    
                    encryption_password = ""
                    if use_encryption:
                        encryption_password = st.text_input("Encryption Password", 
                                                          type="password",
                                                          help="Password to encrypt/decrypt the message")
                    
                    show_capacity = st.checkbox("📊 Show Image Capacity", value=True)
                    if QR_AVAILABLE:
                        generate_qr = st.checkbox("📱 Generate QR Code for Sharing")
                    else:
                        generate_qr = False
                        st.info("📱 QR Code generation not available. Install 'qrcode' package.")
            
            with col2:
                st.markdown("### 🖼️ Cover Image")
                image_file = st.file_uploader("Choose Cover Image", 
                                            type=["png", "jpg", "jpeg"],
                                            help="Select an image to hide your message in")
                
                if image_file:
                    image = Image.open(image_file).convert("RGB")
                    # Mobile-friendly image display
                    if st.session_state.get('mobile_mode', False):
                        st.image(image, caption="Cover Image", width=300)
                    else:
                        st.image(image, caption="Cover Image", use_column_width=True)
                    
                    if show_capacity:
                        capacity = calculate_image_capacity(image)
                        st.info(f"📊 **Image Capacity:** {capacity:,} characters")
                        if message:
                            usage_percent = (len(message) / capacity) * 100
                            st.progress(min(usage_percent / 100, 1.0))
                            st.caption(f"Using {usage_percent:.1f}% of capacity")
            
            # Encoding button and process
            st.markdown("---")
            encode_btn = st.button("🛡️ Hide Message in Image", 
                                 key="encode_btn", 
                                 use_container_width=True,
                                 disabled=not (message and image_file))
            
            if encode_btn and image_file and message:
                with st.spinner("🔄 Encoding message..."):
                    try:
                        # Capacity check
                        capacity = calculate_image_capacity(image)
                        estimated_size = len(message) * 8
                        if use_encryption:
                            estimated_size *= 1.5  # Encryption overhead
                        
                        if estimated_size > capacity:
                            st.error("❌ Message too long for this image! Try a larger image or shorter message.")
                        else:
                            # Encode the message
                            original_image = image.copy()
                            encoded_pixels = encode_data(image, message, encryption_password if use_encryption else None)
                            encoded_image = image.copy()
                            encoded_image.putdata(encoded_pixels)
                            
                            # Calculate PSNR
                            psnr_value = calculate_psnr(original_image, encoded_image)
                            
                            # Prepare download
                            buffered = BytesIO()
                            encoded_image.save(buffered, format="PNG")
                            img_bytes = buffered.getvalue()
                            
                            # Display results
                            if st.session_state.get('mobile_mode', False):
                                # Mobile: Stack images vertically
                                st.markdown("#### Original Image")
                                st.image(original_image, caption="Original Image", width=300)
                                st.markdown("#### Encoded Image")
                                st.image(encoded_image, caption="Encoded Image", width=300)
                            else:
                                # Desktop: Side by side
                                col1, col2 = st.columns(2)
                                with col1:
                                    st.image(original_image, caption="Original Image", use_column_width=True)
                                with col2:
                                    st.image(encoded_image, caption="Encoded Image", use_column_width=True)
                            
                            # Stats
                            st.success("✅ Message successfully hidden!")
                            col1, col2, col3 = st.columns(3)
                            with col1:
                                st.metric("📊 PSNR", f"{psnr_value:.2f} dB")
                            with col2:
                                st.metric("📏 Message Length", f"{len(message)} chars")
                            with col3:
                                st.metric("🔒 Encryption", "Yes" if use_encryption else "No")
                            
                            # Download button
                            img_str = base64.b64encode(img_bytes).decode()
                            href = f'<a href="data:file/png;base64,{img_str}" download="encoded_image.png" style="text-decoration: none;"><button style="background: linear-gradient(135deg, #667eea, #764ba2); color: white; border: none; border-radius: 15px; padding: 1rem 2rem; font-weight: 600; cursor: pointer; width: 100%; font-size: 1rem;">⬇️ Download Encoded Image</button></a>'
                            st.markdown(href, unsafe_allow_html=True)
                            
                            # QR Code generation
                            if generate_qr:
                                st.markdown("### 📱 QR Code for Sharing")
                                qr_text = f"SecureSteg Pro - Encoded Image\nEncryption: {'Yes' if use_encryption else 'No'}\nMessage Length: {len(message)} characters"
                                qr_img = generate_qr_code(qr_text)
                                if qr_img:
                                    st.image(qr_img, caption="QR Code", width=200)
                            
                            # Log operation
                            analysis_data = {
                                'original_size': len(original_image.tobytes()),
                                'encoded_size': len(img_bytes),
                                'capacity_used': (len(message) / capacity) * 100,
                                'psnr_value': psnr_value
                            }
                            log_operation(st.session_state.user_id, "encode", image_file.name, 
                                        len(message), True, use_encryption, analysis_data)
                    
                    except Exception as e:
                        st.error(f"❌ Error encoding image: {str(e)}")
                        log_operation(st.session_state.user_id, "encode", image_file.name if image_file else "unknown", 
                                    len(message), False, use_encryption)
            
            st.markdown('</div>', unsafe_allow_html=True)
    
    elif selected == "Reveal Message":
        st.markdown("## 🔍 Reveal Secret Message")
        
        with st.container():
            st.markdown('<div class="feature-card">', unsafe_allow_html=True)
            
            col1, col2 = st.columns([1, 1])
            
            with col1:
                st.markdown("### 🖼️ Encoded Image")
                decode_image_file = st.file_uploader("Choose Encoded Image", 
                                                  type=["png", "jpg", "jpeg"],
                                                  help="Select an image that contains hidden message")
                
                if decode_image_file:
                    decode_image = Image.open(decode_image_file).convert("RGB")
                    # Mobile-friendly image display
                    if st.session_state.get('mobile_mode', False):
                        st.image(decode_image, caption="Encoded Image", width=300)
                    else:
                        st.image(decode_image, caption="Encoded Image", use_column_width=True)
            
            with col2:
                st.markdown("### 🔧 Decryption Settings")
                might_be_encrypted = st.checkbox("🔒 Message might be encrypted",
                                               help="Check if you think the message was encrypted")
                decryption_password = ""
                if might_be_encrypted:
                    decryption_password = st.text_input("Decryption Password", 
                                                      type="password",
                                                      help="Enter the password used for encryption")
                
                perform_analysis = st.checkbox("📊 Perform Image Analysis", value=True)
            
            # Decoding button and process
            st.markdown("---")
            decode_btn = st.button("🔍 Reveal Hidden Message", 
                                 key="decode_btn", 
                                 use_container_width=True,
                                 disabled=not decode_image_file)
            
            if decode_btn and decode_image_file:
                with st.spinner("🔄 Analyzing image and extracting message..."):
                    try:
                        decoded_message = decode_data(decode_image, decryption_password if might_be_encrypted else None)
                        
                        if decoded_message:
                            st.success("✅ Hidden message found!")
                            
                            # Display the message
                            st.markdown("### 📜 Hidden Message")
                            st.markdown(f'''
                            <div style="
                                background: rgba(255, 255, 255, 0.9);
                                padding: 1.5rem;
                                border-radius: 15px;
                                border-left: 5px solid #667eea;
                                font-family: monospace;
                                font-size: 1.1rem;
                                word-break: break-word;
                                white-space: pre-wrap;
                                color: #333;
                                box-shadow: 0 4px 15px rgba(0,0,0,0.1);
                            ">
                            {decoded_message}
                            </div>
                            ''', unsafe_allow_html=True)
                            
                            # Message statistics
                            col1, col2, col3 = st.columns(3)
                            with col1:
                                st.metric("📏 Message Length", f"{len(decoded_message)} chars")
                            with col2:
                                word_count = len(decoded_message.split())
                                st.metric("📝 Word Count", f"{word_count} words")
                            with col3:
                                encryption_status = "Yes" if decoded_message.startswith("🔒") or might_be_encrypted else "No"
                                st.metric("🔒 Encrypted", encryption_status)
                            
                            # Analysis
                            if perform_analysis:
                                st.markdown("### 📊 Image Analysis")
                                capacity = calculate_image_capacity(decode_image)
                                usage_percent = (len(decoded_message) / capacity) * 100
                                
                                col1, col2 = st.columns(2)
                                with col1:
                                    st.metric("📊 Image Capacity", f"{capacity:,} chars")
                                    st.metric("📈 Capacity Used", f"{usage_percent:.2f}%")
                                with col2:
                                    st.metric("📐 Image Size", f"{decode_image.width}×{decode_image.height}")
                                    st.metric("💾 File Size", f"{decode_image_file.size:,} bytes")
                            
                            # Log successful operation
                            log_operation(st.session_state.user_id, "decode", decode_image_file.name, 
                                        len(decoded_message), True, might_be_encrypted)
                        
                        else:
                            st.warning("⚠️ No hidden message found or unable to decode.")
                            st.info("💡 **Tips:**\n- Make sure this image contains a hidden message\n- Try enabling encryption if the message was encrypted\n- Check if you have the correct decryption password")
                            
                            log_operation(st.session_state.user_id, "decode", decode_image_file.name, 
                                        0, False, might_be_encrypted)
                    
                    except Exception as e:
                        st.error(f"❌ Error decoding image: {str(e)}")
                        log_operation(st.session_state.user_id, "decode", decode_image_file.name, 
                                    0, False, might_be_encrypted)
            
            st.markdown('</div>', unsafe_allow_html=True)
    
    elif selected == "History":
        st.markdown("## 📚 Operation History")
        
        history_df = get_user_history(st.session_state.user_id)
        
        if len(history_df) > 0:
            # Filter options
            col1, col2, col3 = st.columns(3)
            with col1:
                operation_filter = st.selectbox("Filter by Operation", ["All", "encode", "decode"])
            with col2:
                success_filter = st.selectbox("Filter by Status", ["All", "Successful", "Failed"])
            with col3:
                encryption_filter = st.selectbox("Filter by Encryption", ["All", "Encrypted", "Not Encrypted"])
            
            # Apply filters
            filtered_df = history_df.copy()
            if operation_filter != "All":
                filtered_df = filtered_df[filtered_df['operation_type'] == operation_filter]
            if success_filter == "Successful":
                filtered_df = filtered_df[filtered_df['success'] == True]
            elif success_filter == "Failed":
                filtered_df = filtered_df[filtered_df['success'] == False]
            if encryption_filter == "Encrypted":
                filtered_df = filtered_df[filtered_df['encryption_used'] == True]
            elif encryption_filter == "Not Encrypted":
                filtered_df = filtered_df[filtered_df['encryption_used'] == False]
            
            # Display history table
            if len(filtered_df) > 0:
                st.markdown('<div class="feature-card">', unsafe_allow_html=True)
                
                # Format the dataframe for display
                display_df = filtered_df[['timestamp', 'operation_type', 'image_name', 'message_length', 'success', 'encryption_used']].copy()
                display_df['timestamp'] = pd.to_datetime(display_df['timestamp']).dt.strftime('%Y-%m-%d %H:%M:%S')
                display_df['success'] = display_df['success'].map({True: '✅', False: '❌'})
                display_df['encryption_used'] = display_df['encryption_used'].map({True: '🔒', False: '🔓'})
                display_df.columns = ['Timestamp', 'Operation', 'Image', 'Message Length', 'Status', 'Encryption']
                
                st.dataframe(display_df, use_container_width=True)
                st.markdown('</div>', unsafe_allow_html=True)
            else:
                st.info("No operations found matching the filters.")
        else:
            st.info("No operations recorded yet. Start by hiding or revealing messages!")
    
    elif selected == "Analytics":
        st.markdown("## 📊 Analytics Dashboard")
        
        history_df = get_user_history(st.session_state.user_id)
        
        if len(history_df) > 0:
            col1, col2 = st.columns(2)
            
            with col1:
                st.markdown('<div class="feature-card">', unsafe_allow_html=True)
                st.markdown("### 📈 Operation Types")
                operation_counts = history_df['operation_type'].value_counts()
                
                try:
                    if PLOTLY_AVAILABLE:
                        fig = px.pie(values=operation_counts.values, names=operation_counts.index,
                                   title="Distribution of Operations")
                        fig.update_layout(plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)')
                        st.plotly_chart(fig, use_container_width=True)
                    else:
                        st.bar_chart(operation_counts)
                except:
                    st.bar_chart(operation_counts)
                
                st.markdown('</div>', unsafe_allow_html=True)
            
            with col2:
                st.markdown('<div class="feature-card">', unsafe_allow_html=True)
                st.markdown("### 🔒 Security Usage")
                encryption_counts = history_df['encryption_used'].value_counts()
                encryption_counts.index = encryption_counts.index.map({True: 'Encrypted', False: 'Not Encrypted'})
                
                try:
                    if PLOTLY_AVAILABLE:
                        fig = px.bar(x=encryption_counts.index, y=encryption_counts.values,
                                   title="Encryption Usage")
                        fig.update_layout(plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)')
                        st.plotly_chart(fig, use_container_width=True)
                    else:
                        st.bar_chart(encryption_counts)
                except:
                    st.bar_chart(encryption_counts)
                
                st.markdown('</div>', unsafe_allow_html=True)
            
            # PSNR Analysis
            if 'psnr_value' in history_df.columns and history_df['psnr_value'].notna().any():
                st.markdown('<div class="feature-card">', unsafe_allow_html=True)
                st.markdown("### 📊 Image Quality Analysis (PSNR)")
                
                psnr_data = history_df[history_df['psnr_value'].notna()]['psnr_value']
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Average PSNR", f"{psnr_data.mean():.2f} dB")
                with col2:
                    st.metric("Best PSNR", f"{psnr_data.max():.2f} dB")
                with col3:
                    st.metric("Lowest PSNR", f"{psnr_data.min():.2f} dB")
                
                try:
                    if PLOTLY_AVAILABLE:
                        fig = px.histogram(x=psnr_data, title="PSNR Distribution", nbins=20)
                        fig.update_layout(plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)')
                        st.plotly_chart(fig, use_container_width=True)
                    else:
                        st.line_chart(psnr_data)
                except:
                    st.line_chart(psnr_data)
                
                st.markdown('</div>', unsafe_allow_html=True)
        else:
            st.info("No data available for analytics. Start using the application to see insights!")
    
    elif selected == "Settings":
        st.markdown("## ⚙️ Settings")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown('<div class="feature-card">', unsafe_allow_html=True)
            st.markdown("### 👤 Account Information")
            st.info(f"**Username:** {st.session_state.username}")
            st.info(f"**User ID:** {st.session_state.user_id}")
            
            # Mobile mode toggle
            current_mobile = st.session_state.get('mobile_mode', False)
            new_mobile = st.checkbox("📱 Enable Mobile Mode", value=current_mobile)
            if new_mobile != current_mobile:
                st.session_state.mobile_mode = new_mobile
                st.success("✅ Mobile mode updated! Refresh to see changes.")
            
            # Account actions
            if st.button("🚪 Logout", type="secondary"):
                st.session_state.authenticated = False
                st.session_state.user_id = None
                st.session_state.username = None
                st.rerun()
            
            st.markdown('</div>', unsafe_allow_html=True)
        
        with col2:
            st.markdown('<div class="feature-card">', unsafe_allow_html=True)
            st.markdown("### 📱 Mobile Usage Guide")
            
            st.markdown("""
            **How to use on mobile:**
            
            1. 📱 **Install as App**: Look for "Install App" button to add to home screen
            2. 🧭 **Navigation**: Toggle mobile mode checkbox (📱) for better navigation
            3. 📸 **Images**: In mobile mode, images are auto-sized for your screen
            4. ⌨️ **Typing**: All input fields are optimized for mobile keyboards
            5. 👆 **Touch**: All buttons and controls are touch-friendly (44px minimum)
            6. 🔄 **Orientation**: Works in both portrait and landscape modes
            7. 📶 **Offline**: Basic caching for offline image viewing
            
            **Mobile-Optimized Features:**
            - ✅ Responsive layout that adapts to screen size
            - ✅ Touch-friendly buttons and inputs
            - ✅ Mobile-optimized navigation
            - ✅ PWA support (install as native app)
            - ✅ Auto-sized images for mobile screens
            - ✅ Optimized file uploads for mobile
            """)
            
            st.markdown("### 🗑️ Data Management")
            
            st.warning("⚠️ **Danger Zone**")
            if st.button("🗑️ Clear All History", type="secondary"):
                if st.checkbox("I understand this will delete all my operation history"):
                    conn = sqlite3.connect('steganography_history.db')
                    cursor = conn.cursor()
                    cursor.execute('DELETE FROM operations WHERE user_id = ?', (st.session_state.user_id,))
                    cursor.execute('DELETE FROM image_analysis WHERE operation_id NOT IN (SELECT id FROM operations)')
                    conn.commit()
                    conn.close()
                    st.success("✅ History cleared successfully!")
                    st.rerun()
            
            st.markdown('</div>', unsafe_allow_html=True)
    
    # Footer
    st.markdown("---")
    st.markdown('''
    <div style="text-align: center; color: rgba(255,255,255,0.7); margin-top: 2rem;">
        🛡️ SecureSteg Pro - Advanced Image Steganography Suite<br>
        📱 Mobile-Optimized | 🌐 PWA-Ready | 🔒 Privacy-Focused<br>
        Built with security and privacy in mind. Educational purposes only.
    </div>
    ''', unsafe_allow_html=True)
