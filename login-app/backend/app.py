from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_mail import Mail, Message
from markupsafe import escape
import pyotp
import bcrypt
import jwt
import os
from dotenv import load_dotenv
from datetime import datetime, timedelta
from pathlib import Path
import sqlite3
##################################################
# For Example: https://github.com/miguelgrinberg/two-factor-auth-flask/blob/master/app.py
##################################################

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app.db"

app = Flask(__name__, template_folder='../frontend/templates', static_folder='../frontend/static')

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        # Read from fields
        entered_email = request.form.get('email')
        entered_password = request.form.get('password')
        # Validate input
        if entered_email and entered_password:
            # Check if user exists
            connection = sqlite3.connect(DB_PATH)

            user = connection.execute('SELECT id, name, password_hash, totp_secret FROM Users WHERE email = ?', (entered_email,)).fetchone()
            connection.close()
            if user:
                # verify password
                if bcrypt.checkpw(entered_password.encode('utf-8'), user[2]):
                    # verify 2FA
                    totp = pyotp.TOTP(user[3])
                    # CONTINUE HERE & TOTP VERIFY PAGE
                    

    return render_template('login.html')

@app.route('/verify_totp', methods=['POST'])
def verify_totp():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # Read from fields
        email = request.form.get('email')
        password = request.form.get('password')
        name = request.form.get('name')
        # Validate input
        if email and '@' in email and '.' in email and password and len(password) >= 8:
            # Hash password
            password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
            # Create TOTP Secret
            totp_secret = pyotp.random_base32()

            # Insert user into SQLite db
            connection = sqlite3.connect(DB_PATH)
            connection.execute("""
                INSERT INTO Users (name, email, password_hash, totp_secret) 
                VALUES (?, ?, ?, ?)
            """, (name, email, password_hash, totp_secret)) # ^^^ password_hash is the column name in the Users table
            connection.commit()
            connection.close()
            # Redirect to loogin page
            return redirect(url_for('login'))
    return render_template('create_acc.html')