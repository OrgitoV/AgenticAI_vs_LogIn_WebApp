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
import base64
import io
import qrcode
##################################################
# For Example: https://github.com/miguelgrinberg/two-factor-auth-flask/blob/master/app.py
##################################################

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app.db"

app = Flask(
    __name__, 
    template_folder='../frontend/templates', 
    static_folder='../frontend/static'
)

app.secret_key = os.environ.get(
    'FLASK_SECRET_KEY',
    'development-only-key_MUST-CHANGE'
)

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

            user = connection.execute('SELECT id, name, password_hash, mfa_enabled, totp_secret FROM Users WHERE email = ?', (entered_email,)).fetchone()
            connection.close()
            if user:
                # verify password
                if bcrypt.checkpw(entered_password.encode('utf-8'), user[2]):
                    # verify 2FA
                    if user[3] == 1:
                        if not user[4]:
                            return render_template(
                                'login.html',
                                error = "Error: This account is missing MFA setup."
                            )

                        session.pop('user_id', None)
                        session.pop('authenticated', None)
                        session['mfa_pending_user_id'] = user[0]

                        return redirect(url_for('verify_totp'))

                    session['user_id'] = user[0]
                    session['authenticated'] = True

                    return redirect(url_for('dashboard'))
                    # CONTINUE HERE & TOTP VERIFY PAGE
                     

    return render_template('login.html')

@app.route('/verify_totp', methods=['GET', 'POST'])
def verify_totp():
    pending_user_id = session.get('mfa_pending_user_id')

    if pending_user_id is None:
        return redirect(url_for('login'))

    if request.method == 'GET':
        return render_template('verify_otp.html')

    submitted_code = request.form.get('totp_code', '').strip()

    connection = sqlite3.connect(DB_PATH)
    user = connection.execute(
        'SELECT id, totp_secret FROM Users WHERE id = ?',
        (pending_user_id,)
        ).fetchone()
    connection.close()

    if user is None or not user[1]:
        session.pop('mfa_pending_user_id', None)
        return redirect(url_for('login'))

    totp = pyotp.TOTP(user[1])

    if not submitted_code.isdigit() or len(submitted_code) != 6:
        return render_template(
            'verify_otp.html',
            error = "Error: The code you entered is invalid. Please try again."
        )

    if not totp.verify(submitted_code):
        return render_template(
            'verify_otp.html',
            error = "Error: The code you entered is invalid. Please try again."
        )

    session.pop('mfa_pending_user_id', None)
    session['user_id'] = user[0]
    session['authenticated'] = True

    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    user_id = session.get('user_id')

    if user_id is None:
        return redirect(url_for('login'))

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    user = connection.execute(
        """
        SELECT id, name, email, mfa_enabled
        FROM Users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    connection.close()

    if user is None:
        session.clear()
        return redirect(url_for('login'))

    return render_template('dashboard.html', user=user)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if (
            not name
            or not email
            or '@' not in email
            or '.' not in email
            or len(password) < 8
        ):
            return render_template(
                'create_acc.html',
                error='Please provide a valid name, email, and password of at least eight characters.'
            )

        password_hash = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        )

        connection = sqlite3.connect(DB_PATH)

        try:
            cursor = connection.execute(
                """
                INSERT INTO Users (
                    name,
                    email,
                    password_hash
                )
                VALUES (?, ?, ?)
                """,
                (name, email, password_hash)
            )

            user_id = cursor.lastrowid
            connection.commit()
        except sqlite3.IntegrityError:
            connection.rollback()
            return render_template(
                'create_acc.html',
                error='An account with that email already exists.'
            )
        finally:
            connection.close()

        session['user_id'] = user_id
        session['authenticated'] = True
        return redirect(url_for('dashboard'))

    return render_template('create_acc.html')


def generate_qr_code(email, totp_secret):
    totp = pyotp.TOTP(totp_secret)
    provisioning_uri = totp.provisioning_uri(
        name=email,
        issuer_name="Security App AI Project"
    )

    qr_image = qrcode.make(provisioning_uri)
    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, 'PNG')

    return base64.b64encode(image_buffer.getvalue()).decode('utf-8')


@app.route('/setup_mfa', methods=['GET', 'POST'])
def setup_mfa():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    user_id = session.get('user_id')
    if user_id is None:
        session.clear()
        return redirect(url_for('login'))

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    user = connection.execute(
        'SELECT id, name, email, mfa_enabled, totp_secret FROM Users WHERE id = ?',
        (user_id,)
    ).fetchone()

    if user is None:
        connection.close()
        session.clear()
        return redirect(url_for('login'))

    if user['mfa_enabled']:
        connection.close()
        return redirect(url_for('settings'))

    if user['totp_secret'] is None:
        totp_secret = pyotp.random_base32()
        connection.execute(
            'UPDATE Users SET totp_secret = ? WHERE id = ?',
            (totp_secret, user_id)
        )
        connection.commit()
        user = connection.execute(
            'SELECT id, name, email, mfa_enabled, totp_secret FROM Users WHERE id = ?',
            (user_id,)
        ).fetchone()

    if request.method == 'POST':
        submitted_code = request.form.get('totp_code', '').strip()

        if not submitted_code.isdigit() or len(submitted_code) != 6:
            connection.close()
            return render_template(
                'setup_mfa.html',
                error = "Error: The code you entered is invalid. Please try again.",
                email=user['email'],
                qr_code_data=generate_qr_code(user['email'], user['totp_secret'])
            )

        totp = pyotp.TOTP(user['totp_secret'])

        if not totp.verify(submitted_code):
            connection.close()
            return render_template(
                'setup_mfa.html',
                error = "Error: The code you entered is invalid. Please try again.",
                email=user['email'],
                qr_code_data=generate_qr_code(user['email'], user['totp_secret'])
            )

        connection.execute(
            'UPDATE Users SET mfa_enabled = 1 WHERE id = ?',
            (user_id,)
        )

        connection.commit()
        connection.close()

        return redirect(url_for('settings'))

    connection.close()

    return render_template(
        'setup_mfa.html',
        qr_code_data = generate_qr_code(user['email'], user['totp_secret']),
        email = user['email']
    )

@app.route('/logout', methods = ['POST'])
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/settings')
def settings():
    if not session.get('authenticated'):
        return redirect(url_for('login'))

    user_id = session.get('user_id')
    if user_id is None:
        session.clear()
        return redirect(url_for('login'))

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    user = connection.execute(
        'SELECT id, name, email, mfa_enabled FROM Users WHERE id = ?',
        (user_id,)
    ).fetchone()
    connection.close()

    if user is None:
        session.clear()
        return redirect(url_for('login'))

    return render_template('settings.html', user=user)