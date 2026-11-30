from flask import Flask, render_template, request, redirect, url_for, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_mail import Mail, Message
from flask_wtf import CSRFProtect
import pyotp
import bcrypt
import os
import smtplib
from dotenv import load_dotenv
from pathlib import Path
import sqlite3
import base64
import io
import qrcode
import secrets
import time
import hashlib
from string import ascii_uppercase, digits
from datetime import datetime, timezone
##################################################
# For Example: https://github.com/miguelgrinberg/two-factor-auth-flask/blob/master/app.py
##################################################

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "app.db"
load_dotenv(BASE_DIR / ".env")

app = Flask(
    __name__, 
    template_folder='../frontend/templates', 
    static_folder='../frontend/static'
)

app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY')
if not app.config['SECRET_KEY']:
    if os.environ.get('FLASK_ENV') == 'production':
        raise RuntimeError('FLASK_SECRET_KEY must be set in production')
    app.config['SECRET_KEY'] = 'development-only-key_MUST-CHANGE'

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('FLASK_ENV') == 'production',
    WTF_CSRF_TIME_LIMIT=3600,
    APP_BASE_URL=os.environ.get(
        'APP_BASE_URL',
        'http://127.0.0.1:5000'
    ).rstrip('/'),
    MAIL_SERVER=os.environ.get('MAIL_SERVER', '127.0.0.1'),
    MAIL_PORT=int(os.environ.get('MAIL_PORT', '1025')),
    MAIL_USE_TLS=os.environ.get('MAIL_USE_TLS', 'false').lower() == 'true',
    MAIL_USE_SSL=os.environ.get('MAIL_USE_SSL', 'false').lower() == 'true',
    MAIL_USERNAME=os.environ.get('MAIL_USERNAME') or None,
    MAIL_PASSWORD=os.environ.get('MAIL_PASSWORD') or None,
    MAIL_DEFAULT_SENDER=os.environ.get(
        'MAIL_DEFAULT_SENDER',
        'Security App <no-reply@localhost>'
    ),
)

csrf = CSRFProtect(app)
mail = Mail(app)
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    storage_uri='memory://',
    default_limits=['200 per hour'],
)

MFA_PENDING_TTL_SECONDS = 300
RECOVERY_CODE_COUNT = 10
PASSWORD_RESET_TTL_SECONDS = 1800
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300


def no_mfa_cache(response):
    if request.endpoint == 'setup_mfa':
        response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    return response


app.after_request(no_mfa_cache)


def generate_recovery_codes():
    alphabet = ascii_uppercase + digits
    return [
        '-'.join(
            ''.join(secrets.choice(alphabet) for _ in range(4))
            for _ in range(3)
        )
        for _ in range(RECOVERY_CODE_COUNT)
    ]


def store_recovery_codes(connection, user_id, plaintext_codes):
    connection.execute('DELETE FROM RecoveryCodes WHERE user_id = ?', (user_id,))
    connection.executemany(
        'INSERT INTO RecoveryCodes (user_id, code_hash) VALUES (?, ?)',
        [
            (
                user_id,
                bcrypt.hashpw(
                    code.replace('-', '').encode('utf-8'),
                    bcrypt.gensalt()
                ).decode('utf-8')
            )
            for code in plaintext_codes
        ]
    )


def authenticated_session_is_valid():
    if not session.get('authenticated'):
        return False
    user_id = session.get('user_id')
    session_version = session.get('session_version')
    if user_id is None or session_version is None:
        return False

    connection = sqlite3.connect(DB_PATH)
    row = connection.execute(
        'SELECT session_version FROM Users WHERE id = ?',
        (user_id,)
    ).fetchone()
    connection.close()
    return row is not None and row[0] == session_version

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def login():
    if request.method == 'POST':
        # Read from fields
        entered_email = request.form.get('email', '').strip().lower()
        entered_password = request.form.get('password')
        # Validate input
        if entered_email and entered_password:
            # Check if user exists
            connection = sqlite3.connect(DB_PATH)

            user = connection.execute(
                """
                SELECT id, name, password_hash, mfa_enabled, totp_secret,
                       failed_login_attempts, locked_until, session_version
                FROM Users
                WHERE email = ?
                """,
                (entered_email,)
            ).fetchone()
            if user:
                now = int(time.time())
                if user[6] is not None and user[6] > now:
                    remaining = user[6] - now
                    connection.close()
                    return render_template(
                        'login.html',
                        error=f'Account temporarily locked. Try again in {remaining} seconds.'
                    )

                # verify password
                if bcrypt.checkpw(entered_password.encode('utf-8'), user[2]):
                    connection.execute(
                        'UPDATE Users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?',
                        (user[0],)
                    )
                    connection.commit()

                    # verify 2FA
                    if user[3] == 1:
                        if not user[4]:
                            connection.close()
                            return render_template(
                                'login.html',
                                error = "Error: This account is missing MFA setup."
                            )

                        connection.close()
                        session.pop('user_id', None)
                        session.pop('authenticated', None)
                        session['mfa_pending_user_id'] = user[0]
                        session['mfa_pending_expires'] = int(time.time()) + MFA_PENDING_TTL_SECONDS
                        session['mfa_pending_nonce'] = secrets.token_urlsafe(32)

                        return redirect(url_for('verify_totp'))

                    connection.close()
                    session['user_id'] = user[0]
                    session['authenticated'] = True
                    session['session_version'] = user[7]

                    return redirect(url_for('dashboard'))

                failed_attempts = (user[5] or 0) + 1
                locked_until = None
                if failed_attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
                    locked_until = int(time.time()) + LOGIN_LOCKOUT_SECONDS
                connection.execute(
                    """
                    UPDATE Users
                    SET failed_login_attempts = ?, locked_until = ?
                    WHERE id = ?
                    """,
                    (failed_attempts, locked_until, user[0])
                )
                connection.commit()
            connection.close()

        return render_template(
            'login.html',
            error='The email or password is incorrect.'
        )

    return render_template('login.html')

@app.route('/verify_totp', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def verify_totp():
    pending_user_id = session.get('mfa_pending_user_id')
    pending_expires = session.get('mfa_pending_expires')
    pending_nonce = session.get('mfa_pending_nonce')

    if (
        pending_user_id is None
        or pending_expires is None
        or pending_nonce is None
        or int(time.time()) > pending_expires
    ):
        session.pop('mfa_pending_user_id', None)
        session.pop('mfa_pending_expires', None)
        session.pop('mfa_pending_nonce', None)
        return redirect(url_for('login'))

    if request.method == 'GET':
        return render_template('verify_otp.html')

    submitted_code = request.form.get('totp_code', '').strip()
    recovery_code = request.form.get('recovery_code', '').strip().upper()

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    user = connection.execute(
        'SELECT id, totp_secret, last_totp_step FROM Users WHERE id = ?',
        (pending_user_id,)
        ).fetchone()

    if user is None or not user['totp_secret']:
        connection.close()
        session.pop('mfa_pending_user_id', None)
        session.pop('mfa_pending_expires', None)
        session.pop('mfa_pending_nonce', None)
        return redirect(url_for('login'))

    if recovery_code:
        recovery_rows = connection.execute(
            'SELECT id, code_hash FROM RecoveryCodes WHERE user_id = ?',
            (pending_user_id,)
        ).fetchall()
        matched_code_id = None
        normalized_recovery_code = recovery_code.replace('-', '').replace(' ', '')

        for recovery_row in recovery_rows:
            stored_code_hash = recovery_row['code_hash'].encode('utf-8')
            if bcrypt.checkpw(normalized_recovery_code.encode('utf-8'), stored_code_hash):
                matched_code_id = recovery_row['id']
                break

        if matched_code_id is None:
            connection.close()
            return render_template(
                'verify_otp.html',
                error='Error: The recovery code is invalid or has already been used.'
            )

        connection.execute(
            'DELETE FROM RecoveryCodes WHERE id = ?',
            (matched_code_id,)
        )
        connection.commit()
        connection.close()
    else:
        totp = pyotp.TOTP(user['totp_secret'])

        if not submitted_code.isdigit() or len(submitted_code) != 6:
            connection.close()
            return render_template(
                'verify_otp.html',
                error='Error: The code you entered is invalid. Please try again.'
            )

        if not totp.verify(submitted_code, valid_window=0):
            connection.close()
            return render_template(
                'verify_otp.html',
                error='Error: The code you entered is invalid. Please try again.'
            )

        totp_step = totp.timecode(datetime.now(timezone.utc))
        if user['last_totp_step'] is not None and totp_step <= user['last_totp_step']:
            connection.close()
            return render_template(
                'verify_otp.html',
                error='Error: This authenticator code was already used.'
            )

        connection.execute(
            'UPDATE Users SET last_totp_step = ? WHERE id = ?',
            (totp_step, pending_user_id)
        )
        connection.commit()
        connection.close()

    session.pop('mfa_pending_user_id', None)
    session.pop('mfa_pending_expires', None)
    session.pop('mfa_pending_nonce', None)
    session['user_id'] = pending_user_id
    session['authenticated'] = True
    connection = sqlite3.connect(DB_PATH)
    session_version = connection.execute(
        'SELECT session_version FROM Users WHERE id = ?',
        (pending_user_id,)
    ).fetchone()
    connection.close()
    session['session_version'] = session_version[0] if session_version else 1

    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    if not authenticated_session_is_valid():
        session.clear()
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
@limiter.limit('5 per hour')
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
        session['session_version'] = 1
        return redirect(url_for('dashboard'))

    return render_template('create_acc.html')


@app.route('/forgot_password', methods=['GET', 'POST'])
@limiter.limit('5 per hour')
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()

        if email:
            connection = sqlite3.connect(DB_PATH)
            user = connection.execute(
                'SELECT id FROM Users WHERE email = ?',
                (email,)
            ).fetchone()

            if user:
                plaintext_token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(
                    plaintext_token.encode('utf-8')
                ).hexdigest()
                expires_at = int(time.time()) + PASSWORD_RESET_TTL_SECONDS

                connection.execute(
                    'DELETE FROM PasswordResetTokens WHERE user_id = ?',
                    (user[0],)
                )
                connection.execute(
                    """
                    INSERT INTO PasswordResetTokens (
                        user_id,
                        token_hash,
                        expires_at
                    )
                    VALUES (?, ?, ?)
                    """,
                    (user[0], token_hash, expires_at)
                )
                connection.commit()
                reset_url = (
                    app.config['APP_BASE_URL']
                    + url_for(
                        'reset_password',
                        token=plaintext_token
                    )
                )
                connection.close()

                message = Message(
                    subject='Password reset instructions',
                    recipients=[email],
                    body=(
                        'A password reset was requested for your account.\n\n'
                        f'Use this link within 30 minutes:\n{reset_url}\n\n'
                        'If you did not request this, you can ignore this message.'
                    )
                )
                try:
                    mail.send(message)
                except (smtplib.SMTPException, OSError):
                    app.logger.exception('Failed to send password reset email')
                    connection = sqlite3.connect(DB_PATH)
                    connection.execute(
                        'DELETE FROM PasswordResetTokens WHERE token_hash = ?',
                        (token_hash,)
                    )
                    connection.commit()
                    connection.close()
            else:
                connection.close()

        return render_template(
            'forgot_password.html',
            submitted=True
        )

    return render_template('forgot_password.html')


@app.route('/reset_password/<token>', methods=['GET', 'POST'])
@limiter.limit('10 per hour')
def reset_password(token):
    token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    connection = sqlite3.connect(DB_PATH)
    reset_row = connection.execute(
        """
        SELECT id, user_id, expires_at, used_at
        FROM PasswordResetTokens
        WHERE token_hash = ?
        """,
        (token_hash,)
    ).fetchone()

    now = int(time.time())

    if reset_row is None or reset_row[3] is not None or reset_row[2] <= now:
        connection.close()
        return render_template(
            'reset_password.html',
            invalid=True
        )

    if request.method == 'POST':
        password = request.form.get('password', '')
        password_confirm = request.form.get('password_confirm', '')

        if len(password) < 8 or password != password_confirm:
            connection.close()
            return render_template(
                'reset_password.html',
                error='Passwords must match and contain at least eight characters.'
            )

        password_hash = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        )
        connection.execute(
            """
            UPDATE Users
            SET password_hash = ?,
                failed_login_attempts = 0,
                locked_until = NULL,
                session_version = session_version + 1
            WHERE id = ?
            """,
            (password_hash, reset_row[1])
        )
        connection.execute(
            'UPDATE PasswordResetTokens SET used_at = ? WHERE id = ?',
            (now, reset_row[0])
        )
        connection.execute(
            'DELETE FROM PasswordResetTokens WHERE user_id = ?',
            (reset_row[1],)
        )
        connection.execute(
            'DELETE FROM RecoveryCodes WHERE user_id = ?',
            (reset_row[1],)
        )
        connection.commit()
        connection.close()
        session.clear()

        return render_template(
            'reset_password.html',
            completed=True
        )

    connection.close()
    return render_template('reset_password.html')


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
    if not authenticated_session_is_valid():
        session.clear()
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

        recovery_codes = generate_recovery_codes()
        store_recovery_codes(connection, user_id, recovery_codes)
        connection.commit()
        connection.close()
        session['new_recovery_codes'] = recovery_codes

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

@app.route('/change_password', methods=['POST'])
@limiter.limit('5 per hour')
def change_password():
    if not authenticated_session_is_valid():
        session.clear()
        return redirect(url_for('login'))

    user_id = session.get('user_id')
    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    user = connection.execute(
        'SELECT password_hash FROM Users WHERE id = ?',
        (user_id,)
    ).fetchone()

    if user is None:
        connection.close()
        session.clear()
        return redirect(url_for('login'))

    if not bcrypt.checkpw(current_password.encode('utf-8'), user['password_hash']):
        connection.close()
        session['settings_error'] = 'The current password is incorrect.'
        return redirect(url_for('settings'))

    if len(new_password) < 8 or new_password != confirm_password:
        connection.close()
        session['settings_error'] = 'The new passwords must match and contain at least eight characters.'
        return redirect(url_for('settings'))

    password_hash = bcrypt.hashpw(
        new_password.encode('utf-8'),
        bcrypt.gensalt()
    )
    connection.execute(
        """
        UPDATE Users
        SET password_hash = ?,
            failed_login_attempts = 0,
            locked_until = NULL,
            session_version = session_version + 1
        WHERE id = ?
        """,
        (password_hash, user_id)
    )
    connection.execute(
        'DELETE FROM PasswordResetTokens WHERE user_id = ?',
        (user_id,)
    )
    connection.commit()
    connection.close()
    session.clear()

    return redirect(url_for('login'))

@app.route('/disable_mfa', methods=['POST'])
@limiter.limit('5 per hour')
def disable_mfa():
    if not authenticated_session_is_valid():
        session.clear()
        return redirect(url_for('login'))

    user_id = session.get('user_id')
    password = request.form.get('password', '')
    if user_id is None or not password:
        return redirect(url_for('settings'))

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    user = connection.execute(
        'SELECT id, name, email, password_hash, mfa_enabled FROM Users WHERE id = ?',
        (user_id,)
    ).fetchone()
    if user is None:
        connection.close()
        session.clear()
        return redirect(url_for('login'))

    password_valid = bcrypt.checkpw(
        password.encode('utf-8'),
        user['password_hash']
    )

    if not password_valid:
        connection.close()
        return render_template(
            'settings.html',
            user=dict(user),
            error='The password is incorrect.'
        )

    connection.execute(
        'UPDATE Users SET mfa_enabled = 0, totp_secret = NULL, last_totp_step = NULL WHERE id = ?',
        (user_id,)
    )
    connection.execute('DELETE FROM RecoveryCodes WHERE user_id = ?', (user_id,))
    connection.commit()
    connection.close()
    session.pop('new_recovery_codes', None)

    return redirect(url_for('settings'))

@app.route('/regenerate_recovery_codes', methods=['POST'])
@limiter.limit('5 per hour')
def regenerate_recovery_codes():
    if not authenticated_session_is_valid():
        session.clear()
        return redirect(url_for('login'))

    user_id = session.get('user_id')
    password = request.form.get('password', '')
    if user_id is None or not password:
        return redirect(url_for('settings'))

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    user = connection.execute(
        'SELECT id, name, email, password_hash, mfa_enabled FROM Users WHERE id = ?',
        (user_id,)
    ).fetchone()

    if user is None:
        connection.close()
        session.clear()
        return redirect(url_for('login'))

    if not bcrypt.checkpw(password.encode('utf-8'), user['password_hash']):
        connection.close()
        return render_template(
            'settings.html',
            user=dict(user),
            error='The password is incorrect.'
        )

    if not user['mfa_enabled']:
        connection.close()
        return redirect(url_for('settings'))

    recovery_codes = generate_recovery_codes()
    store_recovery_codes(connection, user_id, recovery_codes)
    connection.commit()
    connection.close()
    session['new_recovery_codes'] = recovery_codes

    return redirect(url_for('settings'))

@app.route('/settings')
def settings():
    if not authenticated_session_is_valid():
        session.clear()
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
    recovery_code_count = 0
    if user is not None:
        recovery_code_count = connection.execute(
            'SELECT COUNT(*) FROM RecoveryCodes WHERE user_id = ?',
            (user_id,)
        ).fetchone()[0]
    connection.close()

    if user is None:
        session.clear()
        return redirect(url_for('login'))

    new_recovery_codes = session.pop('new_recovery_codes', None)
    settings_error = session.pop('settings_error', None)
    return render_template(
        'settings.html',
        user=user,
        recovery_code_count=recovery_code_count,
        new_recovery_codes=new_recovery_codes,
        error=settings_error
    )


if __name__ == '__main__':
    app.run(debug=True)