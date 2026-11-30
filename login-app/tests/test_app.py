import sqlite3
import sys
import tempfile
import unittest
import re
import hashlib
from pathlib import Path
from unittest.mock import patch

import pyotp
from flask.testing import FlaskClient


BACKEND_DIR = Path(__file__).resolve().parents[1] / 'backend'
sys.path.insert(0, str(BACKEND_DIR))

import app as app_module


class PerTestClient(FlaskClient):
    remote_addr = '127.0.0.1'

    def open(self, *args, **kwargs):
        environ_overrides = kwargs.setdefault('environ_overrides', {})
        environ_overrides.setdefault('REMOTE_ADDR', self.remote_addr)
        return super().open(*args, **kwargs)


class LoginAppTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = Path(self.temp_dir.name) / 'test.db'
        app_module.DB_PATH = self.db_path
        app_module.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            RATELIMIT_ENABLED=False,
            APP_BASE_URL='http://127.0.0.1:5000',
        )
        if hasattr(app_module.limiter, 'reset'):
            app_module.limiter.reset()
        app_module.app.test_client_class = PerTestClient
        self.client = app_module.app.test_client()
        self.client.remote_addr = self._testMethodName

        connection = sqlite3.connect(self.db_path)
        connection.execute(
            """
            CREATE TABLE Users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                totp_secret TEXT,
                last_totp_step INTEGER,
                failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER,
                session_version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE RecoveryCodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                used_at TEXT,
                FOREIGN KEY (user_id) REFERENCES Users(id) ON DELETE CASCADE
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE PasswordResetTokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                FOREIGN KEY (user_id) REFERENCES Users(id) ON DELETE CASCADE
            )
            """
        )
        connection.close()

    def tearDown(self):
        self.temp_dir.cleanup()

    def register(self, name='Test User', email='test@example.com', password='password123'):
        return self.client.post(
            '/register',
            data={
                'name': name,
                'email': email,
                'password': password,
            },
        )

    def get_totp_secret(self):
        connection = sqlite3.connect(self.db_path)
        secret = connection.execute(
            'SELECT totp_secret FROM Users WHERE email = ?',
            ('test@example.com',),
        ).fetchone()[0]
        connection.close()
        return secret

    def test_registration_redirects_to_dashboard(self):
        response = self.register()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/dashboard'))

    def test_login_rejects_invalid_password_with_generic_error(self):
        self.register()
        self.client.post('/logout')
        response = self.client.post(
            '/login',
            data={
                'email': 'test@example.com',
                'password': 'wrong-password',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'The email or password is incorrect', response.data)

    def test_mfa_setup_login_verification_and_disable(self):
        self.register()

        setup_response = self.client.get('/setup_mfa')
        self.assertEqual(setup_response.status_code, 200)
        self.assertIn('no-store', setup_response.headers['Cache-Control'])

        secret = self.get_totp_secret()
        code = pyotp.TOTP(secret).now()
        confirm_response = self.client.post(
            '/setup_mfa',
            data={'totp_code': code},
        )
        self.assertTrue(confirm_response.location.endswith('/settings'))

        self.client.post('/logout')
        login_response = self.client.post(
            '/login',
            data={
                'email': 'test@example.com',
                'password': 'password123',
            },
        )
        self.assertTrue(login_response.location.endswith('/verify_totp'))

        otp_response = self.client.post(
            '/verify_totp',
            data={'totp_code': pyotp.TOTP(secret).now()},
        )
        self.assertTrue(otp_response.location.endswith('/dashboard'))

        disable_response = self.client.post(
            '/disable_mfa',
            data={'password': 'password123'},
        )
        self.assertTrue(disable_response.location.endswith('/settings'))

        connection = sqlite3.connect(self.db_path)
        state = connection.execute(
            'SELECT mfa_enabled, totp_secret, last_totp_step FROM Users WHERE email = ?',
            ('test@example.com',),
        ).fetchone()
        connection.close()
        self.assertEqual(state, (0, None, None))

    def test_recovery_code_is_consumed_once(self):
        self.register()
        self.client.get('/setup_mfa')
        secret = self.get_totp_secret()
        self.client.post('/setup_mfa', data={'totp_code': pyotp.TOTP(secret).now()})

        with self.client.session_transaction() as flask_session:
            recovery_codes = flask_session['new_recovery_codes']

        self.client.post('/logout')
        self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )
        normalized_code = recovery_codes[0].replace('-', '')
        first_response = self.client.post(
            '/verify_totp',
            data={'recovery_code': recovery_codes[0]},
        )
        self.assertTrue(first_response.location.endswith('/dashboard'))

        self.client.post('/logout')
        self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )
        second_response = self.client.post(
            '/verify_totp',
            data={'recovery_code': normalized_code},
        )
        self.assertIn(b'already been used', second_response.data)

    def test_totp_replay_is_rejected(self):
        registration = self.register()
        self.assertTrue(registration.location.endswith('/dashboard'))
        setup = self.client.get('/setup_mfa')
        self.assertEqual(setup.status_code, 200)
        secret = self.get_totp_secret()
        code = pyotp.TOTP(secret).now()
        self.client.post('/setup_mfa', data={'totp_code': code})
        self.client.post('/logout')
        self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )

        first_response = self.client.post(
            '/verify_totp',
            data={'totp_code': code},
        )
        self.assertTrue(first_response.location.endswith('/dashboard'))

        self.client.post('/logout')
        self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )
        replay_response = self.client.post(
            '/verify_totp',
            data={'totp_code': code},
        )
        self.assertIn(b'already used', replay_response.data)

    def test_pending_mfa_session_expires(self):
        self.register()
        self.client.get('/setup_mfa')
        secret = self.get_totp_secret()
        self.client.post('/setup_mfa', data={'totp_code': pyotp.TOTP(secret).now()})
        self.client.post('/logout')
        self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )

        with self.client.session_transaction() as flask_session:
            flask_session['mfa_pending_expires'] = 0

        response = self.client.get('/verify_totp')
        self.assertTrue(response.location.endswith('/login'))

    def test_password_reset_changes_password_and_consumes_token(self):
        self.register()
        captured_messages = []
        with patch.object(
            app_module.mail,
            'send',
            side_effect=lambda message: captured_messages.append(message)
        ):
            forgot_response = self.client.post(
                '/forgot_password',
                data={'email': 'test@example.com'},
            )
            unknown_response = self.client.post(
                '/forgot_password',
                data={'email': 'unknown@example.com'},
            )

        self.assertEqual(forgot_response.data, unknown_response.data)
        self.assertIn(b'If an account exists', forgot_response.data)
        self.assertNotIn(b'reset_password', forgot_response.data)
        self.assertEqual(len(captured_messages), 1)
        self.assertEqual(captured_messages[0].recipients, ['test@example.com'])

        match = re.search(
            r'http://127\.0\.0\.1:5000(/reset_password/[A-Za-z0-9_-]+)',
            captured_messages[0].body
        )
        self.assertIsNotNone(match)
        reset_path = match.group(1)
        token = reset_path.rsplit('/', 1)[1]
        connection = sqlite3.connect(self.db_path)
        stored_token_hash = connection.execute(
            'SELECT token_hash FROM PasswordResetTokens'
        ).fetchone()[0]
        connection.close()
        self.assertEqual(
            stored_token_hash,
            hashlib.sha256(token.encode('utf-8')).hexdigest()
        )
        self.assertNotEqual(stored_token_hash, token)

        reset_response = self.client.post(
            reset_path,
            data={
                'password': 'new-password123',
                'password_confirm': 'new-password123',
            },
        )
        self.assertIn(b'Password updated', reset_response.data)

        reused_response = self.client.get(reset_path)
        self.assertIn(b'Reset link unavailable', reused_response.data)

        self.client.post('/logout')
        old_login = self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )
        self.assertIn(b'The email or password is incorrect', old_login.data)

    def test_reset_email_failure_keeps_generic_response_and_removes_token(self):
        self.register()

        with patch.object(
            app_module.mail,
            'send',
            side_effect=ConnectionRefusedError('Mailpit is unavailable')
        ):
            response = self.client.post(
                '/forgot_password',
                data={'email': 'test@example.com'},
            )

        self.assertIn(b'If an account exists', response.data)
        connection = sqlite3.connect(self.db_path)
        token_count = connection.execute(
            'SELECT COUNT(*) FROM PasswordResetTokens'
        ).fetchone()[0]
        connection.close()
        self.assertEqual(token_count, 0)

    def test_invalid_password_reset_link_is_safe(self):
        response = self.client.get('/reset_password/not-a-real-token')
        self.assertIn(b'Reset link unavailable', response.data)

        post_response = self.client.post(
            '/reset_password/not-a-real-token',
            data={
                'password': 'new-password123',
                'password_confirm': 'new-password123',
            },
        )
        self.assertIn(b'Reset link unavailable', post_response.data)

    def test_failed_logins_lock_account_temporarily(self):
        self.register()
        self.client.post('/logout')

        for _ in range(5):
            self.client.post(
                '/login',
                data={'email': 'test@example.com', 'password': 'wrong-password'},
            )

        locked_response = self.client.post(
            '/login',
            data={'email': 'test@example.com', 'password': 'password123'},
        )
        self.assertIn(b'Account temporarily locked', locked_response.data)

    def test_password_change_invalidates_authenticated_session(self):
        self.register()
        response = self.client.post(
            '/change_password',
            data={
                'current_password': 'password123',
                'new_password': 'new-password123',
                'confirm_password': 'new-password123',
            },
        )
        self.assertTrue(response.location.endswith('/login'))

        protected_response = self.client.get('/dashboard')
        self.assertTrue(protected_response.location.endswith('/login'))

    def test_protected_routes_require_authentication(self):
        for path in ('/dashboard', '/settings', '/setup_mfa'):
            response = self.client.get(path)
            self.assertTrue(response.location.endswith('/login'))


if __name__ == '__main__':
    unittest.main()
