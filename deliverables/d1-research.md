## Structure Plans:
- Use Python/Flask for AI and security tools/libraries
- Use Python/Flask for basic HTML Login Form but refine with React later on in the timeline
- Pay for Claude Sonnet/Haiku to use Claude API for penetration testing
- pyotp is very good for TOTP implementation

key installs: [ pip install flask flask-limiter pyotp bcrypt pyjwt flask-mail python-dotenv ]

render_template: renders HTML files from templates/
request: reads JSON from incoming requests
session: Flask built-in cookie-based session -- useful for tracking login-state between security steps
flask_limiter: allows rate-limiting for login endpoint
flask_mail: sending OTP mail (verification code)
markupsafe: helps against injection attacks
pyotp: generating/verifying OTP codes
bcrypt: hashing passwords before storing
jwt: issues session tokens after successfully logging in
dotenv: load secrets from .env (instead of hardcoding)
datetime & timedelta: use for OTP expiry and lockout timers